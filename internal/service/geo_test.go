package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"
	"whois/internal/utils"

	"github.com/oschwald/geoip2-golang/v2"
)

func init() {
	utils.TestInitLogger()
	utils.SetAllowPrivateIPs(true)
}

func geoResultJSON(t *testing.T, result *GeoInfo) map[string]interface{} {
	t.Helper()
	body, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func TestGetGeoInfo(t *testing.T) {
	tests := []struct {
		name              string
		target            string
		resolvedIP        string
		wantResolverCalls int
	}{
		{name: "IP address bypasses resolver", target: "8.8.8.8", resolvedIP: "8.8.8.8"},
		{name: "hostname resolves before lookup", target: "example.test", resolvedIP: "203.0.113.10", wantResolverCalls: 1},
		{name: "mapped IPv4 is normalized", target: "::ffff:192.0.2.1", resolvedIP: "192.0.2.1"},
		{name: "IPv6 address bypasses resolver", target: "2001:db8::1", resolvedIP: "2001:db8::1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolverCalls := 0
			resolve := func(ctx context.Context, host string) ([]net.IPAddr, error) {
				resolverCalls++
				if host != tt.target {
					t.Fatalf("resolver target = %q, want %q", host, tt.target)
				}
				return []net.IPAddr{{IP: net.ParseIP(tt.resolvedIP)}}, nil
			}
			lookup := func(ip netip.Addr) (*geoip2.City, error) {
				if got := ip.String(); got != tt.resolvedIP {
					t.Fatalf("GeoIP lookup address = %q, want %q", got, tt.resolvedIP)
				}
				record := &geoip2.City{}
				record.Country.Names.English = "Example Country"
				record.Country.ISOCode = "AT"
				record.City.Names.English = "Vienna"
				record.Subdivisions = []geoip2.CitySubdivision{{Names: geoip2.Names{English: "Vienna region"}}}
				record.Postal.Code = "1010"
				record.Location.TimeZone = "Europe/Vienna"
				return record, nil
			}

			res, err := getGeoInfo(context.Background(), tt.target, resolve, lookup)
			if err != nil {
				t.Fatalf("GetGeoInfo failed: %v", err)
			}
			if res.Query != tt.target || res.CountryCode != "AT" || res.Country != "Example Country" ||
				res.City != "Vienna" || res.RegionName != "Vienna region" || res.Zip != "1010" {
				t.Fatalf("unexpected GeoIP result: %+v", res)
			}
			if resolverCalls != tt.wantResolverCalls {
				t.Fatalf("resolver calls = %d, want %d", resolverCalls, tt.wantResolverCalls)
			}
			fields := geoResultJSON(t, res)
			if fields["ip"] != tt.resolvedIP || fields["source"] != "GeoLite2 City (local)" {
				t.Fatalf("GeoIP JSON must identify the matched address and source: %v", fields)
			}
		})
	}
}

func TestInitializeGeoDB(t *testing.T) {
	StopGeoDBUpdater()
	path := t.TempDir() + "/GeoLite2-City.mmdb"
	geoMu.Lock()
	oldClient := GeoHTTPClient
	oldTestMode := GeoTestMode
	oldPath := geoPath
	var captured *http.Request
	GeoHTTPClient = &http.Client{Transport: &mockGeoTransport{request: func(req *http.Request) {
		captured = req.Clone(req.Context())
	}}}
	GeoTestMode = true
	geoPath = path
	geoMu.Unlock()
	defer func() {
		StopGeoDBUpdater()
		geoMu.Lock()
		GeoHTTPClient = oldClient
		GeoTestMode = oldTestMode
		geoPath = oldPath
		geoMu.Unlock()
		ReloadGeoDB()
	}()

	// Missing credentials leave remote updates disabled.
	InitializeGeoDBContext(context.Background(), "", "")

	// Complete credentials use HTTP Basic authentication and never enter the URL.
	InitializeGeoDBContext(context.Background(), "testkey", "testaccount")
	if captured == nil {
		t.Fatal("credentialed initialization did not request the MaxMind database")
	}
	if key := captured.URL.Query().Get("license_key"); key != "" {
		t.Fatalf("MaxMind license key leaked into request URL: %q", key)
	}
	username, password, ok := captured.BasicAuth()
	if !ok || username != "testaccount" || password != "testkey" {
		t.Fatalf("MaxMind Basic Auth = (%q, %q, %v)", username, password, ok)
	}
}

type mockGeoTransport struct {
	called  chan<- struct{}
	request func(*http.Request)
}

func (t *mockGeoTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.called != nil {
		select {
		case t.called <- struct{}{}:
		default:
		}
	}
	if t.request != nil {
		t.request(req)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader([]byte("fake mmdb"))),
	}, nil
}

func TestInitializeGeoDB_Background(t *testing.T) {
	StopGeoDBUpdater()
	path := t.TempDir() + "/GeoLite2-City.mmdb"
	updated := make(chan struct{}, 1)
	geoMu.Lock()
	oldPath := geoPath
	oldTestMode := GeoTestMode
	oldInterval := GeoUpdateInterval
	oldClient := GeoHTTPClient
	geoPath = path
	GeoTestMode = false
	GeoUpdateInterval = 10 * time.Millisecond
	GeoHTTPClient = &http.Client{Transport: &mockGeoTransport{called: updated}}
	geoMu.Unlock()

	// Set mod time to > 72h ago
	_ = os.WriteFile(path, []byte("old"), 0644)
	oldTime := time.Now().Add(-100 * time.Hour)
	_ = os.Chtimes(path, oldTime, oldTime)

	defer func() {
		StopGeoDBUpdater()
		geoMu.Lock()
		GeoTestMode = oldTestMode
		GeoUpdateInterval = oldInterval
		GeoHTTPClient = oldClient
		geoPath = oldPath
		geoMu.Unlock()
		ReloadGeoDB()
	}()

	InitializeGeoDBContext(context.Background(), "test", "test")
	select {
	case <-updated:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for GeoIP background update")
	}
}

func TestGeoDBUpdater_StopCancelsInFlightUpdate(t *testing.T) {
	StopGeoDBUpdater()
	started := make(chan struct{})
	finished := make(chan struct{})

	startGeoDBUpdater(time.Millisecond, func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		close(finished)
	})
	t.Cleanup(StopGeoDBUpdater)

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for GeoIP updater to start")
	}

	StopGeoDBUpdater()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("GeoIP updater did not finish after cancellation")
	}
}

func TestCloseGeoDB(t *testing.T) {
	CloseGeoDB()
}

func TestGetGeoInfo_ReaderError(t *testing.T) {
	// Create a dummy reader that fails
	path := t.TempDir() + "/invalid.mmdb"
	if err := os.WriteFile(path, []byte("invalid"), 0644); err != nil {
		t.Fatal(err)
	}

	geoMu.Lock()
	oldPath := geoPath
	geoPath = path
	geoMu.Unlock()
	defer func() {
		geoMu.Lock()
		geoPath = oldPath
		geoMu.Unlock()
		ReloadGeoDB()
	}()

	ReloadGeoDB()

	if _, err := GetGeoInfo(context.Background(), "8.8.8.8"); !errors.Is(err, errGeoDBUnavailable) {
		t.Fatalf("expected local database unavailable error, got %v", err)
	}

}

func TestGetGeoInfo_ErrorPaths(t *testing.T) {
	resolverErr := errors.New("resolver failed")
	_, err := getGeoInfo(context.Background(), "invalid host", func(context.Context, string) ([]net.IPAddr, error) {
		return nil, resolverErr
	}, func(netip.Addr) (*geoip2.City, error) {
		t.Fatal("lookup called after resolver error")
		return nil, nil
	})
	if !errors.Is(err, resolverErr) {
		t.Fatalf("expected resolver error, got %v", err)
	}

	_, err = getGeoInfo(context.Background(), "empty.test", func(context.Context, string) ([]net.IPAddr, error) {
		return nil, nil
	}, func(netip.Addr) (*geoip2.City, error) {
		t.Fatal("lookup called without resolved addresses")
		return nil, nil
	})
	if err == nil {
		t.Fatal("expected error for hostname without addresses")
	}

	_, err = getGeoInfo(context.Background(), "192.0.2.1", nil, func(netip.Addr) (*geoip2.City, error) {
		return nil, errGeoRecordNotFound
	})
	if !errors.Is(err, errGeoRecordNotFound) {
		t.Fatalf("expected missing record error, got %v", err)
	}

	_, err = getGeoInfo(context.Background(), "invalid-address.test", func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: nil}}, nil
	}, func(netip.Addr) (*geoip2.City, error) {
		t.Fatal("lookup called with an invalid resolver address")
		return nil, nil
	})
	if err == nil {
		t.Fatal("expected error for an invalid resolver address")
	}
}

func TestGetGeoInfo_MissingRecord(t *testing.T) {
	metadataOnly := &geoip2.City{}
	metadataOnly.Traits.IPAddress = netip.MustParseAddr("192.0.2.1")
	metadataOnly.Traits.Network = netip.MustParsePrefix("192.0.2.0/24")
	for _, tt := range []struct {
		name   string
		record *geoip2.City
	}{
		{name: "nil"},
		{name: "empty", record: &geoip2.City{}},
		{name: "lookup metadata only", record: metadataOnly},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result, err := getGeoInfo(context.Background(), "192.0.2.1", nil, func(netip.Addr) (*geoip2.City, error) {
				return tt.record, nil
			})
			if !errors.Is(err, errGeoRecordNotFound) || result != nil {
				t.Fatalf("missing record returned result=%+v, error=%v; want no result and missing record", result, err)
			}
		})
	}
}

func TestGetGeoInfo_Coordinates(t *testing.T) {
	zero, latitude, longitude := 0.0, 48.2082, 16.3738
	for _, tt := range []struct {
		name        string
		latitude    *float64
		longitude   *float64
		countryCode string
		wantLat     float64
		wantLon     float64
	}{
		{name: "missing", countryCode: "AT"},
		{name: "latitude only", latitude: &latitude, countryCode: "AT", wantLat: latitude},
		{name: "longitude only", longitude: &longitude, countryCode: "AT", wantLon: longitude},
		{name: "zero coordinates are data", latitude: &zero, longitude: &zero},
		{name: "nonzero coordinates are data", latitude: &latitude, longitude: &longitude, wantLat: latitude, wantLon: longitude},
	} {
		t.Run(tt.name, func(t *testing.T) {
			record := &geoip2.City{}
			record.Country.ISOCode = tt.countryCode
			record.Location.Latitude = tt.latitude
			record.Location.Longitude = tt.longitude
			result, err := getGeoInfo(context.Background(), "192.0.2.1", nil, func(netip.Addr) (*geoip2.City, error) {
				return record, nil
			})
			if err != nil {
				t.Fatalf("getGeoInfo failed: %v", err)
			}
			if result.Lat != tt.wantLat || result.Lon != tt.wantLon || result.Status != "success" {
				t.Fatalf("GeoIP result = %+v, want coordinates (%v, %v) and success", result, tt.wantLat, tt.wantLon)
			}
			fields := geoResultJSON(t, result)
			wantCoordinates := tt.latitude != nil && tt.longitude != nil
			if fields["has_coordinates"] != wantCoordinates {
				t.Fatalf("GeoIP coordinate availability = %v, want %v", fields["has_coordinates"], wantCoordinates)
			}
		})
	}
}

func TestGetGeoInfo_UsesNextAddressWhenRecordMissing(t *testing.T) {
	resolve := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}, {IP: net.ParseIP("192.0.2.2")}}, nil
	}
	lookup := func(ip netip.Addr) (*geoip2.City, error) {
		record := &geoip2.City{}
		record.Traits.IPAddress = ip
		record.Traits.Network = netip.MustParsePrefix("192.0.2.0/24")
		if ip == netip.MustParseAddr("192.0.2.2") {
			record.Country.ISOCode = "AT"
		}
		return record, nil
	}
	result, err := getGeoInfo(context.Background(), "example.test", resolve, lookup)
	if err != nil || result == nil || result.CountryCode != "AT" {
		t.Fatalf("GeoIP fallback returned result=%+v, error=%v; want country AT", result, err)
	}
	fields := geoResultJSON(t, result)
	if fields["ip"] != "192.0.2.2" || fields["query"] != "example.test" {
		t.Fatalf("GeoIP fallback must preserve query and identify the successful second IP: %v", fields)
	}
}

func TestManualUpdateGeoDB(t *testing.T) {
	StopGeoDBUpdater()
	path := t.TempDir() + "/GeoLite2-City.mmdb"
	geoMu.Lock()
	oldClient := GeoHTTPClient
	oldPath := geoPath
	oldLicenseKey := geoLicenseKey
	oldAccountID := geoAccountID
	GeoHTTPClient = &http.Client{Transport: &mockGeoTransport{}}
	geoPath = path
	geoMu.Unlock()
	defer func() {
		geoMu.Lock()
		GeoHTTPClient = oldClient
		geoPath = oldPath
		geoLicenseKey = oldLicenseKey
		geoAccountID = oldAccountID
		geoMu.Unlock()
		ReloadGeoDB()
	}()

	// Test error when license key missing
	geoMu.Lock()
	geoLicenseKey = ""
	geoMu.Unlock()
	err := ManualUpdateGeoDB()
	if err == nil {
		t.Error("Expected error when license key is empty")
	}

	geoMu.Lock()
	geoLicenseKey = "testkey"
	geoAccountID = "testaccount"
	geoMu.Unlock()
	// The injected transport keeps this path deterministic and offline.
	_ = ManualUpdateGeoDB()
}

func TestReloadGeoDB(t *testing.T) {
	ReloadGeoDB()
}

func TestDownloadGeoDB_Errors(t *testing.T) {
	// 404 error
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	err := downloadGeoDB(context.Background(), ts.URL, t.TempDir()+"/db.mmdb", ts.Client(), "", "")
	if err == nil {
		t.Error("Expected error for 404 status")
	}

	// Invalid URL
	err = downloadGeoDB(context.Background(), "://invalid-url", t.TempDir()+"/db.mmdb", http.DefaultClient, "", "")
	if err == nil {
		t.Error("Expected error for invalid URL")
	}
}

func TestDownloadGeoDB_BasicAuth(t *testing.T) {
	path := t.TempDir() + "/GeoLite2-City.mmdb"
	var captured *http.Request
	client := &http.Client{Transport: &mockGeoTransport{request: func(req *http.Request) {
		captured = req.Clone(req.Context())
	}}}
	_ = downloadGeoDB(context.Background(), maxMindCityDownloadURL, path, client, "user", "pass")
	if captured == nil {
		t.Fatal("MaxMind request was not sent")
	}
	if captured.URL.RawQuery == "" || captured.URL.Query().Get("license_key") != "" {
		t.Fatalf("MaxMind URL contains credential or lost non-secret query: %q", captured.URL.String())
	}
	username, password, ok := captured.BasicAuth()
	if !ok || username != "user" || password != "pass" {
		t.Fatalf("Basic Auth = (%q, %q, %v)", username, password, ok)
	}
}

func TestDownloadGeoDB_DoesNotLeakCredentialsToOtherHosts(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok || r.Header.Get("Authorization") != "" {
			t.Error("MaxMind credentials were sent to a non-MaxMind host")
		}
		_, _ = w.Write([]byte("database"))
	}))
	defer ts.Close()

	path := t.TempDir() + "/GeoLite2-City.mmdb"
	if err := downloadGeoDB(context.Background(), ts.URL, path, ts.Client(), "account", "license"); err != nil {
		t.Fatalf("downloadGeoDB: %v", err)
	}
}

func TestGeoHTTPClientStripsAuthorizationOnRedirect(t *testing.T) {
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("redirect leaked Authorization header %q", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer source.Close()

	req, err := http.NewRequest(http.MethodGet, source.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("account", "license")
	client := newGeoHTTPClient()
	client.Transport = destination.Client().Transport
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

func TestGeoHTTPClientRejectsHTTPRedirect(t *testing.T) {
	destinationRequests := make(chan struct{}, 1)
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destinationRequests <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer destination.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer source.Close()

	resp, err := newGeoHTTPClient().Get(source.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected HTTP redirect to be rejected")
	}

	select {
	case <-destinationRequests:
		t.Fatal("HTTP redirect destination received a request")
	default:
	}
}

func TestDownloadGeoDB_MaxMindSuffixArchive(t *testing.T) {
	var archive bytes.Buffer
	gw := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gw)
	content := []byte("extracted mmdb")
	if err := tw.WriteHeader(&tar.Header{Name: "GeoLite2-City.mmdb", Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive.Bytes())
	}))
	defer ts.Close()
	path := t.TempDir() + "/GeoLite2-City.mmdb"
	if err := downloadGeoDB(context.Background(), ts.URL+"?edition_id=GeoLite2-City&suffix=tar.gz", path, ts.Client(), "", ""); err != nil {
		t.Fatalf("downloadGeoDB failed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("downloaded database = %q, want extracted payload %q", got, content)
	}
}

func TestExtractTarGz_Success(t *testing.T) {
	path := t.TempDir() + "/GeoLite2-City.mmdb"
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	content := []byte("fake mmdb content")
	header := &tar.Header{
		Name: "GeoLite2-City.mmdb",
		Size: int64(len(content)),
	}
	_ = tw.WriteHeader(header)
	_, _ = tw.Write(content)
	_ = tw.Close()
	_ = gw.Close()

	err := extractTarGzTo(bytes.NewReader(buf.Bytes()), path)
	if err != nil {
		t.Fatalf("extractTarGz failed: %v", err)
	}
}

func TestExtractTarGz_Errors(t *testing.T) {
	path := t.TempDir() + "/GeoLite2-City.mmdb"
	// Not a gzip
	err := extractTarGzTo(bytes.NewReader([]byte("not a gzip")), path)
	if err == nil {
		t.Error("Expected error for invalid gzip")
	}

	// Valid gzip but not a tar
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte("not a tar"))
	_ = gw.Close()
	err = extractTarGzTo(bytes.NewReader(buf.Bytes()), path)
	if err == nil {
		t.Error("Expected error for invalid tar")
	}

	// Tar with no mmdb
	buf.Reset()
	gw = gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	header := &tar.Header{Name: "nothing.txt", Size: 0}
	_ = tw.WriteHeader(header)
	_ = tw.Close()
	_ = gw.Close()
	err = extractTarGzTo(bytes.NewReader(buf.Bytes()), path)
	if err == nil || err.Error() != "mmdb file not found in archive" {
		t.Errorf("Expected 'mmdb file not found' error, got %v", err)
	}
}
