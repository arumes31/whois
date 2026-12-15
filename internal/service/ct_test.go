package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"whois/internal/utils"
)

func init() {
	utils.SetAllowPrivateIPs(true)
}

func TestFetchCTSubdomains(t *testing.T) {
	// Mock Certspotter response
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintln(w, `[{"dns_names":["api.example.com","www.example.com","dev.example.com"]}]`)
	}))
	defer ts.Close()

	originalCert := CertspotterURL
	CertspotterURL = ts.URL
	defer func() {
		CertspotterURL = originalCert
	}()

	subs, err := FetchCTSubdomains(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("FetchCTSubdomains failed: %v", err)
	}

	if len(subs) != 3 {
		t.Errorf("Expected 3 subdomains, got %d", len(subs))
	}
}

func TestFetchCTSubdomainsCapsProviderResults(t *testing.T) {
	var payload strings.Builder
	payload.WriteString(`[{"dns_names":[`)
	for i := 0; i < maxCTSubdomains+250; i++ {
		if i > 0 {
			payload.WriteByte(',')
		}
		fmt.Fprintf(&payload, "%q", fmt.Sprintf("host-%d.example.com", i))
	}
	payload.WriteString(`]}]`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(payload.String()))
	}))
	defer server.Close()
	oldURL := CertspotterURL
	CertspotterURL = server.URL
	defer func() { CertspotterURL = oldURL }()

	results, err := FetchCTSubdomains(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != maxCTSubdomains {
		t.Fatalf("got %d CT results, want cap of %d", len(results), maxCTSubdomains)
	}
}

func TestFetchCTSubdomains_Fallback(t *testing.T) {
	// Fail Certspotter, mock crt.sh
	cs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer cs.Close()

	cr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintln(w, `[{"name_value":"api.example.com"},{"name_value":"www.example.com"}]`)
	}))
	defer cr.Close()

	originalCert := CertspotterURL
	originalCRT := CRTURL
	CertspotterURL = cs.URL
	CRTURL = cr.URL
	defer func() {
		CertspotterURL = originalCert
		CRTURL = originalCRT
	}()

	subs, err := FetchCTSubdomains(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("Fallback failed: %v", err)
	}

	if len(subs) != 2 {
		t.Errorf("Expected 2 subdomains from fallback, got %d", len(subs))
	}
}

func TestFetchCTSubdomains_Errors(t *testing.T) {
	t.Run("All Sources Fail", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer ts.Close()

		originalCertspotter := CertspotterURL
		originalCrtSh := CRTURL
		originalSubCenter := SubdomainCenterURL
		CertspotterURL = ts.URL
		CRTURL = ts.URL
		SubdomainCenterURL = ts.URL
		defer func() {
			CertspotterURL = originalCertspotter
			CRTURL = originalCrtSh
			SubdomainCenterURL = originalSubCenter
		}()

		_, err := FetchCTSubdomains(context.Background(), "error.com")
		if err == nil {
			t.Error("Expected error when all sources fail")
		}
	})

	t.Run("Subdomain Center Fallback", func(t *testing.T) {
		// Fail Certspotter and crt.sh
		tsFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer tsFail.Close()

		// Mock Subdomain Center
		tsSub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintln(w, `["sub1.example.com", "sub2.example.com"]`)
		}))
		defer tsSub.Close()

		originalCertspotter := CertspotterURL
		originalCrtSh := CRTURL
		originalSubCenter := SubdomainCenterURL
		CertspotterURL = tsFail.URL
		CRTURL = tsFail.URL
		SubdomainCenterURL = tsSub.URL
		defer func() {
			CertspotterURL = originalCertspotter
			CRTURL = originalCrtSh
			SubdomainCenterURL = originalSubCenter
		}()

		subs, err := FetchCTSubdomains(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("Subdomain Center fallback failed: %v", err)
		}
		if len(subs) != 2 {
			t.Errorf("Expected 2 subdomains, got %d", len(subs))
		}
	})

	t.Run("Invalid JSON from Sources", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("invalid json"))
		}))
		defer ts.Close()

		originalCertspotter := CertspotterURL
		CertspotterURL = ts.URL
		defer func() {
			CertspotterURL = originalCertspotter
		}()

		_, _ = fetchCertspotter(context.Background(), "google.com")
	})

	t.Run("No Subdomains from crt.sh", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		}))
		defer ts.Close()

		originalCrtSh := CRTURL
		CRTURL = ts.URL
		defer func() {
			CRTURL = originalCrtSh
		}()

		_, err := fetchCrtSh(context.Background(), "google.com")
		if err == nil {
			t.Error("Expected error when no subdomains found")
		}
	})

	t.Run("Invalid JSON from crt.sh", func(t *testing.T) {

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

			w.WriteHeader(http.StatusOK)

			_, _ = w.Write([]byte(`invalid json`))

		}))

		defer ts.Close()

		originalCrtSh := CRTURL

		CRTURL = ts.URL

		defer func() { CRTURL = originalCrtSh }()

		_, err := fetchCrtSh(context.Background(), "google.com")

		if err == nil {

			t.Error("Expected error for invalid JSON from crt.sh")

		}

	})

	t.Run("URL Parse Errors", func(t *testing.T) {

		oldCert := CertspotterURL

		oldCRT := CRTURL

		oldSub := SubdomainCenterURL

		defer func() {

			CertspotterURL = oldCert

			CRTURL = oldCRT

			SubdomainCenterURL = oldSub

		}()

		CertspotterURL = "::invalid::"

		_, err := fetchCertspotter(context.Background(), "test.com")

		if err == nil {

			t.Error("Expected error for invalid CertspotterURL")

		}

		CRTURL = "::invalid::"

		_, err = fetchCrtSh(context.Background(), "test.com")

		if err == nil {

			t.Error("Expected error for invalid CRTURL")

		}

		SubdomainCenterURL = "::invalid::"

		_, err = fetchSubdomainCenter(context.Background(), "test.com")

		if err == nil {

			t.Error("Expected error for invalid SubdomainCenterURL")

		}

	})

}

func TestFetchCTSubdomainsCaseInsensitive(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, `[{"dns_names":["API.Example.COM","api.example.com","*.WWW.example.com"]}]`)
	}))
	defer ts.Close()
	originalCert := CertspotterURL
	CertspotterURL = ts.URL
	defer func() { CertspotterURL = originalCert }()

	subs, err := FetchCTSubdomains(context.Background(), "example.com")
	if err != nil || len(subs) != 2 || subs["api.example.com"] == nil || subs["www.example.com"] == nil {
		t.Fatalf("subs = %v, err = %v", subs, err)
	}
}
