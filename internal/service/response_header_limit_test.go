package service

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOutboundTransportsLimitResponseHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			// 640 KiB: above the limit, but far below Go's 10 MiB default.
			for i := range 40 {
				w.Header().Set(fmt.Sprintf("X-Fill-%d", i), strings.Repeat("a", 16<<10))
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	for name, transport := range map[string]*http.Transport{
		"http inspector": safeHTTPTransport(false),
		"rdap":           safeRDAPHTTPClient().Transport.(boundedRoundTripper).base.(*http.Transport),
		"dns over https": NewDNSService("", "").httpClient.Transport.(*http.Transport),
	} {
		t.Run(name, func(t *testing.T) {
			transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport}

			response, err := client.Get(server.URL + "/small")
			if err != nil {
				t.Fatalf("normal headers refused: %v", err)
			}
			_ = response.Body.Close()
			if response, err = client.Get(server.URL + "/large"); err == nil {
				_ = response.Body.Close()
				t.Fatal("oversized response headers were accepted")
			}
		})
	}
}
