package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"whois/internal/config"
	"whois/internal/utils"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v5"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestNewServer(t *testing.T) {
	t.Setenv("SECRET_KEY", "test-secret")
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("AUTO_UPDATE_DATABASES", "false")

	// Change to project root so templates can be found
	t.Chdir("../..")

	core, requestLogs := observer.New(zapcore.InfoLevel)
	utils.Log = zap.New(core)
	cfg, err := config.LoadConfig()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	// Use invalid redis port to fail fast
	cfg.RedisPort = "1"
	cfg.TrustedIPs = "127.0.0.1"
	cfg.TrustProxy = false

	server, closeServer := NewServer(cfg)
	e := server.Handler.(*echo.Echo)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := closeServer(ctx); err != nil {
			t.Errorf("close server: %v", err)
		}
	})
	if e == nil {
		t.Fatal("NewServer returned nil")
	}
	if server.ReadTimeout != 15*time.Second {
		t.Fatalf("ReadTimeout = %s, want 15s", server.ReadTimeout)
	}
	if server.ReadHeaderTimeout != 5*time.Second {
		t.Fatalf("ReadHeaderTimeout = %s, want 5s", server.ReadHeaderTimeout)
	}
	if server.IdleTimeout != 60*time.Second {
		t.Fatalf("IdleTimeout = %s, want 60s", server.IdleTimeout)
	}
	if server.MaxHeaderBytes != 64<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want %d", server.MaxHeaderBytes, 64<<10)
	}
	if server.Addr != ":"+cfg.Port {
		t.Fatalf("Addr = %q, want configured port %q", server.Addr, cfg.Port)
	}

	// Exercise the routed middleware without turning a unit test into a real
	// Redis timeout probe. Index rendering is covered with deterministic storage
	// doubles in the handler package.
	req := httptest.NewRequest(http.MethodGet, "/livez", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", rec.Code)
	}

	t.Run("RequestLogOmitsQuery", func(t *testing.T) {
		requestLogs.TakeAll() // the request above logged the same path
		req := httptest.NewRequest(http.MethodGet, "/livez?code=authorization-code&state=flow-state", nil)
		e.ServeHTTP(httptest.NewRecorder(), req)
		entries := requestLogs.FilterMessage("request").All()
		if len(entries) == 0 {
			t.Fatal("request was not logged")
		}
		if got := entries[len(entries)-1].ContextMap()["uri"]; got != "/livez" {
			t.Fatalf("logged uri = %v, want the path without its query", got)
		}
	})

	t.Run("RefusesForeignHostNames", func(t *testing.T) {
		cfg.AllowedDomain = "example.com"
		defer func() { cfg.AllowedDomain = "" }()
		for _, path := range []string{"/livez", "/metrics", "/ws", "/static/js/util.js", "/no-such-page"} {
			for host, refused := range map[string]bool{"rebind.example.net": true, "whois.example.com": false} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Host = host
				req.RemoteAddr = "127.0.0.1:1234"
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				if got := strings.Contains(rec.Body.String(), "ALLOWED_DOMAIN"); got != refused || (refused && rec.Code != http.StatusForbidden) {
					t.Errorf("%s for host %s: status %d, refused %v, want %v", path, host, rec.Code, got, refused)
				}
			}
		}
	})

	t.Run("MetricsRejectsSpoofedForwardedIP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = "198.51.100.20:1234"
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("spoofed forwarding header returned %d, want 403", rec.Code)
		}
	})

	// Test Custom Error Handler
	t.Run("HTTPErrorHandler", func(t *testing.T) {
		// Health only supports GET; CSRF is skipped for health probes.
		req := httptest.NewRequest(http.MethodPost, "/health", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("Expected 405, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "405") {
			t.Error("error page does not contain expected status code 405")
		}
		if strings.Contains(rec.Body.String(), "&lt;no value&gt;") || strings.Contains(rec.Body.String(), "<no value>") {
			t.Fatal("error page rendered with missing shared template data")
		}
	})

	t.Run("SharedPagesReceiveHeaderContext", func(t *testing.T) {
		tests := []struct {
			name       string
			path       string
			wantMarker string
		}{
			{name: "login", path: "/login?next=https://example.invalid", wantMarker: `name="next" value="/config"`},
			{name: "scanner", path: "/scanner", wantMarker: `data-page-path="/scanner"`},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, tt.path, nil)
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("GET %s = %d, want 200", tt.path, rec.Code)
				}
				body := rec.Body.String()
				if !strings.Contains(body, tt.wantMarker) {
					t.Fatalf("GET %s missing %q", tt.path, tt.wantMarker)
				}
				if strings.Contains(body, "&lt;no value&gt;") || strings.Contains(body, "<no value>") {
					t.Fatalf("GET %s rendered with missing shared template data", tt.path)
				}
			})
		}
	})

	t.Run("HTTPErrorHandlerPreservesWrappedStatuses", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
			code int
		}{
			{name: "wrapped not found", err: echo.ErrNotFound, code: http.StatusNotFound},
			{name: "wrapped method not allowed", err: echo.ErrMethodNotAllowed, code: http.StatusMethodNotAllowed},
			{name: "wrapped service failure", err: echo.NewHTTPError(http.StatusServiceUnavailable, "internal detail").Wrap(errors.New("private storage error")), code: http.StatusServiceUnavailable},
			{name: "untyped failure", err: errors.New("internal detail"), code: http.StatusInternalServerError},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "/failed-request", nil)
				rec := httptest.NewRecorder()
				e.HTTPErrorHandler(e.NewContext(req, rec), fmt.Errorf("internal detail: %w", tc.err))
				if rec.Code != tc.code {
					t.Fatalf("status = %d, want %d", rec.Code, tc.code)
				}
				if !strings.Contains(rec.Body.String(), http.StatusText(tc.code)) {
					t.Fatalf("error page missing public status %q", http.StatusText(tc.code))
				}
				if strings.Contains(rec.Body.String(), "internal detail") || strings.Contains(rec.Body.String(), "private storage error") {
					t.Fatal("error page exposed private error details")
				}
			})
		}
	})

	t.Run("HTTPErrorHandlerPreservesCommittedResponse", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/completed-request", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if err := c.String(http.StatusAccepted, "accepted"); err != nil {
			t.Fatal(err)
		}
		e.HTTPErrorHandler(c, echo.ErrServiceUnavailable)
		if rec.Code != http.StatusAccepted || rec.Body.String() != "accepted" {
			t.Fatalf("committed response changed: status=%d body=%q", rec.Code, rec.Body.String())
		}
	})

	t.Run("BodyLimitRejectsRequestOverThreeMiB", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/bulk-upload", strings.NewReader(strings.Repeat("x", 3<<20+1)))
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized request = %d, want 413", rec.Code)
		}
	})

	t.Run("UnknownRouteRemainsNotFound", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unknown route = %d, want 404", rec.Code)
		}
	})

	t.Run("StaticHEADHasCacheAndSecurityHeadersWithoutCSRFCookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodHead, "/static/css/main.css", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("static HEAD = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get(echo.HeaderCacheControl); got != "public, max-age=3600, must-revalidate" {
			t.Fatalf("Cache-Control = %q", got)
		}
		if strings.Contains(rec.Header().Get(echo.HeaderSetCookie), "_csrf=") {
			t.Fatal("static HEAD allocated a CSRF cookie")
		}
		if got := rec.Header().Get("Referrer-Policy"); got == "" {
			t.Fatal("static response missing Referrer-Policy")
		}
	})

	t.Run("CSPRejectsExecutableInlineScript", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/static/css/main.css", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		csp := rec.Header().Get(echo.HeaderContentSecurityPolicy)
		if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || strings.Contains(csp, "'unsafe-eval'") {
			t.Fatalf("weak CSP = %q", csp)
		}
		if !strings.Contains(csp, "object-src 'none'") {
			t.Fatalf("CSP missing object-src restriction: %q", csp)
		}
		for _, source := range strings.Fields(csp) {
			source = strings.TrimSuffix(source, ";")
			if source == "ws:" || source == "wss:" {
				t.Fatalf("CSP contains an unrestricted WebSocket scheme source: %q", csp)
			}
		}
		if !strings.Contains(csp, "connect-src 'self' ws://example.com:80") {
			t.Fatalf("CSP missing exact same-origin WebSocket source: %q", csp)
		}
	})

	t.Run("CSRFCookieIsSecureOverHTTPS", func(t *testing.T) {
		for _, https := range []bool{false, true} {
			req := httptest.NewRequest(http.MethodGet, "/login", nil)
			if https {
				req.TLS = &tls.ConnectionState{}
			}
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != "_csrf" || cookies[0].Secure != https {
				t.Errorf("cookies with HTTPS %v = %v", https, cookies)
			}
		}
	})

	t.Run("BulkUploadAllowsMultipartFramingButKeepsTwoMiBFileCap", func(t *testing.T) {
		csrfRequest := httptest.NewRequest(http.MethodGet, "/login", nil)
		csrfRecorder := httptest.NewRecorder()
		e.ServeHTTP(csrfRecorder, csrfRequest)
		var csrfCookie *http.Cookie
		for _, cookie := range csrfRecorder.Result().Cookies() {
			if cookie.Name == "_csrf" {
				csrfCookie = cookie
				break
			}
		}
		if csrfCookie == nil {
			t.Fatal("login response did not issue a CSRF cookie")
		}

		tests := []struct {
			name       string
			fileSize   int
			wantStatus int
		}{
			{name: "exactly two MiB", fileSize: 2 * 1024 * 1024, wantStatus: http.StatusOK},
			{name: "one byte over two MiB", fileSize: 2*1024*1024 + 1, wantStatus: http.StatusRequestEntityTooLarge},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				body := &bytes.Buffer{}
				writer := multipart.NewWriter(body)
				part, err := writer.CreateFormFile("file", "targets.txt")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := part.Write(bytes.Repeat([]byte{' '}, tt.fileSize)); err != nil {
					t.Fatal(err)
				}
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}

				req := httptest.NewRequest(http.MethodPost, "/bulk-upload", body)
				req.Header.Set(echo.HeaderContentType, writer.FormDataContentType())
				req.Header.Set("X-CSRF-Token", csrfCookie.Value)
				req.AddCookie(csrfCookie)
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				if rec.Code != tt.wantStatus {
					t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantStatus, rec.Body.String())
				}
			})
		}
	})

	t.Run("LogoutIsPOSTAndCSRFProtected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/logout", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET /logout = %d, want 405", rec.Code)
		}

		req = httptest.NewRequest(http.MethodPost, "/logout", nil)
		rec = httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /logout without CSRF = %d, want 400", rec.Code)
		}
	})

	t.Run("RateLimitsShareOneIPv6Network", func(t *testing.T) {
		// The route limits stay at 20 requests or fewer, so the global limit
		// (burst 20) cannot be what refuses them.
		for i, tt := range []struct {
			path     string
			requests int
		}{{"/livez", 200}, {"/auth/entra/login", 10}, {"/history", 20}} {
			limited := false
			for host := 1; host <= tt.requests && !limited; host++ {
				req := httptest.NewRequest(http.MethodGet, tt.path, nil)
				req.RemoteAddr = fmt.Sprintf("[2001:db8:0:%x::%x]:43210", i+1, host)
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				limited = rec.Code == http.StatusTooManyRequests
			}
			if !limited {
				t.Errorf("%s accepted %d requests from one /64", tt.path, tt.requests)
			}
		}
	})

	t.Run("GlobalRateLimitRejectsBurst", func(t *testing.T) {
		limited := false
		for range 25 {
			req := httptest.NewRequest(http.MethodGet, "/livez", nil)
			req.RemoteAddr = "203.0.113.99:43210"
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if rec.Code == http.StatusTooManyRequests {
				limited = true
				break
			}
		}
		if !limited {
			t.Fatal("global rate limiter accepted an unbounded request burst")
		}
	})
}

func TestNewServerSchemeHonorsConfiguredProxyTrust(t *testing.T) {
	t.Setenv("SECRET_KEY", "test-secret")
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("AUTO_UPDATE_DATABASES", "false")
	t.Chdir("../..")
	utils.InitLogger()

	for _, mode := range []struct {
		name          string
		trustProxy    bool
		useCloudflare bool
	}{
		{name: "direct"},
		{name: "trusted proxy", trustProxy: true},
		{name: "Cloudflare", useCloudflare: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cfg, err := config.LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			cfg.RedisPort = "1"
			cfg.TrustProxy = mode.trustProxy
			cfg.UseCloudflare = mode.useCloudflare
			cfg.TrustedProxies = "203.0.113.0/24"
			server, closeServer := NewServer(cfg)
			e := server.Handler.(*echo.Echo)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := closeServer(ctx); err != nil {
					t.Errorf("close server: %v", err)
				}
			})

			for _, tc := range []struct {
				name          string
				remoteAddress string
				directTLS     bool
				trusted       bool
			}{
				{name: "configured public proxy", remoteAddress: "203.0.113.10:4321", trusted: true},
				{name: "untrusted public client", remoteAddress: "198.51.100.10:4321"},
				{name: "untrusted private client", remoteAddress: "10.0.0.1:4321"},
				{name: "untrusted loopback client", remoteAddress: "127.0.0.1:4321"},
				{name: "direct TLS", remoteAddress: "198.51.100.10:4321", directTLS: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					url := "http://example.com/livez"
					if tc.directTLS {
						url = "https://example.com/livez"
					}
					req := httptest.NewRequest(http.MethodGet, url, nil)
					req.RemoteAddr = tc.remoteAddress
					req.Header.Set("X-Forwarded-Proto", "https")
					rec := httptest.NewRecorder()
					wantScheme := "http"
					if tc.directTLS || tc.trusted && (mode.trustProxy || mode.useCloudflare) {
						wantScheme = "https"
					}
					if got := e.NewContext(req, rec).Scheme(); got != wantScheme {
						t.Errorf("scheme = %q, want %q", got, wantScheme)
					}
					e.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200", rec.Code)
					}
					if got := rec.Header().Get(echo.HeaderStrictTransportSecurity); (got != "") != (wantScheme == "https") {
						t.Errorf("Strict-Transport-Security = %q for scheme %q", got, wantScheme)
					}
				})
			}
		})
	}
}

func TestTrustedProxyNetworksNormalizeBareAddresses(t *testing.T) {
	networks := config.ParseTrustedNetworks("127.0.0.1,0:0:0:0:0:0:0:1,192.0.2.0/24")
	for _, address := range []string{"127.0.0.1", "::1", "192.0.2.10"} {
		if !config.IPInNetworks(address, networks) {
			t.Errorf("expected %s to match a trusted network", address)
		}
	}
	if config.IPInNetworks("198.51.100.10", networks) {
		t.Error("unexpected match for an untrusted address")
	}
}

func TestNewServerShutdownClosesWebSockets(t *testing.T) {
	t.Setenv("SECRET_KEY", "test-secret")
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("AUTO_UPDATE_DATABASES", "false")
	t.Chdir("../..")
	utils.InitLogger()
	cfg, err := config.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.RedisPort = "1"
	server, closeServer := NewServer(cfg)
	t.Cleanup(func() {
		_ = server.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := closeServer(ctx); err != nil {
			t.Errorf("close server: %v", err)
		}
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	conn, response, err := websocket.DefaultDialer.Dial("ws://"+listener.Addr().String()+"/ws", nil)
	if response != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if err != nil {
		t.Fatalf("websocket handshake: %v", err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("HTTP shutdown: %v", err)
	}
	if err := <-serveDone; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("HTTP serve returned %v, want ErrServerClosed", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("websocket remained open after HTTP shutdown")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("HTTP shutdown did not close the websocket before the read deadline")
	}
	if err := closeServer(ctx); err != nil {
		t.Fatalf("application cleanup: %v", err)
	}
}

// Production with no CORS_ORIGINS must start (Echo panics on placeholder
// origins) and must not grant any cross-origin access.
func TestNewServerProductionWithoutCORSOrigins(t *testing.T) {
	t.Setenv("SECRET_KEY", strings.Repeat("k", 40))
	t.Setenv("ENVIRONMENT", "production")
	t.Setenv("CONFIG_USER", "operator")
	t.Setenv("CONFIG_PASS", "a-long-test-passphrase")
	t.Setenv("CORS_ORIGINS", "")
	t.Setenv("AUTO_UPDATE_DATABASES", "false")
	t.Chdir("../..")

	// Reassigning the global logger would race with servers left by earlier tests.
	if utils.Log == nil {
		utils.InitLogger()
	}
	cfg, err := config.LoadConfig()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	cfg.RedisPort = "1"

	server, closeServer := NewServer(cfg)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = closeServer(ctx)
	})

	req := httptest.NewRequest(http.MethodGet, "/livez", nil)
	req.Header.Set("Origin", "https://attacker.example")
	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/livez returned %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("cross-origin request granted Access-Control-Allow-Origin %q", got)
	}
}
