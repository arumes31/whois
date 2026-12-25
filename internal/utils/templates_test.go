package utils

import (
	"bytes"
	"html/template"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"
)

func TestTemplateRegistry_Render(t *testing.T) {
	tmpl := template.Must(template.New("test").Parse("{{.}}"))
	reg := &TemplateRegistry{Templates: tmpl}

	buf := new(bytes.Buffer)
	err := reg.Render(nil, buf, "test", "hello")
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if buf.String() != "hello" {
		t.Errorf("Expected hello, got %s", buf.String())
	}
}

func TestIsIP(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input    interface{}
		expected bool
	}{
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"example.com", false},
		{"not an ip", false},
		{123, false},
		{nil, false},
	}

	for _, tt := range tests {
		result := IsIP(tt.input)
		if result != tt.expected {
			t.Errorf("IsIP(%v) = %v; want %v", tt.input, result, tt.expected)
		}
	}
}

func TestIsValidTarget(t *testing.T) {
	tests := []struct {
		input        string
		allowPrivate bool
		expected     bool
	}{
		{"google.com", false, true},
		{"8.8.8.8", false, true},
		{"sub-domain.example.co.uk", false, true},
		{"invalid_chars!", false, false},
		{"localhost", false, false},
		{"127.0.0.1", true, false},
		{"127.0.0.1", false, false},
		{"10.0.0.1", false, false},
		{"192.168.1.1", false, false},
		{"172.16.0.1", false, false},
		{"169.254.0.1", false, false},
		{"224.0.0.1", false, false},
		{"0.0.0.0", false, false},
		{strings.Repeat("a", 256) + ".com", false, false},
		{"google.com:443", false, true},
		{"1.1.1.1:80", false, true},
		{"no-dot", false, false},
	}

	for _, tt := range tests {
		SetAllowPrivateIPs(tt.allowPrivate)
		if res := IsValidTarget(tt.input); res != tt.expected {
			t.Errorf("IsValidTarget(%s, allowPrivate=%v) = %v; want %v", tt.input, tt.allowPrivate, res, tt.expected)
		}
	}
	SetAllowLoopbackIPs(true)
	if !IsValidTarget("127.0.0.1") {
		t.Error("explicit loopback opt-in should allow loopback targets")
	}
	SetAllowLoopbackIPs(false)
}

func TestIsTrustedIP(t *testing.T) {
	t.Parallel()
	trusted := "127.0.0.1, , 192.168.1.0/24, invalid/cidr"
	tests := []struct {
		input    string
		expected bool
	}{
		{"127.0.0.1", true},
		{"192.168.1.5", true},
		{"192.168.1.255", true},
		{"192.168.2.1", false},
		{"8.8.8.8", false},
		{"invalid", false},
		{"::ffff:127.0.0.1", true},
	}

	for _, tt := range tests {
		if res := IsTrustedIP(tt.input, trusted); res != tt.expected {
			t.Errorf("IsTrustedIP(%s) = %v; want %v", tt.input, res, tt.expected)
		}
	}
}

func TestExtractIP(t *testing.T) {
	t.Parallel()
	e := echo.New()
	e.IPExtractor = echo.ExtractIPDirect()

	t.Run("UnconfiguredCloudflareHeader", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("CF-Connecting-IP", "1.1.1.1")
		req.Header.Set("X-Forwarded-For", "1.1.1.1")
		c := e.NewContext(req, nil)
		cfg := ProxyConfig{UseCloudflare: true}
		if ip := ExtractIP(c, cfg); ip != "192.0.2.1" {
			t.Errorf("expected direct peer without a configured extractor, got %s", ip)
		}
	})

	t.Run("TrustProxy", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-For", "2.2.2.2, 3.3.3.3")
		_, trustedProxy, _ := net.ParseCIDR("192.0.2.0/24")
		previousExtractor := e.IPExtractor
		defer func() { e.IPExtractor = previousExtractor }()
		e.IPExtractor = echo.ExtractIPFromXFFHeader(echo.TrustIPRange(trustedProxy))
		c := e.NewContext(req, nil)
		cfg := ProxyConfig{TrustProxy: true}
		if ip := ExtractIP(c, cfg); ip != "3.3.3.3" {
			t.Errorf("expected the nearest untrusted forwarded hop 3.3.3.3, got %s", ip)
		}
	})

	t.Run("DefaultRealIP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "4.4.4.4:1234"
		c := e.NewContext(req, nil)
		cfg := ProxyConfig{}
		if ip := ExtractIP(c, cfg); ip != "4.4.4.4" {
			t.Errorf("Expected 4.4.4.4, got %s", ip)
		}
	})
}

func TestClientKeyGroupsIPv6ByNetwork(t *testing.T) {
	for _, tt := range []struct{ ip, want string }{
		{"203.0.113.7", "203.0.113.7"},
		{"::ffff:203.0.113.7", "::ffff:203.0.113.7"},
		{"2001:db8:1:2::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
		{"fe80::1%eth0", "fe80::/64"},
		{"not an address", "not an address"},
		{"", ""},
	} {
		if got := ClientKey(tt.ip); got != tt.want {
			t.Errorf("ClientKey(%q) = %q, want %q", tt.ip, got, tt.want)
		}
	}
}
