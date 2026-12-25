package utils

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"whois/internal/model"
)

type fakeTargetResolver struct {
	addresses    []netip.Addr
	reverseCalls int
	lookupAddr   func(context.Context, string) ([]string, error)
}

func (r *fakeTargetResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r.addresses, nil
}

func (r *fakeTargetResolver) LookupAddr(ctx context.Context, address string) ([]string, error) {
	r.reverseCalls++
	return r.lookupAddr(ctx, address)
}

func TestNormalizeTarget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		input      string
		kind       model.TargetKind
		normalized string
		valid      bool
	}{
		{name: "url strips path", input: "https://Example.COM:8443/a/b?q=1#x", kind: model.TargetKindDomain, normalized: "example.com:8443", valid: true},
		{name: "bare domain path", input: "example.com/docs", kind: model.TargetKindDomain, normalized: "example.com", valid: true},
		{name: "ipv4", input: "8.8.8.8", kind: model.TargetKindIPv4, normalized: "8.8.8.8", valid: true},
		{name: "ipv4 trailing root", input: "8.8.8.8.", kind: model.TargetKindIPv4, normalized: "8.8.8.8", valid: true},
		{name: "ipv6", input: "2001:4860:4860::8888", kind: model.TargetKindIPv6, normalized: "2001:4860:4860::8888", valid: true},
		{name: "cidr masks host bits", input: "192.0.2.25/24", kind: model.TargetKindCIDR, normalized: "192.0.2.0/24", valid: true},
		{name: "unsupported asn", input: "as64512", kind: model.TargetKindUnknown, valid: false},
		{name: "unsupported zero padded asn", input: "AS0000000000013335", kind: model.TargetKindUnknown, valid: false},
		{name: "asn overflow", input: "AS4294967296", kind: model.TargetKindUnknown, valid: false},
		{name: "reject credentials", input: "https://user:pass@example.com", kind: model.TargetKindUnknown, valid: false},
		{name: "reject scheme", input: "ftp://example.com/file", kind: model.TargetKindUnknown, valid: false},
		{name: "reject leading hyphen", input: "-c 4 example.com", kind: model.TargetKindUnknown, valid: false},
		{name: "reject label", input: "bad_label.example", kind: model.TargetKindUnknown, valid: false},
		{name: "reject trailing root on single label", input: "0.", kind: model.TargetKindUnknown, valid: false},
		{name: "accept fully qualified domain", input: "Example.COM.", kind: model.TargetKindDomain, normalized: "example.com", valid: true},
		{name: "reject url port zero", input: "https://example.com:0/", kind: model.TargetKindUnknown, valid: false},
		{name: "reject url port overflow", input: "https://example.com:65536/", kind: model.TargetKindUnknown, valid: false},
		{name: "reject empty url port", input: "https://example.com:/", kind: model.TargetKindUnknown, valid: false},
		{name: "reject zero padded port zero", input: "example.com:000", kind: model.TargetKindUnknown, valid: false},
		{name: "reject ipv6 url port zero", input: "https://[2001:db8::1]:0/", kind: model.TargetKindUnknown, valid: false},
		{name: "accept maximum url port", input: "https://example.com:65535/", kind: model.TargetKindDomain, normalized: "example.com:65535", valid: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := NormalizeTarget(test.input)
			if got.Valid != test.valid || got.Kind != test.kind || got.Normalized != test.normalized {
				t.Fatalf("NormalizeTarget(%q) = valid %v kind %q normalized %q; want %v %q %q", test.input, got.Valid, got.Kind, got.Normalized, test.valid, test.kind, test.normalized)
			}
		})
	}
}

func TestNormalizeTargetClassifiesSpecialAddresses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input         string
		expectedScope string
	}{
		{input: "100.64.0.1", expectedScope: "carrier-grade NAT"},
		{input: "192.0.2.1", expectedScope: "documentation"},
		{input: "127.0.0.1", expectedScope: "loopback"},
		{input: "10.0.0.1", expectedScope: "private"},
	}
	for _, test := range tests {
		t.Run(test.expectedScope, func(t *testing.T) {
			t.Parallel()
			got := NormalizeTarget(test.input)
			if len(got.IPs) != 1 || got.IPs[0].Scope != test.expectedScope || !got.IPs[0].IsBogon {
				t.Fatalf("unexpected classification: %#v", got.IPs)
			}
		})
	}
}

func TestEnrichTargetBoundsReverseDNSLookups(t *testing.T) {
	addresses := make([]netip.Addr, 12)
	for i := range addresses {
		addresses[i] = netip.AddrFrom4([4]byte{8, 8, 8, byte(i + 1)})
	}
	resolver := &fakeTargetResolver{
		addresses: addresses,
		lookupAddr: func(context.Context, string) ([]string, error) {
			return []string{"one.example.", "two.example."}, nil
		},
	}

	got := enrichTarget(context.Background(), "example.test", resolver, time.Second)
	if len(got.IPs) != len(addresses) {
		t.Fatalf("resolved address count = %d, want %d", len(got.IPs), len(addresses))
	}
	if resolver.reverseCalls != maxReverseDNSLookups {
		t.Fatalf("reverse lookup calls = %d, want %d", resolver.reverseCalls, maxReverseDNSLookups)
	}
	if len(got.IPs[maxReverseDNSLookups-1].ReverseDNS) != 2 || len(got.IPs[maxReverseDNSLookups].ReverseDNS) != 0 {
		t.Fatalf("reverse DNS limit was not applied: %#v", got.IPs)
	}
	if !warningsContain(got.Warnings, "limited to the first 8 addresses") {
		t.Fatalf("missing reverse lookup limit warning: %v", got.Warnings)
	}
}

func TestEnrichTargetHidesBlockedAddresses(t *testing.T) {
	var queried []string
	resolver := &fakeTargetResolver{
		addresses: []netip.Addr{netip.MustParseAddr("172.18.0.2"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("fd00::1")},
		lookupAddr: func(_ context.Context, address string) ([]string, error) {
			queried = append(queried, address)
			return []string{"name.example."}, nil
		},
	}
	got := enrichTarget(context.Background(), "example.test", resolver, time.Second)
	if len(got.IPs) != 1 || got.IPs[0].Address != "8.8.8.8" || !warningsContain(got.Warnings, "not shown") {
		t.Fatalf("shown addresses = %#v, warnings %q; want only 8.8.8.8 and a note", got.IPs, got.Warnings)
	}
	enrichTarget(context.Background(), "172.18.0.2", resolver, time.Second)
	if len(queried) != 1 || queried[0] != "8.8.8.8" {
		t.Fatalf("PTR queries = %v, want only 8.8.8.8", queried)
	}
}

func TestEnrichTargetReverseDNSTimeout(t *testing.T) {
	resolver := &fakeTargetResolver{
		lookupAddr: func(ctx context.Context, address string) ([]string, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	started := time.Now()
	got := enrichTarget(context.Background(), "8.8.8.8", resolver, 10*time.Millisecond)
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("reverse lookup ignored timeout and took %s", elapsed)
	}
	if resolver.reverseCalls != 1 {
		t.Fatalf("reverse lookup calls = %d, want 1", resolver.reverseCalls)
	}
	if !warningsContain(got.Warnings, context.DeadlineExceeded.Error()) {
		t.Fatalf("missing timeout warning: %v", got.Warnings)
	}
}

func TestEnrichTargetHonorsCanceledContext(t *testing.T) {
	resolver := &fakeTargetResolver{
		lookupAddr: func(context.Context, string) ([]string, error) {
			t.Fatal("reverse lookup called after cancellation")
			return nil, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := enrichTarget(ctx, "203.0.113.1", resolver, time.Second)
	if !warningsContain(got.Warnings, context.Canceled.Error()) {
		t.Fatalf("missing cancellation warning: %v", got.Warnings)
	}
}

func warningsContain(warnings []string, fragment string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, fragment) {
			return true
		}
	}
	return false
}

func TestNormalizeTargetRejectsOversizedInput(t *testing.T) {
	t.Parallel()
	info := NormalizeTarget("http://example.com/" + strings.Repeat("a", MaxTargetLength))
	if info.Valid || info.Networkable || info.Error != "target is too long" {
		t.Fatalf("oversized target accepted: %+v", info)
	}
	if len(info.Input) > MaxTargetLength {
		t.Fatalf("oversized input echoed back: %d bytes", len(info.Input))
	}
	split := NormalizeTarget("http://example.com/" + strings.Repeat("a", MaxTargetLength-len("http://example.com/")-1) + "€x")
	if !utf8.ValidString(split.Input) || len(split.Input) > MaxTargetLength {
		t.Fatalf("truncated input is not valid UTF-8 (%d bytes)", len(split.Input))
	}
	if IsValidTarget("http://example.com/" + strings.Repeat("a", MaxTargetLength)) {
		t.Fatal("oversized target passed IsValidTarget")
	}
}

func TestDialResolvedTargetSplitsTimeoutAcrossAddresses(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	// 192.0.2.1 (TEST-NET-1) is unroutable, so without a per-address budget it
	// would consume the whole timeout before the reachable loopback address.
	addresses := []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}, {IP: net.ParseIP("127.0.0.1")}}
	conn, ip, err := DialResolvedTarget(context.Background(), "tcp", addresses, port, 2*time.Second)
	if err != nil {
		t.Fatalf("second address starved: %v", err)
	}
	_ = conn.Close()
	if ip != "127.0.0.1" {
		t.Fatalf("connected to %s", ip)
	}
}

func TestNormalizeDNSName(t *testing.T) {
	for input, want := range map[string]string{
		"_dmarc.Example.com":                          "_dmarc.example.com",
		" _sip._tcp.example.com. ":                    "_sip._tcp.example.com",
		"selector1._domainkey.example.com":            "selector1._domainkey.example.com",
		"_dmarc.b\u00fccher.example":                  "_dmarc.xn--bcher-kva.example",
		"example.com":                                 "example.com",
		"8.8.8.8":                                     "8.8.8.8",
		"_dmarc":                                      "",
		"_dmarc.10.0.0.1":                             "",
		"_.example.com":                               "",
		"_a..example.com":                             "",
		"-a._tcp.example.com":                         "",
		"<b>._tcp.example.com":                        "",
		"_dmarc.under_score.example.com":              "",
		"_x." + strings.Repeat("a.", 124) + "example": "",
	} {
		info := NormalizeDNSName(input)
		if info.Valid != (want != "") || (info.Valid && info.Host != want) {
			t.Errorf("NormalizeDNSName(%q) = %q, valid %v, want %q", input, info.Host, info.Valid, want)
		}
	}
	if NormalizeTarget("_dmarc.example.com").Valid {
		t.Error("a service name must not become a host to connect to")
	}
}
