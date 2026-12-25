package service

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"whois/internal/model"
)

func TestParsePage(t *testing.T) {
	base, _ := url.Parse("https://example.com/a/")
	body := `<html><head><title> Hello </title><meta name="description" content="desc">
<meta property="og:title" content="OG"><meta name="generator" content="Hugo 0.120">
<link rel="icon" href="/` + strings.Repeat("a", 4096) + `"><link rel="icon" href="/fav.png"></head><body>
<a href="/x">x</a><a href="b">b</a><a href="https://other.org/p">o</a><a href="mailto:a@b">m</a><a href="#top">t</a>
<script src="/_next/static/app.js"></script></body></html>`
	social, links, gen := ParsePage(body, base)
	if social.Title != "Hello" || social.Description != "desc" || social.Meta["og:title"] != "OG" {
		t.Fatalf("social = %+v", social)
	}
	if social.Favicon != "https://example.com/fav.png" || gen != "Hugo 0.120" {
		t.Fatalf("favicon=%q gen=%q", social.Favicon, gen)
	}
	if links.Internal != 2 || links.External != 1 || links.Hosts[0] != "other.org" {
		t.Fatalf("links = %+v", links)
	}
	resp := &http.Response{Header: http.Header{"Server": {"nginx/1.25"}, "X-Powered-By": {"PHP/8"}}}
	tech := strings.Join(DetectTech(resp, body, gen), ",")
	for _, want := range []string{"Next.js", "nginx", "PHP", "Hugo 0.120"} {
		if !strings.Contains(tech, want) {
			t.Errorf("tech %q missing %q", tech, want)
		}
	}
}

func TestDetectWAF(t *testing.T) {
	resp := &http.Response{Header: http.Header{"Cf-Ray": {"abc"}, "Set-Cookie": {"incap_ses_1=x"}}}
	got := strings.Join(DetectWAF(resp), ",")
	if got != "Cloudflare,Imperva Incapsula" {
		t.Fatalf("waf = %q", got)
	}
	if DetectWAF(&http.Response{Header: http.Header{}}) != nil {
		t.Fatal("expected no WAF")
	}
}

func TestRobotsSitemaps(t *testing.T) {
	got := robotsSitemaps("User-agent: *\nSitemap: https://e.com/s.xml\nsitemap:https://e.com/2.xml\n")
	if len(got) != 2 || got[1] != "https://e.com/2.xml" {
		t.Fatalf("got %v", got)
	}
}

func TestCheckDNSSEC(t *testing.T) {
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET}, Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	if _, err := key.Generate(256); err != nil {
		t.Fatal(err)
	}
	ds := key.ToDS(dns.SHA256)
	bad := *ds
	bad.Digest = strings.Repeat("A", len(ds.Digest))
	wrongAlg := *ds
	wrongAlg.Algorithm = dns.RSASHA256
	rdata := func(rr dns.RR) string { return strings.SplitN(rr.String(), "\t", 5)[4] }
	detail := func(qtype string, values ...string) model.DNSQueryDetail {
		d := model.DNSQueryDetail{QueryName: "example.com.", QueryType: qtype, Status: "ok"}
		for _, v := range values {
			d.Records = append(d.Records, model.DNSRecord{Name: "example.com.", Value: v})
		}
		return d
	}
	cases := map[string]model.DNSDetails{
		"valid":     {"DS": detail("DS", rdata(ds)), "DNSKEY": detail("DNSKEY", rdata(key))},
		"unsigned":  {"DS": detail("DS"), "DNSKEY": detail("DNSKEY")},
		"mismatch":  {"DS": detail("DS", rdata(&wrongAlg)), "DNSKEY": detail("DNSKEY", rdata(key))},
		"mismatch ": {"DS": detail("DS", rdata(&bad)), "DNSKEY": detail("DNSKEY", rdata(key))},
	}
	for want, details := range cases {
		if got := CheckDNSSEC(details); got.Status != strings.TrimSpace(want) {
			t.Errorf("%s: got %+v", want, got)
		}
	}
	if got := CheckDNSSEC(model.DNSDetails{"DS": {Status: "error"}}); got.Status != "incomplete" {
		t.Errorf("error case: %+v", got)
	}
}

func TestCheckBlocklists(t *testing.T) {
	fake := func(_ context.Context, resolver, _ string) (int, []net.IP, error) {
		switch resolver {
		case referenceResolver:
			return dns.RcodeSuccess, []net.IP{net.ParseIP("93.184.216.34")}, nil
		case "9.9.9.9:53":
			return dns.RcodeNameError, nil, nil
		case "1.1.1.2:53":
			return dns.RcodeServerFailure, nil, nil
		case "94.140.14.14:53":
			return dns.RcodeSuccess, []net.IP{net.ParseIP("0.0.0.0")}, nil
		}
		return dns.RcodeSuccess, []net.IP{net.ParseIP("93.184.216.34")}, nil
	}
	blocked := map[string]bool{}
	for _, r := range checkBlocklists(context.Background(), "example.com", fake) {
		blocked[r.Resolver] = r.Blocked
		if r.Resolver == "1.1.1.2" && r.Error == "" {
			t.Error("SERVFAIL must be reported as an error")
		}
	}
	if !blocked["9.9.9.9"] || !blocked["94.140.14.14"] || blocked["1.1.1.2"] {
		t.Fatalf("blocked = %v", blocked)
	}
}

func TestCheckBlocklistsLoopbackDomainNotBlocked(t *testing.T) {
	loopback := func(_ context.Context, _, _ string) (int, []net.IP, error) {
		return dns.RcodeSuccess, []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	for _, r := range checkBlocklists(context.Background(), "localtest.me", loopback) {
		if r.Blocked {
			t.Fatalf("%s flagged a domain whose real answer is loopback: %+v", r.Name, r)
		}
	}
}

func TestTruncateKeepsRunesWhole(t *testing.T) {
	if got := truncate("aé", 2); got != "a…" {
		t.Fatalf("truncate split a rune: %q", got)
	}
}
