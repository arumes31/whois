package service

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"

	"whois/internal/model"
	"whois/internal/utils"
)

const (
	maxSitemapBody   = 2 * 1024 * 1024
	maxExternalHosts = 25
	maxSitemapSample = 10
	maxMetaValue     = 300
)

// wafSignatures match response header names (lowercase) or cookie name prefixes.
var wafSignatures = []struct {
	name    string
	headers []string
	cookies []string
	server  string
}{
	{name: "Cloudflare", headers: []string{"cf-ray", "cf-cache-status"}, cookies: []string{"__cf_bm", "__cflb", "cf_clearance"}, server: "cloudflare"},
	{name: "Akamai", headers: []string{"x-akamai-transformed", "akamai-grn", "x-akamai-request-id"}, cookies: []string{"ak_bmsc", "bm_sz", "_abck"}, server: "akamaighost"},
	{name: "Sucuri", headers: []string{"x-sucuri-id", "x-sucuri-cache"}, server: "sucuri"},
	{name: "Imperva Incapsula", headers: []string{"x-iinfo", "x-cdn"}, cookies: []string{"incap_ses_", "visid_incap_"}},
	{name: "AWS CloudFront / WAF", headers: []string{"x-amz-cf-id", "x-amz-cf-pop"}, cookies: []string{"aws-waf-token"}, server: "cloudfront"},
	{name: "Azure Front Door", headers: []string{"x-azure-ref"}},
	{name: "Fastly", headers: []string{"x-fastly-request-id"}, server: "fastly"},
	{name: "F5 BIG-IP", cookies: []string{"bigipserver", "ts01"}, server: "big-ip"},
	{name: "Barracuda", cookies: []string{"barra_counter_session"}, server: "barracuda"},
	{name: "FortiWeb", cookies: []string{"fortiwafsid"}, server: "fortiweb"},
	{name: "Wordfence", headers: []string{"x-wf-"}, cookies: []string{"wfwaf-authcookie"}},
	{name: "Vercel", headers: []string{"x-vercel-id"}, server: "vercel"},
	{name: "Netlify", headers: []string{"x-nf-request-id"}, server: "netlify"},
	{name: "DDoS-Guard", server: "ddos-guard", cookies: []string{"__ddg"}},
	{name: "StackPath", headers: []string{"x-sp-"}, server: "stackpath"},
}

// DetectWAF reports edge protection/CDN products whose fingerprints appear in
// the response. Absence proves nothing: many WAFs are invisible.
func DetectWAF(resp *http.Response) []string {
	server := strings.ToLower(resp.Header.Get("Server"))
	var cookieNames []string
	for _, c := range resp.Cookies() {
		cookieNames = append(cookieNames, strings.ToLower(c.Name))
	}
	var found []string
	for _, sig := range wafSignatures {
		if sig.server != "" && strings.Contains(server, sig.server) {
			found = append(found, sig.name)
			continue
		}
		if headerPrefixPresent(resp.Header, sig.headers) || namePrefixPresent(cookieNames, sig.cookies) {
			found = append(found, sig.name)
		}
	}
	return found
}

func headerPrefixPresent(h http.Header, prefixes []string) bool {
	for name := range h {
		lower := strings.ToLower(name)
		for _, p := range prefixes {
			if strings.HasPrefix(lower, p) {
				return true
			}
		}
	}
	return false
}

func namePrefixPresent(names, prefixes []string) bool {
	for _, n := range names {
		for _, p := range prefixes {
			if strings.HasPrefix(n, p) {
				return true
			}
		}
	}
	return false
}

// techSignatures are matched against lowercase markup and header values.
var techSignatures = []struct{ name, needle string }{
	{"WordPress", "/wp-content/"}, {"WordPress", "/wp-includes/"},
	{"Drupal", "drupal-settings-json"}, {"Joomla", "/media/jui/"},
	{"Shopify", "cdn.shopify.com"}, {"Wix", "static.wixstatic.com"},
	{"Squarespace", "static1.squarespace.com"}, {"Ghost", "ghost-portal"},
	{"Next.js", "/_next/static/"}, {"Nuxt", "/_nuxt/"}, {"Gatsby", "___gatsby"},
	{"Angular", "ng-version="}, {"React", "data-reactroot"}, {"Vue.js", "data-v-app"},
	{"Svelte", "svelte-"}, {"Astro", "astro-island"}, {"Hugo", "content=\"hugo"},
	{"Jekyll", "content=\"jekyll"}, {"Docusaurus", "docusaurus"},
	{"jQuery", "jquery"}, {"Bootstrap", "bootstrap"}, {"Tailwind CSS", "tailwind"},
	{"Font Awesome", "font-awesome"}, {"Google Analytics", "google-analytics.com"},
	{"Google Tag Manager", "googletagmanager.com"}, {"Matomo", "matomo.js"},
	{"Plausible", "plausible.io/js"}, {"Cloudflare Turnstile", "challenges.cloudflare.com/turnstile"},
	{"reCAPTCHA", "google.com/recaptcha"}, {"HubSpot", "js.hs-scripts.com"},
}

var techHeaders = []struct{ header, needle, name string }{
	{"Server", "nginx", "nginx"}, {"Server", "apache", "Apache"}, {"Server", "microsoft-iis", "IIS"},
	{"Server", "litespeed", "LiteSpeed"}, {"Server", "caddy", "Caddy"}, {"Server", "openresty", "OpenResty"},
	{"X-Powered-By", "php", "PHP"}, {"X-Powered-By", "asp.net", "ASP.NET"}, {"X-Powered-By", "express", "Express"},
	{"X-Powered-By", "next.js", "Next.js"}, {"X-AspNet-Version", "", "ASP.NET"}, {"X-Drupal-Cache", "", "Drupal"},
	{"X-Shopify-Stage", "", "Shopify"}, {"X-Generator", "", ""},
}

// DetectTech lists technologies suggested by headers and markup (inferred).
func DetectTech(resp *http.Response, body string, generator string) []string {
	set := map[string]bool{}
	lower := strings.ToLower(body)
	for _, sig := range techSignatures {
		if strings.Contains(lower, sig.needle) {
			set[sig.name] = true
		}
	}
	for _, sig := range techHeaders {
		value := resp.Header.Get(sig.header)
		if value == "" {
			continue
		}
		switch {
		case sig.name == "":
			set[truncate(value, 60)] = true
		case sig.needle == "" || strings.Contains(strings.ToLower(value), sig.needle):
			set[sig.name] = true
		}
	}
	if generator != "" {
		set[truncate(generator, 60)] = true
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ParsePage extracts social/meta tags and link counts from HTML markup.
func ParsePage(body string, base *url.URL) (*model.SocialTags, *model.LinkSummary, string) {
	social := &model.SocialTags{Meta: map[string]string{}}
	links := &model.LinkSummary{}
	hosts := map[string]bool{}
	generator := ""
	inTitle := false
	tokens := html.NewTokenizer(strings.NewReader(body))
	for {
		tt := tokens.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.TextToken && inTitle && social.Title == "" {
			social.Title = truncate(strings.TrimSpace(string(tokens.Text())), maxMetaValue)
			continue
		}
		if tt == html.EndTagToken {
			inTitle = false
			continue
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		tok := tokens.Token()
		attrs := map[string]string{}
		for _, a := range tok.Attr {
			attrs[strings.ToLower(a.Key)] = a.Val
		}
		switch tok.Data {
		case "title":
			inTitle = true
		case "meta":
			key := strings.ToLower(firstNonEmpty(attrs["property"], attrs["name"]))
			content := truncate(strings.TrimSpace(attrs["content"]), maxMetaValue)
			if key == "" || content == "" {
				continue
			}
			switch {
			case key == "description":
				social.Description = content
			case key == "generator":
				generator = content
			case strings.HasPrefix(key, "og:") || strings.HasPrefix(key, "twitter:") || key == "theme-color" || key == "author" || key == "keywords":
				if len(social.Meta) < 40 {
					social.Meta[key] = content
				}
			}
		case "link":
			rel := strings.ToLower(attrs["rel"])
			href := resolveRef(base, attrs["href"])
			if href == "" || len(href) > utils.MaxTargetLength {
				continue
			}
			if strings.Contains(rel, "icon") && social.Favicon == "" {
				social.Favicon = href
			} else if rel == "canonical" {
				social.Canonical = href
			}
		case "a":
			href := resolveRef(base, attrs["href"])
			if href == "" {
				continue
			}
			u, err := url.Parse(href)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				continue
			}
			if strings.EqualFold(u.Hostname(), base.Hostname()) {
				links.Internal++
				continue
			}
			links.External++
			host := strings.ToLower(u.Hostname())
			if !hosts[host] && len(hosts) < maxExternalHosts {
				hosts[host] = true
				links.Hosts = append(links.Hosts, host)
			}
		}
	}
	if social.Favicon == "" {
		social.Favicon = resolveRef(base, "/favicon.ico")
	}
	sort.Strings(links.Hosts)
	return social, links, generator
}

func resolveRef(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "#") {
		return ""
	}
	u, err := base.Parse(ref)
	if err != nil {
		return ""
	}
	return u.String()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// fetchSmall GETs a URL through the SSRF-safe transport, without following
// redirects, and returns at most limit bytes of the body.
func fetchSmall(ctx context.Context, target string, limit int64, insecure bool) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; whois-diagnostics)")
	transport := safeHTTPTransport(insecure)
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return resp.StatusCode, string(body), err
}

// robotsSitemaps returns Sitemap: directives from a robots.txt body.
func robotsSitemaps(robots string) []string {
	var out []string
	scanner := bufio.NewScanner(strings.NewReader(robots))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(line) > 8 && strings.EqualFold(line[:8], "sitemap:") {
			out = append(out, strings.TrimSpace(line[8:]))
		}
	}
	return out
}

type sitemapDoc struct {
	XMLName xml.Name
	URLs    []struct {
		Loc string `xml:"loc"`
	} `xml:"url"`
	Sitemaps []struct {
		Loc string `xml:"loc"`
	} `xml:"sitemap"`
}

// ProbeSitemap reads the first sitemap declared in robots.txt, falling back to
// /sitemap.xml. Sitemap indexes are reported, not expanded.
func ProbeSitemap(ctx context.Context, base *url.URL, robots string, insecure bool) *model.SitemapInfo {
	candidates := robotsSitemaps(robots)
	if len(candidates) > 3 {
		candidates = candidates[:3]
	}
	root := *base
	root.Path, root.RawQuery, root.Fragment = "/sitemap.xml", "", ""
	candidates = append(candidates, root.String())
	for _, candidate := range candidates {
		u, err := url.Parse(candidate)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		status, body, err := fetchSmall(ctx, u.String(), maxSitemapBody, insecure)
		if err != nil || status < 200 || status >= 300 {
			continue
		}
		var doc sitemapDoc
		if xml.Unmarshal([]byte(body), &doc) != nil || (doc.XMLName.Local != "urlset" && doc.XMLName.Local != "sitemapindex") {
			return &model.SitemapInfo{URL: u.String(), Status: "unparseable (not XML or truncated at 2 MiB)"}
		}
		info := &model.SitemapInfo{URL: u.String(), Status: "present", Index: doc.XMLName.Local == "sitemapindex"}
		entries := doc.URLs
		if info.Index {
			entries = doc.Sitemaps
		}
		info.URLs = len(entries)
		for _, e := range entries {
			if len(info.Sample) >= maxSitemapSample {
				break
			}
			info.Sample = append(info.Sample, truncate(strings.TrimSpace(e.Loc), maxMetaValue))
		}
		return info
	}
	return &model.SitemapInfo{Status: "not found"}
}

// probeWellKnownBody returns a status label and, when present, the body.
func probeWellKnownBody(ctx context.Context, base *url.URL, path string, insecure bool) (string, string) {
	u := *base
	u.Path, u.RawQuery, u.Fragment = path, "", ""
	status, body, err := fetchSmall(ctx, u.String(), 256*1024, insecure)
	if err != nil {
		return "unavailable", ""
	}
	if status >= 200 && status < 300 {
		return "present", body
	}
	return fmt.Sprintf("not found (%d)", status), ""
}
