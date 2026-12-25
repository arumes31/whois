package service

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"whois/internal/model"
	"whois/internal/utils"
)

const (
	httpTimeout  = 8 * time.Second
	maxHTTPBody  = 1024 * 1024
	maxRedirects = 10
	// maxResponseHeaderBytes replaces Go's 10 MiB default for remote servers.
	maxResponseHeaderBytes = 256 << 10
)

type httpProbe struct {
	response  *http.Response
	body      string
	timing    model.HTTPTiming
	redirects []model.HTTPRedirect
	remoteIP  string
	verified  bool
}

func GetHTTPInfo(ctx context.Context, target string) *model.HTTPInfo {
	targetInfo := utils.NormalizeTarget(target)
	if !targetInfo.Valid || !targetInfo.Networkable {
		return &model.HTTPInfo{Error: "invalid target host"}
	}

	probe, err := probeHTTPTarget(ctx, targetInfo, doHTTPProbe)
	if err != nil {
		return &model.HTTPInfo{Error: "http probe failed: " + utils.PublicError(err)}
	}

	resp := probe.response
	compression := resp.Header.Get("Content-Encoding")
	if compression == "" && resp.Uncompressed {
		compression = "gzip"
	}
	info := &model.HTTPInfo{
		Status: resp.Status, Protocol: resp.Proto, Headers: make(map[string]string), Security: make(map[string]string),
		ResponseTime: probe.timing.Total, IP: probe.remoteIP, Verified: probe.verified,
		FinalURL: resp.Request.URL.String(), Redirects: probe.redirects, Timing: probe.timing,
		Compression: compression, ContentType: resp.Header.Get("Content-Type"),
		ContentLength: resp.ContentLength, Server: resp.Header.Get("Server"), PoweredBy: resp.Header.Get("X-Powered-By"),
		DirectoryListing: looksLikeDirectoryListing(probe.body),
	}
	for key, values := range resp.Header {
		info.Headers[key] = strings.Join(values, ", ")
	}
	info.Cookies = inspectCookies(resp.Cookies())
	info.SecurityChecks, info.Security, info.Issues, info.Score = inspectHTTPSecurity(resp, probe.body)
	info.Grade = gradeForScore(info.Score)
	info.CORS = inspectCORS(resp.Header)
	// Follow-up requests reuse the main probe's trust mode (self-signed fallback).
	insecure := resp.TLS != nil && !probe.verified
	info.AllowedMethods = probeAllowedMethods(ctx, resp.Request.URL, insecure)
	base := resp.Request.URL
	var robots string
	info.RobotsTXT, robots = probeWellKnownBody(ctx, base, "/robots.txt", insecure)
	info.SecurityTXT, _ = probeWellKnownBody(ctx, base, "/.well-known/security.txt", insecure)
	info.Sitemap = ProbeSitemap(ctx, base, robots, insecure)
	info.WAF = DetectWAF(resp)
	var generator string
	info.Social, info.Links, generator = ParsePage(probe.body, base)
	info.Tech = DetectTech(resp, probe.body, generator)
	return info
}

func probeHTTPTarget(
	ctx context.Context,
	target model.TargetInfo,
	probeURL func(context.Context, string, bool) (*httpProbe, error),
) (*httpProbe, error) {
	// JoinHostPort brackets IPv6 literals even when the default port is used.
	hostPort := net.JoinHostPort(target.Host, target.Port)
	if target.Port == "" {
		hostPort = strings.TrimSuffix(hostPort, ":")
	}
	type probeCandidate struct {
		scheme   string
		insecure bool
	}
	candidates := []probeCandidate{{"https", false}, {"https", true}, {"http", false}}
	switch target.Scheme {
	case "https":
		candidates = candidates[:2]
	case "http":
		candidates = candidates[2:]
	}
	var probe *httpProbe
	var err error
	for _, candidate := range candidates {
		// Skip verification only when the secure attempt failed on the certificate.
		if candidate.insecure && !isCertVerificationError(err) {
			continue
		}
		probeTarget := url.URL{Scheme: candidate.scheme, Host: hostPort}
		probe, err = probeURL(ctx, probeTarget.String(), candidate.insecure)
		if err == nil && probe != nil && probe.response != nil {
			break
		}
	}
	return probe, err
}

func doHTTPProbe(ctx context.Context, targetURL string, insecure bool) (*httpProbe, error) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid target url")
	}
	probe := &httpProbe{verified: u.Scheme == "https" && !insecure}
	var traceMu sync.Mutex
	var traceTiming model.HTTPTiming
	var dnsStart, tlsStart time.Time
	connectStarts := make(map[string]time.Time)
	var dnsDone, connectDone, tlsDone bool
	var remoteIP string
	var requestStart time.Time
	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			traceMu.Lock()
			if dnsStart.IsZero() {
				dnsStart = time.Now()
			}
			traceMu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			traceMu.Lock()
			if !dnsDone && !dnsStart.IsZero() {
				traceTiming.DNS = time.Since(dnsStart).Milliseconds()
				dnsDone = true
			}
			traceMu.Unlock()
		},
		ConnectStart: func(network, address string) {
			traceMu.Lock()
			connectStarts[network+"\x00"+address] = time.Now()
			traceMu.Unlock()
		},
		ConnectDone: func(network, address string, connectErr error) {
			traceMu.Lock()
			key := network + "\x00" + address
			started := connectStarts[key]
			delete(connectStarts, key)
			if !connectDone && connectErr == nil && !started.IsZero() {
				traceTiming.Connect = time.Since(started).Milliseconds()
				connectDone = true
			}
			traceMu.Unlock()
		},
		TLSHandshakeStart: func() {
			traceMu.Lock()
			if tlsStart.IsZero() {
				tlsStart = time.Now()
			}
			traceMu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			traceMu.Lock()
			if !tlsDone && !tlsStart.IsZero() {
				traceTiming.TLS = time.Since(tlsStart).Milliseconds()
				tlsDone = true
			}
			traceMu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			if host, _, splitErr := net.SplitHostPort(info.Conn.RemoteAddr().String()); splitErr == nil {
				traceMu.Lock()
				remoteIP = host
				traceMu.Unlock()
			}
		},
		GotFirstResponseByte: func() {
			traceMu.Lock()
			traceTiming.TTFB = time.Since(requestStart).Milliseconds()
			traceMu.Unlock()
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "whois-diagnostics/1.0")

	transport := safeHTTPTransport(insecure)
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   httpTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect uses unsupported scheme")
			}
			if _, err := utils.ValidateResolvedHost(req.Context(), req.URL.Hostname()); err != nil {
				return fmt.Errorf("unsafe redirect: %w", err)
			}
			if req.Response != nil {
				probe.redirects = append(probe.redirects, model.HTTPRedirect{Status: req.Response.StatusCode, URL: req.Response.Request.URL.String(), Location: req.URL.String()})
			}
			return nil
		},
	}
	// The transport resolves, validates, and pins every destination (including
	// redirects) before dialing, so user input cannot reach a disallowed network.
	requestStart = time.Now()
	resp, err := client.Do(req) // lgtm[go/request-forgery]
	traceMu.Lock()
	probe.timing = traceTiming
	probe.remoteIP = remoteIP
	traceMu.Unlock()
	probe.timing.Total = time.Since(requestStart).Milliseconds()
	if err != nil {
		return probe, err
	}
	probe.verified = resp.TLS != nil && !insecure
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody))
	_ = resp.Body.Close()
	if readErr != nil {
		return probe, fmt.Errorf("read response: %w", readErr)
	}
	probe.response, probe.body = resp, string(body)
	return probe, nil
}

func safeHTTPTransport(insecure bool) *http.Transport {
	return &http.Transport{
		Proxy:                  nil,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12}, // #nosec G402 -- diagnostic fallback, surfaced as unverified
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			conn, _, err := utils.DialTarget(ctx, network, host, port, httpTimeout)
			return conn, err
		},
	}
}

func inspectHTTPSecurity(resp *http.Response, body string) ([]model.SecurityCheck, map[string]string, []string, int) {
	cspPolicies := parseCSPPolicies(resp.Header.Values("Content-Security-Policy"))
	hasFrameAncestors, restrictedFraming, framePolicy := cspFrameAncestors(cspPolicies)
	headers := []struct{ name, guidance string }{
		{"Strict-Transport-Security", "enable HSTS on HTTPS responses"},
		{"Content-Security-Policy", "define a restrictive content security policy"},
		{"Permissions-Policy", "disable browser capabilities that are not needed"},
		{"X-Content-Type-Options", "set to nosniff"},
		{"X-Frame-Options", "set DENY or SAMEORIGIN, or use CSP frame-ancestors"},
		{"Referrer-Policy", "set an explicit referrer policy"},
	}
	checks := make([]model.SecurityCheck, 0, len(headers)+1)
	legacy := make(map[string]string, len(headers))
	issues := make([]string, 0)
	score := 100
	isHTTPS := resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Scheme == "https"
	if !isHTTPS {
		score -= 30
		issues = append(issues, "connection is not protected by HTTPS")
		checks = append(checks, model.SecurityCheck{
			Name: "Transport security", Status: "missing", Guidance: "serve the site over HTTPS and redirect HTTP requests",
		})
	} else {
		checks = append(checks, model.SecurityCheck{Name: "Transport security", Status: "pass", Value: "HTTPS"})
	}
	for _, header := range headers {
		value, status := resp.Header.Get(header.name), "pass"
		if header.name == "Content-Security-Policy" {
			value = strings.Join(resp.Header.Values(header.name), ", ")
		}
		legacy[header.name] = value
		if header.name == "Strict-Transport-Security" && !isHTTPS {
			status = "not-applicable"
			if value == "" {
				legacy[header.name] = "Not applicable on HTTP"
			}
		} else if header.name == "X-Frame-Options" && hasFrameAncestors {
			// Enforced frame-ancestors supersedes XFO, including when XFO is
			// stricter. CSP3 section 6.4.2.2 requires scoring the active policy.
			status = "not-applicable"
			header.guidance = "enforced CSP frame-ancestors controls framing; X-Frame-Options is ignored"
			if value == "" {
				legacy[header.name] = "Not required (CSP frame-ancestors)"
			}
		} else if value == "" {
			legacy[header.name], status = "Not Set", "missing"
			score -= 10
			issues = append(issues, header.name+" is not set")
		} else if problem := invalidSecurityHeader(header.name, value, cspPolicies); problem != "" {
			status = "warning"
			score -= 8
			issues = append(issues, problem)
		}
		checks = append(checks, model.SecurityCheck{Name: header.name, Status: status, Value: value, Guidance: header.guidance})
	}
	if hasFrameAncestors {
		status := "pass"
		if !restrictedFraming {
			status = "warning"
			score -= 10
			issues = append(issues, "CSP frame-ancestors does not provide a restrictive framing policy")
		}
		checks = append(checks, model.SecurityCheck{
			Name: "Framing protection", Status: status, Value: framePolicy,
			Guidance: "use frame-ancestors 'none', 'self', or an explicit trusted host allowlist",
		})
	}
	if cspAllowsUnsafeScript(cspPolicies) {
		score -= 10
		issues = append(issues, "content security policy allows unsafe script execution")
		checks = append(checks, model.SecurityCheck{
			Name: "CSP quality", Status: "warning", Value: strings.Join(resp.Header.Values("Content-Security-Policy"), ", "),
			Guidance: "restrict the effective script directives; use nonces or hashes instead of unrestricted inline scripts and avoid unsafe-eval",
		})
	}
	if isHTTPS && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") && mixedContentPattern.MatchString(body) {
		score -= 8
		issues = append(issues, "response may contain mixed HTTP content")
	}
	if cors := inspectCORS(resp.Header); strings.Contains(cors, "unsafe") {
		score -= 15
		issues = append(issues, cors)
	}
	for _, cookie := range resp.Cookies() {
		if isHTTPS && !cookie.Secure {
			score -= 5
			issues = append(issues, "cookie "+cookie.Name+" is missing the Secure attribute")
		}
		if !cookie.HttpOnly {
			score -= 3
			issues = append(issues, "cookie "+cookie.Name+" is accessible to scripts")
		}
	}
	if score < 0 {
		score = 0
	}
	return checks, legacy, issues, score
}

var mixedContentPattern = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']http://`)

type cspPolicy map[string][]string

// CSP3 sections 2.2.1 and 4.1.2: duplicate directives keep their first value,
// while separate enforced policies all apply. Report-only headers are excluded.
func parseCSPPolicies(headers []string) []cspPolicy {
	var policies []cspPolicy
	for _, header := range headers {
		for _, serialized := range strings.Split(header, ",") {
			policy := make(cspPolicy)
			for _, directive := range strings.Split(serialized, ";") {
				fields := strings.FieldsFunc(directive, func(r rune) bool {
					return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f'
				})
				if len(fields) == 0 {
					continue
				}
				name := strings.ToLower(fields[0])
				if _, exists := policy[name]; !exists {
					policy[name] = fields[1:]
				}
			}
			policies = append(policies, policy)
		}
	}
	return policies
}

func (policy cspPolicy) sources(directives ...string) ([]string, bool) {
	for _, directive := range directives {
		if sources, ok := policy[directive]; ok {
			return sources, true
		}
	}
	return nil, false
}

func cspContains(sources []string, keyword string) bool {
	for _, source := range sources {
		if strings.EqualFold(source, keyword) {
			return true
		}
	}
	return false
}

var cspNonceOrHash = regexp.MustCompile(`(?i)^'(?:nonce-|sha(?:256|384|512)-)[a-z0-9+/_-]+={0,2}'$`)

func cspAllowsInline(sources []string) bool {
	if !cspContains(sources, "'unsafe-inline'") || cspContains(sources, "'strict-dynamic'") {
		return false
	}
	for _, source := range sources {
		if cspNonceOrHash.MatchString(source) {
			return false
		}
	}
	return true
}

func cspAllowsUnsafeScript(policies []cspPolicy) bool {
	// Inline element/attribute checks have distinct fallback paths. Eval uses
	// script-src/default-src only (CSP3 sections 6.1.10 and 6.8.3).
	for _, directives := range [][]string{
		{"script-src-elem", "script-src", "default-src"},
		{"script-src-attr", "script-src", "default-src"},
		{"script-src", "default-src"},
	} {
		isEval := directives[0] == "script-src"
		allowed, explicit := true, false
		for _, policy := range policies {
			sources, exists := policy.sources(directives...)
			if !exists {
				continue
			}
			if isEval {
				unsafe := cspContains(sources, "'unsafe-eval'")
				allowed, explicit = allowed && unsafe, explicit || unsafe
			} else {
				allowed = allowed && cspAllowsInline(sources)
				explicit = explicit || cspContains(sources, "'unsafe-inline'")
			}
		}
		if allowed && explicit {
			return true
		}
	}
	return false
}

var (
	cspBroadAncestor = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*:|(?:[a-z][a-z0-9+.-]*://)?\*(?::(?:[0-9]+|\*))?(?:/.*)?)$`)
	cspAncestorHost  = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*://)?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.?(?::(?:[0-9]+|\*))?(?:/[^;,]*)?$`)
)

func cspFrameAncestors(policies []cspPolicy) (present, restricted bool, value string) {
	var values []string
	for _, policy := range policies {
		sources, exists := policy["frame-ancestors"]
		if !exists {
			continue
		}
		present = true
		values = append(values, "frame-ancestors "+strings.Join(sources, " "))
		// An empty source list blocks every ancestor. Any enforced restrictive
		// policy is sufficient, because all policies must permit an ancestor.
		limited, broad := len(sources) == 0, false
		for _, source := range sources {
			broad = broad || cspBroadAncestor.MatchString(source)
			limited = limited || strings.EqualFold(source, "'none'") || strings.EqualFold(source, "'self'") || cspAncestorHost.MatchString(source)
		}
		restricted = restricted || (limited && !broad)
	}
	return present, restricted, strings.Join(values, ", ")
}

func invalidSecurityHeader(name, value string, cspPolicies []cspPolicy) string {
	lower := strings.ToLower(strings.TrimSpace(value))
	switch name {
	case "Strict-Transport-Security":
		for _, directive := range strings.Split(lower, ";") {
			key, raw, found := strings.Cut(strings.TrimSpace(directive), "=")
			if key != "max-age" || !found {
				continue
			}
			seconds, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
			if err == nil && seconds > 0 {
				return ""
			}
		}
		return "Strict-Transport-Security has no positive max-age"
	case "X-Content-Type-Options":
		if lower != "nosniff" {
			return "X-Content-Type-Options must be nosniff"
		}
	case "X-Frame-Options":
		if lower != "deny" && lower != "sameorigin" {
			return "X-Frame-Options must be DENY or SAMEORIGIN"
		}
	case "Content-Security-Policy":
		for _, policy := range cspPolicies {
			if _, exists := policy["default-src"]; exists {
				return ""
			}
		}
		return "Content-Security-Policy should define default-src"
	}
	return ""
}

func inspectCookies(cookies []*http.Cookie) []model.CookieInfo {
	result := make([]model.CookieInfo, 0, len(cookies))
	for _, cookie := range cookies {
		sameSite := "unspecified"
		switch cookie.SameSite {
		case http.SameSiteStrictMode:
			sameSite = "Strict"
		case http.SameSiteLaxMode:
			sameSite = "Lax"
		case http.SameSiteNoneMode:
			sameSite = "None"
		}
		result = append(result, model.CookieInfo{Name: cookie.Name, Secure: cookie.Secure, HTTPOnly: cookie.HttpOnly, SameSite: sameSite})
	}
	return result
}

func inspectCORS(headers http.Header) string {
	origin := headers.Get("Access-Control-Allow-Origin")
	credentials := strings.EqualFold(headers.Get("Access-Control-Allow-Credentials"), "true")
	switch {
	case origin == "*" && credentials:
		return "unsafe wildcard origin with credentials"
	case origin == "*":
		return "wildcard origin"
	case origin != "":
		return "restricted to " + origin
	default:
		return "not advertised"
	}
}

func probeAllowedMethods(ctx context.Context, base *url.URL, insecure bool) []string {
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, base.String(), nil)
	if err != nil {
		return nil
	}
	transport := safeHTTPTransport(insecure)
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 4 * time.Second, Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	methods := strings.FieldsFunc(resp.Header.Get("Allow"), func(r rune) bool { return r == ',' || r == ' ' })
	for i := range methods {
		methods[i] = strings.ToUpper(methods[i])
	}
	sort.Strings(methods)
	return methods
}

func looksLikeDirectoryListing(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "<title>index of /") || strings.Contains(lower, "<h1>index of /") || strings.Contains(lower, "parent directory</a>")
}
