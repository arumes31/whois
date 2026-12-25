package handler

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"whois/internal/config"
	"whois/internal/model"
	"whois/internal/service"
	"whois/internal/storage"
	"whois/internal/utils"

	"github.com/alicebob/miniredis/v2"
	"github.com/labstack/echo/v5"
	"github.com/miekg/dns"
	"github.com/redis/go-redis/v9"
)

func init() {
	utils.TestInitLogger()
	// Mock expensive services globally for handler tests
	service.WhoisFunc = func(_ context.Context, target string, query ...string) (string, error) {
		return "Domain Name: " + target + "\nRegistrar: MockReg", nil
	}
	service.RdapLookupFunc = func(_ context.Context, target string) (service.WhoisInfo, error) {
		return service.WhoisInfo{Raw: "Domain Name: " + target + "\nRegistrar: MockReg", Registrar: "MockReg", Kind: "domain", Source: "rdap"}, nil
	}
}

func setupTestEcho() (*echo.Echo, *utils.TemplateRegistry) {
	e := echo.New()
	path := "../../templates/*.html"
	if _, err := os.Stat("templates"); err == nil {
		path = "templates/*.html"
	} else if _, err := os.Stat("../../templates"); err == nil {
		path = "../../templates/*.html"
	}

	reg := &utils.TemplateRegistry{
		Templates: template.Must(template.New("").Funcs(template.FuncMap{
			"IsIP": utils.IsIP,
		}).ParseGlob(path)),
	}
	e.Renderer = reg
	return e, reg
}

func setupMiniredisStorage(t *testing.T) *storage.Storage {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	return &storage.Storage{Client: client}
}

type failingEvalClient struct {
	storage.RedisClient
	err error
}

func (c *failingEvalClient) Eval(ctx context.Context, script string, keys []string, args ...interface{}) *redis.Cmd {
	cmd := redis.NewCmd(ctx)
	cmd.SetErr(c.err)
	return cmd
}

type failingSessionRedisClient struct {
	storage.RedisClient
	setErr error
	getErr error
	delErr error
}

func (c *failingSessionRedisClient) ZAdd(ctx context.Context, key string, members ...redis.Z) *redis.IntCmd {
	if c.setErr == nil {
		return c.RedisClient.ZAdd(ctx, key, members...)
	}
	cmd := redis.NewIntCmd(ctx)
	cmd.SetErr(c.setErr)
	return cmd
}

func (c *failingSessionRedisClient) ZScore(ctx context.Context, key, member string) *redis.FloatCmd {
	if c.getErr == nil {
		return c.RedisClient.ZScore(ctx, key, member)
	}
	cmd := redis.NewFloatCmd(ctx)
	cmd.SetErr(c.getErr)
	return cmd
}

func (c *failingSessionRedisClient) ZRem(ctx context.Context, key string, members ...interface{}) *redis.IntCmd {
	if c.delErr == nil {
		return c.RedisClient.ZRem(ctx, key, members...)
	}
	cmd := redis.NewIntCmd(ctx)
	cmd.SetErr(c.delErr)
	return cmd
}

func TestLoginRedirectIsFixed(t *testing.T) {
	h := NewHandler(setupMiniredisStorage(t), &config.Config{ConfigUser: "admin", ConfigPass: "correct horse battery staple", SecretKey: "test-session-signing-key"})
	for _, next := range []string{"/config", "https://evil.example", "//evil.example", "/\\evil.example", "javascript:alert(1)"} {
		t.Run(next, func(t *testing.T) {
			form := url.Values{"username": {"admin"}, "password": {"correct horse battery staple"}, "next": {next}}
			req := httptest.NewRequest(http.MethodPost, "/login?next="+url.QueryEscape(next), strings.NewReader(form.Encode()))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
			rec := httptest.NewRecorder()
			if err := h.Login(echo.New().NewContext(req, rec)); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusFound || rec.Header().Get(echo.HeaderLocation) != "/config" {
				t.Fatalf("login redirected to %q with status %d", rec.Header().Get(echo.HeaderLocation), rec.Code)
			}
		})
	}
}

func TestLogoutRevokesSession(t *testing.T) {

	e := echo.New()
	h := NewHandler(setupMiniredisStorage(t), &config.Config{ConfigUser: "admin", ConfigPass: "correct horse battery staple", SecretKey: "test-session-signing-key"})
	form := url.Values{
		"username": {"admin"},
		"password": {"correct horse battery staple"},
		"next":     {"/config"},
	}
	loginRequest := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	loginRequest.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	loginResponse := httptest.NewRecorder()
	if err := h.Login(e.NewContext(loginRequest, loginResponse)); err != nil {
		t.Fatal(err)
	}
	cookies := loginResponse.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "session_id" {
		t.Fatalf("login cookies = %#v", cookies)
	}
	sessionCookie := cookies[0]

	protected := h.LoginRequired(func(c *echo.Context) error {
		return c.NoContent(http.StatusOK)
	})
	authenticatedRequest := httptest.NewRequest(http.MethodGet, "/config", nil)
	authenticatedRequest.AddCookie(sessionCookie)
	authenticatedResponse := httptest.NewRecorder()
	if err := protected(e.NewContext(authenticatedRequest, authenticatedResponse)); err != nil {
		t.Fatal(err)
	}
	if authenticatedResponse.Code != http.StatusOK {
		t.Fatalf("registered session status = %d, want 200", authenticatedResponse.Code)
	}

	logoutRequest := httptest.NewRequest(http.MethodPost, "/logout", nil)
	logoutRequest.AddCookie(sessionCookie)
	logoutResponse := httptest.NewRecorder()
	if err := h.Logout(e.NewContext(logoutRequest, logoutResponse)); err != nil {
		t.Fatal(err)
	}
	if logoutResponse.Code != http.StatusFound {
		t.Fatalf("logout status = %d, want 302", logoutResponse.Code)
	}

	replayRequest := httptest.NewRequest(http.MethodGet, "/config", nil)
	replayRequest.AddCookie(sessionCookie)
	replayResponse := httptest.NewRecorder()
	if err := protected(e.NewContext(replayRequest, replayResponse)); err != nil {
		t.Fatal(err)
	}
	if replayResponse.Code != http.StatusFound {
		t.Fatalf("post-logout replay status = %d, want 302", replayResponse.Code)
	}
}

func TestSignedButUnregisteredSessionIsRejected(t *testing.T) {
	const secret = "test-session-signing-key"

	e := echo.New()
	h := NewHandler(setupMiniredisStorage(t), &config.Config{SecretKey: secret})
	token, err := generateSessionToken(h.sessionKey())
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/config", nil)
	request.AddCookie(&http.Cookie{Name: "session_id", Value: token})
	response := httptest.NewRecorder()
	protected := h.LoginRequired(func(c *echo.Context) error {
		return c.NoContent(http.StatusOK)
	})
	if err := protected(e.NewContext(request, response)); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusFound {
		t.Fatalf("unregistered signed session status = %d, want 302", response.Code)
	}
}

func TestSessionLifecycleFailsClosedWhenRedisIsUnavailable(t *testing.T) {
	backendErr := errors.New("redis unavailable")

	t.Run("login", func(t *testing.T) {
		store := setupMiniredisStorage(t)
		store.Client = &failingSessionRedisClient{RedisClient: store.Client, setErr: backendErr}
		h := NewHandler(store, &config.Config{ConfigUser: "admin", ConfigPass: "correct horse battery staple", SecretKey: "test-session-signing-key"})
		form := url.Values{"username": {"admin"}, "password": {"correct horse battery staple"}}
		request := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		err := h.Login(echo.New().NewContext(request, httptest.NewRecorder()))
		var httpErr *echo.HTTPError
		if !errors.As(err, &httpErr) || httpErr.Code != http.StatusServiceUnavailable {
			t.Fatalf("login error = %#v, want HTTP 503", err)
		}
	})

	t.Run("authorization", func(t *testing.T) {
		store := setupMiniredisStorage(t)
		store.Client = &failingSessionRedisClient{RedisClient: store.Client, getErr: backendErr}
		h := NewHandler(store, &config.Config{ConfigUser: "admin", ConfigPass: "correct horse battery staple", SecretKey: "test-session-signing-key"})
		token, err := generateSessionToken(h.sessionKey())
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, "/config", nil)
		request.AddCookie(&http.Cookie{Name: "session_id", Value: token})
		protected := h.LoginRequired(func(c *echo.Context) error {
			return c.NoContent(http.StatusOK)
		})
		err = protected(echo.New().NewContext(request, httptest.NewRecorder()))
		var httpErr *echo.HTTPError
		if !errors.As(err, &httpErr) || httpErr.Code != http.StatusServiceUnavailable {
			t.Fatalf("authorization error = %#v, want HTTP 503", err)
		}
	})

	t.Run("logout", func(t *testing.T) {
		store := setupMiniredisStorage(t)
		store.Client = &failingSessionRedisClient{RedisClient: store.Client, delErr: backendErr}
		h := NewHandler(store, &config.Config{ConfigUser: "admin", ConfigPass: "correct horse battery staple", SecretKey: "test-session-signing-key"})
		request := httptest.NewRequest(http.MethodPost, "/logout", nil)
		request.AddCookie(&http.Cookie{Name: "session_id", Value: "token"})
		response := httptest.NewRecorder()
		err := h.Logout(echo.New().NewContext(request, response))
		var httpErr *echo.HTTPError
		if !errors.As(err, &httpErr) || httpErr.Code != http.StatusServiceUnavailable {
			t.Fatalf("logout error = %#v, want HTTP 503", err)
		}
		if cookies := response.Result().Cookies(); len(cookies) != 0 {
			t.Fatalf("logout cleared cookie before revocation: %#v", cookies)
		}
	})
}

func startEmptyDNSServer(t *testing.T) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := &dns.Server{
		PacketConn: packetConn,
		NotifyStartedFunc: func() {
			close(started)
		},
		Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(request)
			_ = writer.WriteMsg(response)
		}),
	}
	go func() {
		_ = server.ActivateAndServe()
	}()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return packetConn.LocalAddr().String()
}

func TestSecureCookiePolicy(t *testing.T) {
	e := echo.New()
	h := NewHandler(setupMiniredisStorage(t), &config.Config{})

	directHTTP := httptest.NewRequest(http.MethodGet, "/login", nil)
	if h.SecureCookie(e.NewContext(directHTTP, httptest.NewRecorder())) {
		t.Fatal("direct development HTTP cookie unexpectedly marked Secure")
	}

	directHTTPS := httptest.NewRequest(http.MethodGet, "/login", nil)
	directHTTPS.TLS = &tls.ConnectionState{}
	if !h.SecureCookie(e.NewContext(directHTTPS, httptest.NewRecorder())) {
		t.Fatal("direct HTTPS cookie not marked Secure")
	}

	h.AppConfig.TrustProxy = true
	h.AppConfig.TrustedProxies = "127.0.0.1/32"
	proxiedHTTPS := httptest.NewRequest(http.MethodGet, "/login", nil)
	proxiedHTTPS.RemoteAddr = "127.0.0.1:1234"
	proxiedHTTPS.Header.Set("X-Forwarded-Proto", "https")
	if !h.SecureCookie(e.NewContext(proxiedHTTPS, httptest.NewRecorder())) {
		t.Fatal("trusted proxied HTTPS cookie not marked Secure")
	}

	spoofedHTTPS := httptest.NewRequest(http.MethodGet, "/login", nil)
	spoofedHTTPS.RemoteAddr = "192.0.2.10:1234"
	spoofedHTTPS.Header.Set("X-Forwarded-Proto", "https")
	if h.SecureCookie(e.NewContext(spoofedHTTPS, httptest.NewRecorder())) {
		t.Fatal("untrusted forwarded proto marked cookie Secure")
	}

	h.AppConfig.SessionCookieSecure = true
	if !h.SecureCookie(e.NewContext(directHTTP, httptest.NewRecorder())) {
		t.Fatal("configured secure cookie policy was ignored")
	}
}

func TestSystemStatsReturnsSafeAvailabilitySummary(t *testing.T) {
	e := echo.New()
	store := setupMiniredisStorage(t)
	if err := store.AddMonitoredItem(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(store, &config.Config{})
	req := httptest.NewRequest(http.MethodGet, "/system-stats", nil)
	rec := httptest.NewRecorder()
	if err := h.SystemStats(e.NewContext(req, rec)); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get(echo.HeaderCacheControl) != "no-store" {
		t.Fatal("system stats response is cacheable")
	}
	var response map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response["status"] != "ok" || response["monitored_count"] != float64(1) {
		t.Fatalf("response = %#v", response)
	}
}

type setTrackingRedisClient struct {
	storage.RedisClient
	setCalls int
}

type failingMonitoredRedisClient struct {
	storage.RedisClient
	err       error
	operation string
}

func (c *failingMonitoredRedisClient) RPush(ctx context.Context, key string, values ...interface{}) *redis.IntCmd {
	if c.operation != "add" {
		return c.RedisClient.RPush(ctx, key, values...)
	}
	cmd := redis.NewIntCmd(ctx)
	cmd.SetErr(c.err)
	return cmd
}

func (c *failingMonitoredRedisClient) Eval(ctx context.Context, script string, keys []string, args ...interface{}) *redis.Cmd {
	if c.operation != "add" {
		return c.RedisClient.Eval(ctx, script, keys, args...)
	}
	cmd := redis.NewCmd(ctx)
	cmd.SetErr(c.err)
	return cmd
}

func (c *failingMonitoredRedisClient) LRem(ctx context.Context, key string, count int64, value interface{}) *redis.IntCmd {
	if c.operation != "remove" {
		return c.RedisClient.LRem(ctx, key, count, value)
	}
	cmd := redis.NewIntCmd(ctx)
	cmd.SetErr(c.err)
	return cmd
}

func (c *failingMonitoredRedisClient) LRange(ctx context.Context, key string, start, stop int64) *redis.StringSliceCmd {
	if c.operation != "list" {
		return c.RedisClient.LRange(ctx, key, start, stop)
	}
	cmd := redis.NewStringSliceCmd(ctx)
	cmd.SetErr(c.err)
	return cmd
}

func (c *setTrackingRedisClient) Set(ctx context.Context, key string, value interface{}, expiration time.Duration) *redis.StatusCmd {
	c.setCalls++
	return c.RedisClient.Set(ctx, key, value, expiration)
}

func TestIndexRejectsExcessiveTargetsBeforeLaunchingWork(t *testing.T) {
	e, _ := setupTestEcho()
	store := setupMiniredisStorage(t)
	h := NewHandler(store, &config.Config{MaxTargetConcurrency: 2, MaxServiceConcurrency: 2})
	targets := make([]string, maxQueryTargets+1)
	for i := range targets {
		targets[i] = fmt.Sprintf("host-%d.example.com", i)
	}
	form := url.Values{"ips_and_domains": []string{strings.Join(targets, ",")}}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	err := h.Index(e.NewContext(req, httptest.NewRecorder()))
	httpError, ok := err.(*echo.HTTPError)
	if !ok || httpError.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Index error = %v, want HTTP 413", err)
	}
}

func TestIndexRejectsExcessiveRawTargetsBeforeNormalization(t *testing.T) {
	e, _ := setupTestEcho()
	store := setupMiniredisStorage(t)
	h := NewHandler(store, &config.Config{MaxTargetConcurrency: 2, MaxServiceConcurrency: 2})
	targets := make([]string, maxQueryTargets+1)
	for i := range targets {
		targets[i] = fmt.Sprintf("invalid-%d", i)
	}
	form := url.Values{"ips_and_domains": []string{strings.Join(targets, ",")}}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	err := h.Index(e.NewContext(req, httptest.NewRecorder()))
	httpError, ok := err.(*echo.HTTPError)
	if !ok || httpError.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Index error = %v, want HTTP 413", err)
	}
}

func TestQueryItemDoesNotCacheCanceledResult(t *testing.T) {
	store := setupMiniredisStorage(t)
	client := &setTrackingRedisClient{RedisClient: store.Client}
	store.Client = client
	h := NewHandler(store, &config.Config{MaxTargetConcurrency: 1, MaxServiceConcurrency: 1})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	h.queryItem(ctx, "192.0.2.1", false, false, false, false, false, false)

	if client.setCalls != 0 {
		t.Fatalf("cache Set calls = %d, want 0 for canceled query", client.setCalls)
	}
}

func TestQueryItemPreservesDNSError(t *testing.T) {
	useLocalTargetEnrichment(t)
	oldLookup := service.DNSLookupFunc
	service.DNSLookupFunc = func(context.Context, string, bool) (map[string]interface{}, error) {
		return nil, errors.New("resolver unavailable")
	}
	t.Cleanup(func() { service.DNSLookupFunc = oldLookup })

	store := setupMiniredisStorage(t)
	h := NewHandler(store, &config.Config{MaxTargetConcurrency: 1, MaxServiceConcurrency: 1})
	result := h.queryItem(context.Background(), "1.1.1.1", true, false, false, false, false, false)

	if got := result.DNS["error"]; got != "resolver unavailable" {
		t.Fatalf("DNS error = %v, want resolver unavailable", got)
	}
	history, err := store.GetDNSHistory(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 0 {
		t.Fatalf("DNS history entries = %d, want 0 after failed lookup", len(history))
	}
}

func TestRecordDNSHistoryReportsSafeNonFatalFailures(t *testing.T) {
	t.Run("capacity", func(t *testing.T) {
		store := setupMiniredisStorage(t)
		store.ConfigureDNSHistory(1, time.Hour)
		if err := store.AddDNSHistory(context.Background(), "existing.example", "existing"); err != nil {
			t.Fatal(err)
		}
		h := NewHandler(store, &config.Config{})
		var notification string
		h.recordDNSHistory(context.Background(), "new.example", "new", func(message string) {
			notification = message
		})
		if notification != "DNS history was not saved: retention capacity reached" {
			t.Fatalf("capacity notification = %q", notification)
		}
	})

	t.Run("storage error", func(t *testing.T) {
		store := setupMiniredisStorage(t)
		backendErr := errors.New("sensitive redis endpoint detail")
		store.Client = &failingEvalClient{RedisClient: store.Client, err: backendErr}
		h := NewHandler(store, &config.Config{})
		var notification string
		h.recordDNSHistory(context.Background(), "new.example", "new", func(message string) {
			notification = message
		})
		if notification != "DNS history could not be saved" {
			t.Fatalf("storage-error notification = %q", notification)
		}
		if strings.Contains(notification, backendErr.Error()) {
			t.Fatalf("notification leaked backend error: %q", notification)
		}
	})
}

func TestQueryItemRetriesDNSAfterTransientFailure(t *testing.T) {
	oldLookup := service.DNSLookupFunc
	calls := 0
	service.DNSLookupFunc = func(context.Context, string, bool) (map[string]interface{}, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("resolver unavailable")
		}
		return map[string]interface{}{"A": []string{"192.0.2.10"}}, nil
	}
	t.Cleanup(func() { service.DNSLookupFunc = oldLookup })

	store := setupMiniredisStorage(t)
	h := NewHandler(store, &config.Config{MaxTargetConcurrency: 1, MaxServiceConcurrency: 1})
	first := h.queryItem(context.Background(), "example.com", true, false, false, false, false, false)
	if first.DNS["error"] == nil {
		t.Fatalf("first DNS result = %#v, want transient error", first.DNS)
	}
	second := h.queryItem(context.Background(), "example.com", true, false, false, false, false, false)
	if calls != 2 {
		t.Fatalf("DNS lookup calls = %d, want 2 after transient failure", calls)
	}
	if second.DNS["error"] != nil || second.DNS["A"] == nil {
		t.Fatalf("second DNS result = %#v, want recovered A record", second.DNS)
	}
}

func TestConfigCanonicalizesAndValidatesMonitoredTargets(t *testing.T) {
	e, _ := setupTestEcho()
	store := setupMiniredisStorage(t)
	h := NewHandler(store, &config.Config{})

	request := func(action, item string) error {
		form := url.Values{"action": {action}, "item": {item}}
		req := httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(form.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		return h.Config(e.NewContext(req, httptest.NewRecorder()))
	}

	if err := request("add", "EXAMPLE.COM."); err != nil {
		t.Fatalf("add canonical target: %v", err)
	}
	items, err := store.GetMonitoredItems(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0] != "example.com" {
		t.Fatalf("monitored items = %v, want [example.com]", items)
	}
	if err := request("add", "https://example.com:443/path"); err != nil {
		t.Fatalf("add duplicate canonical target: %v", err)
	}
	items, err = store.GetMonitoredItems(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("duplicate add produced monitored items %v", items)
	}

	err = request("add", "invalid!target")
	httpError, ok := err.(*echo.HTTPError)
	if !ok || httpError.Code != http.StatusBadRequest {
		t.Fatalf("invalid target error = %v, want HTTP 400", err)
	}
	items, err = store.GetMonitoredItems(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("invalid target mutated monitored items: %v", items)
	}

	if err := store.AddMonitoredItem(context.Background(), "legacy invalid target"); err != nil {
		t.Fatal(err)
	}
	if err := request("remove", "legacy invalid target"); err != nil {
		t.Fatalf("remove legacy target: %v", err)
	}
	if err := request("remove", "example.com"); err != nil {
		t.Fatalf("remove canonical target: %v", err)
	}
	items, err = store.GetMonitoredItems(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("monitored items after remove = %v, want empty", items)
	}
}

func TestConfigSurfacesStorageErrors(t *testing.T) {
	e := echo.New()
	storageErr := errors.New("redis unavailable")
	for _, operation := range []string{"add", "remove"} {
		t.Run(operation, func(t *testing.T) {
			store := setupMiniredisStorage(t)
			store.Client = &failingMonitoredRedisClient{RedisClient: store.Client, err: storageErr, operation: operation}
			h := NewHandler(store, &config.Config{})
			form := url.Values{"action": {operation}, "item": {"example.com"}}
			req := httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(form.Encode()))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
			err := h.Config(e.NewContext(req, httptest.NewRecorder()))
			httpError, ok := err.(*echo.HTTPError)
			if !ok || httpError.Code != http.StatusInternalServerError || !errors.Is(err, storageErr) {
				t.Fatalf("Config POST error = %v, want HTTP 500 wrapping storage error", err)
			}
		})
	}

	store := setupMiniredisStorage(t)
	store.Client = &failingMonitoredRedisClient{RedisClient: store.Client, err: storageErr, operation: "list"}
	h := NewHandler(store, &config.Config{})
	req := httptest.NewRequest(http.MethodGet, "/config", nil)
	err := h.Config(e.NewContext(req, httptest.NewRecorder()))
	httpError, ok := err.(*echo.HTTPError)
	if !ok || httpError.Code != http.StatusInternalServerError || !errors.Is(err, storageErr) {
		t.Fatalf("Config GET error = %v, want HTTP 500 wrapping storage error", err)
	}
}

func TestExportCSVIsDeterministicAndFormulaSafe(t *testing.T) {
	e := echo.New()
	recorder := httptest.NewRecorder()
	h := &Handler{}
	results := map[string]model.QueryResult{
		"b.example.com": {Whois: "=HYPERLINK(\"bad\")"},
		"a.example.com": {DNS: model.DNSResult{"A": []string{"192.0.2.1"}}},
	}
	if err := h.exportCSV(e.NewContext(httptest.NewRequest(http.MethodGet, "/", nil), recorder), results); err != nil {
		t.Fatal(err)
	}
	body := recorder.Body.String()
	if strings.Index(body, "a.example.com") > strings.Index(body, "b.example.com") {
		t.Fatalf("CSV rows are not sorted: %s", body)
	}
	if !strings.Contains(body, "'=HYPERLINK") {
		t.Fatalf("CSV formula was not escaped: %s", body)
	}
}

type mockGeoTransport struct{}

func (t *mockGeoTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	content := []byte("fake mmdb")
	header := &tar.Header{Name: "GeoLite2-City.mmdb", Size: int64(len(content))}
	_ = tw.WriteHeader(header)
	_, _ = tw.Write(content)
	_ = tw.Close()
	_ = gw.Close()

	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(buf.Bytes())),
	}, nil
}

type failingGeoTransport struct{}

func (t *failingGeoTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("forced GeoIP transport failure")
}

func TestHandlers(t *testing.T) {
	e, _ := setupTestEcho()
	cfg := &config.Config{SecretKey: "test", EnableDNS: true, EnableGeo: true}
	store := setupMiniredisStorage(t)
	h := NewHandler(store, cfg)

	t.Run("Index GET UX", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if err := h.Index(c); err != nil {
			t.Errorf("Index GET failed: %v", err)
		}
	})

	t.Run("Index POST Result UX", func(t *testing.T) {
		f := url.Values{}
		f.Add("ips_and_domains", "google.com")
		f.Add("dns", "true")
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Index(c)
	})

	t.Run("Index POST Export CSV", func(t *testing.T) {
		f := url.Values{}
		f.Add("ips_and_domains", "google.com")
		f.Add("export", "csv")
		f.Add("dns", "true")
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if err := h.Index(c); err != nil {
			t.Fatal(err)
		}
		if rec.Header().Get("Content-Type") != "text/csv" {
			t.Errorf("Expected text/csv, got %s", rec.Header().Get("Content-Type"))
		}
	})

	t.Run("DNSLookup HTMX UX", func(t *testing.T) {
		f := url.Values{}
		f.Add("domain", "google.com")
		f.Add("type", "A")
		req := httptest.NewRequest(http.MethodPost, "/dns_lookup", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.DNSLookup(c)
	})

	t.Run("MacLookup", func(t *testing.T) {
		f := url.Values{}
		f.Add("mac", "00:11:22:33:44:55")
		req := httptest.NewRequest(http.MethodPost, "/mac_lookup", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.MacLookup(c)
	})

	t.Run("Login GET", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Login(c)
	})

	t.Run("Login POST Success", func(t *testing.T) {
		h.AppConfig.ConfigUser, h.AppConfig.ConfigPass, h.AppConfig.SecretKey = "admin", "pass", "testkey"
		f := url.Values{}
		f.Add("username", "admin")
		f.Add("password", "pass")
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Login(c)
		if rec.Code != http.StatusFound {
			t.Errorf("Expected 302, got %d", rec.Code)
		}
	})

	t.Run("Config CRUD", func(t *testing.T) {
		// Add
		f := url.Values{}
		f.Add("action", "add")
		f.Add("item", "example.com")
		req := httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Config(c)

		// Get
		req = httptest.NewRequest(http.MethodGet, "/config", nil)
		rec = httptest.NewRecorder()
		c = e.NewContext(req, rec)
		_ = h.Config(c)

		// Remove
		f.Set("action", "remove")
		req = httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec = httptest.NewRecorder()
		c = e.NewContext(req, rec)
		_ = h.Config(c)
	})

	t.Run("BulkUpload CSV", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "targets.csv")
		_, _ = part.Write([]byte("google.com,8.8.8.8"))
		_ = writer.Close()
		req := httptest.NewRequest(http.MethodPost, "/bulk_upload", body)
		req.Header.Set(echo.HeaderContentType, writer.FormDataContentType())
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.BulkUpload(c)
	})

	t.Run("Logout", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/logout", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if err := h.Logout(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusFound || rec.Header().Get(echo.HeaderLocation) != "/" {
			t.Fatalf("logout response = %d location %q", rec.Code, rec.Header().Get(echo.HeaderLocation))
		}
		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != "session_id" || cookies[0].MaxAge != -1 || !cookies[0].HttpOnly {
			t.Fatalf("logout cookie = %#v", cookies)
		}
	})

	t.Run("History", func(t *testing.T) {
		ctx := context.Background()
		target := "test-history.com"
		_ = store.AddDNSHistory(ctx, target, map[string]string{"A": "1.2.3.4"})
		time.Sleep(10 * time.Millisecond)
		_ = store.AddDNSHistory(ctx, target, map[string]string{"A": "1.2.3.5"})

		req := httptest.NewRequest(http.MethodGet, "/history/"+target, nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPathValues(echo.PathValues{{Name: "item", Value: target}})

		if err := h.GetHistory(c); err != nil {
			t.Fatalf("GetHistory handler failed: %v", err)
		}

		if rec.Code != http.StatusOK {
			t.Errorf("Expected 200, got %d", rec.Code)
		}

		var resp map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("failed to unmarshal response: %v", err)
		}

		entries := resp["entries"].([]interface{})
		if len(entries) != 2 {
			t.Errorf("Expected 2 history entries, got %d", len(entries))
		}

		diffs := resp["diffs"].([]interface{})
		if len(diffs) != 1 {
			t.Errorf("Expected 1 diff, got %d", len(diffs))
		}

		req = httptest.NewRequest(http.MethodGet, "/history?item="+url.QueryEscape("https://TEST-HISTORY.com:443/path"), nil)
		rec = httptest.NewRecorder()
		if err := h.GetHistory(e.NewContext(req, rec)); err != nil {
			t.Fatalf("GetHistory canonical URL lookup failed: %v", err)
		}
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "1.2.3.5") {
			t.Fatalf("canonical history lookup returned %d: %s", rec.Code, rec.Body.String())
		}

		req = httptest.NewRequest(http.MethodGet, "/history?item=not%20a%20target", nil)
		rec = httptest.NewRecorder()
		if err := h.GetHistory(e.NewContext(req, rec)); err != nil {
			t.Fatalf("GetHistory invalid-target response failed: %v", err)
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid history target returned %d, want 400", rec.Code)
		}
	})

	t.Run("History Error", func(t *testing.T) {
		badStore := setupMiniredisStorage(t)
		if err := badStore.Client.(*redis.Client).Close(); err != nil {
			t.Fatal(err)
		}
		badH := NewHandler(badStore, cfg)
		req := httptest.NewRequest(http.MethodGet, "/history/test.com", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		c.SetPathValues(echo.PathValues{{Name: "item", Value: "test.com"}})
		if err := badH.GetHistory(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("history storage error status = %d, want 500", rec.Code)
		}
	})

	t.Run("Metrics", func(t *testing.T) {
		h.AppConfig.TrustedIPs = "127.0.0.1"
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		mw := h.Metrics(func(c *echo.Context) error { return c.String(200, "ok") })
		_ = mw(c)
	})

	t.Run("Health", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Health(c)
	})

	t.Run("Liveness Does Not Depend On Redis", func(t *testing.T) {
		badStore := storage.NewStorage("localhost", "1")
		badH := NewHandler(badStore, cfg)
		req := httptest.NewRequest(http.MethodGet, "/livez", nil)
		rec := httptest.NewRecorder()
		if err := badH.Liveness(e.NewContext(req, rec)); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("liveness returned %d", rec.Code)
		}
	})

	t.Run("Health Error", func(t *testing.T) {
		badStore := setupMiniredisStorage(t)
		if err := badStore.Client.(*redis.Client).Close(); err != nil {
			t.Fatal(err)
		}
		badH := NewHandler(badStore, cfg)
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if err := badH.Health(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("health storage error status = %d, want 503", rec.Code)
		}
	})

	t.Run("Scanner", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/scanner", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Scanner(c)
	})

	t.Run("Scan", func(t *testing.T) {
		f := url.Values{}
		f.Add("target", "127.0.0.1")
		f.Add("ports", "80")
		req := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Scan(c)
	})

	t.Run("Metrics Forbidden", func(t *testing.T) {
		h.AppConfig.TrustedIPs = "192.168.1.1"
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = "1.1.1.1:1234"
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		mw := h.Metrics(func(c *echo.Context) error { return nil })
		_ = mw(c)
	})

	t.Run("Metrics Throttle", func(t *testing.T) {
		h.AppConfig.TrustedIPs = "127.0.0.1"
		mw := h.Metrics(func(c *echo.Context) error { return c.String(200, "ok") })

		// Send 6 requests, the 6th should be delayed
		for i := 1; i <= 6; i++ {
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			req.RemoteAddr = "127.0.0.1:1234"
			rec := httptest.NewRecorder()
			c := e.NewContext(req, rec)

			start := time.Now()
			_ = mw(c)
			elapsed := time.Since(start)

			if i > 5 {
				// Should have at least 500ms delay
				if elapsed < 400*time.Millisecond {
					t.Errorf("Expected delay for request %d, but took only %v", i, elapsed)
				}
			}
		}
	})

	t.Run("Login Invalid", func(t *testing.T) {
		f := url.Values{}
		f.Add("username", "admin")
		f.Add("password", "wrong")
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Login(c)
	})

	t.Run("queryItem Cache Hit", func(t *testing.T) {
		ctx := context.Background()
		res := model.QueryResult{Whois: "cached"}
		cacheKey := "query:cache.com:false:true:false:false:false:false"
		_ = store.SetCache(ctx, cacheKey, res, time.Hour)
		h.queryItem(ctx, "cache.com", false, true, false, false, false, false)
	})

	t.Run("Index POST Full Features", func(t *testing.T) {
		f := url.Values{}
		f.Add("ips_and_domains", "8.8.8.8,google.com")
		f.Add("whois", "true")
		f.Add("dns", "true")
		f.Add("ct", "true")
		f.Add("ssl", "true")
		f.Add("http", "true")
		f.Add("geo", "true")
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Index(c)
	})

	t.Run("LoginRequired Logic Exhaustive", func(t *testing.T) {
		mw := h.LoginRequired(func(c *echo.Context) error { return c.String(200, "ok") })
		h.AppConfig.SecretKey = "test"

		// Compute the expected HMAC-SHA256 session token
		expected, err := generateSessionToken(h.sessionKey())
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Storage.StoreConfigSession(context.Background(), expected, sessionTTL); err != nil {
			t.Fatal(err)
		}

		tests := []struct {
			name   string
			cookie *http.Cookie
			code   int
		}{
			{"No Cookie", nil, 302},
			{"Empty Cookie", &http.Cookie{Name: "session_id", Value: ""}, 302},
			{"Wrong Cookie", &http.Cookie{Name: "session_id", Value: "wrong"}, 302},
			{"Valid Cookie", &http.Cookie{Name: "session_id", Value: expected}, 200},
		}

		for _, tt := range tests {
			req := httptest.NewRequest(http.MethodGet, "/config", nil)
			if tt.cookie != nil {
				req.AddCookie(tt.cookie)
			}
			rec := httptest.NewRecorder()
			_ = mw(e.NewContext(req, rec))
			if rec.Code != tt.code {
				t.Errorf("%s: expected %d, got %d", tt.name, tt.code, rec.Code)
			}
		}
	})

	t.Run("Session Token Expiry", func(t *testing.T) {
		const secret = "test"
		issuedAt := strconv.FormatInt(time.Now().Add(-sessionTTL-time.Minute).Unix(), 10)
		payload := strings.Repeat("a", 32) + "." + issuedAt
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(payload))
		token := payload + "." + hex.EncodeToString(mac.Sum(nil))
		if validateSessionToken(token, secret) {
			t.Fatal("expired session token was accepted")
		}
	})

	t.Run("queryItem CT Fail", func(t *testing.T) {
		oldURL := service.CRTURL
		service.CRTURL = "http://invalid-url"
		defer func() { service.CRTURL = oldURL }()
		h.queryItem(context.Background(), "fail-ct.com", false, false, true, false, false, false)
	})

	t.Run("Scan Empty Target", func(t *testing.T) {
		f := url.Values{}
		f.Add("target", "")
		f.Add("ports", "80")
		req := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		req.RemoteAddr = "1.2.3.4:1234"
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Scan(c)
	})

	t.Run("DNSLookup HTMX UX No Records", func(t *testing.T) {
		originalDNS := h.DNS
		h.DNS = service.NewDNSService(startEmptyDNSServer(t), "")
		t.Cleanup(func() { h.DNS = originalDNS })

		f := url.Values{}
		f.Add("domain", "nonexistent.test")
		f.Add("type", "AAAA")
		req := httptest.NewRequest(http.MethodPost, "/dns_lookup", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		_ = h.DNSLookup(e.NewContext(req, rec))
		if !strings.Contains(rec.Body.String(), "No AAAA records found") {
			t.Error("Expected warning for no records")
		}
	})

	t.Run("UpdateGeoDB Success UX", func(t *testing.T) {
		oldClient := service.GeoHTTPClient
		defer func() { service.GeoHTTPClient = oldClient }()
		service.GeoHTTPClient = &http.Client{
			Transport: &mockGeoTransport{},
		}

		service.InitializeGeoDBContext(context.Background(), "test", "test")

		req := httptest.NewRequest(http.MethodPost, "/config/update-geo", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if err := h.UpdateGeoDB(c); err != nil {
			t.Fatalf("UpdateGeoDB handler returned error: %v", err)
		}
		if rec.Code != http.StatusOK {
			t.Errorf("Expected 200, got %d. Body: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("UpdateGeoDB Error Path", func(t *testing.T) {
		oldClient := service.GeoHTTPClient
		defer func() { service.GeoHTTPClient = oldClient }()
		service.GeoHTTPClient = &http.Client{Transport: &failingGeoTransport{}}
		service.InitializeGeoDBContext(context.Background(), "", "")
		req := httptest.NewRequest(http.MethodPost, "/update-geo", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if err := h.UpdateGeoDB(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("UpdateGeoDB error status = %d, want 500", rec.Code)
		}
	})

	t.Run("Robots", func(t *testing.T) {
		h.AppConfig.SEOEnabled = false
		req := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.Robots(c)
		if !strings.Contains(rec.Body.String(), "Disallow: /") {
			t.Error("Expected Disallow: / when SEO disabled")
		}

		h.AppConfig.SEOEnabled = true
		rec = httptest.NewRecorder()
		c = e.NewContext(req, rec)
		_ = h.Robots(c)
		if !strings.Contains(rec.Body.String(), "Allow: /") {
			t.Error("Expected Allow: / when SEO enabled")
		}
	})

	t.Run("BulkUpload CSV Invalid", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "targets.csv")
		_, _ = part.Write([]byte("unclosed \"quote"))
		_ = writer.Close()
		req := httptest.NewRequest(http.MethodPost, "/bulk_upload", body)
		req.Header.Set(echo.HeaderContentType, writer.FormDataContentType())
		rec := httptest.NewRecorder()
		_ = h.BulkUpload(e.NewContext(req, rec))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("Expected 400 for invalid CSV, got %d", rec.Code)
		}
	})

	t.Run("BulkUpload TXT", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "targets.txt")
		_, _ = part.Write([]byte("google.com,8.8.8.8\nexample.com"))
		_ = writer.Close()
		req := httptest.NewRequest(http.MethodPost, "/bulk_upload", body)
		req.Header.Set(echo.HeaderContentType, writer.FormDataContentType())
		rec := httptest.NewRecorder()
		_ = h.BulkUpload(e.NewContext(req, rec))
		if rec.Code != http.StatusOK {
			t.Errorf("Expected 200 for TXT, got %d", rec.Code)
		}
	})

	t.Run("MacLookup Cache Hit", func(t *testing.T) {
		ctx := context.Background()
		mac := "00:aa:bb:cc:dd:ee" // canonical net.HardwareAddr form used as the cache key
		_ = store.SetCache(ctx, "mac:"+mac, "Cached Vendor", time.Hour)
		req := httptest.NewRequest(http.MethodPost, "/mac_lookup?mac="+mac, nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		_ = h.MacLookup(c)
		if !strings.Contains(rec.Body.String(), "Cached Vendor") {
			t.Error("Expected cached vendor in response")
		}
	})

	t.Run("Index POST JSON Export", func(t *testing.T) {
		f := url.Values{}
		f.Add("ips_and_domains", "google.com")
		f.Add("export", "json")
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(f.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		_ = h.Index(e.NewContext(req, rec))
		if !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
			t.Errorf("Expected application/json, got %s", rec.Header().Get("Content-Type"))
		}
	})

	t.Run("queryItem CT Cache Hit", func(t *testing.T) {
		ctx := context.Background()
		ctData := map[string]interface{}{"sub.test.com": map[string]interface{}{}}
		_ = store.SetCache(ctx, "ct:test.com", ctData, time.Hour)
		res := h.queryItem(ctx, "test.com", false, false, true, false, false, false)
		if res.CT == nil {
			t.Error("Expected CT results from cache")
		}
	})

	t.Run("Index POST Export CSV Full", func(t *testing.T) {
		results := map[string]model.QueryResult{
			"google.com": {
				Whois: service.WhoisInfo{Raw: "raw info", Registrar: "Google"},
				DNS:   map[string]interface{}{"A": []string{"1.2.3.4"}},
				CT:    map[string]interface{}{"sub.google.com": map[string]interface{}{}},
			},
			"only-string": {
				Whois: "raw string",
			},
		}

		req := httptest.NewRequest(http.MethodGet, "/?export=csv", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)
		if err := h.exportCSV(c, results); err != nil {
			t.Fatal(err)
		}
		if rec.Header().Get("Content-Type") != "text/csv" {
			t.Errorf("Expected text/csv, got %s", rec.Header().Get("Content-Type"))
		}
	})

	t.Run("queryItem All Enabled", func(t *testing.T) {
		ctx := context.Background()
		h.queryItem(ctx, "google.com", true, true, true, true, true, true)
		h.queryItem(ctx, "8.8.8.8", true, true, true, true, true, true)
	})

	t.Run("BulkUpload Empty/Invalid", func(t *testing.T) {
		// No file
		req := httptest.NewRequest(http.MethodPost, "/bulk_upload", nil)
		rec := httptest.NewRecorder()
		_ = h.BulkUpload(e.NewContext(req, rec))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("Expected 400 for no file, got %d", rec.Code)
		}
	})
}

func TestLoginRefusesClientAfterRepeatedFailures(t *testing.T) {
	e, _ := setupTestEcho()
	store := setupMiniredisStorage(t)
	h := NewHandler(store, &config.Config{ConfigUser: "admin", ConfigPass: "correct horse battery staple", SecretKey: "test-session-signing-key"})
	attempt := func(pass string) *httptest.ResponseRecorder {
		form := url.Values{"username": {"admin"}, "password": {pass}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		req.RemoteAddr = "203.0.113.7:4000"
		rec := httptest.NewRecorder()
		if err := h.Login(e.NewContext(req, rec)); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	for i := 0; i < maxLoginFailures; i++ {
		if rec := attempt("wrong"); rec.Code != http.StatusOK {
			t.Fatalf("failed attempt %d returned %d", i+1, rec.Code)
		}
	}
	rec := attempt("correct horse battery staple")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("login after %d failures returned %d, want 429 with Retry-After", maxLoginFailures, rec.Code)
	}
	if cookies := rec.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("locked-out login issued cookies: %v", cookies)
	}

	if err := store.ClearLoginFailures(context.Background(), "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	attempt("wrong")
	if rec := attempt("correct horse battery staple"); rec.Code != http.StatusFound {
		t.Fatalf("login after reset returned %d, want 302", rec.Code)
	}
	if failures, err := store.RecordLoginFailure(context.Background(), "203.0.113.7", loginFailureWindow, maxLoginFailures); err != nil || failures != 1 {
		t.Fatalf("first failure after a successful login counted as %d, err %v", failures, err)
	}
}

func TestLoginLockoutCoversIPv6Network(t *testing.T) {
	e, _ := setupTestEcho()
	h := NewHandler(setupMiniredisStorage(t), &config.Config{ConfigUser: "admin", ConfigPass: "correct horse battery staple", SecretKey: "test-session-signing-key"})
	attempt := func(address, pass string) int {
		form := url.Values{"username": {"admin"}, "password": {pass}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		req.RemoteAddr = "[" + address + "]:4000"
		rec := httptest.NewRecorder()
		if err := h.Login(e.NewContext(req, rec)); err != nil {
			t.Fatal(err)
		}
		return rec.Code
	}
	for i := 1; i <= maxLoginFailures; i++ {
		attempt(fmt.Sprintf("2001:db8::%x", i), "wrong")
	}
	if code := attempt("2001:db8::ffff", "correct horse battery staple"); code != http.StatusTooManyRequests {
		t.Fatalf("login from a locked-out /64 returned %d, want 429", code)
	}
	if code := attempt("2001:db8:0:1::1", "correct horse battery staple"); code != http.StatusFound {
		t.Fatalf("login from another /64 returned %d, want 302", code)
	}
}

func TestScanLoginRequiredIsOptIn(t *testing.T) {
	e, _ := setupTestEcho()
	for _, required := range []bool{false, true} {
		h := NewHandler(setupMiniredisStorage(t), &config.Config{ScansRequireLogin: required, SecretKey: "test-session-signing-key"})
		req := httptest.NewRequest(http.MethodGet, "/scanner", nil)
		rec := httptest.NewRecorder()
		if err := h.ScanLoginRequired(h.Scanner)(e.NewContext(req, rec)); err != nil {
			t.Fatal(err)
		}
		want := http.StatusOK
		if required {
			want = http.StatusFound
		}
		if rec.Code != want {
			t.Fatalf("ScansRequireLogin=%v: status %d, want %d", required, rec.Code, want)
		}
	}
}

func TestTemplateConfigExcludesSecrets(t *testing.T) {
	h := NewHandler(setupMiniredisStorage(t), &config.Config{
		ConfigPass: "secret-pass", SecretKey: "secret-key", MaxMindLicenseKey: "secret-license",
		SEODomain: "example.com", EnableDNS: true,
	})
	view := h.templateConfig()
	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-pass", "secret-key", "secret-license"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("template config exposes %q: %s", secret, encoded)
		}
	}
	if view.SEODomain != "example.com" || !view.EnableDNS {
		t.Fatalf("template config lost public settings: %+v", view)
	}
}

func TestScanWaitsForScanSlot(t *testing.T) {
	h := NewHandler(setupMiniredisStorage(t), &config.Config{MaxServiceConcurrency: 12})
	if got := cap(h.scanSem.slots); got != 6 {
		t.Fatalf("scan slots = %d, want 6 (half of the service slots)", got)
	}
	for range cap(h.scanSem.slots) {
		h.scanSem.slots <- struct{}{} // occupy every scan slot
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	f := url.Values{}
	f.Add("target", "1.1.1.1")
	f.Add("ports", "80")
	req := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(f.Encode())).WithContext(ctx)
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	rec := httptest.NewRecorder()

	err := h.Scan(echo.New().NewContext(req, rec))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Scan error = %v, want context.DeadlineExceeded while every scan slot is held", err)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("Scan rendered a result without acquiring a scan slot: %q", rec.Body.String())
	}
}

func TestMacLookupRejectsInvalidInputBeforeRedis(t *testing.T) {
	e := echo.New()
	// A nil Redis client panics on use, proving invalid input never reaches it.
	h := &Handler{Storage: &storage.Storage{}, AppConfig: &config.Config{}}
	for _, mac := range []string{"", "not-a-mac", strings.Repeat("a", 4096), "<script>alert(1)</script>"} {
		form := url.Values{"mac": {mac}}
		req := httptest.NewRequest(http.MethodPost, "/mac_lookup", strings.NewReader(form.Encode()))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
		rec := httptest.NewRecorder()
		if err := h.MacLookup(e.NewContext(req, rec)); err != nil {
			t.Fatalf("MacLookup(%q) returned error: %v", mac, err)
		}
		if body := rec.Body.String(); !strings.Contains(body, "invalid mac address format") || strings.Contains(body, "<script>") {
			t.Fatalf("MacLookup(%q) body = %q", mac, body)
		}
	}
}

func TestQueryItemSharesCacheBetweenSpellings(t *testing.T) {
	useLocalTargetEnrichment(t)
	store := setupMiniredisStorage(t)
	client := &setTrackingRedisClient{RedisClient: store.Client}
	store.Client = client
	h := NewHandler(store, &config.Config{})
	for _, input := range []string{"https://Example.test/a", "https://example.test/b?c=d"} {
		result := h.queryItem(context.Background(), input, false, false, false, false, false, false)
		target, ok := result.Target.(model.TargetInfo)
		if !ok || target.Input != input || target.Normalized != "example.test" {
			t.Fatalf("result for %q names another target: %+v", input, result.Target)
		}
	}
	if client.setCalls != 1 {
		t.Fatalf("cache writes = %d, want one entry for both spellings", client.setCalls)
	}
	// The scheme changes what the HTTP check asks for, so it stays separate.
	h.queryItem(context.Background(), "http://example.test", false, false, false, false, false, false)
	if client.setCalls != 2 {
		t.Fatalf("cache writes = %d, want a separate entry for http", client.setCalls)
	}
}

func TestCredentialChangeEndsSessions(t *testing.T) {
	e := echo.New()
	cfg := &config.Config{ConfigUser: "admin", ConfigPass: "correct horse battery staple", SecretKey: "test-session-signing-key"}
	h := NewHandler(setupMiniredisStorage(t), cfg)
	login := httptest.NewRecorder()
	if err := h.startConfigSession(e.NewContext(httptest.NewRequest(http.MethodPost, "/login", nil), login)); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/config", nil)
	request.AddCookie(login.Result().Cookies()[0])
	for _, step := range []struct {
		user, pass string
		want       bool
	}{
		{"admin", "correct horse battery staple", true},
		{"admin", "a new password", false},
		{"root", "correct horse battery staple", false},
	} {
		cfg.ConfigUser, cfg.ConfigPass = step.user, step.pass
		if active, err := h.configSessionActive(e.NewContext(request, httptest.NewRecorder())); err != nil || active != step.want {
			t.Errorf("session with credentials %q/%q active = %v, err %v, want %v", step.user, step.pass, active, err, step.want)
		}
	}
}
