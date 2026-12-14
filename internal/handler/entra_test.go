package handler

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"whois/internal/config"
)

func fakeIDToken(claims map[string]any) string {
	payload, _ := json.Marshal(claims)
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestEntraFlow(t *testing.T) {
	t.Setenv("SECRET_KEY", strings.Repeat("k", 32))
	var tokenClaims map[string]any
	var gotVerifier string
	mux := http.NewServeMux()
	authority := httptest.NewServer(mux)
	defer authority.Close()
	issuer := authority.URL + "/tid-1/v2.0"
	mux.HandleFunc("/tid-1/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": authority.URL + "/authorize", "token_endpoint": authority.URL + "/token"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotVerifier = r.PostForm.Get("code_verifier")
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": fakeIDToken(tokenClaims)})
	})
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Entra: config.EntraConfig{Enabled: true, TenantID: "tid-1", ClientID: "client-1", SecretFile: secretFile,
		RedirectURL: "http://app/auth/entra/callback", Scopes: "openid profile", AdminAppRole: "Whois.Admin", Authority: authority.URL}}
	h := NewHandler(setupMiniredisStorage(t), cfg)
	e := echo.New()

	start := func() (state, nonce string, cookie *http.Cookie) {
		rec := httptest.NewRecorder()
		if err := h.EntraLogin(e.NewContext(httptest.NewRequest(http.MethodGet, "/auth/entra/login", nil), rec)); err != nil {
			t.Fatal(err)
		}
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if loc.Query().Get("code_challenge_method") != "S256" {
			t.Fatalf("no PKCE in %s", loc)
		}
		return loc.Query().Get("state"), loc.Query().Get("nonce"), rec.Result().Cookies()[0]
	}
	callback := func(state string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/auth/entra/callback?code=abc&state="+url.QueryEscape(state), nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		if err := h.EntraCallback(e.NewContext(req, rec)); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	claims := func(nonce string, mutate func(map[string]any)) map[string]any {
		c := map[string]any{"iss": issuer, "aud": "client-1", "exp": time.Now().Unix() + 600, "nbf": time.Now().Unix() - 10,
			"nonce": nonce, "tid": "tid-1", "oid": "o1", "roles": []string{"Whois.Admin"}}
		if mutate != nil {
			mutate(c)
		}
		return c
	}
	sessionIssued := func(rec *httptest.ResponseRecorder) bool {
		for _, c := range rec.Result().Cookies() {
			if c.Name == "session_id" && c.Value != "" {
				return true
			}
		}
		return false
	}

	state, nonce, cookie := start()
	tokenClaims = claims(nonce, nil)
	if rec := callback(state, cookie); !sessionIssued(rec) || rec.Header().Get("Location") != "/config" {
		t.Fatalf("valid flow refused: %v", rec.Header())
	}
	if gotVerifier == "" {
		t.Fatal("code_verifier not sent")
	}
	if rec := callback(state, cookie); sessionIssued(rec) {
		t.Fatal("state replay accepted")
	}

	refusals := map[string]func(map[string]any){
		"no role":     func(c map[string]any) { c["roles"] = []string{"Other"} },
		"tenant":      func(c map[string]any) { c["tid"] = "evil" },
		"issuer":      func(c map[string]any) { c["iss"] = "https://evil/v2.0" },
		"audience":    func(c map[string]any) { c["aud"] = "other" },
		"expired":     func(c map[string]any) { c["exp"] = time.Now().Unix() - 3600 },
		"nonce":       func(c map[string]any) { c["nonce"] = "x" },
		"missing oid": func(c map[string]any) { delete(c, "oid") },
	}
	for name, mutate := range refusals {
		state, nonce, cookie := start()
		tokenClaims = claims(nonce, mutate)
		if rec := callback(state, cookie); sessionIssued(rec) {
			t.Errorf("%s: session issued", name)
		}
	}
	state, nonce, _ = start()
	tokenClaims = claims(nonce, nil)
	if rec := callback(state, nil); sessionIssued(rec) {
		t.Error("callback without state cookie accepted")
	}
}
