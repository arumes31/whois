package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/labstack/echo/v5"

	"whois/internal/config"
	"whois/internal/utils"
)

// Microsoft Entra ID sign-in, ported from HookWise: authorization code flow
// with PKCE, state and nonce. The ID token comes straight from the token
// endpoint over TLS, so (OIDC Core 3.1.3.7) its signature is not checked; its
// nonce, issuer, audience, tenant, expiry and not-before are.

const (
	entraFlowTTL     = 10 * time.Minute
	entraStateCookie = "entra_state"
	entraClockSkew   = 300
	entraMaxBody     = 1 << 20
)

type entraFlow struct {
	Verifier string `json:"verifier"`
	Nonce    string `json:"nonce"`
}

type entraDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
}

var entraHTTP = &http.Client{Timeout: 10 * time.Second}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func nonceHash(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

func entraGetJSON(ctx context.Context, target string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := entraHTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", target, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, entraMaxBody)).Decode(out)
}

func entraDiscover(ctx context.Context, cfg config.EntraConfig) (entraDiscovery, error) {
	var d entraDiscovery
	err := entraGetJSON(ctx, fmt.Sprintf("%s/%s/v2.0/.well-known/openid-configuration", cfg.Authority, url.PathEscape(cfg.TenantID)), &d)
	if err == nil && (d.Issuer == "" || d.AuthorizationEndpoint == "" || d.TokenEndpoint == "") {
		err = errors.New("incomplete discovery document")
	}
	d.Issuer = strings.ReplaceAll(d.Issuer, "{tenantid}", cfg.TenantID)
	return d, err
}

const entraDiscoveryTTL = time.Hour

// cachedEntraDiscovery reuses the discovery document for entraDiscoveryTTL so
// each sign-in does not fetch it twice from Microsoft.
func (h *Handler) cachedEntraDiscovery(ctx context.Context, cfg config.EntraConfig) (entraDiscovery, error) {
	h.entraDiscMu.Lock()
	if !h.entraDiscAt.IsZero() && time.Since(h.entraDiscAt) < entraDiscoveryTTL {
		d := h.entraDisc
		h.entraDiscMu.Unlock()
		return d, nil
	}
	h.entraDiscMu.Unlock()
	// Fetch without the lock so a slow Microsoft endpoint never queues other
	// sign-ins; concurrent misses may fetch twice, which is harmless.
	d, err := entraDiscover(ctx, cfg)
	if err != nil {
		return d, err
	}
	h.entraDiscMu.Lock()
	h.entraDisc, h.entraDiscAt = d, time.Now()
	h.entraDiscMu.Unlock()
	return d, nil
}

// EntraLogin starts the authorization code flow.
func (h *Handler) EntraLogin(c *echo.Context) error {
	cfg := h.AppConfig.Entra
	if !cfg.Enabled {
		return c.Redirect(http.StatusFound, "/login")
	}
	ctx := c.Request().Context()
	disc, err := h.cachedEntraDiscovery(ctx, cfg)
	if err != nil {
		utils.Log.Error("entra discovery failed", utils.Field("error", err.Error()))
		return echo.NewHTTPError(http.StatusBadGateway, "Microsoft sign-in is unavailable")
	}
	state, flow := randomToken(24), entraFlow{Verifier: randomToken(48), Nonce: randomToken(24)}
	if err := h.Storage.SetCache(ctx, "entra:flow:"+state, flow, entraFlowTTL); err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Configuration sessions unavailable").Wrap(err)
	}
	challenge := sha256.Sum256([]byte(flow.Verifier))
	q := url.Values{
		"client_id":             {cfg.ClientID},
		"response_type":         {"code"},
		"redirect_uri":          {cfg.RedirectURL},
		"response_mode":         {"query"},
		"scope":                 {cfg.Scopes},
		"state":                 {state},
		"nonce":                 {nonceHash(flow.Nonce)},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	// Lax (not Strict) so the cookie survives the top-level redirect back from Microsoft.
	// #nosec G124 -- secureCookie enforces Secure in production and for HTTPS requests.
	c.SetCookie(&http.Cookie{Name: entraStateCookie, Value: state, Path: "/auth/entra/", HttpOnly: true,
		Secure: h.secureCookie(c), SameSite: http.SameSiteLaxMode, MaxAge: int(entraFlowTTL.Seconds())})
	sep := "?"
	if strings.Contains(disc.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return c.Redirect(http.StatusFound, disc.AuthorizationEndpoint+sep+q.Encode())
}

// EntraCallback finishes the flow and issues the administrator session.
func (h *Handler) EntraCallback(c *echo.Context) error {
	cfg := h.AppConfig.Entra
	if !cfg.Enabled {
		return c.Redirect(http.StatusFound, "/login")
	}
	refuse := func(reason string) error {
		utils.Log.Warn("entra sign-in refused", utils.Field("reason", reason), utils.Field("ip", c.RealIP()))
		return c.Redirect(http.StatusFound, "/login?entra_error=1")
	}
	cookie, _ := c.Cookie(entraStateCookie)
	c.SetCookie(&http.Cookie{Name: entraStateCookie, Value: "", Path: "/auth/entra/", HttpOnly: true, Secure: h.secureCookie(c), SameSite: http.SameSiteLaxMode, MaxAge: -1})
	state := c.QueryParam("state")
	if cookie == nil || state == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		return refuse("state mismatch")
	}
	ctx := c.Request().Context()
	raw, err := h.Storage.TakeCache(ctx, "entra:flow:"+state)
	var flow entraFlow
	if err != nil || json.Unmarshal([]byte(raw), &flow) != nil {
		return refuse("no active flow (state reuse or expired)")
	}
	if e := c.QueryParam("error"); e != "" {
		return refuse("authorization error: " + e)
	}
	code := c.QueryParam("code")
	if code == "" {
		return refuse("missing code")
	}
	secret, err := os.ReadFile(cfg.SecretFile)
	if err != nil {
		utils.Log.Error("entra client secret unreadable", utils.Field("error", err.Error()))
		return refuse("client secret unreadable")
	}
	disc, err := h.cachedEntraDiscovery(ctx, cfg)
	if err != nil {
		return refuse("discovery failed: " + err.Error())
	}
	claims, err := entraExchange(ctx, cfg, disc, strings.TrimSpace(string(secret)), code, flow)
	if err != nil {
		return refuse(err.Error())
	}
	if err := checkEntraClaims(claims, cfg, disc, flow, time.Now().Unix()); err != nil {
		return refuse(err.Error())
	}
	if err := h.startConfigSession(c); err != nil {
		return err
	}
	utils.Log.Info("entra sign-in", utils.Field("upn", claimString(claims, "preferred_username")), utils.Field("oid", claimString(claims, "oid")))
	return c.Redirect(http.StatusFound, "/config")
}

func entraExchange(ctx context.Context, cfg config.EntraConfig, disc entraDiscovery, secret, code string, flow entraFlow) (map[string]any, error) {
	form := url.Values{
		"client_id":     {cfg.ClientID},
		"client_secret": {secret},
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {cfg.RedirectURL},
		"scope":         {cfg.Scopes},
		"code_verifier": {flow.Verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := entraHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var result struct {
		IDToken     string `json:"id_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, entraMaxBody)).Decode(&result); err != nil {
		return nil, fmt.Errorf("token response (%s): %w", resp.Status, err)
	}
	if result.Error != "" {
		return nil, fmt.Errorf("token endpoint: %s", result.Error)
	}
	if result.IDToken == "" {
		return nil, errors.New("token response has no id_token")
	}
	parts := strings.Split(result.IDToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed id_token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, fmt.Errorf("id_token payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("id_token claims: %w", err)
	}
	return claims, nil
}

func claimString(claims map[string]any, key string) string {
	s, _ := claims[key].(string)
	return s
}

// checkEntraClaims validates the ID token and requires the admin App Role:
// any whois session is full administrator, so tenant membership alone is not enough.
func checkEntraClaims(claims map[string]any, cfg config.EntraConfig, disc entraDiscovery, flow entraFlow, now int64) error {
	if claimString(claims, "nonce") != nonceHash(flow.Nonce) {
		return errors.New("nonce mismatch")
	}
	if claimString(claims, "iss") != disc.Issuer {
		return errors.New("issuer mismatch")
	}
	audOK := false
	switch aud := claims["aud"].(type) {
	case string:
		audOK = aud == cfg.ClientID
	case []any:
		for _, a := range aud {
			audOK = audOK || a == cfg.ClientID
		}
	}
	if !audOK {
		return errors.New("audience mismatch")
	}
	exp, ok := claims["exp"].(float64)
	if !ok || int64(exp) < now-entraClockSkew {
		return errors.New("id token expired")
	}
	if nbf, present := claims["nbf"]; present {
		n, ok := nbf.(float64)
		if !ok || int64(n) > now+entraClockSkew {
			return errors.New("id token not yet valid")
		}
	}
	if !strings.EqualFold(claimString(claims, "tid"), cfg.TenantID) {
		return errors.New("foreign tenant")
	}
	if claimString(claims, "oid") == "" {
		return errors.New("token without oid")
	}
	roles, _ := claims["roles"].([]any)
	for _, r := range roles {
		if r == cfg.AdminAppRole {
			return nil
		}
	}
	return fmt.Errorf("missing App Role %q", cfg.AdminAppRole)
}
