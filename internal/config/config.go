package config

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	RedisHost             string
	RedisPort             string
	RedisPassword         string
	Port                  string
	ConfigUser            string
	ConfigPass            string
	SecretKey             string
	TrustedIPs            string
	TrustedProxies        string
	TrustProxy            bool
	UseCloudflare         bool
	EnableGeo             bool
	EnableSSL             bool
	EnableWhois           bool
	EnableDNS             bool
	EnableCT              bool
	EnableHTTP            bool
	AutoUpdateDatabases   bool
	MaxMindLicenseKey     string
	MaxMindAccountID      string
	DNSServers            string
	BootstrapDNS          string
	SEOEnabled            bool
	SEODomain             string
	AllowedDomain         string
	SkipOriginCheck       bool
	AllowPrivateIPs       bool   `json:"allow_private_ips"`
	AllowLoopbackIPs      bool   `json:"allow_loopback_ips"`
	AllowLinkLocalIPs     bool   `json:"allow_link_local_ips"`
	CORSOrigins           string `json:"cors_origins"`
	Environment           string
	AllowDevCors          bool
	MaxTargetConcurrency  int
	MaxServiceConcurrency int
	PortScanConcurrency   int
	PortScanMaxPorts      int
	DNSMaxAttempts        int
	MaxWSConnections      int
	MaxWSConnectionsPerIP int
	DNSHistoryMaxTargets  int
	DNSHistoryTTLHours    int
	SessionCookieSecure   bool
	// ScansRequireLogin restricts port scans, ping, and traceroute to
	// authenticated administrators for publicly reachable deployments.
	ScansRequireLogin bool
	// MCPReadToken / MCPWriteToken enable the /mcp endpoint (bearer tokens).
	MCPReadToken  string
	MCPWriteToken string
	Entra         EntraConfig
}

// EntraConfig configures Microsoft Entra ID single sign-on for the
// administrator area. The client secret is read from a mounted file.
type EntraConfig struct {
	Enabled      bool
	TenantID     string
	ClientID     string
	SecretFile   string
	RedirectURL  string
	Scopes       string
	AdminAppRole string
	Authority    string
}

// TemplateView is the subset of Config exposed to HTML templates. It holds no
// credentials, so template edits cannot accidentally render secrets.
type TemplateView struct {
	SEOEnabled  bool
	SEODomain   string
	EnableGeo   bool
	EnableSSL   bool
	EnableWhois bool
	EnableDNS   bool
	EnableCT    bool
	EnableHTTP  bool
}

// TemplateView returns the non-secret settings used by HTML templates.
func (c *Config) TemplateView() TemplateView {
	return TemplateView{
		SEOEnabled:  c.SEOEnabled,
		SEODomain:   c.SEODomain,
		EnableGeo:   c.EnableGeo,
		EnableSSL:   c.EnableSSL,
		EnableWhois: c.EnableWhois,
		EnableDNS:   c.EnableDNS,
		EnableCT:    c.EnableCT,
		EnableHTTP:  c.EnableHTTP,
	}
}

func LoadConfig() (*Config, error) {
	environment := strings.ToLower(strings.TrimSpace(getEnv("ENVIRONMENT", "development")))
	cfg := &Config{
		RedisHost:             getEnv("REDIS_HOST", "localhost"),
		RedisPort:             getEnv("REDIS_PORT", "6379"),
		RedisPassword:         os.Getenv("REDIS_PASSWORD"),
		Port:                  getEnv("PORT", "5000"),
		ConfigUser:            getEnv("CONFIG_USER", "admin"),
		ConfigPass:            getEnv("CONFIG_PASS", "admin"),
		SecretKey:             os.Getenv("SECRET_KEY"),
		TrustedIPs:            getEnv("TRUSTED_IPS", "127.0.0.1,::1"),
		TrustedProxies:        getEnv("TRUSTED_PROXIES", "127.0.0.1/32,::1/128"),
		TrustProxy:            getEnvBool("TRUST_PROXY", false),
		UseCloudflare:         getEnvBool("USE_CLOUDFLARE", false),
		EnableGeo:             getEnvBool("ENABLE_GEO", true),
		EnableSSL:             getEnvBool("ENABLE_SSL", true),
		EnableWhois:           getEnvBool("ENABLE_WHOIS", true),
		EnableDNS:             getEnvBool("ENABLE_DNS", true),
		EnableCT:              getEnvBool("ENABLE_CT", true),
		EnableHTTP:            getEnvBool("ENABLE_HTTP", true),
		AutoUpdateDatabases:   getEnvBool("AUTO_UPDATE_DATABASES", true),
		MaxMindLicenseKey:     os.Getenv("MAXMIND_LICENSE_KEY"),
		MaxMindAccountID:      os.Getenv("MAXMIND_ACCOUNT_ID"),
		DNSServers:            getEnv("DNS_SERVERS", "https://cloudflare-dns.com/dns-query,https://dns.google/dns-query,https://dns.quad9.net/dns-query"),
		BootstrapDNS:          getEnv("BOOTSTRAP_DNS", "1.1.1.1,9.9.9.9"),
		SEOEnabled:            getEnvBool("SEO_ENABLED", false),
		SEODomain:             getEnv("SEO_DOMAIN", ""),
		AllowedDomain:         getEnv("ALLOWED_DOMAIN", ""),
		SkipOriginCheck:       getEnvBool("WS_SKIP_ORIGIN_CHECK", false),
		AllowPrivateIPs:       getEnvBool("ALLOW_PRIVATE_IPS", false),
		AllowLoopbackIPs:      getEnvBool("ALLOW_LOOPBACK_IPS", false),
		AllowLinkLocalIPs:     getEnvBool("ALLOW_LINK_LOCAL_IPS", false),
		CORSOrigins:           getEnv("CORS_ORIGINS", ""),
		Environment:           environment,
		AllowDevCors:          getEnvBool("ALLOW_DEV_CORS", false),
		MaxTargetConcurrency:  getEnvInt("MAX_TARGET_CONCURRENCY", 4, 1, 64),
		MaxServiceConcurrency: getEnvInt("MAX_SERVICE_CONCURRENCY", 12, 1, 128),
		PortScanConcurrency:   getEnvInt("PORT_SCAN_CONCURRENCY", 32, 1, 256),
		PortScanMaxPorts:      getEnvInt("PORT_SCAN_MAX_PORTS", 1024, 1, 65535),
		DNSMaxAttempts:        getEnvInt("DNS_MAX_ATTEMPTS", 3, 1, 10),
		MaxWSConnections:      getEnvInt("MAX_WS_CONNECTIONS", 128, 1, 4096),
		MaxWSConnectionsPerIP: getEnvInt("MAX_WS_CONNECTIONS_PER_IP", 8, 1, 512),
		DNSHistoryMaxTargets:  getEnvInt("DNS_HISTORY_MAX_TARGETS", 1000, 1, 100000),
		DNSHistoryTTLHours:    getEnvInt("DNS_HISTORY_TTL_HOURS", 720, 1, 8760),
		SessionCookieSecure:   getEnvBool("SESSION_COOKIE_SECURE", environment == "production"),
		ScansRequireLogin:     getEnvBool("SCANS_REQUIRE_LOGIN", false),
		MCPReadToken:          strings.TrimSpace(os.Getenv("MCP_READ_TOKEN")),
		MCPWriteToken:         strings.TrimSpace(os.Getenv("MCP_WRITE_TOKEN")),
		Entra: EntraConfig{
			Enabled:      getEnvBool("ENTRA_ENABLED", false),
			TenantID:     strings.TrimSpace(os.Getenv("ENTRA_TENANT_ID")),
			ClientID:     strings.TrimSpace(os.Getenv("ENTRA_CLIENT_ID")),
			SecretFile:   strings.TrimSpace(os.Getenv("ENTRA_CLIENT_SECRET_FILE")),
			RedirectURL:  strings.TrimSpace(os.Getenv("ENTRA_REDIRECT_URL")),
			Scopes:       getEnv("ENTRA_SCOPES", "openid profile email"),
			AdminAppRole: getEnv("ENTRA_ADMIN_APP_ROLE", "Whois.Admin"),
			Authority:    strings.TrimRight(getEnv("ENTRA_AUTHORITY", "https://login.microsoftonline.com"), "/"),
		},
	}

	if cfg.SecretKey == "" {
		return nil, fmt.Errorf("SECRET_KEY environment variable is required")
	}
	if err := validateConfiguredValues(); err != nil {
		return nil, err
	}
	if cfg.Environment != "development" && cfg.Environment != "test" && cfg.Environment != "production" {
		return nil, fmt.Errorf("ENVIRONMENT must be development, test, or production")
	}
	if cfg.MaxWSConnectionsPerIP > cfg.MaxWSConnections {
		return nil, fmt.Errorf("MAX_WS_CONNECTIONS_PER_IP must not exceed MAX_WS_CONNECTIONS")
	}
	if cfg.AllowedDomain != "" && !isValidAllowedDomain(cfg.AllowedDomain) {
		return nil, fmt.Errorf("ALLOWED_DOMAIN must be a hostname with at least two labels")
	}
	if cfg.Environment == "production" {
		if cfg.ConfigUser == "" || strings.EqualFold(cfg.ConfigUser, "admin") || strings.EqualFold(cfg.ConfigUser, "change_me") {
			return nil, fmt.Errorf("CONFIG_USER must be changed for production")
		}
		if len(cfg.ConfigPass) < 12 || strings.EqualFold(cfg.ConfigPass, "change_me") || strings.EqualFold(cfg.ConfigPass, "admin") {
			return nil, fmt.Errorf("CONFIG_PASS must contain at least 12 characters and not be a known placeholder in production")
		}
		if len(cfg.SecretKey) < 32 || strings.Contains(strings.ToUpper(cfg.SecretKey), "DO_NOT_USE") {
			return nil, fmt.Errorf("SECRET_KEY must contain at least 32 characters and not be a known placeholder in production")
		}
	}
	for name, token := range map[string]string{"MCP_READ_TOKEN": cfg.MCPReadToken, "MCP_WRITE_TOKEN": cfg.MCPWriteToken} {
		if token != "" && len(token) < 32 {
			return nil, fmt.Errorf("%s must contain at least 32 characters", name)
		}
	}
	if cfg.MCPReadToken != "" && cfg.MCPReadToken == cfg.MCPWriteToken {
		return nil, fmt.Errorf("MCP_READ_TOKEN and MCP_WRITE_TOKEN must differ")
	}
	if cfg.Entra.Enabled {
		e := cfg.Entra
		if e.TenantID == "" || e.ClientID == "" || e.SecretFile == "" || e.RedirectURL == "" || e.AdminAppRole == "" {
			return nil, fmt.Errorf("ENTRA_ENABLED requires ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET_FILE, ENTRA_REDIRECT_URL and ENTRA_ADMIN_APP_ROLE")
		}
		if secret, err := os.ReadFile(e.SecretFile); err != nil || strings.TrimSpace(string(secret)) == "" {
			return nil, fmt.Errorf("ENTRA_CLIENT_SECRET_FILE is not readable or empty")
		}
		if !strings.HasPrefix(e.Authority, "https://") || (cfg.Environment == "production" && !strings.HasPrefix(e.RedirectURL, "https://")) {
			return nil, fmt.Errorf("ENTRA_AUTHORITY must use https, and ENTRA_REDIRECT_URL must use https in production")
		}
	}
	if cfg.TrustProxy || cfg.UseCloudflare {
		if strings.TrimSpace(cfg.TrustedProxies) == "" {
			return nil, fmt.Errorf("TRUSTED_PROXIES is required when proxy client-IP headers are enabled")
		}
		for _, entry := range strings.Split(cfg.TrustedProxies, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			if net.ParseIP(entry) == nil {
				if _, _, err := net.ParseCIDR(entry); err != nil {
					return nil, fmt.Errorf("TRUSTED_PROXIES contains invalid IP/CIDR %q", entry)
				}
			}
		}
	}

	return cfg, nil
}

func isValidAllowedDomain(value string) bool {
	domain := strings.ToLower(strings.Trim(strings.TrimSpace(value), "."))
	if len(domain) == 0 || len(domain) > 253 || !strings.Contains(domain, ".") || strings.ContainsAny(domain, "/:*") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func validateConfiguredValues() error {
	boolKeys := []string{
		"TRUST_PROXY", "USE_CLOUDFLARE", "ENABLE_GEO", "ENABLE_SSL", "ENABLE_WHOIS",
		"ENABLE_DNS", "ENABLE_CT", "ENABLE_HTTP", "AUTO_UPDATE_DATABASES", "SEO_ENABLED", "WS_SKIP_ORIGIN_CHECK",
		"ALLOW_PRIVATE_IPS", "ALLOW_LOOPBACK_IPS", "ALLOW_LINK_LOCAL_IPS", "ALLOW_DEV_CORS", "SESSION_COOKIE_SECURE",
		"SCANS_REQUIRE_LOGIN", "ENTRA_ENABLED",
	}
	for _, key := range boolKeys {
		if value, ok := os.LookupEnv(key); ok {
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "true", "false", "1", "0":
			default:
				return fmt.Errorf("%s must be true, false, 1, or 0", key)
			}
		}
	}
	intSettings := []struct {
		key          string
		minimum, max int
	}{
		{"MAX_TARGET_CONCURRENCY", 1, 64}, {"MAX_SERVICE_CONCURRENCY", 1, 128},
		{"PORT_SCAN_CONCURRENCY", 1, 256}, {"PORT_SCAN_MAX_PORTS", 1, 65535},
		{"DNS_MAX_ATTEMPTS", 1, 10},
		{"MAX_WS_CONNECTIONS", 1, 4096}, {"MAX_WS_CONNECTIONS_PER_IP", 1, 512},
		{"DNS_HISTORY_MAX_TARGETS", 1, 100000}, {"DNS_HISTORY_TTL_HOURS", 1, 8760},
	}
	for _, setting := range intSettings {
		if value, ok := os.LookupEnv(setting.key); ok {
			parsed, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil || parsed < setting.minimum || parsed > setting.max {
				return fmt.Errorf("%s must be an integer from %d through %d", setting.key, setting.minimum, setting.max)
			}
		}
	}
	return nil
}

func getEnvInt(key string, fallback, minimum, maximum int) int {
	value, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || parsed < minimum || parsed > maximum {
		return fallback
	}
	return parsed
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if value, ok := os.LookupEnv(key); ok {
		value = strings.ToLower(strings.TrimSpace(value))
		return value == "true" || value == "1"
	}
	return fallback
}

// ParseTrustedNetworks parses comma-separated IPs and CIDRs; a bare IP becomes
// a single-host range. Invalid entries are skipped (LoadConfig rejects them).
func ParseTrustedNetworks(entries string) []*net.IPNet {
	networks := make([]*net.IPNet, 0)
	for _, entry := range strings.Split(entries, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			if strings.Contains(entry, ":") {
				entry += "/128"
			} else {
				entry += "/32"
			}
		}
		if _, network, err := net.ParseCIDR(entry); err == nil {
			networks = append(networks, network)
		}
	}
	return networks
}

// IPInNetworks reports whether rawIP parses and lies in any of networks.
func IPInNetworks(rawIP string, networks []*net.IPNet) bool {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return false
	}
	for _, network := range networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
