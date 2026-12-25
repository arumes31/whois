package main

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	"whois/internal/config"
	"whois/internal/handler"
	"whois/internal/service"
	"whois/internal/storage"
	"whois/internal/utils"

	"github.com/joho/godotenv"
	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const contentSecurityPolicyBase = "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'"

func main() {
	// Load .env file if it exists
	_ = godotenv.Load()

	utils.InitLogger()
	defer func() {
		_ = utils.Log.Sync()
	}()

	cfg, err := config.LoadConfig()
	if err != nil {
		utils.Log.Fatal("config load failed", utils.Field("error", err.Error()))
	}

	utils.SetAllowPrivateIPs(cfg.AllowPrivateIPs)
	utils.SetAllowLoopbackIPs(cfg.AllowLoopbackIPs)
	utils.SetAllowLinkLocalIPs(cfg.AllowLinkLocalIPs)

	if cfg.AllowedDomain == "" {
		utils.Log.Warn("ALLOWED_DOMAIN is not set: requests for any host name are accepted")
	}

	server, closeServer := NewServer(cfg)

	// Start server
	go func() {
		utils.Log.Info("starting server", utils.Field("port", cfg.Port))
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			utils.Log.Fatal("shutting down the server")
		}
	}()

	// Graceful Shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		utils.Log.Error("HTTP shutdown did not complete cleanly", utils.Field("error", err.Error()))
	}
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cleanupCancel()
	if err := closeServer(cleanupCtx); err != nil {
		utils.Log.Error("application cleanup did not complete cleanly", utils.Field("error", err.Error()))
	}
}

func NewServer(cfg *config.Config) (*http.Server, func(context.Context) error) {
	// Dependencies
	store := storage.NewStorageWithPassword(cfg.RedisHost, cfg.RedisPort, cfg.RedisPassword)
	store.ConfigureDNSHistory(
		cfg.DNSHistoryMaxTargets,
		time.Duration(cfg.DNSHistoryTTLHours)*time.Hour,
	)
	h := handler.NewHandler(store, cfg)
	sched := service.NewScheduler(store, cfg.DNSServers, cfg.BootstrapDNS, cfg.DNSMaxAttempts)
	appCtx, appCancel := context.WithCancel(context.Background())
	var initializerWG sync.WaitGroup

	// Load local lookup data immediately, then refresh it in the background
	// unless automatic database updates are explicitly disabled.
	if cfg.EnableGeo {
		service.ReloadGeoDB()
	}
	if cfg.AutoUpdateDatabases {
		if cfg.EnableGeo {
			initializerWG.Add(1)
			go func() {
				defer initializerWG.Done()
				service.InitializeGeoDBContext(appCtx, cfg.MaxMindLicenseKey, cfg.MaxMindAccountID)
			}()
		}
		initializerWG.Add(1)
		go func() {
			defer initializerWG.Done()
			service.InitializeMACServiceContext(appCtx)
		}()
	}
	sched.Start()

	// Web Server
	e := echo.New()
	e.IPExtractor = echo.ExtractIPDirect()
	e.SchemeExtractor = echo.ExtractSchemeDirect()
	trustedNetworks := config.ParseTrustedNetworks(cfg.TrustedProxies)
	if cfg.TrustProxy || cfg.UseCloudflare {
		trustOptions := []echo.TrustOption{
			echo.TrustLoopback(false),
			echo.TrustLinkLocal(false),
			echo.TrustPrivateNet(false),
		}
		for _, network := range trustedNetworks {
			trustOptions = append(trustOptions, echo.TrustIPRange(network))
		}
		e.SchemeExtractor = echo.ExtractSchemeFromHeaders(trustOptions...)
		if cfg.TrustProxy {
			e.IPExtractor = echo.ExtractIPFromXFFHeader(trustOptions...)
		}
	}
	if cfg.UseCloudflare {
		baseExtractor := e.IPExtractor
		e.IPExtractor = func(request *http.Request) string {
			directIP := echo.ExtractIPDirect()(request)
			if config.IPInNetworks(directIP, trustedNetworks) {
				if cloudflareIP := net.ParseIP(strings.TrimSpace(request.Header.Get("CF-Connecting-IP"))); cloudflareIP != nil {
					return cloudflareIP.String()
				}
			}
			return baseExtractor(request)
		}
	}
	server := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           e,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// Long enough for a form lookup of 25 slow targets; WebSockets set their own deadline.
		WriteTimeout:   15 * time.Minute,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 64 << 10,
	}
	server.RegisterOnShutdown(func() {
		appCancel()
		h.Close()
	})

	// Prometheus endpoint with IP restriction
	e.GET("/metrics", echo.WrapHandler(promhttp.Handler()), h.Metrics)

	// Security Middlewares
	wsSkipper := func(c *echo.Context) bool {
		return c.Path() == "/ws"
	}

	e.Use(middleware.RequestLoggerWithConfig(middleware.RequestLoggerConfig{
		LogStatus: true,
		// Path only: the query can hold OIDC codes and looked-up targets.
		LogURIPath: true,
		LogValuesFunc: func(c *echo.Context, v middleware.RequestLoggerValues) error {
			utils.Log.Info("request",
				utils.Field("uri", v.URIPath),
				utils.Field("status", v.Status),
			)
			return nil
		},
	}))
	e.Use(middleware.Recover())
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			if !handler.RequestHostAllowed(c.Request(), cfg) {
				utils.Log.Warn("request refused: host is not in ALLOWED_DOMAIN", utils.Field("host", c.Request().Host))
				return c.String(http.StatusForbidden, "This host name is not allowed. Set ALLOWED_DOMAIN to the domain you use.\n")
			}
			return next(c)
		}
	})
	var allowOrigins []string
	if cfg.CORSOrigins != "" {
		for _, org := range strings.Split(cfg.CORSOrigins, ",") {
			trimmed := strings.TrimSpace(org)
			if trimmed != "" {
				allowOrigins = append(allowOrigins, trimmed)
			}
		}
	}
	if len(allowOrigins) == 0 && (cfg.Environment == "development" || cfg.AllowDevCors) {
		allowOrigins = []string{"*"}
	}
	// With no allowed origins, register no CORS middleware at all: browsers then
	// refuse cross-origin reads. Echo rejects placeholder origins at startup.
	if len(allowOrigins) > 0 {
		e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
			Skipper:      wsSkipper,
			AllowOrigins: allowOrigins,
			AllowMethods: []string{http.MethodGet, http.MethodPost},
		}))
	}
	e.Use(middleware.GzipWithConfig(middleware.GzipConfig{
		Skipper: wsSkipper,
		Level:   5,
	}))
	e.Use(middleware.BodyLimitWithConfig(middleware.BodyLimitConfig{
		Skipper: wsSkipper,
		// Multipart boundaries and part headers sit outside the uploaded file.
		// BulkUpload independently keeps the actual file at 2 MiB.
		LimitBytes: 3 << 20,
	}))
	clientKey := func(c *echo.Context) (string, error) { return utils.ClientKey(c.RealIP()), nil }
	e.Use(middleware.RateLimiterWithConfig(middleware.RateLimiterConfig{
		IdentifierExtractor: clientKey,
		Store:               middleware.NewRateLimiterMemoryStore(20),
	}))

	// Secure Headers
	e.Use(middleware.SecureWithConfig(middleware.SecureConfig{
		Skipper:               wsSkipper,
		XSSProtection:         "1; mode=block",
		ContentTypeNosniff:    "nosniff",
		XFrameOptions:         "SAMEORIGIN",
		HSTSMaxAge:            31536000,
		ContentSecurityPolicy: contentSecurityPolicyBase + ";",
	}))
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			policy := contentSecurityPolicyBase
			if source, ok := handler.WebSocketConnectSource(c.Request(), cfg); ok {
				policy += " " + source
			}
			c.Response().Header().Set(echo.HeaderContentSecurityPolicy, policy+";")
			c.Response().Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			c.Response().Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
			if strings.HasPrefix(c.Request().URL.Path, "/static/") {
				c.Response().Header().Set(echo.HeaderCacheControl, "public, max-age=3600, must-revalidate")
			}
			return next(c)
		}
	})

	// CSRF Protection
	csrfSkipper := func(c *echo.Context) bool {
		if wsSkipper(c) || strings.HasPrefix(c.Request().URL.Path, "/static/") {
			return true
		}
		switch c.Request().URL.Path {
		// /mcp authenticates with a bearer token, never with cookies.
		case "/livez", "/readyz", "/health", "/metrics", "/system-stats", "/robots.txt", "/mcp":
			return true
		default:
			return false
		}
	}
	// #nosec G101 -- TokenLookup and CookieName are CSRF field names, not credentials.
	csrf := func(secure bool) echo.MiddlewareFunc {
		return middleware.CSRFWithConfig(middleware.CSRFConfig{
			Skipper:        csrfSkipper,
			TokenLookup:    "form:_csrf,header:X-CSRF-Token",
			CookieName:     "_csrf",
			CookieHTTPOnly: true,
			CookieSecure:   secure,
			CookieSameSite: http.SameSiteLaxMode,
		})
	}
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		plain, secure := csrf(false)(next), csrf(true)(next)
		return func(c *echo.Context) error {
			if h.SecureCookie(c) {
				return secure(c)
			}
			return plain(c)
		}
	})

	// Templates
	e.Renderer = &utils.TemplateRegistry{
		Templates: template.Must(template.New("").Funcs(template.FuncMap{
			"IsIP": utils.IsIP,
		}).ParseGlob("templates/*.html")),
	}

	// Static assets use an explicit HEAD route and do not allocate CSRF cookies.
	staticFiles := http.StripPrefix("/static/", http.FileServer(http.Dir("static")))
	e.GET("/static/*", echo.WrapHandler(staticFiles))
	e.HEAD("/static/*", echo.WrapHandler(staticFiles))

	// Custom HTTP Error Handler
	e.HTTPErrorHandler = func(c *echo.Context, err error) {
		response, unwrapErr := echo.UnwrapResponse(c.Response())
		if unwrapErr != nil {
			c.Logger().Error("unable to inspect error response", "error", unwrapErr)
			return
		}
		if response.Committed {
			return
		}
		code := echo.StatusCode(err)
		if code == 0 {
			code = http.StatusInternalServerError
		}

		errorData := map[string]interface{}{
			"Code":         code,
			"Message":      http.StatusText(code),
			"config":       cfg.TemplateView(),
			"current_path": c.Request().URL.Path,
			"page_title":   "Request Error",
			"real_ip":      utils.ExtractIP(c, utils.ProxyConfig{TrustProxy: cfg.TrustProxy, UseCloudflare: cfg.UseCloudflare}),
		}

		if renderErr := c.Render(code, "error.html", errorData); renderErr != nil {
			c.Logger().Error("render error page", "error", renderErr)
		}
	}

	// Routes
	e.GET("/livez", h.Liveness)
	e.GET("/readyz", h.Health)
	e.GET("/health", h.Health) // Backward-compatible readiness alias.
	e.GET("/robots.txt", h.Robots)
	e.GET("/", h.Index)
	e.POST("/", h.Index)
	e.POST("/dns_lookup", h.DNSLookup)
	e.POST("/mac_lookup", h.MacLookup)
	e.POST("/bulk-upload", h.BulkUpload)
	e.GET("/ws", h.HandleWS)
	// Login attempts get a stricter per-IP budget than the global limiter. The
	// handler additionally refuses clients after repeated failures via Redis.
	loginLimiter := middleware.RateLimiterWithConfig(middleware.RateLimiterConfig{
		IdentifierExtractor: clientKey,
		Store: middleware.NewRateLimiterMemoryStoreWithConfig(middleware.RateLimiterMemoryStoreConfig{
			Rate:      5.0 / 60.0,
			Burst:     5,
			ExpiresIn: 15 * time.Minute,
		}),
	})
	if mcpHandler := h.MCPHandler(cfg.MCPReadToken, cfg.MCPWriteToken); mcpHandler != nil {
		e.Any("/mcp", echo.WrapHandler(mcpHandler))
	}
	e.GET("/login", h.Login)
	e.GET("/auth/entra/login", h.EntraLogin, loginLimiter)
	e.GET("/auth/entra/callback", h.EntraCallback, loginLimiter)
	e.POST("/login", h.Login, loginLimiter)
	e.GET("/scanner", h.Scanner, h.ScanLoginRequired)
	e.POST("/scan", h.Scan, h.ScanLoginRequired)
	readOnlyDataLimiter := middleware.RateLimiterWithConfig(middleware.RateLimiterConfig{
		IdentifierExtractor: clientKey,
		Store: middleware.NewRateLimiterMemoryStoreWithConfig(middleware.RateLimiterMemoryStoreConfig{
			Rate:      2,
			Burst:     10,
			ExpiresIn: 5 * time.Minute,
		}),
	})
	// DNS answers are public data and the dashboard requires unauthenticated
	// history reads. Normalization in GetHistory plus this per-IP limiter bounds
	// the public surface without making the dashboard depend on config auth.
	e.GET("/history", h.GetHistory, readOnlyDataLimiter)
	e.GET("/history/:item", h.GetHistory, readOnlyDataLimiter)
	e.GET("/system-stats", h.SystemStats, readOnlyDataLimiter)

	// Protected routes use route-local middleware so unrelated 404s remain 404s.
	e.GET("/config", h.Config, h.LoginRequired)
	e.POST("/config", h.Config, h.LoginRequired)
	e.POST("/config/update-geo", h.UpdateGeoDB, h.LoginRequired)
	e.POST("/logout", h.Logout, h.LoginRequired)

	var closeOnce sync.Once
	closeDone := make(chan struct{})
	var closeErr error
	closeServer := func(ctx context.Context) error {
		closeOnce.Do(func() {
			appCancel()
			h.Close()

			if err := h.WaitForClose(ctx); err != nil {
				closeErr = errors.Join(closeErr, fmt.Errorf("wait for websocket handlers: %w", err))
			}

			initializersDone := make(chan struct{})
			go func() {
				initializerWG.Wait()
				close(initializersDone)
			}()
			select {
			case <-initializersDone:
			case <-ctx.Done():
				closeErr = errors.Join(closeErr, fmt.Errorf("wait for database initializers: %w", ctx.Err()))
			}

			service.StopGeoDBUpdater()
			service.StopMACService()
			service.CloseGeoDB()

			cronDone := sched.Cron.Stop()
			select {
			case <-cronDone.Done():
			case <-ctx.Done():
				closeErr = errors.Join(closeErr, fmt.Errorf("wait for scheduler: %w", ctx.Err()))
			}

			if closer, ok := store.Client.(interface{ Close() error }); ok {
				if err := closer.Close(); err != nil {
					closeErr = errors.Join(closeErr, fmt.Errorf("close storage: %w", err))
				}
			}
			close(closeDone)
		})

		select {
		case <-closeDone:
			return closeErr
		case <-ctx.Done():
			return errors.Join(closeErr, ctx.Err())
		}
	}

	return server, closeServer
}
