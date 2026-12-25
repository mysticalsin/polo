package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/api"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/mcp"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/ratelimit"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/realtime"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/webhooks"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/workers"
)

func main() {
	// Built-in --healthcheck probe for distroless runtime images (zero curl/sh in container).
	if len(os.Args) > 1 && os.Args[1] == "--healthcheck" {
		port := os.Getenv("API_PORT")
		if port == "" {
			port = os.Getenv("PORT")
		}
		if port == "" {
			port = "4000"
		}
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://127.0.0.1:" + port + "/livez")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		_ = resp.Body.Close()
		os.Exit(0)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("polo-gateway refused to boot (fail-closed config validation)", "error", err)
		os.Exit(1)
	}

	var rdb *redis.Client
	if cfg.RedisURL != "" {
		opts, err := redis.ParseURL(cfg.RedisURL)
		if err != nil {
			logger.Error("invalid REDIS_URL", "error", err)
			os.Exit(1)
		}
		rdb = redis.NewClient(opts)
		pingCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := rdb.Ping(pingCtx).Err(); err != nil {
			cancel()
			if cfg.IsProduction() {
				logger.Error("redis unreachable on startup in production (fail-closed)", "error", err)
				os.Exit(1)
			}
			logger.Warn("redis unreachable in non-production; using local dev fallbacks", "error", err)
			_ = rdb.Close()
			rdb = nil
		} else {
			cancel()
		}
	}

	reg := metrics.NewRegistry()

	odooClient := odoo.NewHTTPClient(odoo.ClientConfig{
		BaseURL:   cfg.OdooURL,
		DB:        cfg.OdooDB,
		Login:     cfg.OdooLogin,
		APIKey:    cfg.OdooAPIKey,
		S2SSecret: cfg.PoloS2SSecret,
		Redis:     rdb,
	})

	limiter := ratelimit.NewLimiter(rdb, cfg.IsProduction())

	var serumFallback serum.PolicyStore
	if !cfg.IsProduction() {
		mem := serum.NewInMemoryPolicyStore()
		_ = serum.SeedDefaultDevPolicies(mem, 1, cfg.SerumEnvironment)
		serumFallback = mem
	}
	policyStore := serum.NewOdooRedisPolicyStore(odooClient, rdb, serumFallback)
	serumEval := serum.NewEvaluator(policyStore, cfg.SerumEnvironment)

	apiKeyVerifier := &auth.OdooAPIKeyVerifier{
		Odoo:  odooClient,
		Redis: rdb,
	}
	identityResolver := &auth.OdooIdentityResolver{
		Odoo:  odooClient,
		Redis: rdb,
	}
	authenticator := auth.NewAuthenticator(cfg, apiKeyVerifier, identityResolver)
	secPolicyStore := auth.NewOdooSecurityPolicyStore(odooClient, rdb)
	authenticator.ConfigureEnterpriseIAM(rdb, secPolicyStore)

	ingress := webhooks.NewIngressHandler(cfg, odooClient, rdb, reg)
	ingress.DustLookup = &webhooks.OdooDustOrgLookup{Odoo: odooClient}
	dispatcher := webhooks.NewDispatcher(webhooks.DispatcherOptions{
		Metrics:            reg,
		DeploymentMode:     cfg.DeploymentMode,
		AirgapAllowedCIDRs: cfg.AirgapAllowedCIDRs,
		AirgapAllowedHosts: cfg.AirgapAllowedHosts,
		AllowNonEuLLM:      cfg.AllowNonEuLLM,
	})
	rtHub := realtime.NewHub(rdb, odooClient, cfg.PoloEngineURL, reg)
	rtHub.ConfigureSecurity(cfg.PoloS2SSecret, cfg.AllowedOrigins, cfg.IsProduction())

	gw := api.NewGateway(cfg, odooClient, rdb, authenticator, limiter, serumEval, ingress, dispatcher, rtHub, reg)
	mcpSrv := mcp.NewServer(cfg, authenticator, limiter, serumEval, mcp.ToolDependencies{
		Odoo:          odooClient,
		PoloAIURL:     cfg.PoloAIURL,
		PoloS2SSecret: cfg.PoloS2SSecret,
	}, rdb, reg)

	apiHTTP := &http.Server{
		Addr:              cfg.APIListenAddr,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cfg.HTTPReadTimeout,
		WriteTimeout:      0, // Keep 30-minute SSE streams open without 120s server cutoff
		IdleTimeout:       cfg.HTTPIdleTimeout,
	}

	mcpHTTP := &http.Server{
		Addr:              cfg.MCPListenAddr,
		Handler:           mcpSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cfg.HTTPReadTimeout,
		WriteTimeout:      0, // SSE streams remain open cleanly
		IdleTimeout:       cfg.HTTPIdleTimeout,
	}

	// Periodic MCP idle session sweep every 15 minutes
	stopSweep := make(chan struct{})
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if evicted := mcpSrv.SweepExpiredSessions(); evicted > 0 {
					logger.Info("evicted idle MCP sessions", "count", evicted)
				}
			case <-stopSweep:
				return
			}
		}
	}()

	// Background Enrichment Worker (cleanly cancellable; zero public egress in onprem_airgapped mode!)
	var stopEnrichment func()
	if cfg.EnrichmentWorkerEnabled {
		enrichWorker := workers.NewEnrichmentWorker(odooClient, cfg, logger)
		stopEnrichment = enrichWorker.Start(context.Background())
		logger.Info("started background enrichment worker", "interval", cfg.EnrichmentPollInterval.String(), "mode", cfg.DeploymentMode)
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("starting polo-gateway REST API server", "addr", cfg.APIListenAddr, "env", cfg.Environment)
		if err := apiHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		logger.Info("starting polo-gateway 34-tool MCP server", "addr", cfg.MCPListenAddr, "tools", mcpSrv.ToolCount())
		if err := mcpHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("received shutdown signal", "signal", sig.String())
	case srvErr := <-errCh:
		logger.Error("server crashed", "error", srvErr)
	}

	close(stopSweep)
	if stopEnrichment != nil {
		stopEnrichment()
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()

	_ = apiHTTP.Shutdown(shutdownCtx)
	_ = mcpHTTP.Shutdown(shutdownCtx)
	if rdb != nil {
		_ = rdb.Close()
	}
	logger.Info("polo-gateway shutdown complete")
}
