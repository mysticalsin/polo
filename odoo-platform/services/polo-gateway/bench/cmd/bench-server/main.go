package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/mcp"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/ratelimit"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/webhooks"
)

const (
	benchAPIKey        = "polo_live_benchmark_key_00000000000000000000000000000001"
	benchWebhookSecret = "whsec_benchmark_dust_secret_0123456789abcdef0123456789abcdef"
)

func main() {
	mode := flag.String("mode", "server", "server | fanout")
	addr := flag.String("addr", "127.0.0.1:18400", "listen address in server mode")
	sinkURL := flag.String("sink", "", "target sink URL in fanout mode")
	count := flag.Int("count", 5000, "fanout count")
	concurrency := flag.Int("concurrency", 64, "fanout concurrency")
	flag.Parse()

	if *mode == "fanout" {
		runFanout(*sinkURL, *count, *concurrency)
		return
	}
	runServer(*addr)
}

func runServer(addr string) {
	cfg := &config.Config{
		Environment:       "test",
		DustWebhookSecret: benchWebhookSecret,
		SerumEnvironment:  "dev",
	}

	keyStore := auth.NewStaticAPIKeyStore()
	keyStore.Register(benchAPIKey, auth.APIKeyInfo{
		ID:          "bench-key-1",
		LegacyUUID:  "key-bench-uuid",
		Name:        "Benchmark Key",
		CompanyID:   1,
		CompanyUUID: "org-bench-1",
		Scopes:      []string{"mcp", "read", "write", "kam", "opportunities:read"},
	})
	authenticator := auth.NewAuthenticator(cfg, keyStore, nil)
	limiter := ratelimit.NewLimiter(nil, false)

	policyStore := serum.NewInMemoryPolicyStore()
	if err := serum.SeedDefaultDevPolicies(policyStore, 1, "dev"); err != nil {
		log.Fatalf("seed serum: %v", err)
	}
	serumEval := serum.NewEvaluator(policyStore, "dev")
	reg := metrics.NewRegistry()

	// Real 34-Tool MCP Server with high benchmark budget so 20k concurrent requests all execute cleanly
	mcpSrv := mcp.NewServer(cfg, authenticator, limiter, serumEval, mcp.ToolDependencies{}, nil, reg)
	mcpSrv.PerMinLimit = 1_000_000
	mcpSrv.PerHrLimit = 10_000_000
	mcpHandler := mcpSrv.Handler()

	mux := http.NewServeMux()

	// Health / RSS probe
	mux.HandleFunc("/bench/ready", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	// Workload 1: Auth + Sliding-Window Rate Limit + Raw-Body HMAC Webhook Ingress
	mux.HandleFunc("/bench/webhook", func(w http.ResponseWriter, r *http.Request) {
		actor, err := authenticator.Authenticate(r)
		if err != nil {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		res, rlErr := limiter.CheckAPI(r.Context(), actor.CompanyID, actor.UserID, "127.0.0.1", 1_000_000, time.Minute)
		if rlErr != nil || !res.Allowed {
			http.Error(w, `{"error":"rate_limited"}`, http.StatusTooManyRequests)
			return
		}
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, webhooks.MaxWebhookBodyBytes))
		if err != nil {
			http.Error(w, `{"error":"read_error"}`, http.StatusBadRequest)
			return
		}
		tsRaw := r.Header.Get("X-Dust-Timestamp")
		tsMs, err := strconv.ParseInt(tsRaw, 10, 64)
		if err != nil || time.Since(time.UnixMilli(tsMs)).Abs() > webhooks.MaxReplaySkew {
			http.Error(w, `{"error":"replay_window"}`, http.StatusUnauthorized)
			return
		}
		if !webhooks.VerifyDustSignature(rawBody, r.Header.Get("X-Dust-Signature"), benchWebhookSecret) {
			http.Error(w, `{"error":"invalid_signature"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	// Workload 2: MCP tools/list + live SERUM tool policy evaluation
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		// Run real SERUM policy evaluation before serving 34-tool MCP tools/list
		dec := serumEval.EvaluateTool(r.Context(), 1, "dev", "sales_toolkits_list", false)
		if !dec.Allowed {
			http.Error(w, `{"error":"serum_denied"}`, http.StatusForbidden)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}

func runFanout(sinkURL string, total, concurrency int) {
	if sinkURL == "" {
		log.Fatal("--sink is required in fanout mode")
	}

	transport := &http.Transport{
		MaxIdleConns:        concurrency * 2,
		MaxIdleConnsPerHost: concurrency,
		MaxConnsPerHost:     concurrency,
		IdleConnTimeout:     60 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	payload := []byte(`{"event":"opportunity.stage_changed","companyId":"org-bench-1","opportunityId":"opp-99","stage":"closed_won","valueMicros":250000000000}`)
	secret := "whsec_outbound_fanout_secret_0123456789abcdef"
	publicCheckURL := "https://hooks.partner.example.com/polo/events"
	publicIP := net.ParseIP("93.184.216.34")
	privateIP := net.ParseIP("169.254.169.254")

	// Warmup 200 requests
	for i := 0; i < 200; i++ {
		ts := time.Now().Unix()
		sig := webhooks.SignOutboundWebhook(secret, ts, payload)
		req, _ := http.NewRequest(http.MethodPost, sinkURL, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Polo-Signature", sig)
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}

	var okCount atomic.Int64
	var errCount atomic.Int64
	var ssrfChecks atomic.Int64

	jobs := make(chan int, total)
	for i := 0; i < total; i++ {
		jobs <- i
	}
	close(jobs)

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				// Full SSRF validation path (URL check + public IP allow + metadata IP block)
				if _, err := webhooks.ValidateWebhookURL(publicCheckURL, false); err != nil {
					errCount.Add(1)
					continue
				}
				if webhooks.IsBlockedIP(publicIP) || !webhooks.IsBlockedIP(privateIP) {
					errCount.Add(1)
					continue
				}
				ssrfChecks.Add(1)

				ts := time.Now().Unix()
				sig := webhooks.SignOutboundWebhook(secret, ts, payload)
				req, err := http.NewRequest(http.MethodPost, sinkURL, bytes.NewReader(payload))
				if err != nil {
					errCount.Add(1)
					continue
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Polo-Event", "opportunity.stage_changed")
				req.Header.Set("X-Polo-Signature", sig)

				resp, err := client.Do(req)
				if err != nil {
					errCount.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					okCount.Add(1)
				} else {
					errCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	peakRSSMB := readSelfPeakRSSMB()

	out := map[string]any{
		"total_requests": total,
		"ok":             okCount.Load(),
		"errors":         errCount.Load(),
		"ssrf_validated": ssrfChecks.Load(),
		"elapsed_ms":     round3(float64(elapsed.Microseconds()) / 1000.0),
		"ops_per_sec":    round1(float64(okCount.Load()) / elapsed.Seconds()),
		"peak_rss_mb":    round2(peakRSSMB),
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

func readSelfPeakRSSMB() float64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseFloat(fields[1], 64)
				return kb / 1024.0
			}
		}
	}
	return 0
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }
func round2(v float64) float64 { return float64(int64(v*100+0.5)) / 100 }
func round3(v float64) float64 { return float64(int64(v*1000+0.5)) / 1000 }

var _ = fmt.Sprintf
