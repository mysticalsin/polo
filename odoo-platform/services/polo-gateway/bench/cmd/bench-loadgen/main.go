package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	benchAPIKey        = "polo_live_benchmark_key_00000000000000000000000000000001"
	benchWebhookSecret = "whsec_benchmark_dust_secret_0123456789abcdef0123456789abcdef"
)

func main() {
	workload := flag.String("workload", "webhook", "webhook | mcp | sink")
	target := flag.String("target", "http://127.0.0.1:18400", "target base URL (or listen addr for sink)")
	requests := flag.Int("requests", 20000, "total measured requests")
	warmup := flag.Int("warmup", 500, "warmup requests")
	concurrency := flag.Int("concurrency", 64, "concurrent workers")
	flag.Parse()

	if *workload == "sink" {
		runSink(*target)
		return
	}

	transport := &http.Transport{
		MaxIdleConns:        *concurrency * 2,
		MaxIdleConnsPerHost: *concurrency,
		MaxConnsPerHost:     *concurrency,
		IdleConnTimeout:     60 * time.Second,
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}

	var endpoint string
	var body []byte
	var headers map[string]string

	switch *workload {
	case "webhook":
		endpoint = *target + "/bench/webhook"
		body = []byte(`{"orgId":"org-bench-1","event":"document.upserted","documentId":"doc-42","title":"RFP Security Matrix"}`)
		mac := hmac.New(sha256.New, []byte(benchWebhookSecret))
		mac.Write(body)
		sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		headers = map[string]string{
			"Content-Type":     "application/json",
			"X-API-Key":        benchAPIKey,
			"X-Dust-Event-Id":  "bench-evt",
			"X-Dust-Timestamp": strconv.FormatInt(time.Now().UnixMilli(), 10),
			"X-Dust-Signature": sig,
		}
	case "mcp":
		endpoint = *target + "/mcp"
		body = []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
		headers = map[string]string{
			"Content-Type":  "application/json",
			"Authorization": "Bearer " + benchAPIKey,
		}
	default:
		log.Fatalf("unknown workload: %s", *workload)
	}

	// Warmup
	var sampleResp []byte
	for i := 0; i < *warmup; i++ {
		req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			log.Fatalf("warmup failed: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			log.Fatalf("warmup status %d: %s", resp.StatusCode, string(b))
		}
		if i == 0 {
			sampleResp = b
		}
	}

	// Verify MCP response contains 34 tools for parity check
	mcpToolCount := 0
	if *workload == "mcp" {
		var parsed struct {
			Result struct {
				Tools []any `json:"tools"`
			} `json:"result"`
		}
		_ = json.Unmarshal(sampleResp, &parsed)
		mcpToolCount = len(parsed.Result.Tools)
	}

	latenciesUS := make([]int64, *requests)
	var okCount atomic.Int64
	var errCount atomic.Int64
	var idx atomic.Int64

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				n := int(idx.Add(1) - 1)
				if n >= *requests {
					return
				}
				t0 := time.Now()
				req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
				if err != nil {
					errCount.Add(1)
					continue
				}
				for k, v := range headers {
					req.Header.Set(k, v)
				}
				resp, err := client.Do(req)
				if err != nil {
					errCount.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				latenciesUS[n] = time.Since(t0).Microseconds()
				if resp.StatusCode == http.StatusOK {
					okCount.Add(1)
				} else {
					errCount.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	sort.Slice(latenciesUS, func(i, j int) bool { return latenciesUS[i] < latenciesUS[j] })
	pct := func(p float64) float64 {
		if len(latenciesUS) == 0 {
			return 0
		}
		pos := int(float64(len(latenciesUS)-1) * p)
		return round3(float64(latenciesUS[pos]) / 1000.0)
	}

	out := map[string]any{
		"workload":    *workload,
		"requests":    *requests,
		"concurrency": *concurrency,
		"ok":          okCount.Load(),
		"errors":      errCount.Load(),
		"elapsed_ms":  round3(float64(elapsed.Microseconds()) / 1000.0),
		"req_per_sec": round1(float64(okCount.Load()) / elapsed.Seconds()),
		"p50_ms":      pct(0.50),
		"p95_ms":      pct(0.95),
		"p99_ms":      pct(0.99),
	}
	if *workload == "mcp" {
		out["mcp_tool_count"] = mcpToolCount
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

func runSink(addr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/sink", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		if r.Header.Get("X-Polo-Signature") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`ok`))
	})
	log.Fatal(http.ListenAndServe(addr, mux))
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }
func round3(v float64) float64 { return float64(int64(v*1000+0.5)) / 1000 }
