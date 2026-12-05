package metrics

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Registry is a lock-light, zero-dependency Prometheus text-format metrics collector
// tailored for polo-gateway's high-concurrency edge hot paths.
type Registry struct {
	requestsTotal       atomic.Int64
	errors5xxTotal      atomic.Int64
	rateLimitHitsTotal  atomic.Int64
	mcpCallsTotal       atomic.Int64
	mcpErrorsTotal      atomic.Int64
	webhookInTotal      atomic.Int64
	webhookInInvalid    atomic.Int64
	webhookOutTotal     atomic.Int64
	webhookOutSSRFBlock atomic.Int64
	legacyDoublePrefix  atomic.Int64
	serumDenialsTotal   atomic.Int64
	wsActiveConns       atomic.Int64
	sseActiveStreams    atomic.Int64

	mu             sync.RWMutex
	routeCounts    map[string]*atomic.Int64
	latencyBuckets [8]atomic.Int64 // <=1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, +Inf
	latencySumUS   atomic.Int64
	latencyCount   atomic.Int64
}

var bucketBoundsMS = [7]float64{1, 5, 10, 25, 50, 100, 250}

// NewRegistry initializes an empty metrics registry.
func NewRegistry() *Registry {
	return &Registry{
		routeCounts: make(map[string]*atomic.Int64),
	}
}

func (r *Registry) ObserveHTTPRequest(route string, status int, dur time.Duration) {
	r.requestsTotal.Add(1)
	if status >= 500 {
		r.errors5xxTotal.Add(1)
	}
	if status == 429 {
		r.rateLimitHitsTotal.Add(1)
	}
	us := dur.Microseconds()
	r.latencySumUS.Add(us)
	r.latencyCount.Add(1)
	ms := float64(us) / 1000.0
	placed := false
	for i, bound := range bucketBoundsMS {
		if ms <= bound {
			r.latencyBuckets[i].Add(1)
			placed = true
			break
		}
	}
	if !placed {
		r.latencyBuckets[7].Add(1)
	}

	r.mu.RLock()
	c, ok := r.routeCounts[route]
	r.mu.RUnlock()
	if !ok {
		r.mu.Lock()
		c, ok = r.routeCounts[route]
		if !ok {
			c = &atomic.Int64{}
			r.routeCounts[route] = c
		}
		r.mu.Unlock()
	}
	c.Add(1)
}

func (r *Registry) IncMCPCall(err bool) {
	r.mcpCallsTotal.Add(1)
	if err {
		r.mcpErrorsTotal.Add(1)
	}
}

func (r *Registry) IncWebhookIn(valid bool) {
	r.webhookInTotal.Add(1)
	if !valid {
		r.webhookInInvalid.Add(1)
	}
}

func (r *Registry) IncWebhookOut()          { r.webhookOutTotal.Add(1) }
func (r *Registry) IncWebhookOutSSRFBlock() { r.webhookOutSSRFBlock.Add(1) }
func (r *Registry) IncLegacyDoublePrefix()  { r.legacyDoublePrefix.Add(1) }
func (r *Registry) IncSerumDenial()         { r.serumDenialsTotal.Add(1) }
func (r *Registry) AddWSConn(delta int64)   { r.wsActiveConns.Add(delta) }
func (r *Registry) AddSSEStream(delta int64) {
	r.sseActiveStreams.Add(delta)
}

// WritePrometheus writes metrics in Prometheus text exposition format 0.0.4.
func (r *Registry) WritePrometheus(w io.Writer) {
	fmt.Fprintf(w, "# HELP polo_gateway_http_requests_total Total HTTP requests handled by polo-gateway.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_http_requests_total counter\n")
	fmt.Fprintf(w, "polo_gateway_http_requests_total %d\n", r.requestsTotal.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_http_errors_5xx_total Total HTTP 5xx responses.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_http_errors_5xx_total counter\n")
	fmt.Fprintf(w, "polo_gateway_http_errors_5xx_total %d\n", r.errors5xxTotal.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_rate_limit_hits_total Total HTTP 429 rate-limited requests.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_rate_limit_hits_total counter\n")
	fmt.Fprintf(w, "polo_gateway_rate_limit_hits_total %d\n", r.rateLimitHitsTotal.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_mcp_calls_total Total MCP tool calls.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_mcp_calls_total counter\n")
	fmt.Fprintf(w, "polo_gateway_mcp_calls_total %d\n", r.mcpCallsTotal.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_mcp_errors_total Total failed MCP tool calls.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_mcp_errors_total counter\n")
	fmt.Fprintf(w, "polo_gateway_mcp_errors_total %d\n", r.mcpErrorsTotal.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_webhooks_inbound_total Total inbound webhook deliveries.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_webhooks_inbound_total counter\n")
	fmt.Fprintf(w, "polo_gateway_webhooks_inbound_total %d\n", r.webhookInTotal.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_webhooks_inbound_invalid_total Total rejected inbound webhooks.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_webhooks_inbound_invalid_total counter\n")
	fmt.Fprintf(w, "polo_gateway_webhooks_inbound_invalid_total %d\n", r.webhookInInvalid.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_webhooks_outbound_total Total outbound webhook dispatch attempts.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_webhooks_outbound_total counter\n")
	fmt.Fprintf(w, "polo_gateway_webhooks_outbound_total %d\n", r.webhookOutTotal.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_webhooks_ssrf_blocked_total Total outbound webhooks blocked by SSRF guard.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_webhooks_ssrf_blocked_total counter\n")
	fmt.Fprintf(w, "polo_gateway_webhooks_ssrf_blocked_total %d\n", r.webhookOutSSRFBlock.Load())

	fmt.Fprintf(w, "# HELP polo_legacy_double_prefix_hits_total Hits to deprecated double-prefixed integration routes.\n")
	fmt.Fprintf(w, "# TYPE polo_legacy_double_prefix_hits_total counter\n")
	fmt.Fprintf(w, "polo_legacy_double_prefix_hits_total %d\n", r.legacyDoublePrefix.Load())

	fmt.Fprintf(w, "# HELP polo_serum_denials_total Total SERUM runtime policy denials.\n")
	fmt.Fprintf(w, "# TYPE polo_serum_denials_total counter\n")
	fmt.Fprintf(w, "polo_serum_denials_total %d\n", r.serumDenialsTotal.Load())

	fmt.Fprintf(w, "# HELP polo_realtime_ws_connections Active WebSocket connections.\n")
	fmt.Fprintf(w, "# TYPE polo_realtime_ws_connections gauge\n")
	fmt.Fprintf(w, "polo_realtime_ws_connections %d\n", r.wsActiveConns.Load())

	fmt.Fprintf(w, "# HELP polo_realtime_sse_streams Active SSE streams.\n")
	fmt.Fprintf(w, "# TYPE polo_realtime_sse_streams gauge\n")
	fmt.Fprintf(w, "polo_realtime_sse_streams %d\n", r.sseActiveStreams.Load())

	fmt.Fprintf(w, "# HELP polo_gateway_http_duration_seconds HTTP request latency histogram.\n")
	fmt.Fprintf(w, "# TYPE polo_gateway_http_duration_seconds histogram\n")
	var cumulative int64
	for i, bound := range bucketBoundsMS {
		cumulative += r.latencyBuckets[i].Load()
		fmt.Fprintf(w, "polo_gateway_http_duration_seconds_bucket{le=\"%.3f\"} %d\n", bound/1000.0, cumulative)
	}
	cumulative += r.latencyBuckets[7].Load()
	fmt.Fprintf(w, "polo_gateway_http_duration_seconds_bucket{le=\"+Inf\"} %d\n", cumulative)
	fmt.Fprintf(w, "polo_gateway_http_duration_seconds_sum %.6f\n", float64(r.latencySumUS.Load())/1_000_000.0)
	fmt.Fprintf(w, "polo_gateway_http_duration_seconds_count %d\n", r.latencyCount.Load())

	r.mu.RLock()
	keys := make([]string, 0, len(r.routeCounts))
	for k := range r.routeCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "polo_gateway_route_requests_total{route=%q} %d\n", k, r.routeCounts[k].Load())
	}
	r.mu.RUnlock()
}
