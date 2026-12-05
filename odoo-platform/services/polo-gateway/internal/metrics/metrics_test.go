package metrics

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestRegistryPrometheusExposition(t *testing.T) {
	reg := NewRegistry()
	reg.ObserveHTTPRequest("/api/v1/opportunities", 200, 3*time.Millisecond)
	reg.ObserveHTTPRequest("/api/v1/opportunities", 429, 12*time.Millisecond)
	reg.ObserveHTTPRequest("/api/v1/opportunities", 500, 120*time.Millisecond)
	reg.IncMCPCall(false)
	reg.IncMCPCall(true)
	reg.IncWebhookIn(true)
	reg.IncWebhookIn(false)
	reg.IncWebhookOut()
	reg.IncWebhookOutSSRFBlock()
	reg.IncLegacyDoublePrefix()
	reg.IncSerumDenial()
	reg.AddWSConn(2)
	reg.AddSSEStream(1)

	var buf bytes.Buffer
	reg.WritePrometheus(&buf)
	out := buf.String()

	for _, want := range []string{
		"polo_gateway_http_requests_total 3",
		"polo_gateway_http_errors_5xx_total 1",
		"polo_gateway_rate_limit_hits_total 1",
		"polo_gateway_mcp_calls_total 2",
		"polo_gateway_mcp_errors_total 1",
		"polo_gateway_webhooks_ssrf_blocked_total 1",
		"polo_legacy_double_prefix_hits_total 1",
		"polo_serum_denials_total 1",
		"polo_realtime_ws_connections 2",
		"polo_realtime_sse_streams 1",
		`polo_gateway_route_requests_total{route="/api/v1/opportunities"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing expected Prometheus line %q in:\n%s", want, out)
		}
	}
}
