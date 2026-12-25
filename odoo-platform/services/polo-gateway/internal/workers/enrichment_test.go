package workers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

type panicOnCallTransport struct {
	called atomic.Int32
}

func (p *panicOnCallTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	p.called.Add(1)
	return nil, errors.New("outbound HTTP call MUST NOT occur in air-gapped or SSRF-blocked mode: " + r.URL.String())
}

func TestEnrichmentWorker_ClaimEnrichComplete_And_AirgapZeroEgress(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

	var mu sync.Mutex
	jobs := []map[string]any{
		{
			"id":           501,
			"company_id":   7,
			"partner_id":   1042,
			"company_name": "Banque Souveraine SA",
			"website":      "https://www.banque-souveraine.fr/corporate",
		},
		{
			"id":           502,
			"company_id":   7,
			"partner_id":   1089,
			"company_name": "Airbus Defence",
			"domain":       "airbus.com",
			"target_url":   "https://169.254.169.254/latest/meta-data",
		},
	}
	completed := make(map[string]map[string]any)

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Polo-S2S-Signature") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/polo/internal/v1/enrichment/claim-next":
			if len(jobs) == 0 {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next := jobs[0]
			jobs = jobs[1:]
			_ = json.NewEncoder(w).Encode(map[string]any{"job": next})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/polo/internal/v1/enrichment/") && strings.HasSuffix(r.URL.Path, "/complete"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			completed[r.URL.Path] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOdoo.Close()

	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, S2SSecret: s2sSecret})

	// 1. Air-gapped deployment mode MUST make ZERO public HTTP calls while completing deterministic offline enrichment!
	airgapCfg := &config.Config{
		Environment:        "production",
		DeploymentMode:     "onprem_airgapped",
		AirgapAllowedCIDRs: []string{"10.0.0.0/8"},
		AirgapAllowedHosts: []string{"odoo"},
		PoloS2SSecret:      s2sSecret,
	}
	spyTransport := &panicOnCallTransport{}
	worker := NewEnrichmentWorker(oc, airgapCfg, nil)
	worker.EnableRemoteProbe = true // Even with remote probe enabled, airgap MUST NEVER dial out!
	worker.HTTPClient = &http.Client{Transport: spyTransport}

	processed1, err := worker.PollOnce(context.Background())
	if err != nil || !processed1 {
		t.Fatalf("PollOnce #1 failed: processed=%v err=%v", processed1, err)
	}
	if spyTransport.called.Load() != 0 {
		t.Fatalf("AIR-GAP VIOLATION: outbound HTTP called %d times in onprem_airgapped mode!", spyTransport.called.Load())
	}

	mu.Lock()
	c501 := completed["/polo/internal/v1/enrichment/501/complete"]
	mu.Unlock()
	if c501 == nil || c501["mode"] != "offline_airgapped" || c501["egress_blocked"] != true {
		t.Fatalf("unexpected air-gapped enrichment completion: %+v", c501)
	}
	payload501, _ := c501["payload"].(map[string]any)
	if payload501["normalized_domain"] != "banque-souveraine.fr" ||
		payload501["inferred_country_code"] != "FR" ||
		payload501["inferred_sector"] != "Banking & Financial Services" {
		t.Fatalf("unexpected deterministic structural enrichment payload: %+v", payload501)
	}

	// 2. SaaS mode MUST block SSRF metadata target (169.254.169.254) via webhooks.ValidateOutboundURL with ZERO outbound dial!
	worker.Config = &config.Config{
		Environment:    "production",
		DeploymentMode: "saas_pooled",
		PoloS2SSecret:  s2sSecret,
	}
	processed2, err := worker.PollOnce(context.Background())
	if err != nil || !processed2 {
		t.Fatalf("PollOnce #2 failed: processed=%v err=%v", processed2, err)
	}
	if spyTransport.called.Load() != 0 {
		t.Fatalf("SSRF VIOLATION: outbound HTTP called for IMDS target!")
	}
	mu.Lock()
	c502 := completed["/polo/internal/v1/enrichment/502/complete"]
	mu.Unlock()
	if c502 == nil || c502["egress_blocked"] != true || c502["mode"] != "offline_egress_blocked" {
		t.Fatalf("expected SSRF-blocked completion for 502, got %+v", c502)
	}

	// 3. Empty queue returns processed=false, err=nil
	processed3, err := worker.PollOnce(context.Background())
	if err != nil || processed3 {
		t.Fatalf("expected idle queue on PollOnce #3, got processed=%v err=%v", processed3, err)
	}
}

func TestEnrichmentWorker_StartAndGracefulCancel(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	var polls atomic.Int32

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/polo/internal/v1/enrichment/claim-next" {
			polls.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOdoo.Close()

	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, S2SSecret: s2sSecret})
	cfg := &config.Config{
		Environment:            "test",
		DeploymentMode:         "onprem_airgapped",
		EnrichmentPollInterval: 15 * time.Millisecond,
	}
	w := NewEnrichmentWorker(oc, cfg, nil)
	stop := w.Start(context.Background())

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && polls.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	stop()

	if polls.Load() < 2 {
		t.Fatalf("expected background enrichment worker to poll >=2 times, got %d", polls.Load())
	}
}

func TestEnrichmentWorker_ConnectTimeSSRFPinnedDialer(t *testing.T) {
	// MEDIUM-3: Even if DNS rebinding or direct socket dial reaches a loopback/private IP,
	// NewEnrichmentWorker's net.Dialer.Control MUST abort the connection with SSRF blocked!
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<title>Internal Secret Admin</title>"))
	}))
	defer localSrv.Close()

	w := NewEnrichmentWorker(nil, &config.Config{DeploymentMode: "saas_pooled"}, nil)
	resp, err := w.HTTPClient.Get(localSrv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatalf("MEDIUM-3 VIOLATION: NewEnrichmentWorker HTTPClient dialed loopback server %s without SSRF dialer block!", localSrv.URL)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "ssrf") {
		t.Fatalf("expected SSRF error from connect-time dialer Control, got: %v", err)
	}
}
