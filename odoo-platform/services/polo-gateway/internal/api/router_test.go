package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/ratelimit"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/realtime"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/webhooks"
)

func setupTestGateway(t *testing.T) (*httptest.Server, *Gateway, *auth.StaticAPIKeyStore) {
	t.Helper()
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/polo/internal/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
			return
		case "/polo/internal/v1/api-keys/mint":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         10,
				"raw_key":    "polo_live_minted_test_key_12345",
				"key_prefix": "polo_live_minted_t",
				"scopes":     body["scopes"],
			})
			return
		case "/polo/internal/v1/gdpr/erase":
			_ = json.NewEncoder(w).Encode(map[string]any{"erasure_log_id": 5, "total_records_erased": 3})
			return
		case "/jsonrpc":
			var req struct {
				ID     int64          `json:"id"`
				Params map[string]any `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			svc, _ := req.Params["service"].(string)
			method, _ := req.Params["method"].(string)
			if svc == "common" && method == "authenticate" {
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 2})
				return
			}
			args, _ := req.Params["args"].([]any)
			model, _ := args[3].(string)
			ormMethod, _ := args[4].(string)
			switch ormMethod {
			case "search_read":
				switch model {
				case "crm.lead":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 11, "legacy_uuid": "opp-11", "opp_code": "OPP-0011", "name": "NATO Cloud Bid", "stage_key": "s2_sent", "value_micros": 500000000000, "country_id": []any{75, "France"}}},
					})
					return
				case "polo.governance.meeting":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 31, "legacy_uuid": "gov-31", "title": "Q4 Steering", "meeting_type": "qbr", "held_at": "2026-12-01 10:00:00"}},
					})
					return
				case "polo.rfp.orchestration":
					ormArgs, _ := args[5].([]any)
					rawDom, _ := json.Marshal(ormArgs)
					if strings.Contains(string(rawDom), "orch-9") {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"jsonrpc": "2.0", "id": req.ID,
							"result": []map[string]any{{"id": 9, "state": "running", "current_phase": "requirements_extract", "completed_phases_json": `["ingest"]`}},
						})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
					return
				case "polo.signature.request":
					ormArgs, _ := args[5].([]any)
					rawDom, _ := json.Marshal(ormArgs)
					tokHashBytes := sha256.Sum256([]byte("tok-sign-1"))
					tokHashHex := hex.EncodeToString(tokHashBytes[:])
					if strings.Contains(string(rawDom), tokHashHex) && !strings.Contains(string(rawDom), "legacy_uuid") {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"jsonrpc": "2.0", "id": req.ID,
							"result": []map[string]any{{"id": 51, "legacy_uuid": "sig-req-51", "name": "MSA Agreement", "status": "sent", "company_id": []any{1, "Co1"}, "provider": "internal"}},
						})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
					return
				case "polo.booking.page":
					ormArgs, _ := args[5].([]any)
					rawDom, _ := json.Marshal(ormArgs)
					if strings.Contains(string(rawDom), "intro-call") {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"jsonrpc": "2.0", "id": req.ID,
							"result": []map[string]any{{"id": 61, "legacy_uuid": "bp-61", "name": "Intro Call", "slug": "intro-call", "company_id": []any{1, "Co1"}, "duration_minutes": 30, "timezone": "UTC", "availability_json": `{"slots":["10:00"]}`}},
						})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
					return
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
					return
				}
			case "create":
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 99})
				return
			case "write":
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
				return
			case "read_group":
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
				return
			case "search_count":
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 2})
				return
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(mockOdoo.Close)

	cfg := &config.Config{
		Environment:          "test",
		PublicBaseURL:        "https://api.polo.test",
		PoloS2SSecret:        s2sSecret,
		NPSTokenSecret:       "nps_secret_0123456789abcdef0123456789abcdef0123456789abcdef",
		EmailTrackingSecret:  "track_secret_0123456789abcdef0123456789abcdef",
		AllowedRedirectHosts: []string{"polo.io", "docs.polo.io"},
		OpenAPIDocsEnabled:   true,
		SerumEnvironment:     "dev",
	}

	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, DB: "polo", Login: "svc", APIKey: "k", S2SSecret: s2sSecret})
	keyStore := auth.NewStaticAPIKeyStore()
	authenticator := auth.NewAuthenticator(cfg, keyStore, nil)
	limiter := ratelimit.NewLimiter(nil, false)
	pStore := serum.NewInMemoryPolicyStore()
	_ = serum.SeedDefaultDevPolicies(pStore, 1, "dev")
	serumEval := serum.NewEvaluator(pStore, "dev")
	reg := metrics.NewRegistry()
	ingress := webhooks.NewIngressHandler(cfg, oc, nil, reg)
	dispatcher := webhooks.NewDispatcher(webhooks.DispatcherOptions{Metrics: reg})
	rtHub := realtime.NewHub(nil, oc, "", reg)

	gw := NewGateway(cfg, oc, nil, authenticator, limiter, serumEval, ingress, dispatcher, rtHub, reg)
	ts := httptest.NewServer(gw.Handler())
	t.Cleanup(ts.Close)
	return ts, gw, keyStore
}

func TestRouter_RewriteUrlNonCollision_And_LiveBFF(t *testing.T) {
	ts, gw, keyStore := setupTestGateway(t)

	// 1. Exempt unversioned routes MUST NOT collide with /api/* -> /api/v1/* rewrite!
	for _, path := range []string{"/api/openapi.json", "/api/openapi.yaml", "/api/docs", "/livez", "/readyz", "/health", "/metrics"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on %s, got err=%v status=%d", path, err, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}

	// 2. /api/opportunities IS rewritten cleanly to /api/v1/opportunities!
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/opportunities", nil)
	req.Header.Set("X-Dev-User-Id", "alice")
	req.Header.Set("X-Dev-Role", "Admin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/api/opportunities alias failed: err=%v status=%d", err, resp.StatusCode)
	}
	var oppBody map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&oppBody)
	_ = resp.Body.Close()
	if oppBody["count"].(float64) != 1 {
		t.Fatalf("expected 1 opportunity from mock Odoo, got %+v", oppBody)
	}

	// 3. WebSocket /api/realtime (NOT rewritten!) carries FULL presence wire payload (no stripped fields!)
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/realtime?entityType=opportunity&entityId=opp-11"
	wsHeader := http.Header{
		"X-Dev-User-Id": []string{"alice"},
		"X-Dev-Role":    []string{"Admin"},
	}
	conn, wsResp, err := websocket.DefaultDialer.Dial(wsURL, wsHeader)
	if err != nil {
		t.Fatalf("WS /api/realtime dial failed: err=%v resp=%v", err, wsResp)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, msgBytes, err := conn.ReadMessage()
	_ = conn.Close()
	if err != nil {
		t.Fatalf("WS read presence failed: %v", err)
	}
	var presMsg struct {
		Type  string                   `json:"type"`
		Users []realtime.PresenceEntry `json:"users"`
	}
	_ = json.Unmarshal(msgBytes, &presMsg)
	if presMsg.Type != "presence:state" || len(presMsg.Users) != 1 {
		t.Fatalf("unexpected WS presence frame: %s", string(msgBytes))
	}
	u := presMsg.Users[0]
	if u.UserID != "alice" || u.Name == "" || u.EntityType != "opportunity" || u.EntityID != "opp-11" || u.JoinedAt == "" {
		t.Fatalf("presence wire payload stripped fields! got %+v", u)
	}

	// 4. WebSocket /api/yjs-sync (NOT rewritten!) upgrades cleanly
	yjsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/yjs-sync?docId=prop-1"
	yjsConn, _, err := websocket.DefaultDialer.Dial(yjsURL, wsHeader)
	if err != nil {
		t.Fatalf("WS /api/yjs-sync dial failed: %v", err)
	}
	_ = yjsConn.Close()

	// 5. SSE RFP progress streamer (/api/v1/bid-workspaces/:wid/rfp/:oid/stream)
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/bid-workspaces/ws-1/rfp/orch-9/stream", nil)
	sseReq.Header.Set("X-Dev-User-Id", "alice")
	sseReq.Header.Set("X-Dev-Role", "Admin")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE stream failed: %v", err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		gw.Realtime.PublishRFPEvent(context.Background(), realtime.RFPEvent{
			CompanyID: 1, OrchestrationID: "orch-9", WorkspaceID: "ws-1", Phase: "qa_review", Status: "completed", ProgressPct: 100, Terminal: true,
		})
	}()
	sc := bufio.NewScanner(sseResp.Body)
	sawTerminal := false
	for sc.Scan() {
		if strings.Contains(sc.Text(), `"phase":"qa_review"`) {
			sawTerminal = true
			break
		}
	}
	_ = sseResp.Body.Close()
	if !sawTerminal {
		t.Fatalf("expected SSE stream to emit qa_review terminal event")
	}

	// 6. SEC-01 API key minting via HTTP:
	//    - API key caller -> 403
	//    - Read-Only human -> 403
	//    - Human Admin minting ['mcp', 'read', 'kam'] -> 201!
	apiKey := "polo_live_existing_key_0000000000000001"
	keyStore.Register(apiKey, auth.APIKeyInfo{ID: "k1", CompanyID: 1, Scopes: []string{"mcp", "read", "integrations:write"}})

	mintReqAPI, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/integrations/api-keys", strings.NewReader(`{"name":"Escalation","scopes":["mcp","read"]}`))
	mintReqAPI.Header.Set("X-API-Key", apiKey)
	mintRespAPI, _ := http.DefaultClient.Do(mintReqAPI)
	_ = mintRespAPI.Body.Close()
	if mintRespAPI.StatusCode != http.StatusForbidden {
		t.Fatalf("SEC-01 violation: API key caller expected 403 on POST /api-keys, got %d", mintRespAPI.StatusCode)
	}

	mintReqRO, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/integrations/api-keys", strings.NewReader(`{"name":"RO Escalation","scopes":["mcp","read"]}`))
	mintReqRO.Header.Set("X-Dev-User-Id", "bob")
	mintReqRO.Header.Set("X-Dev-Role", "Read-only")
	mintRespRO, _ := http.DefaultClient.Do(mintReqRO)
	_ = mintRespRO.Body.Close()
	if mintRespRO.StatusCode != http.StatusForbidden {
		t.Fatalf("SEC-01 violation: Read-Only human expected 403 on POST /api-keys, got %d", mintRespRO.StatusCode)
	}

	mintReqAdmin, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/integrations/api-keys", strings.NewReader(`{"name":"KAM Agent Key","scopes":["mcp","read","kam"]}`))
	mintReqAdmin.Header.Set("X-Dev-User-Id", "admin1")
	mintReqAdmin.Header.Set("X-Dev-Role", "Admin")
	mintRespAdmin, _ := http.DefaultClient.Do(mintReqAdmin)
	var minted map[string]any
	_ = json.NewDecoder(mintRespAdmin.Body).Decode(&minted)
	_ = mintRespAdmin.Body.Close()
	if mintRespAdmin.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for human Admin minting kam scope, got %d: %+v", mintRespAdmin.StatusCode, minted)
	}

	// 7. RBAC checks: Read-Only denied /audit-logs (403); Governance Meetings requires accounts:read; GDPR rejects API key!
	reqAuditRO, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/audit-logs", nil)
	reqAuditRO.Header.Set("X-Dev-User-Id", "bob")
	reqAuditRO.Header.Set("X-Dev-Role", "Read-only")
	respAuditRO, _ := http.DefaultClient.Do(reqAuditRO)
	_ = respAuditRO.Body.Close()
	if respAuditRO.StatusCode != http.StatusForbidden {
		t.Fatalf("SEC-06 violation: Read-Only must get 403 on /audit-logs, got %d", respAuditRO.StatusCode)
	}

	reqGovNoPerm, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/governance-meetings", nil)
	reqGovNoPerm.Header.Set("X-API-Key", apiKey) // lacks accounts:read!
	respGovNoPerm, _ := http.DefaultClient.Do(reqGovNoPerm)
	_ = respGovNoPerm.Body.Close()
	if respGovNoPerm.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /governance-meetings without accounts:read, got %d", respGovNoPerm.StatusCode)
	}

	reqGDPRAPI, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/orgs/org-1/erasure", strings.NewReader(`{"email":"user@example.com"}`))
	reqGDPRAPI.Header.Set("X-API-Key", apiKey)
	respGDPRAPI, _ := http.DefaultClient.Do(reqGDPRAPI)
	_ = respGDPRAPI.Body.Close()
	if respGDPRAPI.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on GDPR erasure from API key, got %d", respGDPRAPI.StatusCode)
	}

	// 8. Email tracking open pixel + click HMAC open-redirect protection!
	openResp, _ := http.Get(ts.URL + "/api/v1/track/email/open/tok-123")
	if openResp.StatusCode != http.StatusOK || openResp.Header.Get("Content-Type") != "image/gif" {
		t.Fatalf("email open pixel failed: %d %s", openResp.StatusCode, openResp.Header.Get("Content-Type"))
	}
	_ = openResp.Body.Close()

	noRedirectClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// 8a. Disallowed host (even with valid sig!) MUST be blocked!
	evilURL := "https://evil.attacker.com/phish"
	evilSig := SignEmailClickURL(gw.Config.EmailTrackingSecret, "tok-1", evilURL)
	evilResp, _ := noRedirectClient.Get(ts.URL + "/api/v1/track/email/click/tok-1?url=" + url.QueryEscape(evilURL) + "&sig=" + evilSig)
	_ = evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("open redirect to evil host MUST return 400, got %d", evilResp.StatusCode)
	}
	// 8b. Allowlisted host with tampered signature MUST be blocked!
	goodURL := "https://docs.polo.io/proposal/42"
	tamperResp, _ := noRedirectClient.Get(ts.URL + "/api/v1/track/email/click/tok-1?url=" + url.QueryEscape(goodURL) + "&sig=deadbeef")
	_ = tamperResp.Body.Close()
	if tamperResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered click sig MUST return 400, got %d", tamperResp.StatusCode)
	}
	// 8c. Allowlisted host with valid HMAC redirects 302!
	goodSig := SignEmailClickURL(gw.Config.EmailTrackingSecret, "tok-1", goodURL)
	okClickResp, _ := noRedirectClient.Get(ts.URL + "/api/v1/track/email/click/tok-1?url=" + url.QueryEscape(goodURL) + "&sig=" + goodSig)
	_ = okClickResp.Body.Close()
	if okClickResp.StatusCode != http.StatusFound || okClickResp.Header.Get("Location") != goodURL {
		t.Fatalf("valid HMAC click expected 302 to %s, got %d %q", goodURL, okClickResp.StatusCode, okClickResp.Header.Get("Location"))
	}

	// 9. Canonical single-prefix integration OAuth routes work (fixing 14 double-prefixed routes!)
	oauthReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/integrations/gmail/oauth/start", nil)
	oauthReq.Header.Set("X-Dev-User-Id", "admin1")
	oauthReq.Header.Set("X-Dev-Role", "Admin")
	oauthResp, _ := http.DefaultClient.Do(oauthReq)
	var oauthOut map[string]any
	_ = json.NewDecoder(oauthResp.Body).Decode(&oauthOut)
	_ = oauthResp.Body.Close()
	if oauthResp.StatusCode != http.StatusOK || oauthOut["state"] == "" {
		t.Fatalf("canonical gmail oauth/start failed: %d %+v", oauthResp.StatusCode, oauthOut)
	}
	// Public OAuth callback validates signed state without requiring user bearer cookie!
	cbResp, _ := http.Get(ts.URL + "/api/v1/integrations/gmail/oauth/callback?code=abc&state=" + url.QueryEscape(oauthOut["state"].(string)))
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusOK {
		t.Fatalf("public gmail oauth/callback expected 200, got %d", cbResp.StatusCode)
	}

	// 10. Public /sign/:token rate limit 10 req/IP/hr (11th -> 429)
	for i := 1; i <= 10; i++ {
		sr, _ := http.Get(ts.URL + "/sign/tok-sign-1")
		_ = sr.Body.Close()
		if sr.StatusCode != http.StatusOK {
			t.Fatalf("sign attempt %d expected 200, got %d", i, sr.StatusCode)
		}
	}
	sr11, _ := http.Get(ts.URL + "/sign/tok-sign-1")
	_ = sr11.Body.Close()
	if sr11.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("11th /sign/:token request MUST return 429, got %d", sr11.StatusCode)
	}

	// 11. Public NPS rejects forged token with 401 and accepts valid HMAC token!
	npsBadResp, _ := http.Post(ts.URL+"/api/v1/public/nps/forged-tok", "application/x-www-form-urlencoded", bytes.NewBufferString("score=10&comment=hack"))
	_ = npsBadResp.Body.Close()
	if npsBadResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("public NPS forged token MUST return 401, got %d", npsBadResp.StatusCode)
	}
	validNPSTok := SignNPSToken(gw.Config.NPSTokenSecret, 1, 77, 10, time.Now().Add(time.Hour))
	npsResp, _ := http.Post(ts.URL+"/api/v1/public/nps/"+validNPSTok, "application/x-www-form-urlencoded", bytes.NewBufferString("score=10&comment=%3Cscript%3E"))
	_ = npsResp.Body.Close()
	if npsResp.StatusCode != http.StatusOK {
		t.Fatalf("public NPS valid HMAC POST expected 200, got %d", npsResp.StatusCode)
	}
}

func TestRouter_Remediations_GDPR_S2S_RPC_Public_And_Allowlists(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

	var mu sync.Mutex
	var rpcMethods []string
	var createdRecords []struct {
		Model string
		Vals  map[string]any
	}
	var aiPaths []string
	var aiSigsOK bool

	mockPoloAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		tsStr := r.Header.Get("X-Polo-S2S-Timestamp")
		sig := r.Header.Get("X-Polo-S2S-Signature")
		tsInt, err := strconv.ParseInt(tsStr, 10, 64)
		want := odoo.SignS2S(s2sSecret, tsInt, r.Method, r.URL.Path, raw)
		mu.Lock()
		aiPaths = append(aiPaths, r.URL.Path)
		aiSigsOK = err == nil && sig == want
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "path": r.URL.Path})
	}))
	defer mockPoloAI.Close()

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/polo/internal/v1/security/policy" {
			_ = json.NewEncoder(w).Encode(map[string]any{"company_id": 1, "ip_allowlist_cidrs": []string{}, "scim_enabled": true})
			return
		}
		if r.URL.Path == "/polo/internal/v1/gdpr/erase" {
			_ = json.NewEncoder(w).Encode(map[string]any{"erasure_log_id": 88, "legacy_uuid": "erase-uuid-88", "total_records_erased": 4})
			return
		}
		var req struct {
			ID     int64          `json:"id"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		svc, _ := req.Params["service"].(string)
		method, _ := req.Params["method"].(string)
		if svc == "common" && method == "authenticate" {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 2})
			return
		}
		args, _ := req.Params["args"].([]any)
		model, _ := args[3].(string)
		ormMethod, _ := args[4].(string)
		ormArgs, _ := args[5].([]any)

		mu.Lock()
		rpcMethods = append(rpcMethods, model+"."+ormMethod)
		if ormMethod == "create" && len(ormArgs) > 0 {
			if m, ok := ormArgs[0].(map[string]any); ok {
				createdRecords = append(createdRecords, struct {
					Model string
					Vals  map[string]any
				}{Model: model, Vals: m})
			}
		}
		mu.Unlock()

		switch ormMethod {
		case "search_read":
			switch model {
			case "polo.booking.page":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 61, "name": "Intro", "slug": "intro-call", "company_id": []any{1, "Co1"}, "duration_minutes": 30, "timezone": "UTC", "availability_json": `{}`}},
				})
				return
			case "polo.signature.request":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 51, "legacy_uuid": "sign-51", "name": "SOW", "status": "sent", "company_id": []any{1, "Co1"}, "provider": "internal"}},
				})
				return
			default:
				rawDom, _ := json.Marshal(ormArgs)
				domStr := string(rawDom)
				// Support HIGH-2 numeric ID ownership verification for tenant 1 while denying foreign tenants.
				if strings.Contains(domStr, `["id","="`) && strings.Contains(domStr, `["company_id","=",1]`) {
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{{"id": 1}}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
				return
			}
		case "search_count":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 1})
			return
		case "create":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 123})
			return
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
			return
		}
	}))
	defer mockOdoo.Close()

	cfg := &config.Config{
		Environment:    "test",
		PublicBaseURL:  "https://api.polo.test",
		PoloS2SSecret:  s2sSecret,
		NPSTokenSecret: "nps_secret_0123456789abcdef0123456789abcdef0123456789abcdef",
		PoloAIURL:      mockPoloAI.URL,
		SerumEnvironment: "dev",
	}
	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, DB: "polo", Login: "svc", APIKey: "k", S2SSecret: s2sSecret})
	gw := NewGateway(cfg, oc, nil, auth.NewAuthenticator(cfg, auth.NewStaticAPIKeyStore(), nil), ratelimit.NewLimiter(nil, false), serum.NewEvaluator(serum.NewInMemoryPolicyStore(), "dev"), webhooks.NewIngressHandler(cfg, oc, nil, nil), webhooks.NewDispatcher(webhooks.DispatcherOptions{}), realtime.NewHub(nil, oc, "", nil), metrics.NewRegistry())
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	doAdmin := func(method, path, body string) *http.Response {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("X-Dev-User-Id", "admin1")
		req.Header.Set("X-Dev-Role", "Admin")
		req.Header.Set("X-Dev-Company-Id", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s err: %v", method, path, err)
		}
		return resp
	}

	// 1. BLOCKER 1 (SEC-03 GDPR IDOR): cross-tenant orgId MUST return 403! Same-tenant + /admin/gdpr/* succeed!
	rCrossErase := doAdmin(http.MethodPost, "/api/v1/orgs/company-999/erasure", `{"email":"victim@other.com"}`)
	_ = rCrossErase.Body.Close()
	if rCrossErase.StatusCode != http.StatusForbidden {
		t.Fatalf("SEC-03 GDPR IDOR: cross-tenant erasure expected 403, got %d", rCrossErase.StatusCode)
	}
	rCrossExport := doAdmin(http.MethodPost, "/api/v1/orgs/company-999/export", `{}`)
	_ = rCrossExport.Body.Close()
	if rCrossExport.StatusCode != http.StatusForbidden {
		t.Fatalf("SEC-03 GDPR IDOR: cross-tenant export expected 403, got %d", rCrossExport.StatusCode)
	}
	rSpaErase := doAdmin(http.MethodPost, "/api/v1/admin/gdpr/erase", `{"email":"user@tenant1.com","reason":"DSAR"}`)
	_ = rSpaErase.Body.Close()
	if rSpaErase.StatusCode != http.StatusOK {
		t.Fatalf("SPA /admin/gdpr/erase expected 200, got %d", rSpaErase.StatusCode)
	}
	rSpaExport := doAdmin(http.MethodPost, "/api/v1/admin/gdpr/export", `{}`)
	_ = rSpaExport.Body.Close()
	if rSpaExport.StatusCode != http.StatusAccepted {
		t.Fatalf("SPA /admin/gdpr/export expected 202, got %d", rSpaExport.StatusCode)
	}

	// 2. BLOCKER 2 & 3: AI Assistant /chat and /{action} signed with S2S HMAC!
	for _, tc := range []struct{ in, want string }{
		{"/api/v1/ai-assistant/chat", "/v1/ai-assistant/chat"},
		{"/api/v1/ai-assistant/bid-defense", "/v1/ai-assistant/bid-defense"},
	} {
		resp := doAdmin(http.MethodPost, tc.in, `{"org_id":"company-1","user_prompt":"hello"}`)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("AI proxy %s expected 200, got %d", tc.in, resp.StatusCode)
		}
		mu.Lock()
		okSig := aiSigsOK
		lastPath := aiPaths[len(aiPaths)-1]
		mu.Unlock()
		if !okSig || lastPath != tc.want {
			t.Fatalf("AI proxy %s expected signed S2S to %s, got okSig=%v path=%s", tc.in, tc.want, okSig, lastPath)
		}
	}

	// 3. BLOCKER 3: Real Odoo RPC methods & SPA routes!
	for _, tc := range []struct {
		method, path, body string
		wantStatus         int
		wantRPC            string
	}{
		{http.MethodPost, "/api/v1/bid-facts/10/accept", `{"evidenceKinds":["rfp.explicit"]}`, http.StatusOK, "polo.bid.fact.accept_fact"},
		{http.MethodPost, "/api/v1/bid-facts/10/decide", `{"decision":"dismiss","reason":"outdated"}`, http.StatusOK, "polo.bid.fact.dismiss_fact"},
		{http.MethodPost, "/api/v1/kam/drafts/20/approve", `{}`, http.StatusOK, "polo.kam.session.draft.approve_draft"},
		{http.MethodPost, "/api/v1/kam/drafts/20/reject", `{"reason":"duplicate"}`, http.StatusOK, "polo.kam.session.draft.reject_draft"},
		{http.MethodPost, "/api/v1/bid-workspaces/30/gates/rfp-approve", `{"approval_confirmed":true}`, http.StatusOK, "polo.approval.gate.action_approve"},
		{http.MethodGet, "/api/v1/kam/workspace", ``, http.StatusOK, "polo.kam.prospection.search_read"},
		{http.MethodPatch, "/api/v1/kam/initiatives/40/stage", `{"stage":"lead"}`, http.StatusOK, "polo.kam.initiative.transition_stage"},
		{http.MethodPost, "/api/v1/kam/handoffs/50/confirm", `{"abcReferenceCode":"ABC-9001"}`, http.StatusOK, "polo.kam.handoff.action_confirm"},
		{http.MethodGet, "/api/v1/dashboard/executive", ``, http.StatusOK, "crm.lead.search_read"},
		{http.MethodPost, "/api/v1/accounts/60/overrides", `{"fieldKey":"hq_city","value":"Paris"}`, http.StatusCreated, "polo.company.field.override.create"},
		{http.MethodPatch, "/api/v1/opportunities/70/stage", `{"stageKey":"s4_negotiation"}`, http.StatusOK, "crm.lead.write"},
		{http.MethodGet, "/api/v1/serum/control-plane", ``, http.StatusOK, "polo.serum.config.version.search_read"},
		{http.MethodPost, "/api/v1/serum/versions/80/publish", `{}`, http.StatusOK, "polo.serum.config.version.action_publish"},
	} {
		resp := doAdmin(tc.method, tc.path, tc.body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.wantStatus {
			t.Fatalf("%s %s expected %d, got %d", tc.method, tc.path, tc.wantStatus, resp.StatusCode)
		}
		mu.Lock()
		found := false
		for _, m := range rpcMethods {
			if m == tc.wantRPC {
				found = true
				break
			}
		}
		mu.Unlock()
		if !found {
			t.Fatalf("%s %s expected Odoo RPC %q, got %v", tc.method, tc.path, tc.wantRPC, rpcMethods)
		}
	}

	// 4. HIGH #11: Public Booking POST persists calendar.event + polo.booking; Public Sign POST persists polo.signature.event; Public NPS persists polo.cs.nps.response!
	rBook, _ := http.Post(ts.URL+"/api/v1/public/book/intro-call", "application/json", strings.NewReader(`{"attendeeName":"Claire","attendeeEmail":"claire@client.io","notes":"Demo"}`))
	_ = rBook.Body.Close()
	if rBook.StatusCode != http.StatusCreated {
		t.Fatalf("public booking POST expected 201, got %d", rBook.StatusCode)
	}
	rSign, _ := http.Post(ts.URL+"/api/v1/public/sign/sign-51/complete", "application/json", strings.NewReader(`{"typedName":"Claire","signerEmail":"claire@client.io","consentAccepted":true}`))
	_ = rSign.Body.Close()
	if rSign.StatusCode != http.StatusOK {
		t.Fatalf("public sign POST expected 200, got %d", rSign.StatusCode)
	}
	npsTok := SignNPSToken(cfg.NPSTokenSecret, 1, 88, 12, time.Now().Add(time.Hour))
	rNPS, _ := http.Post(ts.URL+"/api/v1/public/nps/"+npsTok, "application/x-www-form-urlencoded", strings.NewReader("score=9&comment=Great"))
	_ = rNPS.Body.Close()
	if rNPS.StatusCode != http.StatusOK {
		t.Fatalf("public NPS POST expected 200, got %d", rNPS.StatusCode)
	}
	// OAuth callback persists polo.integration.token, disconnect revokes cleanly!
	rOAuthStart := doAdmin(http.MethodGet, "/api/v1/integrations/microsoft/mail/oauth/start", ``)
	var oauthStartBody map[string]any
	_ = json.NewDecoder(rOAuthStart.Body).Decode(&oauthStartBody)
	_ = rOAuthStart.Body.Close()
	rOAuthCB, _ := http.Get(ts.URL + "/api/v1/integrations/microsoft/mail/oauth/callback?code=ms-auth-code&state=" + url.QueryEscape(oauthStartBody["state"].(string)))
	_ = rOAuthCB.Body.Close()
	if rOAuthCB.StatusCode != http.StatusOK {
		t.Fatalf("microsoft/mail oauth callback expected 200, got %d", rOAuthCB.StatusCode)
	}
	rOAuthDisc := doAdmin(http.MethodDelete, "/api/v1/integrations/microsoft/mail/disconnect", ``)
	_ = rOAuthDisc.Body.Close()
	if rOAuthDisc.StatusCode != http.StatusOK {
		t.Fatalf("microsoft/mail disconnect expected 200, got %d", rOAuthDisc.StatusCode)
	}

	// 5. MEDIUM #12: Mass-assignment blocked on POST /api/v1/proposals!
	rProp := doAdmin(http.MethodPost, "/api/v1/proposals", `{"name":"RFP Prop","status":"approved","company_id":999,"approved_by_id":1}`)
	_ = rProp.Body.Close()
	if rProp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /proposals expected 201, got %d", rProp.StatusCode)
	}
	mu.Lock()
	createdModels := make(map[string]map[string]any)
	for _, rec := range createdRecords {
		createdModels[rec.Model] = rec.Vals
	}
	mu.Unlock()
	for _, wantModel := range []string{"calendar.event", "polo.booking", "polo.signature.event", "polo.cs.nps.response", "polo.integration.token", "polo.proposal", "polo.gdpr.export"} {
		if _, ok := createdModels[wantModel]; !ok {
			t.Fatalf("expected Odoo create on model %q, got models=%v", wantModel, createdModels)
		}
	}
	propVals := createdModels["polo.proposal"]
	if propVals["status"] != "draft" || propVals["company_id"] != nil || propVals["approved_by_id"] != nil {
		t.Fatalf("mass-assignment protection failed on polo.proposal: %+v", propVals)
	}
	if createdModels["polo.integration.token"]["provider"] != "microsoft_graph" {
		t.Fatalf("expected microsoft/mail OAuth provider mapped to microsoft_graph, got %+v", createdModels["polo.integration.token"])
	}
	if createdModels["polo.gdpr.export"]["status"] != "pending" {
		t.Fatalf("expected polo.gdpr.export status=pending, got %+v", createdModels["polo.gdpr.export"])
	}

	// 6. HIGH #11: OAuth fails closed if both AppSecret & PoloS2SSecret are empty!
	cfg.AppSecret = ""
	cfg.PoloS2SSecret = ""
	rOAuthFail := doAdmin(http.MethodGet, "/api/v1/integrations/gmail/oauth/start", ``)
	_ = rOAuthFail.Body.Close()
	if rOAuthFail.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed when OAuth state secret is unset, got %d", rOAuthFail.StatusCode)
	}
}

func TestRouter_HindsightMemoryBFF_And_GDPRErasureSync(t *testing.T) {
	const s2sSecret = "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321"

	type aiCall struct {
		Method   string
		Path     string
		RawBody  []byte
		BodyJSON map[string]any
		SigOK    bool
		CompanyH string
	}

	var mu sync.Mutex
	var aiCalls []aiCall
	var odooGDPREraseCalls int
	aiForceStatus := 0

	mockPoloAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		tsStr := r.Header.Get("X-Polo-S2S-Timestamp")
		sig := r.Header.Get("X-Polo-S2S-Signature")
		tsInt, err := strconv.ParseInt(tsStr, 10, 64)
		want := odoo.SignS2S(s2sSecret, tsInt, r.Method, r.URL.Path, raw)

		var parsed map[string]any
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &parsed)
		}

		mu.Lock()
		aiCalls = append(aiCalls, aiCall{
			Method:   r.Method,
			Path:     r.URL.Path,
			RawBody:  raw,
			BodyJSON: parsed,
			SigOK:    err == nil && sig != "" && sig == want,
			CompanyH: r.Header.Get("X-Polo-Company-Id"),
		})
		forced := aiForceStatus
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if forced != 0 {
			w.WriteHeader(forced)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "hindsight_disabled"})
			return
		}
		if r.URL.Path == "/v1/memory/gdpr/erase" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"erased":            true,
				"org_id":            parsed["org_id"],
				"deleted_documents": 2,
				"bank_cleared":      parsed["clear_bank"],
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"method": r.Method,
			"path":   r.URL.Path,
			"org_id": parsed["org_id"],
		})
	}))
	defer mockPoloAI.Close()

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/polo/internal/v1/gdpr/erase" {
			mu.Lock()
			odooGDPREraseCalls++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"erasure_log_id":       77,
				"legacy_uuid":          "gdpr-job-77",
				"total_records_erased": 5,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOdoo.Close()

	cfg := &config.Config{
		Environment:      "test",
		PublicBaseURL:    "https://api.polo.test",
		PoloS2SSecret:    s2sSecret,
		PoloAIURL:        mockPoloAI.URL,
		SerumEnvironment: "dev",
	}
	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, DB: "polo", Login: "svc", APIKey: "k", S2SSecret: s2sSecret})
	keyStore := auth.NewStaticAPIKeyStore()
	agentAPIKey := "polo_live_memory_agent_key_000000000001"
	keyStore.Register(agentAPIKey, auth.APIKeyInfo{
		ID:          "mem-k1",
		CompanyID:   42,
		CompanyUUID: "org-tenant-42",
		Scopes:      []string{"agents:read", "agents:write"},
	})
	fallbackAPIKey := "polo_live_memory_fallback_key_00000002"
	keyStore.Register(fallbackAPIKey, auth.APIKeyInfo{
		ID:          "mem-k2",
		CompanyID:   77,
		CompanyUUID: "", // verifies fallback to fmt.Sprintf("%d", actor.CompanyID)
		Scopes:      []string{"agents:read", "agents:write"},
	})

	gw := NewGateway(
		cfg,
		oc,
		nil,
		auth.NewAuthenticator(cfg, keyStore, nil),
		ratelimit.NewLimiter(nil, false),
		serum.NewEvaluator(serum.NewInMemoryPolicyStore(), "dev"),
		webhooks.NewIngressHandler(cfg, oc, nil, nil),
		webhooks.NewDispatcher(webhooks.DispatcherOptions{}),
		realtime.NewHub(nil, oc, "", nil),
		metrics.NewRegistry(),
	)
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	doReq := func(method, path, body string, headers map[string]string) *http.Response {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatalf("new req %s %s: %v", method, path, err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do req %s %s: %v", method, path, err)
		}
		return resp
	}

	adminHeaders := map[string]string{
		"X-Dev-User-Id":    "admin-1",
		"X-Dev-Role":       "Admin",
		"X-Dev-Company-Id": "3", // resolves to CompanyUUID = "company-3"
	}
	presalesHeaders := map[string]string{
		"X-Dev-User-Id":    "presales-1",
		"X-Dev-Role":       "Presales", // has agents:read, lacks Admin & agents:write
		"X-Dev-Company-Id": "3",
	}
	apiKeyHeaders := map[string]string{
		"X-API-Key": agentAPIKey,
	}

	// 1. CRITICAL ANTI-IDOR: POST /api/v1/memory/recall unconditionally overwrites attacker org_id with actor.CompanyUUID + valid S2S HMAC!
	respRecall := doReq(http.MethodPost, "/api/v1/memory/recall", `{"org_id":"victim-org-999","orgId":"victim-org-888","query":"enterprise pricing"}`, adminHeaders)
	var recallOut map[string]any
	_ = json.NewDecoder(respRecall.Body).Decode(&recallOut)
	_ = respRecall.Body.Close()
	if respRecall.StatusCode != http.StatusOK {
		t.Fatalf("POST /memory/recall expected 200, got %d: %+v", respRecall.StatusCode, recallOut)
	}
	mu.Lock()
	last := aiCalls[len(aiCalls)-1]
	mu.Unlock()
	if last.Method != http.MethodPost || last.Path != "/v1/memory/recall" {
		t.Fatalf("unexpected upstream recall target: %s %s", last.Method, last.Path)
	}
	if !last.SigOK {
		t.Fatalf("POST /memory/recall missing or invalid X-Polo-S2S-Signature")
	}
	if last.BodyJSON["org_id"] != "company-3" {
		t.Fatalf("ANTI-IDOR FAILURE: expected org_id overwritten to company-3, got %v", last.BodyJSON["org_id"])
	}
	if _, hasCamel := last.BodyJSON["orgId"]; hasCamel {
		t.Fatalf("expected attacker orgId alias stripped, got %+v", last.BodyJSON)
	}
	if last.BodyJSON["query"] != "enterprise pricing" {
		t.Fatalf("expected query preserved, got %+v", last.BodyJSON)
	}

	// 1b. Verify fallback to fmt.Sprintf("%d", actor.CompanyID) ONLY when actor.CompanyUUID == ""
	respFallback := doReq(http.MethodPost, "/api/v1/memory/retain", `{"org_id":"victim-org-999","content":"Win note"}`, map[string]string{"X-API-Key": fallbackAPIKey})
	_ = respFallback.Body.Close()
	if respFallback.StatusCode != http.StatusOK {
		t.Fatalf("POST /memory/retain with API key expected 200, got %d", respFallback.StatusCode)
	}
	mu.Lock()
	last = aiCalls[len(aiCalls)-1]
	mu.Unlock()
	if !last.SigOK || last.Path != "/v1/memory/retain" || last.BodyJSON["org_id"] != "77" {
		t.Fatalf("expected fallback org_id='77' and valid S2S sig, got sigOK=%v path=%s body=%+v", last.SigOK, last.Path, last.BodyJSON)
	}

	// 1c. POST /api/v1/memory/reflect and /mental-models enforce RequireHumanActor + overwrite org_id
	for _, ep := range []struct{ gwPath, aiPath string }{
		{"/api/v1/memory/reflect", "/v1/memory/reflect"},
		{"/api/v1/memory/mental-models", "/v1/memory/mental-models"},
	} {
		rAPI := doReq(http.MethodPost, ep.gwPath, `{"org_id":"victim-org-999","query":"q"}`, apiKeyHeaders)
		_ = rAPI.Body.Close()
		if rAPI.StatusCode != http.StatusForbidden {
			t.Fatalf("%s MUST reject API key with 403, got %d", ep.gwPath, rAPI.StatusCode)
		}
		rHuman := doReq(http.MethodPost, ep.gwPath, `{"org_id":"victim-org-999","query":"q"}`, adminHeaders)
		_ = rHuman.Body.Close()
		if rHuman.StatusCode != http.StatusOK {
			t.Fatalf("%s expected 200 for human admin, got %d", ep.gwPath, rHuman.StatusCode)
		}
		mu.Lock()
		last = aiCalls[len(aiCalls)-1]
		mu.Unlock()
		if !last.SigOK || last.Path != ep.aiPath || last.BodyJSON["org_id"] != "company-3" {
			t.Fatalf("%s anti-IDOR/S2S failed: sigOK=%v path=%s body=%+v", ep.gwPath, last.SigOK, last.Path, last.BodyJSON)
		}
	}

	// 2. POST /api/v1/memory/banks/bootstrap rejects non-admin (403) and API-key actor (403), allows human Admin (200)
	rBootNonAdmin := doReq(http.MethodPost, "/api/v1/memory/banks/bootstrap", `{"org_id":"victim-org-999"}`, presalesHeaders)
	_ = rBootNonAdmin.Body.Close()
	if rBootNonAdmin.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /memory/banks/bootstrap non-admin expected 403, got %d", rBootNonAdmin.StatusCode)
	}

	rBootAPI := doReq(http.MethodPost, "/api/v1/memory/banks/bootstrap", `{"org_id":"victim-org-999"}`, apiKeyHeaders)
	_ = rBootAPI.Body.Close()
	if rBootAPI.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /memory/banks/bootstrap API-key actor expected 403, got %d", rBootAPI.StatusCode)
	}

	rBootAdmin := doReq(http.MethodPost, "/api/v1/memory/banks/bootstrap", `{"org_id":"victim-org-999","display_name":"Tenant 3"}`, adminHeaders)
	_ = rBootAdmin.Body.Close()
	if rBootAdmin.StatusCode != http.StatusOK {
		t.Fatalf("POST /memory/banks/bootstrap human Admin expected 200, got %d", rBootAdmin.StatusCode)
	}
	mu.Lock()
	last = aiCalls[len(aiCalls)-1]
	mu.Unlock()
	if !last.SigOK || last.Path != "/v1/memory/banks/bootstrap" || last.BodyJSON["org_id"] != "company-3" {
		t.Fatalf("POST /memory/banks/bootstrap expected signed org_id=company-3, got sigOK=%v path=%s body=%+v", last.SigOK, last.Path, last.BodyJSON)
	}

	// 3. GET /api/v1/memory/mental-models/{modelId}: path traversal / invalid chars rejected (400) BEFORE forwarding!
	mu.Lock()
	callsBeforeInvalid := len(aiCalls)
	mu.Unlock()

	for _, badID := range []string{"..%2Fevil", "bad.model", "semi;colon", strings.Repeat("a", 129)} {
		rBad := doReq(http.MethodGet, "/api/v1/memory/mental-models/"+badID, "", presalesHeaders)
		_ = rBad.Body.Close()
		if rBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET /memory/mental-models/%s expected 400 before forwarding, got %d", badID, rBad.StatusCode)
		}
	}
	mu.Lock()
	callsAfterInvalid := len(aiCalls)
	mu.Unlock()
	if callsAfterInvalid != callsBeforeInvalid {
		t.Fatalf("invalid modelId MUST NOT forward to polo-ai! forwarded %d times", callsAfterInvalid-callsBeforeInvalid)
	}

	// Valid modelId forwards S2S-signed GET /v1/memory/mental-models/{actor.CompanyUUID}/{modelId}
	rGoodModel := doReq(http.MethodGet, "/api/v1/memory/mental-models/account_strategy-2026", "", apiKeyHeaders)
	_ = rGoodModel.Body.Close()
	if rGoodModel.StatusCode != http.StatusOK {
		t.Fatalf("GET /memory/mental-models/account_strategy-2026 expected 200, got %d", rGoodModel.StatusCode)
	}
	mu.Lock()
	last = aiCalls[len(aiCalls)-1]
	mu.Unlock()
	if !last.SigOK || last.Method != http.MethodGet || last.Path != "/v1/memory/mental-models/org-tenant-42/account_strategy-2026" {
		t.Fatalf("GET mental-model upstream mismatch: sigOK=%v method=%s path=%s", last.SigOK, last.Method, last.Path)
	}

	// 4. POST /api/v1/orgs/{orgId}/erasure: cross-tenant -> 403 (zero Odoo or polo-ai calls); same-tenant -> Odoo + signed polo-ai /v1/memory/gdpr/erase!
	mu.Lock()
	aiBeforeGDPR := len(aiCalls)
	odooBeforeGDPR := odooGDPREraseCalls
	mu.Unlock()

	rCrossGDPR := doReq(http.MethodPost, "/api/v1/orgs/victim-org-999/erasure", `{"email":"target@victim.io","memory_document_ids":["doc-1"],"clear_memory_bank":true}`, adminHeaders)
	_ = rCrossGDPR.Body.Close()
	if rCrossGDPR.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-tenant POST /orgs/victim-org-999/erasure expected 403, got %d", rCrossGDPR.StatusCode)
	}
	mu.Lock()
	if len(aiCalls) != aiBeforeGDPR || odooGDPREraseCalls != odooBeforeGDPR {
		mu.Unlock()
		t.Fatalf("cross-tenant GDPR erasure MUST NOT call Odoo or polo-ai!")
	}
	mu.Unlock()

	rSameGDPR := doReq(http.MethodPost, "/api/v1/orgs/company-3/erasure", `{"email":"alice@company3.io","reason":"Art 17","memory_document_ids":["doc-1","doc-2"],"clear_memory_bank":true}`, adminHeaders)
	var gdprOut map[string]any
	_ = json.NewDecoder(rSameGDPR.Body).Decode(&gdprOut)
	_ = rSameGDPR.Body.Close()
	if rSameGDPR.StatusCode != http.StatusOK {
		t.Fatalf("same-tenant POST /orgs/company-3/erasure expected 200, got %d: %+v", rSameGDPR.StatusCode, gdprOut)
	}
	mu.Lock()
	last = aiCalls[len(aiCalls)-1]
	odooCalls := odooGDPREraseCalls
	mu.Unlock()
	if odooCalls != 1 {
		t.Fatalf("expected 1 Odoo GDPR erase call, got %d", odooCalls)
	}
	if !last.SigOK || last.Method != http.MethodPost || last.Path != "/v1/memory/gdpr/erase" {
		t.Fatalf("expected signed POST /v1/memory/gdpr/erase, got sigOK=%v method=%s path=%s", last.SigOK, last.Method, last.Path)
	}
	if last.BodyJSON["org_id"] != "company-3" || last.BodyJSON["clear_bank"] != true {
		t.Fatalf("unexpected GDPR memory erase payload: %+v", last.BodyJSON)
	}
	docIDs, _ := last.BodyJSON["document_ids"].([]any)
	if len(docIDs) != 2 || docIDs[0] != "doc-1" || docIDs[1] != "doc-2" {
		t.Fatalf("expected document_ids=[doc-1 doc-2], got %+v", last.BodyJSON["document_ids"])
	}
	hindsightResp, ok := gdprOut["hindsight_memory_erasure"].(map[string]any)
	if !ok || hindsightResp["erased"] != true || hindsightResp["org_id"] != "company-3" {
		t.Fatalf("expected hindsight_memory_erasure audit payload in response, got %+v", gdprOut)
	}

	// 4b. Best-effort non-fatal when Hindsight is disabled (polo-ai returns 503) -> GDPR erasure still 200 with audit details!
	mu.Lock()
	aiForceStatus = http.StatusServiceUnavailable
	mu.Unlock()
	rDisabledGDPR := doReq(http.MethodPost, "/api/v1/orgs/company-3/erasure", `{"email":"bob@company3.io"}`, adminHeaders)
	var disabledOut map[string]any
	_ = json.NewDecoder(rDisabledGDPR.Body).Decode(&disabledOut)
	_ = rDisabledGDPR.Body.Close()
	if rDisabledGDPR.StatusCode != http.StatusOK {
		t.Fatalf("GDPR erasure must stay 200 (non-fatal) if Hindsight is disabled, got %d", rDisabledGDPR.StatusCode)
	}
	if hs, ok := disabledOut["hindsight_memory_erasure"].(map[string]any); !ok || hs["ok"] != false {
		t.Fatalf("expected non-fatal hindsight_memory_erasure error details, got %+v", disabledOut)
	}
	mu.Lock()
	aiForceStatus = 0
	mu.Unlock()

	// 4c. Verify RBAC separation (Presales has agents:read, lacks agents:write) & malformed JSON rejection before forwarding
	rPresalesRetain := doReq(http.MethodPost, "/api/v1/memory/retain", `{"content":"nope"}`, presalesHeaders)
	_ = rPresalesRetain.Body.Close()
	if rPresalesRetain.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /memory/retain for Presales (no agents:write) expected 403, got %d", rPresalesRetain.StatusCode)
	}
	rBadJSON := doReq(http.MethodPost, "/api/v1/memory/recall", `["not","an","object"]`, adminHeaders)
	_ = rBadJSON.Body.Close()
	if rBadJSON.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /memory/recall non-object JSON expected 400, got %d", rBadJSON.StatusCode)
	}

	// 5. Fail cleanly (503 Service Unavailable) if PoloAIURL == ""
	cfg.PoloAIURL = ""
	r503Post := doReq(http.MethodPost, "/api/v1/memory/recall", `{"query":"hello"}`, adminHeaders)
	_ = r503Post.Body.Close()
	if r503Post.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST /memory/recall with empty POLO_AI_URL expected 503, got %d", r503Post.StatusCode)
	}
	r503Get := doReq(http.MethodGet, "/api/v1/memory/mental-models/model-1", "", adminHeaders)
	_ = r503Get.Body.Close()
	if r503Get.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /memory/mental-models/model-1 with empty POLO_AI_URL expected 503, got %d", r503Get.StatusCode)
	}
}

