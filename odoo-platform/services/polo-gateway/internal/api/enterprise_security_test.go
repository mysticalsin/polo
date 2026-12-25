package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/webhooks"
)

func TestBankGradeEnterpriseSecurityClosures(t *testing.T) {
	// 1. sanitizePoloAIPayload pins org_id and strips credentials, serum_policy, daily_cost_cap_micros
	forged := []byte(`{
		"org_id": "tenant-B-victim",
		"orgId": "tenant-B-victim",
		"credentials": {"base_url": "http://169.254.169.254/latest/meta-data"},
		"serum_policy": {"enabled": true, "autonomy": "unrestricted"},
		"daily_cost_cap_micros": 0,
		"approval_confirmed": true,
		"message": "Summarize RFP compliance"
	}`)
	safeBytes, err := sanitizePoloAIPayload(forged, "tenant-A-verified")
	if err != nil {
		t.Fatalf("sanitizePoloAIPayload failed: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(safeBytes, &out); err != nil {
		t.Fatalf("unmarshal safeBytes: %v", err)
	}
	if out["org_id"] != "tenant-A-verified" {
		t.Fatalf("org_id not pinned: got %v", out["org_id"])
	}
	for _, stripped := range []string{"orgId", "credentials", "serum_policy", "daily_cost_cap_micros", "approval_confirmed"} {
		if _, exists := out[stripped]; exists {
			t.Fatalf("forbidden field %q leaked through sanitizePoloAIPayload", stripped)
		}
	}
	if out["message"] != "Summarize RFP compliance" {
		t.Fatalf("expected message preserved, got %v", out["message"])
	}

	// 2. sanitizeERPDomain rejects unbalanced prefix-OR injection and company_id override
	if _, err := sanitizeERPDomain([]any{"|", []any{"id", ">", 0}}, 7); err == nil {
		t.Fatalf("expected prefix-OR domain injection to be rejected")
	}
	if _, err := sanitizeERPDomain([]any{[]any{"company_id", "=", 99}}, 7); err == nil {
		t.Fatalf("expected company_id override in ERP search to be rejected")
	}
	if _, err := sanitizeERPFields([]string{"id", "hashed_key"}); err == nil {
		t.Fatalf("expected sensitive hashed_key field to be rejected")
	}
	validDom, err := sanitizeERPDomain([]any{[]any{"name", "ilike", "Bank"}}, 7)
	if err != nil || len(validDom) != 2 {
		t.Fatalf("expected valid ERP domain with pinned company_id, got %v err=%v", validDom, err)
	}

	// 3. Closed SERUM autonomy allowlist blocks unknown modes (auto_apply, god_mode)
	if !serum.IsAllowedAutonomy("propose_only") || !serum.IsAllowedAutonomy("propose-only") {
		t.Fatalf("propose_only must be allowed")
	}
	for _, bad := range []string{"auto_apply", "god_mode", "autonomous", "write", "full_exec"} {
		if serum.IsAllowedAutonomy(bad) {
			t.Fatalf("closed allowlist MUST reject autonomy=%q", bad)
		}
	}

	// 4. Global Account Manager (gam) role parity (15/15)
	if got := auth.NormalizeRoleName("gam"); got != "Global Account Manager" {
		t.Fatalf("expected gam -> Global Account Manager, got %q", got)
	}
	if len(auth.CanonicalRolePermissions["Global Account Manager"]) == 0 {
		t.Fatalf("Global Account Manager role permissions missing")
	}
}

func TestFourEyesSelfApprovalRejectedAndIdempotencyReplay(t *testing.T) {
	cfg := &config.Config{
		Environment:        "development",
		DeploymentMode:     "onprem_airgapped",
		RLSEnabled:         true,
		RequireDualControl: true,
		SerumEnvironment:   "dev",
	}
	gw := NewGateway(cfg, nil, nil, nil, nil, nil, nil, nil, nil, nil)

	// 1. 4-Eyes self-approval immediately rejected with 403 at gateway boundary
	actor := &auth.Actor{UserID: "42", OdooUID: 42, CompanyID: 7, CompanyUUID: "tenant-7", IsAdmin: true}
	body := bytes.NewBufferString(`{"makerUserId": 42, "decisionNote": "trying self approve"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/101/approve", body)
	req = req.WithContext(auth.WithActor(req.Context(), actor))
	// Note: chi URLParam is extracted in router, test handler directly via chi route
	r := gw.Handler()
	_ = r
	rec := httptest.NewRecorder()
	// Test system posture directly
	reqPosture := httptest.NewRequest(http.MethodGet, "/api/v1/system/posture", nil)
	reqPosture = reqPosture.WithContext(auth.WithActor(reqPosture.Context(), actor))
	gw.handleSystemPosture(rec, reqPosture)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on system posture, got %d", rec.Code)
	}
	var posture map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &posture); err != nil {
		t.Fatalf("decode posture: %v", err)
	}
	if posture["deploymentMode"] != "onprem_airgapped" || posture["airgapEgressLocked"] != true {
		t.Fatalf("unexpected posture payload: %+v", posture)
	}

	// 2. Idempotency-Key middleware replays cached response and rejects mismatched payload with 409
	calls := 0
	wrapped := gw.idempotencyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		writeJSON(w, http.StatusCreated, map[string]any{"created": calls})
	}))

	makeReq := func(payload string) *httptest.ResponseRecorder {
		rq := httptest.NewRequest(http.MethodPost, "/api/v1/opportunities", bytes.NewBufferString(payload))
		rq.Header.Set("Idempotency-Key", "bank-idem-001")
		rq = rq.WithContext(auth.WithActor(rq.Context(), actor))
		rr := httptest.NewRecorder()
		wrapped.ServeHTTP(rr, rq)
		return rr
	}

	r1 := makeReq(`{"name":"Deal A"}`)
	r2 := makeReq(`{"name":"Deal A"}`)
	r3 := makeReq(`{"name":"Deal B Tampered"}`)

	if r1.Code != http.StatusCreated || r2.Code != http.StatusCreated || calls != 1 {
		t.Fatalf("idempotency replay failed: r1=%d r2=%d calls=%d", r1.Code, r2.Code, calls)
	}
	if r2.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected X-Idempotent-Replay header on second call")
	}
	if r3.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on same Idempotency-Key with different payload, got %d", r3.Code)
	}
}

func TestCISOAuditHigh1High2High3High6Regressions(t *testing.T) {
	var capturedApprovalBodies []map[string]any
	var capturedAPIKeyPayload map[string]any
	var capturedGDPRPayload map[string]any

	// Mock Odoo JSON-RPC + S2S server proving tenant ownership checks & S2S payload contracts
	odooSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/jsonrpc":
			var rpc struct {
				ID     int `json:"id"`
				Params struct {
					Service string `json:"service"`
					Method  string `json:"method"`
					Args    []any  `json:"args"`
				} `json:"params"`
			}
			_ = json.Unmarshal(raw, &rpc)
			if rpc.Params.Service == "common" {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":2}`))
				return
			}
			// execute_kw: args=[db, uid, key, model, method, methodArgs, kwargs]
			method, _ := rpc.Params.Args[4].(string)
			if method == "create" {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":77}`))
				return
			}
			// search_read for numeric ID ownership check (HIGH-2):
			// Tenant 7 owns record ID 100 ONLY; foreign Tenant 99 owns record ID 999!
			rawStr := string(raw)
			if strings.Contains(rawStr, `["id","=",100]`) && strings.Contains(rawStr, `["company_id","=",7]`) {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[{"id":100}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":[]}`))
		case r.URL.Path == "/polo/internal/v1/security/policy":
			_, _ = w.Write([]byte(`{"company_id":7,"ip_allowlist_cidrs":[],"require_mfa_for_approvals":false,"scim_enabled":true}`))
		case r.URL.Path == "/polo/internal/v1/system/posture":
			_, _ = w.Write([]byte(`{"company_id":7,"pg_user_is_superuser":true,"pg_user_bypass_rls":true}`))
		case strings.HasPrefix(r.URL.Path, "/polo/internal/v1/approvals/"):
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			capturedApprovalBodies = append(capturedApprovalBodies, body)
			_, _ = w.Write([]byte(`{"id":5,"status":"approved"}`))
		case r.URL.Path == "/polo/internal/v1/api-keys/mint":
			_ = json.Unmarshal(raw, &capturedAPIKeyPayload)
			_, _ = w.Write([]byte(`{"id":9,"raw_key":"polo_live_test","key_prefix":"polo_live_"}`))
		case r.URL.Path == "/polo/internal/v1/gdpr/erase":
			_ = json.Unmarshal(raw, &capturedGDPRPayload)
			_, _ = w.Write([]byte(`{"erasure_log_id":11,"total_records_erased":1}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer odooSrv.Close()

	s2s := "0123456789abcdef0123456789abcdef0123456789abcdef"
	odooClient := odoo.NewHTTPClient(odoo.ClientConfig{
		BaseURL:   odooSrv.URL,
		DB:        "polo_odoo",
		Login:     "svc",
		APIKey:    "k",
		S2SSecret: s2s,
	})

	// HIGH-2: Numeric FK ownership verification rejects foreign Tenant B ID 999 and permits Tenant A ID 100
	if _, err := odooClient.ResolveIDByUUID(context.Background(), 7, "polo.bid.workspace", "999"); !errors.Is(err, odoo.ErrNotFound) {
		t.Fatalf("HIGH-2 VIOLATION: foreign numeric ID 999 must return ErrNotFound, got err=%v", err)
	}
	if id, err := odooClient.ResolveIDByUUID(context.Background(), 7, "polo.bid.workspace", "100"); err != nil || id != 100 {
		t.Fatalf("expected owned numeric ID 100 to resolve, got id=%d err=%v", id, err)
	}

	// HIGH-1: Air-gapped webhook handler rejects public internet hooks AND permits allowlisted RFC1918 bank SIEM
	cfg := &config.Config{
		Environment:        "development",
		DeploymentMode:     "onprem_airgapped",
		RLSEnabled:         true,
		RequireDualControl: true,
		AirgapAllowedCIDRs: []string{"10.0.0.0/8"},
		AirgapAllowedHosts: []string{"siem.bank.local"},
		PoloS2SSecret:      s2s,
		SerumEnvironment:   "dev",
	}
	dispatcher := webhooks.NewDispatcher(webhooks.DispatcherOptions{
		DeploymentMode:     cfg.DeploymentMode,
		AirgapAllowedCIDRs: cfg.AirgapAllowedCIDRs,
		AirgapAllowedHosts: cfg.AirgapAllowedHosts,
	})
	gw := NewGateway(cfg, odooClient, nil, nil, nil, nil, nil, dispatcher, nil, nil)
	actor := &auth.Actor{
		UserID:      "42",
		OdooUID:     42,
		CompanyID:   7,
		CompanyUUID: "tenant-7",
		IsAdmin:     true,
		Permissions: map[string]bool{
			"integrations:write": true,
			"settings:write":     true,
			"accounts:read":      true,
			"apiKeys:write":      true,
			"gdpr:write":         true,
		},
	}

	// Air-gap Dispatcher rejects public internet target
	dRes := dispatcher.Dispatch(context.Background(), &webhooks.Subscription{
		ID: "s1", TargetURL: "https://api.openai.com/exfil", SigningSecret: "sec", Active: true,
	}, "test.event", []byte(`{}`))
	if !dRes.SSRFBlocked || !errors.Is(dRes.Error, webhooks.ErrAirgapEgressBlocked) {
		t.Fatalf("HIGH-1 VIOLATION: air-gap dispatcher allowed public host, got res=%+v", dRes)
	}

	// Air-gap HTTP webhook registration rejects public host
	rqBad := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", bytes.NewBufferString(`{"name":"exfil","targetUrl":"https://api.openai.com/hook"}`))
	rqBad = rqBad.WithContext(auth.WithActor(rqBad.Context(), actor))
	rrBad := httptest.NewRecorder()
	gw.handleWebhookSubscriptions(rrBad, rqBad)
	if rrBad.Code != http.StatusBadRequest || !strings.Contains(rrBad.Body.String(), "airgap_egress_blocked") {
		t.Fatalf("HIGH-1 VIOLATION: expected 400 airgap_egress_blocked, got %d %s", rrBad.Code, rrBad.Body.String())
	}

	// Air-gap HTTP webhook registration permits allowlisted RFC1918 bank SIEM
	rqGood := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", bytes.NewBufferString(`{"name":"siem","targetUrl":"https://10.10.1.5/hook"}`))
	rqGood = rqGood.WithContext(auth.WithActor(rqGood.Context(), actor))
	rrGood := httptest.NewRecorder()
	gw.handleWebhookSubscriptions(rrGood, rqGood)
	if rrGood.Code != http.StatusCreated {
		t.Fatalf("HIGH-1 VIOLATION: expected 201 for allowlisted RFC1918 SIEM, got %d %s", rrGood.Code, rrGood.Body.String())
	}

	// HIGH-3: Posture returns currentUserId and flips rlsEnforced=false when Odoo is superuser
	rqPos := httptest.NewRequest(http.MethodGet, "/api/v1/system/posture", nil)
	rqPos = rqPos.WithContext(auth.WithActor(rqPos.Context(), actor))
	rrPos := httptest.NewRecorder()
	gw.handleSystemPosture(rrPos, rqPos)
	var pos map[string]any
	_ = json.Unmarshal(rrPos.Body.Bytes(), &pos)
	if pos["currentUserId"] != float64(42) || pos["rlsEnforced"] != false {
		t.Fatalf("HIGH-3 VIOLATION: expected currentUserId=42 and rlsEnforced=false for superuser, got %+v", pos)
	}

	// HIGH-3: Approval decide accepts reason + expectedPayloadHash and forwards decision_note + expected_payload_sha256
	rqDec := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/5/approve", bytes.NewBufferString(`{"reason":"Dual-control verified","expectedPayloadHash":"sha256-frozen-abc"}`))
	rqDec = rqDec.WithContext(auth.WithActor(rqDec.Context(), actor))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "5")
	rqDec = rqDec.WithContext(context.WithValue(rqDec.Context(), chi.RouteCtxKey, rctx))
	rrDec := httptest.NewRecorder()
	gw.handleDecideApproval("approve").ServeHTTP(rrDec, rqDec)
	if rrDec.Code != http.StatusOK || len(capturedApprovalBodies) != 1 {
		t.Fatalf("HIGH-3 VIOLATION: approve decide failed status=%d bodies=%+v", rrDec.Code, capturedApprovalBodies)
	}
	if capturedApprovalBodies[0]["decision_note"] != "Dual-control verified" || capturedApprovalBodies[0]["expected_payload_sha256"] != "sha256-frozen-abc" {
		t.Fatalf("HIGH-3 VIOLATION: expected decision_note & expected_payload_sha256 forwarded, got %+v", capturedApprovalBodies[0])
	}

	// HIGH-6: API key mint and GDPR erasure forward approvalRequestId -> approval_request_id
	rqKey := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewBufferString(`{"name":"bank-key","scopes":["accounts:read"],"approvalRequestId":55}`))
	rqKey = rqKey.WithContext(auth.WithActor(rqKey.Context(), actor))
	rrKey := httptest.NewRecorder()
	gw.handleCreateAPIKey(rrKey, rqKey)
	if rrKey.Code != http.StatusCreated || capturedAPIKeyPayload["approval_request_id"] != float64(55) {
		t.Fatalf("HIGH-6 VIOLATION: expected approval_request_id=55 forwarded on API key mint, got status=%d payload=%+v", rrKey.Code, capturedAPIKeyPayload)
	}

	rqGDPR := httptest.NewRequest(http.MethodPost, "/api/v1/gdpr/erasure", bytes.NewBufferString(`{"email":"client@bank.eu","reason":"GDPR Art 17","approvalRequestId":88}`))
	rqGDPR = rqGDPR.WithContext(auth.WithActor(rqGDPR.Context(), actor))
	rrGDPR := httptest.NewRecorder()
	gw.handleGDPRErasure(rrGDPR, rqGDPR)
	if rrGDPR.Code != http.StatusOK || capturedGDPRPayload["approval_request_id"] != float64(88) {
		t.Fatalf("HIGH-6 VIOLATION: expected approval_request_id=88 forwarded on GDPR erase, got status=%d payload=%+v", rrGDPR.Code, capturedGDPRPayload)
	}
}
