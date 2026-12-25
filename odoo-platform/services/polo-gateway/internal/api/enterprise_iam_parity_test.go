package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/ratelimit"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/realtime"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/webhooks"
)

func TestEnterpriseIAM_SCIM_Governance_Slack_And_SPAParity(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

	var mu sync.Mutex
	policyResp := map[string]any{
		"ip_allowlist_cidrs":        []string{},
		"session_idle_minutes":      0,
		"session_absolute_minutes":  0,
		"require_mfa_for_approvals": true,
		"scim_enabled":              true,
		"oidc_group_role_map":       map[string]string{"bank-presales": "Presales"},
	}
	emptyDB := false
	reviewIssueUpdated := false

	signTok := "public-ceremony-token-99"
	signHashBytes := sha256.Sum256([]byte(signTok))
	signHashHex := hex.EncodeToString(signHashBytes[:])

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		isEmpty := emptyDB
		polCopy := make(map[string]any, len(policyResp))
		for k, v := range policyResp {
			polCopy[k] = v
		}
		mu.Unlock()

		switch {
		case r.URL.Path == "/polo/internal/v1/security/policy":
			_ = json.NewEncoder(w).Encode(polCopy)
			return
		case r.URL.Path == "/polo/internal/v1/audit/export-bundle":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"format":    "jsonl",
				"jsonl":     "{\"entry_uuid\":\"e-1\",\"action\":\"approval.approved\"}\n",
				"head_hash": "sha256:abcdef1234567890",
				"signature": "hmac-sha256:9988776655",
				"count":     1,
			})
			return
		case r.URL.Path == "/polo/internal/v1/tenant-keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{"id": 1, "kid": "t7-v1", "key_version": 1, "state": "active", "kek_provider": "vault_transit", "wrapped_dek_b64": "MUST_NEVER_LEAK"},
				},
			})
			return
		case r.URL.Path == "/polo/internal/v1/tenant-keys/rotate":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"rotated": true, "kid": "t7-v2", "key_version": 2, "state": "active", "wrapped_dek_b64": "MUST_NEVER_LEAK",
			})
			return
		case r.URL.Path == "/polo/internal/v1/siem/sinks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sinks": []map[string]any{
					{"id": 1, "name": "Splunk HEC EU", "kind": "splunk_hec", "endpoint_url": "https://10.10.0.5:8088", "enabled": true, "auth_token_enc": "SECRET_MUST_STRIP"},
				},
			})
			return
		case r.URL.Path == "/polo/internal/v1/approvals" && r.Method == http.MethodGet:
			if isEmpty {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": 101, "action_type": "serum.publish_prod", "status": "pending", "reason": "Publish v3", "maker_user_id": 9, "maker_name": "Maker Alice", "payload_sha256": "deadbeef1234", "created_at": "2026-12-25T10:00:00Z"},
				},
			})
			return
		case strings.HasPrefix(r.URL.Path, "/polo/internal/v1/approvals/") && strings.HasSuffix(r.URL.Path, "/approve"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 101, "status": "approved"})
			return
		case strings.HasPrefix(r.URL.Path, "/polo/internal/v1/scim/users/") && r.Method == http.MethodPatch:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "42", "user_id": 42, "userName": "banker42@polo.local", "displayName": "Banker 42", "active": false,
			})
			return
		case r.URL.Path == "/jsonrpc":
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

			if ormMethod == "write" {
				if model == "polo.review.issue" {
					mu.Lock()
					reviewIssueUpdated = true
					mu.Unlock()
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
				return
			}
			if ormMethod == "create" {
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 777})
				return
			}
			if ormMethod == "search_count" {
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 0})
				return
			}
			if ormMethod == "search_read" {
				if isEmpty {
					// Still allow ResolveIDByUUID on numeric IDs when testing empty-DB BidScore
					rawArgs, _ := json.Marshal(args[5])
					if model == "crm.lead" && strings.Contains(string(rawArgs), `["id","=",70]`) {
						_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{{"id": 70, "opp_code": "OPP-0070", "name": "Empty Bid"}}})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
					return
				}
				switch model {
				case "polo.slack.workspace":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 10, "legacy_uuid": "sl-ws-10", "slack_team_id": "T12345", "team_name": "EuroBank Presales"},
					}})
					return
				case "polo.slack.channel":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 21, "legacy_uuid": "sl-ch-21", "workspace_id": []any{10, "EuroBank Presales"}, "channel_id": "C999", "channel_name": "rfp-war-room", "is_private": true, "is_shared": false, "is_member": true},
					}})
					return
				case "res.partner":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 100, "legacy_uuid": "acc-100", "name": "EuroBank SA", "website": "https://www.eurobank.fr", "country_code": "FR", "account_tier": "key", "top_account_rank": 1, "kam_status": "expanding", "kam_owner_model": "presales_driven"},
					}})
					return
				case "crm.lead":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 70, "legacy_uuid": "opp-70", "opp_code": "OPP-0070", "name": "Sovereign Core", "partner_id": []any{100, "EuroBank SA"}, "stage_key": "s3_technical_iteration", "value_micros": 1500000000000, "probability": 65.0, "win_probability_ml": 72.5, "country_id": []any{75, "France"}},
					}})
					return
				case "polo.bid.score":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 300, "legacy_uuid": "bs-300", "lead_id": []any{70, "Sovereign Core"}, "version": 2, "total_score": 82, "verdict": "bid", "recommendation": "bid", "score_strategic_fit": 4.5, "score_relationship": 4.0},
					}})
					return
				case "polo.bid.workspace":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 30, "legacy_uuid": "ws-30", "name": "EuroBank RFP", "lead_id": []any{70, "EuroBank SA"}, "status": "in_review", "has_tier_d_document": true},
					}})
					return
				case "polo.rfp.orchestration":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 9, "legacy_uuid": "orch-9", "state": "awaiting_approval", "current_phase": "qa_review", "completed_phases_json": `["orchestrate","requirement_extract"]`},
					}})
					return
				case "polo.review.issue":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 55, "legacy_uuid": "iss-55", "category": "legal_risk", "severity": "high", "status": "open", "title": "Cap liability clause"},
					}})
					return
				case "polo.bid.fact":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 66, "legacy_uuid": "bf-66", "claim": "ISO 27001 certified", "verdict": "COMPLIANT", "band": "VERIFIED", "score_bps": 9900, "evidence_kinds_json": `["rfp.stated-in-document"]`, "status": "PROPOSED"},
					}})
					return
				case "polo.kam.initiative":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 81, "legacy_uuid": "ki-81", "title": "AI Cloud Modernization", "partner_id": []any{100, "EuroBank SA"}, "stage": "lead", "estimated_value_micros": 900000000000},
					}})
					return
				case "polo.kam.session.draft":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 82, "legacy_uuid": "kd-82", "partner_id": []any{100, "EuroBank SA"}, "status": "pending", "note_draft_json": `{"summary":"Strong sponsor"}`, "task_drafts_json": `["Send architecture deck"]`},
					}})
					return
				case "polo.serum.config.version":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 91, "legacy_uuid": "sv-91", "environment": "production", "config_key": "agents", "version_number": 4, "status": "published", "config_json": `{"max_steps":12}`, "change_reason": "Hardened loop budget"},
					}})
					return
				case "polo.ai.invocation":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 92, "legacy_uuid": "inv-92", "provider": "mistral", "model_name": "mistral-large", "feature_key": "rfp-proposer", "prompt_sha256": "1122334455667788", "response_sha256": "8877665544332211", "tokens_in": 500, "tokens_out": 200, "cost_micros": 12000},
					}})
					return
				case "polo.serum.connector.test":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 93, "legacy_uuid": "ct-93", "connector_key": "mistral-eu", "passed": true, "tested_at": time.Now().UTC().Format(time.RFC3339)},
					}})
					return
				case "polo.booking.page":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 61, "legacy_uuid": "bp-61", "name": "Architecture Briefing", "slug": "arch-call", "company_id": []any{7, "EuroBank Advisory"}, "owner_id": []any{2, "Claire Moreau"}, "duration_minutes": 45, "timezone": "Europe/Paris", "availability_json": `{"slots":["10:00","14:30"]}`},
					}})
					return
				case "polo.signature.request":
					rawArgs, _ := json.Marshal(args[5])
					if strings.Contains(string(rawArgs), signHashHex) {
						_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
							{"id": 51, "legacy_uuid": "SIG-2026-51", "name": "Sovereign MSA", "status": "sent", "company_id": []any{7, "EuroBank Advisory"}, "provider": "internal"},
						}})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
					return
				case "polo.signature.signer":
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{
						{"id": 1, "name": "Henri Delacroix", "email": "henri@client.eu"},
					}})
					return
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockOdoo.Close()

	cfg := &config.Config{
		Environment:      "development",
		PublicBaseURL:    "https://api.polo.test",
		PoloS2SSecret:    s2sSecret,
		SerumEnvironment: "production",
	}
	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, DB: "polo", Login: "svc", APIKey: "k", S2SSecret: s2sSecret})
	keys := auth.NewStaticAPIKeyStore()
	scimKey := "polo_scim_00000000000000000000000001"
	auditKey := "polo_api_000000000000000000000000002"
	keys.Register(scimKey, auth.APIKeyInfo{ID: "scim-1", CompanyID: 7, CompanyUUID: "tenant-7", Scopes: []string{"scim"}})
	keys.Register(auditKey, auth.APIKeyInfo{ID: "api-2", CompanyID: 7, CompanyUUID: "tenant-7", Scopes: []string{"audit-log:read"}})

	authenticator := auth.NewAuthenticator(cfg, keys, nil)
	gw := NewGateway(
		cfg, oc, nil, authenticator,
		ratelimit.NewLimiter(nil, false),
		serum.NewEvaluator(serum.NewInMemoryPolicyStore(), "production"),
		webhooks.NewIngressHandler(cfg, oc, nil, nil),
		webhooks.NewDispatcher(webhooks.DispatcherOptions{}),
		realtime.NewHub(nil, oc, "", nil),
		metrics.NewRegistry(),
	)

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	gw.Sessions.Now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	doReq := func(method, path, body string, headers map[string]string) *http.Response {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = bytes.NewBufferString(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s err: %v", method, path, err)
		}
		return resp
	}

	adminHdr := map[string]string{
		"X-Dev-User-Id":    "admin-1",
		"X-Dev-Odoo-Uid":   "2",
		"X-Dev-Role":       "Admin",
		"X-Dev-Company-Id": "7",
	}
	adminMFAHdr := map[string]string{
		"X-Dev-User-Id":    "admin-1",
		"X-Dev-Odoo-Uid":   "2",
		"X-Dev-Role":       "Admin",
		"X-Dev-Company-Id": "7",
		"X-Dev-AMR":        "pwd,mfa",
	}

	// ===== 1. MFA Step-Up Enforcement on 4-Eyes Approvals =====
	rNoMFA := doReq(http.MethodPost, "/api/v1/approvals/101/approve", `{"reason":"Approving without MFA"}`, adminHdr)
	var noMFABody map[string]any
	_ = json.NewDecoder(rNoMFA.Body).Decode(&noMFABody)
	_ = rNoMFA.Body.Close()
	if rNoMFA.StatusCode != http.StatusForbidden || noMFABody["error"] != "mfa_step_up_required" {
		t.Fatalf("expected 403 mfa_step_up_required without MFA amr, got %d %+v", rNoMFA.StatusCode, noMFABody)
	}

	rWithMFA := doReq(http.MethodPost, "/api/v1/approvals/101/approve", `{"reason":"Verified with hardware MFA"}`, adminMFAHdr)
	_ = rWithMFA.Body.Close()
	if rWithMFA.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on 4-eyes approve WITH MFA amr, got %d", rWithMFA.StatusCode)
	}

	// ===== 2. Enterprise Governance Endpoints (Audit Bundle, Security Policy, BYOK Keys, SIEM Sinks) =====
	// Audit export bundle rejects API keys (human-only!) and succeeds for human Admin
	rBundleAPI := doReq(http.MethodGet, "/api/v1/audit-logs/export-bundle", "", map[string]string{"X-API-Key": auditKey})
	_ = rBundleAPI.Body.Close()
	if rBundleAPI.StatusCode != http.StatusForbidden {
		t.Fatalf("audit export-bundle MUST reject API key with 403, got %d", rBundleAPI.StatusCode)
	}
	rBundle := doReq(http.MethodGet, "/api/v1/audit-logs/export-bundle?limit=500", "", adminHdr)
	var bundleOut map[string]any
	_ = json.NewDecoder(rBundle.Body).Decode(&bundleOut)
	_ = rBundle.Body.Close()
	if rBundle.StatusCode != http.StatusOK || bundleOut["signature"] != "hmac-sha256:9988776655" {
		t.Fatalf("audit export-bundle failed: %d %+v", rBundle.StatusCode, bundleOut)
	}

	rPolicy := doReq(http.MethodGet, "/api/v1/security/policy", "", adminHdr)
	var polOut map[string]any
	_ = json.NewDecoder(rPolicy.Body).Decode(&polOut)
	_ = rPolicy.Body.Close()
	if rPolicy.StatusCode != http.StatusOK || polOut["requireMfaForApprovals"] != true || polOut["scimEnabled"] != true {
		t.Fatalf("GET /security/policy failed: %d %+v", rPolicy.StatusCode, polOut)
	}

	rKeys := doReq(http.MethodGet, "/api/v1/tenant-keys", "", adminHdr)
	keysRaw, _ := io.ReadAll(rKeys.Body)
	_ = rKeys.Body.Close()
	if rKeys.StatusCode != http.StatusOK || strings.Contains(string(keysRaw), "MUST_NEVER_LEAK") {
		t.Fatalf("GET /tenant-keys failed or leaked wrapped_dek_b64: %d %s", rKeys.StatusCode, string(keysRaw))
	}

	rRotate := doReq(http.MethodPost, "/api/v1/tenant-keys/rotate", `{"reason":"Annual key ceremony"}`, adminHdr)
	rotRaw, _ := io.ReadAll(rRotate.Body)
	_ = rRotate.Body.Close()
	if rRotate.StatusCode != http.StatusOK || strings.Contains(string(rotRaw), "MUST_NEVER_LEAK") || !strings.Contains(string(rotRaw), "t7-v2") {
		t.Fatalf("POST /tenant-keys/rotate failed: %d %s", rRotate.StatusCode, string(rotRaw))
	}

	rSIEM := doReq(http.MethodGet, "/api/v1/siem/sinks", "", adminHdr)
	siemRaw, _ := io.ReadAll(rSIEM.Body)
	_ = rSIEM.Body.Close()
	if rSIEM.StatusCode != http.StatusOK || strings.Contains(string(siemRaw), "SECRET_MUST_STRIP") || !strings.Contains(string(siemRaw), "Splunk HEC EU") {
		t.Fatalf("GET /siem/sinks failed or leaked token: %d %s", rSIEM.StatusCode, string(siemRaw))
	}

	// ===== 3. Real Slack Channels Lookup (No Hardcoded Empty Stub!) =====
	rSlack := doReq(http.MethodGet, "/api/v1/integrations/slack/channels", "", adminHdr)
	var slackOut map[string]any
	_ = json.NewDecoder(rSlack.Body).Decode(&slackOut)
	_ = rSlack.Body.Close()
	chans, _ := slackOut["channels"].([]any)
	if rSlack.StatusCode != http.StatusOK || slackOut["connected"] != true || len(chans) != 1 {
		t.Fatalf("real Slack channels lookup failed: %d %+v", rSlack.StatusCode, slackOut)
	}

	// ===== 4. SCIM 2.0 Mounted at /scim/v2 + Instant Deprovisioning =====
	bankerHdr := map[string]string{
		"X-Dev-User-Id":    "42",
		"X-Dev-Odoo-Uid":   "42",
		"X-Dev-Role":       "Presales",
		"X-Dev-Company-Id": "7",
	}
	rBefore := doReq(http.MethodGet, "/api/v1/opportunities", "", bankerHdr)
	_ = rBefore.Body.Close()
	if rBefore.StatusCode != http.StatusOK {
		t.Fatalf("banker 42 expected 200 before SCIM deprovision, got %d", rBefore.StatusCode)
	}
	rSCIMDeprov := doReq(http.MethodPatch, "/scim/v2/Users/42", `{"Operations":[{"op":"replace","path":"active","value":false}]}`, map[string]string{
		"Authorization": "Bearer " + scimKey,
	})
	_ = rSCIMDeprov.Body.Close()
	if rSCIMDeprov.StatusCode != http.StatusOK {
		t.Fatalf("SCIM PATCH active=false expected 200, got %d", rSCIMDeprov.StatusCode)
	}
	rAfter := doReq(http.MethodGet, "/api/v1/opportunities", "", bankerHdr)
	var afterBody map[string]any
	_ = json.NewDecoder(rAfter.Body).Decode(&afterBody)
	_ = rAfter.Body.Close()
	if rAfter.StatusCode != http.StatusUnauthorized || afterBody["error"] != "user_deprovisioned" {
		t.Fatalf("expected 401 user_deprovisioned immediately after SCIM PATCH, got %d %+v", rAfter.StatusCode, afterBody)
	}

	// ===== 5. React SPA <-> Live Go Gateway Wire Parity (Live Data + Empty DB) =====
	// 5a. GET /api/v1/approvals -> BOTH "data" AND "requests" + "count" + "currentUserId"
	rAppr := doReq(http.MethodGet, "/api/v1/approvals", "", adminHdr)
	var apprOut map[string]any
	_ = json.NewDecoder(rAppr.Body).Decode(&apprOut)
	_ = rAppr.Body.Close()
	dataArr, _ := apprOut["data"].([]any)
	reqArr, _ := apprOut["requests"].([]any)
	if rAppr.StatusCode != http.StatusOK || len(dataArr) != 1 || len(reqArr) != 1 || apprOut["currentUserId"].(float64) != 2 {
		t.Fatalf("GET /approvals must return BOTH data and requests + currentUserId: %d %+v", rAppr.StatusCode, apprOut)
	}

	// 5b. GET /api/v1/accounts -> Account360 camelCase fields + non-nil slices
	rAcc := doReq(http.MethodGet, "/api/v1/accounts", "", adminHdr)
	var accOut map[string]any
	_ = json.NewDecoder(rAcc.Body).Decode(&accOut)
	_ = rAcc.Body.Close()
	accList, _ := accOut["data"].([]any)
	firstAcc, _ := accList[0].(map[string]any)
	if firstAcc["accountTier"] != "key" || firstAcc["domain"] != "eurobank.fr" || firstAcc["provenanceFields"] == nil || firstAcc["contracts"] == nil {
		t.Fatalf("Account360 parity mismatch: %+v", firstAcc)
	}

	// 5c. GET /api/v1/opportunities -> OpportunityRecord camelCase fields
	rOpp := doReq(http.MethodGet, "/api/v1/opportunities", "", adminHdr)
	var oppOut map[string]any
	_ = json.NewDecoder(rOpp.Body).Decode(&oppOut)
	_ = rOpp.Body.Close()
	oppList, _ := oppOut["data"].([]any)
	firstOpp, _ := oppList[0].(map[string]any)
	if firstOpp["oppCode"] != "OPP-0070" || firstOpp["stageKey"] != "s3_technical_iteration" || firstOpp["winProbabilityMl"].(float64) != 72.5 {
		t.Fatalf("OpportunityRecord parity mismatch: %+v", firstOpp)
	}

	// 5d. GET & POST /api/v1/opportunities/70/bid-score -> single BidScoreRecord in "data" + "version" on POST
	rBS := doReq(http.MethodGet, "/api/v1/opportunities/70/bid-score", "", adminHdr)
	var bsOut map[string]any
	_ = json.NewDecoder(rBS.Body).Decode(&bsOut)
	_ = rBS.Body.Close()
	bsRec, ok := bsOut["data"].(map[string]any)
	if rBS.StatusCode != http.StatusOK || !ok || bsRec["version"].(float64) != 2 || bsRec["ratings"] == nil {
		t.Fatalf("BidScoreRecord GET parity mismatch: %d %+v", rBS.StatusCode, bsOut)
	}
	rBSPost := doReq(http.MethodPost, "/api/v1/opportunities/70/bid-score", `{"ratings":{"strategic_fit":5},"finalDecision":"bid"}`, adminHdr)
	var bsPostOut map[string]any
	_ = json.NewDecoder(rBSPost.Body).Decode(&bsPostOut)
	_ = rBSPost.Body.Close()
	if rBSPost.StatusCode != http.StatusCreated || bsPostOut["version"].(float64) != 3 {
		t.Fatalf("BidScoreRecord POST expected version=3, got %d %+v", rBSPost.StatusCode, bsPostOut)
	}

	// 5e. GET /api/v1/bid-workspaces/30 + PATCH review-issues/55
	rWS := doReq(http.MethodGet, "/api/v1/bid-workspaces/30", "", adminHdr)
	var wsOut map[string]any
	_ = json.NewDecoder(rWS.Body).Decode(&wsOut)
	_ = rWS.Body.Close()
	stages, _ := wsOut["pipelineStages"].([]any)
	facts, _ := wsOut["bidFacts"].([]any)
	if rWS.StatusCode != http.StatusOK || len(stages) != 10 || len(facts) != 1 || wsOut["ndaTier"] != "D" {
		t.Fatalf("RfpWorkspace parity mismatch: %d %+v", rWS.StatusCode, wsOut)
	}
	rIss := doReq(http.MethodPatch, "/api/v1/bid-workspaces/30/review-issues/55", `{"resolved":true}`, adminHdr)
	_ = rIss.Body.Close()
	mu.Lock()
	issUpdated := reviewIssueUpdated
	mu.Unlock()
	if rIss.StatusCode != http.StatusOK || !issUpdated {
		t.Fatalf("PATCH review-issues failed: status=%d updated=%v", rIss.StatusCode, issUpdated)
	}

	// 5f. GET /api/v1/kam/workspace -> KamWorkspaceData parity
	rKAM := doReq(http.MethodGet, "/api/v1/kam/workspace", "", adminHdr)
	var kamOut map[string]any
	_ = json.NewDecoder(rKAM.Body).Decode(&kamOut)
	_ = rKAM.Body.Close()
	kamAccs, _ := kamOut["accounts"].([]any)
	firstKamAcc, _ := kamAccs[0].(map[string]any)
	if rKAM.StatusCode != http.StatusOK || firstKamAcc["tier"] != "key" || firstKamAcc["ownerModel"] != "presales_driven" {
		t.Fatalf("KamWorkspaceData parity mismatch: %d %+v", rKAM.StatusCode, kamOut)
	}

	// 5g. GET /api/v1/serum/control-plane -> SerumControlPlaneData parity
	rSerum := doReq(http.MethodGet, "/api/v1/serum/control-plane", "", adminHdr)
	var serumOut map[string]any
	_ = json.NewDecoder(rSerum.Body).Decode(&serumOut)
	_ = rSerum.Body.Close()
	vers, _ := serumOut["versions"].([]any)
	firstVer, _ := vers[0].(map[string]any)
	conns, _ := serumOut["connectors"].([]any)
	firstConn, _ := conns[0].(map[string]any)
	if rSerum.StatusCode != http.StatusOK || firstVer["surface"] != "agents" || firstVer["version"].(float64) != 4 || firstConn["within30Days"] != true {
		t.Fatalf("SerumControlPlaneData parity mismatch: %d %+v", rSerum.StatusCode, serumOut)
	}

	// 5h. Public Booking + Public Sign SPA payloads (PublicSignPage omits signerEmail and sends typedName + consentAccepted!)
	rBook := doReq(http.MethodGet, "/api/v1/book/arch-call", "", nil)
	var bookOut map[string]any
	_ = json.NewDecoder(rBook.Body).Decode(&bookOut)
	_ = rBook.Body.Close()
	slots, _ := bookOut["availableSlots"].([]any)
	firstSlot, _ := slots[0].(map[string]any)
	if rBook.StatusCode != http.StatusOK || bookOut["organizationName"] != "EuroBank Advisory" || firstSlot["timeLabel"] != "10:00" {
		t.Fatalf("PublicBookingPage parity mismatch: %d %+v", rBook.StatusCode, bookOut)
	}

	rSignGet := doReq(http.MethodGet, "/api/v1/sign/"+signTok, "", nil)
	var signGetOut map[string]any
	_ = json.NewDecoder(rSignGet.Body).Decode(&signGetOut)
	_ = rSignGet.Body.Close()
	if rSignGet.StatusCode != http.StatusOK || signGetOut["signerName"] != "Henri Delacroix" || signGetOut["signerEmailMasked"] != "h***@client.eu" || signGetOut["clausesSummary"] == nil {
		t.Fatalf("PublicSignPage GET parity mismatch: %d %+v", rSignGet.StatusCode, signGetOut)
	}
	rSignPost := doReq(http.MethodPost, "/api/v1/sign/"+signTok, `{"typedName":"Henri Delacroix","consentAccepted":true,"signatureDataUrl":"data:text/plain,Henri"}`, nil)
	_ = rSignPost.Body.Close()
	if rSignPost.StatusCode != http.StatusOK {
		t.Fatalf("PublicSignPage POST (without signerEmail) expected 200, got %d", rSignPost.StatusCode)
	}

	// ===== 6. Empty-DB Zero-500 Guarantee Across All SPA Endpoints =====
	mu.Lock()
	emptyDB = true
	mu.Unlock()
	for _, ep := range []string{
		"/api/v1/approvals",
		"/api/v1/dashboard/executive",
		"/api/v1/accounts",
		"/api/v1/opportunities",
		"/api/v1/opportunities/70/bid-score",
		"/api/v1/kam/workspace",
		"/api/v1/serum/control-plane",
		"/api/v1/integrations/slack/channels",
	} {
		resp := doReq(http.MethodGet, ep, "", adminHdr)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("EMPTY-DB 500/ERROR on %s: got %d", ep, resp.StatusCode)
		}
	}

	// ===== 7. IP CIDR Allowlist (`403 ip_not_allowlisted`) & HIGH-2 Spoofed XFF Rejection & Session Idle Timeout =====
	mu.Lock()
	emptyDB = false
	policyResp["ip_allowlist_cidrs"] = []string{"10.99.0.0/16"} // Does NOT include 127.0.0.1!
	policyResp["trust_proxy_headers"] = true
	mu.Unlock()
	gw.SecurityPolicies.Invalidate(t.Context(), 7)

	rBlockedIP := doReq(http.MethodGet, "/api/v1/accounts", "", adminHdr)
	var ipErr map[string]any
	_ = json.NewDecoder(rBlockedIP.Body).Decode(&ipErr)
	_ = rBlockedIP.Body.Close()
	if rBlockedIP.StatusCode != http.StatusForbidden || ipErr["error"] != "ip_not_allowlisted" {
		t.Fatalf("expected 403 ip_not_allowlisted when RemoteAddr outside tenant CIDR, got %d %+v", rBlockedIP.StatusCode, ipErr)
	}

	// HIGH-2: Spoofed leftmost X-Forwarded-For MUST NOT bypass tenant IP allowlist!
	spoofHdr := make(map[string]string, len(adminHdr)+1)
	for k, v := range adminHdr {
		spoofHdr[k] = v
	}
	spoofHdr["X-Forwarded-For"] = "10.99.1.5, 203.0.113.99"
	rSpoofIP := doReq(http.MethodGet, "/api/v1/accounts", "", spoofHdr)
	var spoofErr map[string]any
	_ = json.NewDecoder(rSpoofIP.Body).Decode(&spoofErr)
	_ = rSpoofIP.Body.Close()
	if rSpoofIP.StatusCode != http.StatusForbidden || spoofErr["error"] != "ip_not_allowlisted" {
		t.Fatalf("HIGH-2 VIOLATION: spoofed X-Forwarded-For bypassed IP allowlist! got %d %+v", rSpoofIP.StatusCode, spoofErr)
	}

	// Now allow 127.0.0.0/8 + enforce 10m idle timeout
	mu.Lock()
	policyResp["ip_allowlist_cidrs"] = []string{"127.0.0.0/8"}
	policyResp["trust_proxy_headers"] = false
	policyResp["session_idle_minutes"] = 10
	mu.Unlock()
	gw.SecurityPolicies.Invalidate(t.Context(), 7)

	rSessOK := doReq(http.MethodGet, "/api/v1/accounts", "", adminHdr)
	_ = rSessOK.Body.Close()
	if rSessOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on initial session from allowlisted IP, got %d", rSessOK.StatusCode)
	}
	advanceClock(15 * time.Minute) // Exceeds 10-minute idle timeout!
	rSessExp := doReq(http.MethodGet, "/api/v1/accounts", "", adminHdr)
	var sessErr map[string]any
	_ = json.NewDecoder(rSessExp.Body).Decode(&sessErr)
	_ = rSessExp.Body.Close()
	if rSessExp.StatusCode != http.StatusUnauthorized || sessErr["error"] != "session_expired" {
		t.Fatalf("expected 401 session_expired after idle timeout, got %d %+v", rSessExp.StatusCode, sessErr)
	}
}

func TestEnterpriseIAM_High3_FailClosedOnPolicyOutage(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	downOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"odoo unavailable"}`))
	}))
	defer downOdoo.Close()

	cfg := &config.Config{
		Environment:      "production",
		PublicBaseURL:    "https://api.polo.test",
		PoloS2SSecret:    s2sSecret,
		SerumEnvironment: "production",
	}
	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: downOdoo.URL, DB: "polo", Login: "svc", APIKey: "k", S2SSecret: s2sSecret})
	keys := auth.NewStaticAPIKeyStore()
	adminKey := "polo_admin_00000000000000000000000099"
	keys.Register(adminKey, auth.APIKeyInfo{ID: "k-adm", CompanyID: 7, CompanyUUID: "tenant-7", Scopes: []string{"admin", "accounts:read"}})
	authenticator := auth.NewAuthenticator(cfg, keys, nil)
	gw := NewGateway(
		cfg, oc, nil, authenticator,
		ratelimit.NewLimiter(nil, false),
		serum.NewEvaluator(serum.NewInMemoryPolicyStore(), "production"),
		webhooks.NewIngressHandler(cfg, oc, nil, nil),
		webhooks.NewDispatcher(webhooks.DispatcherOptions{}),
		realtime.NewHub(nil, oc, "", nil),
		metrics.NewRegistry(),
	)
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	// 1. In production mode, uncached tenant policy outage MUST fail closed with 503 security_policy_unavailable!
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/accounts", nil)
	req.Header.Set("X-API-Key", adminKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("req failed: %v", err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || out["error"] != "security_policy_unavailable" {
		t.Fatalf("HIGH-3 VIOLATION: expected 503 security_policy_unavailable in production when policy fetch fails, got %d %+v", resp.StatusCode, out)
	}

	// 2. Direct handleDecideApproval("approve") MUST fail closed with 503 security_policy_unavailable on policy outage!
	actor := &auth.Actor{
		UserID:      "42",
		OdooUID:     42,
		CompanyID:   7,
		CompanyUUID: "tenant-7",
		IsAdmin:     true,
		Permissions: map[string]bool{"approvals:write": true},
	}
	rqDec := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/101/approve", bytes.NewBufferString(`{"reason":"Try approve during outage"}`))
	rqDec = rqDec.WithContext(auth.WithActor(rqDec.Context(), actor))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "101")
	rqDec = rqDec.WithContext(context.WithValue(rqDec.Context(), chi.RouteCtxKey, rctx))
	rrDec := httptest.NewRecorder()
	gw.handleDecideApproval("approve").ServeHTTP(rrDec, rqDec)
	if rrDec.Code != http.StatusServiceUnavailable || !strings.Contains(rrDec.Body.String(), "security_policy_unavailable") {
		t.Fatalf("HIGH-3 VIOLATION: approve MUST fail closed with 503 security_policy_unavailable when policy unavailable, got %d %s", rrDec.Code, rrDec.Body.String())
	}
}
