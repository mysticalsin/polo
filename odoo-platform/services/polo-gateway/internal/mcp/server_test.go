package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/ratelimit"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
)

type fakeEnricher struct {
	calls atomic.Int32
}

func (f *fakeEnricher) EnqueueCompanyEnrich(_ context.Context, _ int, partnerID int, _, _ string) (string, error) {
	f.calls.Add(1)
	return "job-enrich-test", nil
}

// mockOdooMCPServer creates a live mock Odoo 18 JSON-RPC server supporting all MCP tool models.
func newMockOdooForMCP(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var writeCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/web/health" {
			w.WriteHeader(http.StatusOK)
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
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 1})
			return
		}
		args, _ := req.Params["args"].([]any)
		model, _ := args[3].(string)
		ormMethod, _ := args[4].(string)
		ormArgs, _ := args[5].([]any)

		switch ormMethod {
		case "search_read":
			switch model {
			case "res.partner":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 101, "legacy_uuid": "comp-101", "name": "Airbus SAS", "website": "airbus.com"}},
				})
				return
			case "crm.lead":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 201, "legacy_uuid": "opp-201", "name": "Cloud Migration", "partner_name": "Thales Group"}},
				})
				return
			case "polo.sales.toolkit":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 301, "legacy_uuid": "tk-1", "title": "Aero Pitch Deck", "category": "deck"}},
				})
				return
			case "project.task":
				// Task 999 is non-KAM (kam_initiative_id=false, partner_id=false); task 888 is KAM-linked!
				taskID := 888
				if len(ormArgs) > 0 {
					raw, _ := json.Marshal(ormArgs[0])
					if strings.Contains(string(raw), "999") {
						taskID = 999
					}
				}
				if taskID == 999 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 999, "kam_initiative_id": false, "partner_id": false}},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 888, "kam_initiative_id": []any{55, "KAM Init"}, "partner_id": false}},
				})
				return
			case "polo.kam.session":
				rawDom, _ := json.Marshal(ormArgs)
				if strings.Contains(string(rawDom), `["company_id","=",1]`) {
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{{"id": 10}}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
				return
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
				return
			}
		case "create":
			writeCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 500})
			return
		case "write":
			writeCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
			return
		case "search_count":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 4})
			return
		case "read_group":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{{"stage": "initiative", "stage_count": 2}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"ok": true}})
	}))
	return srv, &writeCount
}

func TestMCPServer_All34Tools_Scopes_SERUM_RateLimits_And_SSE(t *testing.T) {
	mockOdoo, odooWrites := newMockOdooForMCP(t)
	defer mockOdoo.Close()

	cfg := &config.Config{Environment: "test", SerumEnvironment: "dev"}
	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, DB: "polo", Login: "svc", APIKey: "k"})

	keyStore := auth.NewStaticAPIKeyStore()
	readKey := "polo_live_read_only_key_0000000000000001"
	writeKey := "polo_live_read_write_key_000000000000002"
	kamKey := "polo_live_read_kam_key_00000000000000003"
	keyStore.Register(readKey, auth.APIKeyInfo{ID: "k-read", CompanyID: 1, CompanyUUID: "org-1", Scopes: []string{"mcp", "read"}})
	keyStore.Register(writeKey, auth.APIKeyInfo{ID: "k-write", CompanyID: 1, CompanyUUID: "org-1", Scopes: []string{"mcp", "read", "write"}})
	keyStore.Register(kamKey, auth.APIKeyInfo{ID: "k-kam", CompanyID: 1, CompanyUUID: "org-1", Scopes: []string{"mcp", "read", "kam"}})

	authenticator := auth.NewAuthenticator(cfg, keyStore, nil)
	limiter := ratelimit.NewLimiter(nil, false)

	policyStore := serum.NewInMemoryPolicyStore()
	_ = serum.SeedDefaultDevPolicies(policyStore, 1, "dev")
	serumEval := serum.NewEvaluator(policyStore, "dev")

	enricher := &fakeEnricher{}
	mcpSrv := NewServer(cfg, authenticator, limiter, serumEval, ToolDependencies{Odoo: oc, Enricher: enricher}, nil, metrics.NewRegistry())
	ts := httptest.NewServer(mcpSrv.Handler())
	defer ts.Close()

	// 1. /.well-known/mcp & /health
	resp, err := http.Get(ts.URL + "/.well-known/mcp")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("/.well-known/mcp failed: %v", err)
	}
	_ = resp.Body.Close()

	// 2. initialize -> creates Mcp-Session-Id pinned to readKey
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(initBody))
	req.Header.Set("Authorization", "Bearer "+readKey)
	req.Header.Set("Content-Type", "application/json")
	initResp, err := http.DefaultClient.Do(req)
	if err != nil || initResp.StatusCode != http.StatusOK {
		t.Fatalf("initialize failed: %v", err)
	}
	sessionID := initResp.Header.Get("Mcp-Session-Id")
	_ = initResp.Body.Close()
	if sessionID == "" {
		t.Fatalf("expected Mcp-Session-Id header on initialize")
	}

	// 3. Cross-key session hijack MUST return 403!
	hijackReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	hijackReq.Header.Set("Authorization", "Bearer "+writeKey)
	hijackReq.Header.Set("Mcp-Session-Id", sessionID)
	hijackResp, _ := http.DefaultClient.Do(hijackReq)
	_ = hijackResp.Body.Close()
	if hijackResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-key Mcp-Session-Id hijack, got %d", hijackResp.StatusCode)
	}

	// 4. tools/list returns EXACTLY 34 tools (18 read, 12 write, 4 kam)
	listReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`))
	listReq.Header.Set("Authorization", "Bearer "+readKey)
	listReq.Header.Set("Mcp-Session-Id", sessionID)
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil || listResp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list failed: %v", err)
	}
	var listPayload struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Annotations map[string]any `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&listPayload)
	_ = listResp.Body.Close()

	if len(listPayload.Result.Tools) != 34 {
		t.Fatalf("expected EXACTLY 34 MCP tools, got %d", len(listPayload.Result.Tools))
	}
	counts := map[string]int{}
	for _, tl := range listPayload.Result.Tools {
		scope, _ := tl.Annotations["scope"].(string)
		counts[scope]++
	}
	if counts["read"] != 18 || counts["write"] != 12 || counts["kam"] != 4 {
		t.Fatalf("expected exact scopes 18 read / 12 write / 4 kam, got %+v", counts)
	}

	callTool := func(key, toolName string, args map[string]any) (string, bool) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 10, "method": "tools/call",
			"params": map[string]any{"name": toolName, "arguments": args},
		})
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatalf("call %s failed: %v", toolName, err)
		}
		defer resp.Body.Close()
		var out struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		txt := ""
		if len(out.Result.Content) > 0 {
			txt = out.Result.Content[0].Text
		}
		return txt, out.Result.IsError
	}

	// 5. sales_toolkits_list succeeds with readKey (fixing legacy 'write' misclassification!)
	if txt, isErr := callTool(readKey, "sales_toolkits_list", nil); isErr || !strings.Contains(txt, "Aero Pitch Deck") {
		t.Fatalf("expected sales_toolkits_list allowed for read key, got err=%v txt=%s", isErr, txt)
	}

	// 6. crm_search_companies merges res.partner ("Airbus SAS") AND crm.lead ("Thales Group")!
	if txt, isErr := callTool(readKey, "crm_search_companies", map[string]any{"query": "a"}); isErr || !strings.Contains(txt, "Airbus SAS") || !strings.Contains(txt, "Thales Group") {
		t.Fatalf("expected crm_search_companies to return both res.partner & crm.lead results, got err=%v txt=%s", isErr, txt)
	}

	// 7. Scope isolation: kamKey (['mcp','read','kam']) CAN stage KAM drafts & update KAM tasks,
	//    CANNOT call leads.create ('write'), AND CANNOT update non-KAM task 999!
	if txt, isErr := callTool(kamKey, "leads.create", map[string]any{"name": "Illegal Lead"}); !isErr || !strings.Contains(txt, "write") {
		t.Fatalf("expected kamKey blocked from write tool leads.create, got err=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(kamKey, "kam_propose_session_draft", map[string]any{"sessionId": "10", "noteDraft": "Workshop summary"}); isErr || !strings.Contains(txt, "pending") {
		t.Fatalf("expected kam_propose_session_draft allowed for kamKey, got err=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(kamKey, "kam_update_task_status", map[string]any{"taskId": "999", "status": "done"}); !isErr || !strings.Contains(txt, "not bound to a KAM") {
		t.Fatalf("expected kam_update_task_status to block non-KAM task 999, got err=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(kamKey, "kam_update_task_status", map[string]any{"taskId": "888", "status": "done"}); isErr {
		t.Fatalf("expected kam_update_task_status allowed on KAM task 888, got err=%v txt=%s", isErr, txt)
	}

	// 8. crm_enrich_company triggers EnrichmentDispatcher!
	if txt, isErr := callTool(writeKey, "crm_enrich_company", map[string]any{"name": "Airbus SAS", "domain": "airbus.com"}); isErr || enricher.calls.Load() != 1 || !strings.Contains(txt, "job-enrich-test") {
		t.Fatalf("expected crm_enrich_company to enqueue enrichment, err=%v calls=%d txt=%s", isErr, enricher.calls.Load(), txt)
	}

	// 9. SERUM requireDryRunForWriteTools=true blocks live write (dryRun=false) and allows dryRun=true without writing Odoo!
	allTools := make([]any, 0, len(serum.MCPToolScopes))
	for name := range serum.MCPToolScopes {
		allTools = append(allTools, name)
	}
	_ = policyStore.PutPolicy(serum.PolicyRecord{
		VersionID: 99, CompanyID: 1, Environment: "dev", ConfigKey: serum.SurfaceTools,
		Config: map[string]any{
			"enabled":                    true,
			"registryMode":               "explicit_allowlist",
			"allowedTools":               allTools,
			"allowWriteTools":            true,
			"requireDryRunForWriteTools": true,
		},
	})
	writesBefore := odooWrites.Load()
	if txt, isErr := callTool(writeKey, "crm_create_deal", map[string]any{"name": "Real Deal"}); !isErr || !strings.Contains(txt, "SERUM_DRY_RUN_REQUIRED") {
		t.Fatalf("expected SERUM_DRY_RUN_REQUIRED when dryRun omitted/false, got err=%v txt=%s", isErr, txt)
	}
	if txt, isErr := callTool(writeKey, "crm_create_deal", map[string]any{"name": "Sim Deal", "dryRun": true}); isErr || !strings.Contains(txt, `"dryRun":true`) {
		t.Fatalf("expected dryRun=true simulation allowed, got err=%v txt=%s", isErr, txt)
	}
	if odooWrites.Load() != writesBefore {
		t.Fatalf("dryRun=true must NOT mutate Odoo")
	}

	// 10. Legacy SSE transport (/mcp/sse + /mcp/messages) with Deprecation header!
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/mcp/sse", nil)
	sseReq.Header.Set("Authorization", "Bearer "+readKey)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK || sseResp.Header.Get("Deprecation") != "true" {
		t.Fatalf("legacy /mcp/sse failed: err=%v status=%d", err, sseResp.StatusCode)
	}
	scanner := bufio.NewScanner(sseResp.Body)
	var sseEndpoint string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: /mcp/messages?sessionId=") {
			sseEndpoint = strings.TrimPrefix(line, "data: ")
			break
		}
	}
	if sseEndpoint == "" {
		t.Fatalf("did not receive legacy SSE endpoint event")
	}
	msgReq, _ := http.NewRequest(http.MethodPost, ts.URL+sseEndpoint, strings.NewReader(`{"jsonrpc":"2.0","id":77,"method":"ping"}`))
	msgReq.Header.Set("Authorization", "Bearer "+readKey)
	msgResp, err := http.DefaultClient.Do(msgReq)
	if err != nil || msgResp.StatusCode != http.StatusAccepted {
		t.Fatalf("legacy /mcp/messages failed: err=%v status=%d", err, msgResp.StatusCode)
	}
	_ = msgResp.Body.Close()
	sseCancel()
	_ = sseResp.Body.Close()

	// 11. Dual rate limiting (60/min): mint fresh key and exhaust 60 calls -> 61st returns 429 + Retry-After!
	rlKey := "polo_live_ratelimit_key_0000000000000009"
	keyStore.Register(rlKey, auth.APIKeyInfo{ID: "k-rl", CompanyID: 1, CompanyUUID: "org-1", Scopes: []string{"mcp", "read"}})
	for i := 1; i <= 60; i++ {
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		r.Header.Set("Authorization", "Bearer "+rlKey)
		res, err := http.DefaultClient.Do(r)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("MCP ping %d expected 200, got %v / %d", i, err, res.StatusCode)
		}
		_ = res.Body.Close()
	}
	r61, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":61,"method":"ping"}`))
	r61.Header.Set("Authorization", "Bearer "+rlKey)
	res61, err := http.DefaultClient.Do(r61)
	if err != nil {
		t.Fatalf("61st req err: %v", err)
	}
	_ = res61.Body.Close()
	if res61.StatusCode != http.StatusTooManyRequests || res61.Header.Get("Retry-After") == "" {
		t.Fatalf("expected HTTP 429 + Retry-After on 61st MCP request in 1 minute, got %d Retry-After=%q", res61.StatusCode, res61.Header.Get("Retry-After"))
	}
}

func TestMCPTools_Remediation_KAMAccountTier_ProposalAiOptOut_And_ActivityResolution(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

	var mu sync.Mutex
	var createdActivityVals map[string]any
	var poloAICalled atomic.Int32
	var gotAITimestamp, gotAISig string
	var gotAIRawBody []byte

	mockPoloAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		poloAICalled.Add(1)
		mu.Lock()
		gotAITimestamp = r.Header.Get("X-Polo-S2S-Timestamp")
		gotAISig = r.Header.Get("X-Polo-S2S-Signature")
		gotAIRawBody, _ = io.ReadAll(r.Body)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"action":  "bid-defense",
			"status":  "ok",
			"content": "## Executive Summary\n\nAI-drafted section from polo-ai.",
		})
	}))
	defer mockPoloAI.Close()

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		domRaw, _ := json.Marshal(ormArgs)
		domStr := string(domRaw)

		switch ormMethod {
		case "search_read":
			switch model {
			case "project.task":
				// Task 701 -> partner 10 (standard tier -> MUST DENY!)
				// Task 702 -> partner 11 (key tier -> MUST ALLOW!)
				if strings.Contains(domStr, "701") {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 701, "kam_initiative_id": false, "partner_id": []any{10, "Standard Corp"}}},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 702, "kam_initiative_id": false, "partner_id": []any{11, "Key Strategic Corp"}}},
				})
				return
			case "res.partner":
				switch {
				case strings.Contains(domStr, "10"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 10, "name": "Standard Corp", "account_tier": "standard", "ai_opt_out": true}},
					})
					return
				case strings.Contains(domStr, "11"):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 11, "name": "Key Strategic Corp", "account_tier": "key", "ai_opt_out": false}},
					})
					return
				}
			case "crm.lead":
				if strings.Contains(domStr, "301") {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 301, "name": "Standard Corp Secret Bid", "partner_id": []any{10, "Standard Corp"}, "description": "Confidential nuclear blueprints"}},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 302, "name": "Key Strategic Cloud Bid", "partner_id": []any{11, "Key Strategic Corp"}, "description": "Open cloud RFP"}},
				})
				return
			case "ir.model":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 444, "model": "crm.lead"}},
				})
				return
			case "mail.activity.type":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 7, "name": "Call", "category": "call"}},
				})
				return
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
				return
			}
		case "create":
			if model == "mail.activity" && len(ormArgs) > 0 {
				if m, ok := ormArgs[0].(map[string]any); ok {
					mu.Lock()
					createdActivityVals = m
					mu.Unlock()
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 900})
			return
		case "write":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
	}))
	defer mockOdoo.Close()

	cfg := &config.Config{Environment: "test", SerumEnvironment: "dev", PoloS2SSecret: s2sSecret}
	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, DB: "polo", Login: "svc", APIKey: "k"})
	keyStore := auth.NewStaticAPIKeyStore()
	allKey := "polo_live_all_scopes_key_0000000000000001"
	keyStore.Register(allKey, auth.APIKeyInfo{ID: "k-all", CompanyID: 1, CompanyUUID: "org-1", Scopes: []string{"mcp", "read", "write", "kam"}})

	pStore := serum.NewInMemoryPolicyStore()
	_ = serum.SeedDefaultDevPolicies(pStore, 1, "dev")
	mcpSrv := NewServer(cfg, auth.NewAuthenticator(cfg, keyStore, nil), ratelimit.NewLimiter(nil, false), serum.NewEvaluator(pStore, "dev"), ToolDependencies{
		Odoo:          oc,
		PoloAIURL:     mockPoloAI.URL,
		PoloS2SSecret: s2sSecret,
	}, nil, metrics.NewRegistry())
	ts := httptest.NewServer(mcpSrv.Handler())
	defer ts.Close()

	call := func(toolName string, args map[string]any) (string, bool) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": toolName, "arguments": args},
		})
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer "+allKey)
		r.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatalf("call %s failed: %v", toolName, err)
		}
		defer resp.Body.Close()
		var out struct {
			Result struct {
				Content []struct{ Text string `json:"text"` } `json:"content"`
				IsError bool                                  `json:"isError"`
			} `json:"result"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		txt := ""
		if len(out.Result.Content) > 0 {
			txt = out.Result.Content[0].Text
		}
		return txt, out.Result.IsError
	}

	// 1. kam_update_task_status MUST deny task 701 linked to standard-tier partner 10!
	if txt, isErr := call("kam_update_task_status", map[string]any{"taskId": "701", "status": "done"}); !isErr || !strings.Contains(txt, "standard") {
		t.Fatalf("expected kam_update_task_status to DENY standard-tier partner task 701, got isErr=%v txt=%s", isErr, txt)
	}
	// Task 702 linked to key-tier partner 11 succeeds!
	if txt, isErr := call("kam_update_task_status", map[string]any{"taskId": "702", "status": "done"}); isErr {
		t.Fatalf("expected kam_update_task_status to ALLOW key-tier partner task 702, got isErr=%v txt=%s", isErr, txt)
	}

	// 2. proposal.draft on ai_opt_out=true partner (opp 301): MUST redact partner details, MUST NOT call polo-ai, MUST return redactionPolicy=ai_opt_out_enforced!
	txtOptOut, isErr := call("proposal.draft", map[string]any{"opportunityId": "301", "sectionTitle": "Architecture"})
	if isErr {
		t.Fatalf("proposal.draft opt-out returned error: %s", txtOptOut)
	}
	if !strings.Contains(txtOptOut, `"redactionPolicy":"ai_opt_out_enforced"`) || !strings.Contains(txtOptOut, `"aiOptOut":true`) {
		t.Fatalf("expected ai_opt_out_enforced on opt-out partner, got %s", txtOptOut)
	}
	if strings.Contains(txtOptOut, "Confidential nuclear blueprints") || strings.Contains(txtOptOut, "Standard Corp") {
		t.Fatalf("ai_opt_out leak: confidential partner details were NOT redacted: %s", txtOptOut)
	}
	if poloAICalled.Load() != 0 {
		t.Fatalf("ai_opt_out violation: polo-ai MUST NOT be called for ai_opt_out=true partner, got %d calls", poloAICalled.Load())
	}

	// 3. proposal.draft on ai_opt_out=false partner (opp 302): calls polo-ai signed with S2S HMAC!
	txtAI, isErr := call("proposal.draft", map[string]any{"opportunityId": "302", "sectionTitle": "Executive Summary"})
	if isErr || poloAICalled.Load() != 1 || !strings.Contains(txtAI, `"source":"polo-ai"`) || strings.Contains(txtAI, `"ai_opt_out_enforced"`) {
		t.Fatalf("expected signed polo-ai draft for opt-in partner, isErr=%v calls=%d txt=%s", isErr, poloAICalled.Load(), txtAI)
	}
	mu.Lock()
	tsInt, err := strconv.ParseInt(gotAITimestamp, 10, 64)
	wantSig := odoo.SignS2S(s2sSecret, tsInt, http.MethodPost, "/v1/ai-assistant/bid-defense", gotAIRawBody)
	actualSig := gotAISig
	mu.Unlock()
	if err != nil || actualSig != wantSig {
		t.Fatalf("S2S signature mismatch on MCP proposal.draft -> polo-ai: got %q want %q", actualSig, wantSig)
	}

	// 4. crm_create_activity resolves res_model_id from ir.model and activity_type_id from mail.activity.type!
	txtAct, isErr := call("crm_create_activity", map[string]any{"summary": "Follow up CFO", "activityType": "call", "opportunityId": "302"})
	if isErr {
		t.Fatalf("crm_create_activity failed: %s", txtAct)
	}
	mu.Lock()
	actVals := createdActivityVals
	mu.Unlock()
	if intFromAny(actVals["res_model_id"]) != 444 || intFromAny(actVals["activity_type_id"]) != 7 {
		t.Fatalf("expected res_model_id=444 and activity_type_id=7 in mail.activity create, got %+v", actVals)
	}
}
