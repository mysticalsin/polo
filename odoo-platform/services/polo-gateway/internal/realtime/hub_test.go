package realtime

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

func TestHubEntityLockLifecycleAndConflict(t *testing.T) {
	hub := NewHub(nil, nil, "", nil)
	ctx := context.Background()

	// 1. User A acquires lock
	lockA, ok, err := hub.AcquireLock(ctx, 1, "opportunity", "opp-42", "user-a", "Alice", 2*time.Second)
	if err != nil || !ok || lockA.UserID != "user-a" {
		t.Fatalf("expected user-a to acquire lock, got lock=%+v ok=%v err=%v", lockA, ok, err)
	}

	// 2. User B is blocked from stealing live lock
	holder, okB, err := hub.AcquireLock(ctx, 1, "opportunity", "opp-42", "user-b", "Bob", 2*time.Second)
	if err != nil || okB || holder.UserID != "user-a" {
		t.Fatalf("expected user-b denied while user-a holds lock, got holder=%+v ok=%v err=%v", holder, okB, err)
	}

	// 3. User B cannot release User A's lock without admin force
	if hub.ReleaseLock(ctx, 1, "opportunity", "opp-42", "user-b", false) {
		t.Fatalf("non-admin user-b must not be able to release user-a lock")
	}

	// 4. User A renews lock cleanly
	_, renewed, _ := hub.AcquireLock(ctx, 1, "opportunity", "opp-42", "user-a", "Alice", 5*time.Second)
	if !renewed {
		t.Fatalf("expected user-a to renew own lock")
	}

	// 5. User A releases lock -> User B can now acquire
	if !hub.ReleaseLock(ctx, 1, "opportunity", "opp-42", "user-a", false) {
		t.Fatalf("expected user-a release to succeed")
	}
	if hub.GetLock(ctx, 1, "opportunity", "opp-42") != nil {
		t.Fatalf("expected nil lock after release")
	}
	_, okB2, _ := hub.AcquireLock(ctx, 1, "opportunity", "opp-42", "user-b", "Bob", time.Minute)
	if !okB2 {
		t.Fatalf("expected user-b to acquire lock after release")
	}
}

func TestHubYjsRustCompactionForwarding_SignedS2S_And_Persisted(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	var gotOrg, gotDoc, gotSig, gotTS string
	var gotCount int
	var rawReqBody []byte

	rustMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/crdt/compact" {
			http.NotFound(w, r)
			return
		}
		gotTS = r.Header.Get("X-Polo-S2S-Timestamp")
		gotSig = r.Header.Get("X-Polo-S2S-Signature")
		rawReqBody, _ = io.ReadAll(r.Body)

		var body struct {
			OrgID     string   `json:"org_id"`
			DocID     string   `json:"doc_id"`
			Updates   []string `json:"updates"`
			Encrypted bool     `json:"encrypted"`
		}
		_ = json.Unmarshal(rawReqBody, &body)
		gotOrg = body.OrgID
		gotDoc = body.DocID
		gotCount = len(body.Updates)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"compacted_update": "Y29tcGFjdGVkLXN0YXRl",
			"state_vector":     "c3RhdGUtdmVjdG9y",
			"updates_merged":   len(body.Updates),
			"input_bytes":      8,
			"compacted_bytes":  6,
			"encrypted":        body.Encrypted,
		})
	}))
	defer rustMock.Close()

	hub := NewHub(nil, nil, rustMock.URL, nil)
	hub.ConfigureSecurity(s2sSecret, nil, true)
	hub.compactWithRustEngine(7, "org-uuid-7", "doc-99", [][]byte{[]byte("upd1"), []byte("upd2")})

	if gotOrg != "org-uuid-7" || gotDoc != "doc-99" || gotCount != 2 {
		t.Fatalf("unexpected Rust CRDT compaction call: org=%q doc=%q count=%d", gotOrg, gotDoc, gotCount)
	}
	tsInt, err := strconv.ParseInt(gotTS, 10, 64)
	if err != nil || tsInt <= 0 {
		t.Fatalf("missing or invalid X-Polo-S2S-Timestamp: %q", gotTS)
	}
	expectedSig := odoo.SignS2S(s2sSecret, tsInt, http.MethodPost, "/v1/crdt/compact", rawReqBody)
	if gotSig != expectedSig {
		t.Fatalf("S2S HMAC signature mismatch on /v1/crdt/compact: got %q want %q", gotSig, expectedSig)
	}

	// Verify compacted snapshot was actually persisted (NOT discarded!)
	snap, ok := hub.GetYjsSnapshot(context.Background(), 7, "doc-99")
	if !ok || snap == nil || snap.CompactedUpdate != "Y29tcGFjdGVkLXN0YXRl" || snap.UpdatesMerged != 2 {
		t.Fatalf("expected persisted compacted snapshot, got ok=%v snap=%+v", ok, snap)
	}
}

func TestHubRFPStreamSSE_CrossTenant404_And_CheckOrigin(t *testing.T) {
	// Mock Odoo that only knows about orch-tenant1 inside company 1 (returns 0 rows for company 2!)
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
		kwargs, _ := args[6].(map[string]any)
		ctxMap, _ := kwargs["context"].(map[string]any)
		cids, _ := ctxMap["allowed_company_ids"].([]any)
		if len(cids) > 0 && int(cids[0].(float64)) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": []map[string]any{{"id": 10, "state": "completed", "current_phase": "qa_review", "completed_phases_json": `["a"]`}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
	}))
	defer mockOdoo.Close()

	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, DB: "polo", Login: "svc", APIKey: "k"})
	hub := NewHub(nil, oc, "", nil)
	hub.ConfigureSecurity("secret", []string{"https://app.polo.io"}, true)

	r := chi.NewRouter()
	r.Get("/api/v1/bid-workspaces/{workspaceId}/rfp/{orchestrationId}/stream", hub.HandleRFPStreamSSE)

	// Cross-tenant caller (CompanyID=2) requesting tenant 1's orchestration MUST get 404 immediately!
	reqCross := httptest.NewRequest(http.MethodGet, "/api/v1/bid-workspaces/ws-1/rfp/orch-tenant1/stream", nil)
	reqCross = reqCross.WithContext(auth.WithActor(reqCross.Context(), &auth.Actor{UserID: "u2", CompanyID: 2, CompanyUUID: "org-2"}))
	recCross := httptest.NewRecorder()
	r.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusNotFound {
		t.Fatalf("SEC-03 violation: cross-tenant RFP SSE MUST return 404, got %d (%s)", recCross.Code, recCross.Body.String())
	}

	// Same-tenant caller (CompanyID=1) succeeds with 200 text/event-stream!
	reqSame := httptest.NewRequest(http.MethodGet, "/api/v1/bid-workspaces/ws-1/rfp/orch-tenant1/stream?once=1", nil)
	reqSame = reqSame.WithContext(auth.WithActor(reqSame.Context(), &auth.Actor{UserID: "u1", CompanyID: 1, CompanyUUID: "org-1"}))
	recSame := httptest.NewRecorder()
	r.ServeHTTP(recSame, reqSame)
	if recSame.Code != http.StatusOK || !strings.Contains(recSame.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("same-tenant RFP SSE expected 200 SSE, got %d ct=%q", recSame.Code, recSame.Header().Get("Content-Type"))
	}

	// CheckOrigin enforcement
	allowedReq := httptest.NewRequest(http.MethodGet, "https://api.polo.io/api/realtime", nil)
	allowedReq.Header.Set("Origin", "https://app.polo.io")
	if !hub.Upgrader.CheckOrigin(allowedReq) {
		t.Fatalf("expected configured AllowedOrigin https://app.polo.io to pass CheckOrigin")
	}
	sameOriginReq := httptest.NewRequest(http.MethodGet, "https://api.polo.io/api/realtime", nil)
	sameOriginReq.Header.Set("Origin", "https://api.polo.io")
	if !hub.Upgrader.CheckOrigin(sameOriginReq) {
		t.Fatalf("expected same-origin WS request to pass CheckOrigin")
	}
	evilReq := httptest.NewRequest(http.MethodGet, "https://api.polo.io/api/realtime", nil)
	evilReq.Header.Set("Origin", "https://evil.attacker.com")
	if hub.Upgrader.CheckOrigin(evilReq) {
		t.Fatalf("SEC-03 violation: cross-origin https://evil.attacker.com MUST be rejected by CheckOrigin")
	}
}
