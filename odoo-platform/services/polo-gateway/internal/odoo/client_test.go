package odoo

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestOdooClientJSONRPC_Normalization_Retry_UUIDCache_And_S2S(t *testing.T) {
	const s2sSecret = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

	var authCalls atomic.Int32
	var writeAttempts atomic.Int32
	var uuidLookupCalls atomic.Int32
	var gotCompanyIDs []float64
	var s2sVerified atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jsonrpc":
			var req struct {
				ID     int64          `json:"id"`
				Params map[string]any `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			service, _ := req.Params["service"].(string)
			method, _ := req.Params["method"].(string)
			args, _ := req.Params["args"].([]any)

			if service == "common" && method == "authenticate" {
				authCalls.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 42})
				return
			}

			model, _ := args[3].(string)
			ormMethod, _ := args[4].(string)
			kwargs, _ := args[6].(map[string]any)
			if ctxMap, ok := kwargs["context"].(map[string]any); ok {
				if cids, ok := ctxMap["allowed_company_ids"].([]any); ok {
					gotCompanyIDs = nil
					for _, c := range cids {
						if f, ok := c.(float64); ok {
							gotCompanyIDs = append(gotCompanyIDs, f)
						}
					}
				}
			}

			switch ormMethod {
			case "search_read":
				if model == "res.partner" {
					uuidLookupCalls.Add(1)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result": []map[string]any{
							{
								"id":          77,
								"legacy_uuid": "11111111-2222-3333-4444-555555555555",
								"name":        "Acme Corp",
								"website":     false,                  // Odoo empty Char sentinel -> must become nil!
								"is_company":  false,                  // Real boolean -> must stay false!
								"active":      false,                  // Real boolean -> must stay false!
								"write_date":  "2026-08-01 14:30:00",  // Odoo UTC -> ISO 8601!
							},
						},
					})
					return
				}
			case "write":
				attempt := writeAttempts.Add(1)
				if attempt == 1 {
					// Simulate PostgreSQL serialization conflict 40001 on first attempt
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"error": map[string]any{
							"code":    200,
							"message": "Odoo Server Error",
							"data": map[string]any{
								"name":    "psycopg2.errors.SerializationFailure",
								"message": "could not serialize access due to concurrent update (40001)",
							},
						},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
				return
			case "read_group":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result":  []map[string]any{{"stage_key": "s2_sent", "stage_key_count": 3}},
				})
				return
			}

		case "/polo/internal/v1/whoami":
			rawBody, _ := io.ReadAll(r.Body)
			tsHeader := r.Header.Get("X-Polo-S2S-Timestamp")
			sigHeader := r.Header.Get("X-Polo-S2S-Signature")
			compHeader := r.Header.Get("X-Polo-Company-Id")
			ts, err := strconv.ParseInt(tsHeader, 10, 64)
			if err != nil {
				http.Error(w, `{"error":"bad ts"}`, http.StatusUnauthorized)
				return
			}
			expected := SignS2S(s2sSecret, ts, r.Method, r.URL.Path, rawBody)
			if sigHeader != expected || compHeader != "7" {
				http.Error(w, `{"error":"sig mismatch"}`, http.StatusUnauthorized)
				return
			}
			s2sVerified.Store(true)
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": 42, "company_id": 7, "is_admin": true})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client := NewHTTPClient(ClientConfig{
		BaseURL:     srv.URL,
		DB:          "polo_odoo",
		Login:       "svc_polo_gateway",
		APIKey:      "odoo-api-key",
		S2SSecret:   s2sSecret,
		BaseBackoff: 5 * time.Millisecond,
	})

	ctx := context.Background()

	// 1. SearchRead: checks allowed_company_ids + false->null + ISO datetime normalization
	rows, err := client.SearchRead(ctx, 7, "res.partner", nil, SearchOptions{Limit: 10})
	if err != nil {
		t.Fatalf("SearchRead failed: %v", err)
	}
	if len(gotCompanyIDs) != 1 || gotCompanyIDs[0] != 7 {
		t.Fatalf("expected allowed_company_ids=[7], got %v", gotCompanyIDs)
	}
	if rows[0]["website"] != nil {
		t.Fatalf("expected Odoo empty Char false -> nil, got %#v", rows[0]["website"])
	}
	if b, ok := rows[0]["is_company"].(bool); !ok || b != false {
		t.Fatalf("expected real boolean is_company=false preserved, got %#v", rows[0]["is_company"])
	}
	if rows[0]["write_date"] != "2026-08-01T14:30:00Z" {
		t.Fatalf("expected ISO 8601 datetime, got %#v", rows[0]["write_date"])
	}

	// 2. Write retries PG 40001 serialization conflict automatically
	ok, err := client.Write(ctx, 7, "crm.lead", []int{10}, map[string]any{"stage_key": "s2_sent"})
	if err != nil || !ok {
		t.Fatalf("expected Write retry to succeed, got ok=%v err=%v", ok, err)
	}
	if writeAttempts.Load() != 2 {
		t.Fatalf("expected exactly 2 write attempts due to 40001 retry, got %d", writeAttempts.Load())
	}

	// 3. UID authentication is cached (only 1 common.authenticate call!)
	if authCalls.Load() != 1 {
		t.Fatalf("expected Authenticate cached to 1 call, got %d", authCalls.Load())
	}

	// 4. UUID -> ID LRU cache prevents duplicate Odoo lookups
	before := uuidLookupCalls.Load()
	id1, err := client.ResolveIDByUUID(ctx, 7, "res.partner", "11111111-2222-3333-4444-555555555555")
	if err != nil || id1 != 77 {
		t.Fatalf("first ResolveIDByUUID failed: id=%d err=%v", id1, err)
	}
	id2, err := client.ResolveIDByUUID(ctx, 7, "res.partner", "11111111-2222-3333-4444-555555555555")
	if err != nil || id2 != 77 {
		t.Fatalf("cached ResolveIDByUUID failed: id=%d err=%v", id2, err)
	}
	if uuidLookupCalls.Load()-before != 1 {
		t.Fatalf("expected exactly 1 Odoo lookup + 1 LRU cache hit, got %d lookups", uuidLookupCalls.Load()-before)
	}

	// 5. ReadGroup works cleanly
	groups, err := client.ReadGroup(ctx, 7, "crm.lead", nil, ReadGroupOptions{Fields: []string{"stage_key"}, GroupBy: []string{"stage_key"}})
	if err != nil || len(groups) != 1 {
		t.Fatalf("ReadGroup failed: %v %v", groups, err)
	}

	// 6. Signed S2S call matches polo_core internal_api.py exact HMAC format
	var out map[string]any
	status, err := client.CallS2S(ctx, http.MethodPost, "/polo/internal/v1/whoami", 7, map[string]any{"actor_user_id": 42}, &out)
	if err != nil || status != http.StatusOK || !s2sVerified.Load() {
		t.Fatalf("S2S call failed: status=%d err=%v verified=%v", status, err, s2sVerified.Load())
	}
}
