package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
)

// ===== Bank-Grade System Posture & Multi-Tenant Status =====

func (g *Gateway) handleSystemPosture(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	mode := "saas_pooled"
	rls := false
	dualControl := false
	airgap := false
	if g.Config != nil {
		mode = g.Config.DeploymentMode
		rls = g.Config.RLSEnabled
		dualControl = g.Config.RequireDualControl
		airgap = g.Config.IsAirgapped()
	}

	posture := map[string]any{
		"deploymentMode":       mode,
		"rlsEnforced":          rls,
		"airgapEgressLocked":   airgap,
		"dualControlRequired":  dualControl,
		"tenantIsolation":      "strict_company_id_and_rls",
		"companyId":            actor.CompanyID,
		"companyUuid":          actor.CompanyUUID,
		"currentUserId":        actor.OdooUID,
		"auditHashChainActive": true,
		"encryptionEnvelope":   "enc:v2:aes-256-gcm-byok-aad",
	}

	// Best-effort live Odoo posture enrichment (non-fatal if offline in unit tests)
	if g.Odoo != nil {
		var odooPosture map[string]any
		status, err := g.Odoo.CallS2S(r.Context(), http.MethodGet, "/polo/internal/v1/system/posture", actor.CompanyID, nil, &odooPosture)
		if err == nil && status == http.StatusOK && odooPosture != nil {
			posture["odoo"] = odooPosture
			if isSup, ok := odooPosture["pg_user_is_superuser"].(bool); ok {
				bypass, _ := odooPosture["pg_user_bypass_rls"].(bool)
				if isSup || bypass {
					posture["rlsEnforced"] = false
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, posture)
}

// ===== 4-Eyes Maker-Checker Approval Queue (/api/v1/approvals) =====

func actorTypeFromAuth(actor *auth.Actor) string {
	if actor == nil || actor.IsAPIKey || actor.AuthMethod == "api_key" {
		return "api_key"
	}
	return "human"
}

func (g *Gateway) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if g.Odoo == nil {
		writeJSON(w, http.StatusOK, map[string]any{"data": []any{}, "count": 0, "currentUserId": actor.OdooUID})
		return
	}
	q := url.Values{}
	if st := strings.TrimSpace(r.URL.Query().Get("status")); st != "" {
		q.Set("status", st)
	}
	q.Set("limit", strconv.Itoa(queryInt(r, "limit", 50, 200)))
	path := "/polo/internal/v1/approvals?" + q.Encode()
	var out map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodGet, path, actor.CompanyID, nil, &out)
	if err != nil || status >= 400 {
		writeJSON(w, http.StatusOK, map[string]any{"data": []any{}, "count": 0, "currentUserId": actor.OdooUID, "degraded": true})
		return
	}
	if out != nil {
		out["currentUserId"] = actor.OdooUID
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *Gateway) handleCreateApproval(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	var body struct {
		ActionType  string         `json:"actionType"`
		TargetModel string         `json:"targetModel"`
		TargetResID int            `json:"targetResId"`
		Payload     map[string]any `json:"payload"`
		Reason      string         `json:"reason"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.ActionType) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "actionType is required")
		return
	}
	if len(strings.TrimSpace(body.Reason)) < 8 {
		writeError(w, http.StatusBadRequest, "validation_error", "reason must be at least 8 characters for 4-eyes auditability")
		return
	}
	if g.Odoo == nil {
		writeError(w, http.StatusServiceUnavailable, "odoo_unavailable", "Odoo backend unavailable")
		return
	}
	var out map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodPost, "/polo/internal/v1/approvals", actor.CompanyID, map[string]any{
		"company_id":    actor.CompanyID,
		"actor_user_id": actor.OdooUID,
		"actor_type":    actorTypeFromAuth(actor),
		"action_type":   strings.TrimSpace(body.ActionType),
		"target_model":  strings.TrimSpace(body.TargetModel),
		"target_res_id": body.TargetResID,
		"payload":       body.Payload,
		"reason":        strings.TrimSpace(body.Reason),
	}, &out)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if status >= 400 {
		writeJSON(w, status, out)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (g *Gateway) handleDecideApproval(decision string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, _ := auth.FromContext(r.Context())
		if actor.OdooUID <= 0 {
			writeError(w, http.StatusForbidden, "human_uid_required", "Verified human user identity is required for 4-eyes decisions")
			return
		}
		reqID, err := strconv.Atoi(strings.TrimSpace(chi.URLParam(r, "id")))
		if err != nil || reqID <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_id", "Numeric approval request ID is required")
			return
		}
		var body struct {
			DecisionNote          string `json:"decisionNote"`
			Reason                string `json:"reason"`
			ExpectedPayloadHash   string `json:"expectedPayloadHash"`
			ExpectedPayloadSha256 string `json:"expectedPayloadSha256"`
			MakerUserID           int    `json:"makerUserId"`
		}
		_ = decodeJSONBodyOptional(r, &body)

		// Defense-in-depth immediate self-approval rejection at gateway layer BEFORE even hitting Odoo
		if decision == "approve" && body.MakerUserID > 0 && body.MakerUserID == actor.OdooUID {
			writeError(w, http.StatusForbidden, "four_eyes_self_approval_forbidden", "4-Eyes Separation of Duties: maker cannot approve their own request")
			return
		}

		note := strings.TrimSpace(body.DecisionNote)
		if note == "" {
			note = strings.TrimSpace(body.Reason)
		}
		expectedHash := strings.TrimSpace(body.ExpectedPayloadSha256)
		if expectedHash == "" {
			expectedHash = strings.TrimSpace(body.ExpectedPayloadHash)
		}

		if g.Odoo == nil {
			writeError(w, http.StatusServiceUnavailable, "odoo_unavailable", "Odoo backend unavailable")
			return
		}
		var out map[string]any
		path := fmt.Sprintf("/polo/internal/v1/approvals/%d/%s", reqID, decision)
		status, err := g.Odoo.CallS2S(r.Context(), http.MethodPost, path, actor.CompanyID, map[string]any{
			"company_id":              actor.CompanyID,
			"actor_user_id":           actor.OdooUID,
			"actor_type":              actorTypeFromAuth(actor),
			"decision_note":           note,
			"expected_payload_sha256": expectedHash,
		}, &out)
		if err != nil {
			writeOdooError(w, err)
			return
		}
		if status == http.StatusForbidden || status == http.StatusConflict || status >= 400 {
			writeJSON(w, status, out)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func decodeJSONBodyOptional(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

// ===== Cryptographic WORM Audit Chain Verification =====

func (g *Gateway) handleVerifyAuditChain(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if g.Odoo == nil {
		writeError(w, http.StatusServiceUnavailable, "odoo_unavailable", "Odoo backend unavailable")
		return
	}
	var out map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodPost, "/polo/internal/v1/audit/verify-chain", actor.CompanyID, map[string]any{
		"company_id": actor.CompanyID,
	}, &out)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if status >= 400 {
		writeJSON(w, status, out)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ===== Live Per-Tenant Daily AI Cost Cap Enforcement (Noisy-Neighbor Isolation) =====

func (g *Gateway) checkTenantAICostQuota(ctx context.Context, companyID int) bool {
	if g.Config == nil || g.Config.AICostCapDailyMicros <= 0 || companyID <= 0 {
		return true
	}
	dayKey := time.Now().UTC().Format("2006-01-02")
	rKey := fmt.Sprintf("tenant:%d:ai_cost_micros:%s", companyID, dayKey)
	if g.Redis != nil {
		if raw, err := g.Redis.Get(ctx, rKey).Int64(); err == nil && raw >= g.Config.AICostCapDailyMicros {
			return false
		}
	}
	return true
}

// ===== Per-Tenant Idempotency-Key Middleware (Redis + Bounded In-Memory Fallback + In-Flight Lock) =====

type idempRecord struct {
	PayloadHash string `json:"payloadHash"`
	Status      int    `json:"status"`
	Body        string `json:"body"`
	ContentType string `json:"contentType"`
	ExpiresAt   int64  `json:"expiresAt"`
}

var (
	localIdempMu       sync.Mutex
	localIdempStore    = make(map[string]idempRecord)
	localIdempInflight = make(map[string]struct{})
)

type captureResponseWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (c *captureResponseWriter) WriteHeader(code int) {
	c.status = code
	c.ResponseWriter.WriteHeader(code)
}

func (c *captureResponseWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	if c.buf.Len() < 1<<20 {
		c.buf.Write(b)
	}
	return c.ResponseWriter.Write(b)
}

func (g *Gateway) acquireIdempLock(ctx context.Context, storeKey string) bool {
	if g.Redis != nil {
		ok, err := g.Redis.SetNX(ctx, storeKey+":lock", "1", 30*time.Second).Result()
		if err == nil {
			return ok
		}
	}
	localIdempMu.Lock()
	defer localIdempMu.Unlock()
	if _, busy := localIdempInflight[storeKey]; busy {
		return false
	}
	localIdempInflight[storeKey] = struct{}{}
	return true
}

func (g *Gateway) releaseIdempLock(ctx context.Context, storeKey string) {
	if g.Redis != nil {
		_ = g.Redis.Del(ctx, storeKey+":lock").Err()
	}
	localIdempMu.Lock()
	delete(localIdempInflight, storeKey)
	localIdempMu.Unlock()
}

func (g *Gateway) idempotencyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			next.ServeHTTP(w, r)
			return
		}
		idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if idemKey == "" || len(idemKey) > 128 {
			next.ServeHTTP(w, r)
			return
		}
		actor, ok := auth.FromContext(r.Context())
		if !ok || actor.CompanyID <= 0 {
			next.ServeHTTP(w, r)
			return
		}

		var rawBody []byte
		if r.Body != nil {
			rawBody, _ = io.ReadAll(io.LimitReader(r.Body, 4<<20))
			r.Body = io.NopCloser(bytes.NewReader(rawBody))
		}
		sum := sha256.Sum256(append([]byte(r.Method+"|"+r.URL.Path+"|"), rawBody...))
		payloadHash := hex.EncodeToString(sum[:])
		storeKey := fmt.Sprintf("tenant:%d:idemp:%s", actor.CompanyID, idemKey)

		// Fast path: already completed
		if existing, found := g.getIdempRecord(r.Context(), storeKey); found {
			g.replayIdempRecord(w, existing, payloadHash)
			return
		}

		// Atomic in-flight lock prevents TOCTOU duplicate mutation races!
		if !g.acquireIdempLock(r.Context(), storeKey) {
			// Re-check once in case the winner just completed
			if existing, found := g.getIdempRecord(r.Context(), storeKey); found {
				g.replayIdempRecord(w, existing, payloadHash)
				return
			}
			writeError(w, http.StatusConflict, "idempotency_in_flight", "A request with this Idempotency-Key is currently in progress")
			return
		}
		defer g.releaseIdempLock(r.Context(), storeKey)

		// Double-check after acquiring lock
		if existing, found := g.getIdempRecord(r.Context(), storeKey); found {
			g.replayIdempRecord(w, existing, payloadHash)
			return
		}

		rec := &captureResponseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		if rec.status >= 200 && rec.status < 500 {
			g.putIdempRecord(r.Context(), storeKey, idempRecord{
				PayloadHash: payloadHash,
				Status:      rec.status,
				Body:        rec.buf.String(),
				ContentType: w.Header().Get("Content-Type"),
				ExpiresAt:   time.Now().Add(24 * time.Hour).Unix(),
			})
		}
	})
}

func (g *Gateway) replayIdempRecord(w http.ResponseWriter, existing idempRecord, payloadHash string) {
	if existing.PayloadHash != payloadHash {
		writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency-Key already used with a different request payload")
		return
	}
	ct := existing.ContentType
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Idempotent-Replay", "true")
	w.WriteHeader(existing.Status)
	_, _ = w.Write([]byte(existing.Body))
}

func (g *Gateway) getIdempRecord(ctx context.Context, key string) (idempRecord, bool) {
	if g.Redis != nil {
		if raw, err := g.Redis.Get(ctx, key).Bytes(); err == nil && len(raw) > 0 {
			var rec idempRecord
			if json.Unmarshal(raw, &rec) == nil {
				return rec, true
			}
		}
	}
	localIdempMu.Lock()
	defer localIdempMu.Unlock()
	if rec, ok := localIdempStore[key]; ok {
		if time.Now().Unix() <= rec.ExpiresAt {
			return rec, true
		}
		delete(localIdempStore, key)
	}
	return idempRecord{}, false
}

func (g *Gateway) putIdempRecord(ctx context.Context, key string, rec idempRecord) {
	if g.Redis != nil {
		if raw, err := json.Marshal(rec); err == nil {
			_ = g.Redis.Set(ctx, key, raw, 24*time.Hour).Err()
		}
	}
	localIdempMu.Lock()
	if len(localIdempStore) > 10000 {
		localIdempStore = make(map[string]idempRecord)
	}
	localIdempStore[key] = rec
	localIdempMu.Unlock()
}
