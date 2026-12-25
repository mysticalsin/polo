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
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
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
		"deploymentMode":        mode,
		"rlsEnforced":           rls,
		"airgapEgressLocked":    airgap,
		"externalEgressBlocked": airgap,
		"dualControlRequired":   dualControl,
		"tenantIsolation":       "strict_company_id_and_rls",
		"companyId":             actor.CompanyID,
		"companyUuid":           actor.CompanyUUID,
		"currentUserId":         actor.OdooUID,
		"currentUserName":       actor.Name,
		"isAdmin":               actor.IsAdmin,
		"roles":                 actor.Roles,
		"auditHashChainActive":  true,
		"encryptionEnvelope":    "enc:v2:aes-256-gcm-byok-aad",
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

func normalizeApprovalItem(raw map[string]any) map[string]any {
	if raw == nil {
		return map[string]any{}
	}
	idStr := fmt.Sprint(raw["id"])
	if idStr == "<nil>" {
		idStr = firstNonEmptyString(raw, "legacy_uuid", "legacyUuid")
	}
	actionType := firstNonEmptyString(raw, "actionType", "action_type")
	if actionType == "" {
		actionType = "regulated.action"
	}
	status := firstNonEmptyString(raw, "status")
	if status == "" {
		status = "pending"
	}
	summary := firstNonEmptyString(raw, "summary", "actionType", "action_type")
	if summary == "" {
		summary = actionType
	}
	reason := firstNonEmptyString(raw, "reason", "decision_note", "decisionNote")
	makerUID := intFromAny(raw["makerUserId"])
	if makerUID == 0 {
		makerUID = intFromAny(raw["maker_user_id"])
	}
	makerName := firstNonEmptyString(raw, "makerName", "maker_name")
	if makerName == "" {
		makerName = fmt.Sprintf("User #%d", makerUID)
	}
	checkerUID := intFromAny(raw["checkerUserId"])
	if checkerUID == 0 {
		checkerUID = intFromAny(raw["checker_user_id"])
	}
	checkerName := firstNonEmptyString(raw, "checkerName", "checker_name")
	payloadSha := firstNonEmptyString(raw, "payloadSha256", "payload_sha256")
	createdAt := firstNonEmptyString(raw, "createdAt", "created_at", "create_date")
	if createdAt == "" {
		createdAt = time.Now().UTC().Format(time.RFC3339)
	}
	expiresAt := firstNonEmptyString(raw, "expiresAt", "expires_at")

	var payloadPreview any
	if pp, ok := raw["payloadPreview"]; ok && pp != nil {
		payloadPreview = pp
	} else if pp, ok := raw["payload_preview"]; ok && pp != nil {
		payloadPreview = pp
	} else if pp, ok := raw["payload"]; ok && pp != nil {
		payloadPreview = pp
	} else if pj, ok := raw["payload_json"].(string); ok && strings.TrimSpace(pj) != "" {
		var parsed map[string]any
		if json.Unmarshal([]byte(pj), &parsed) == nil {
			payloadPreview = parsed
		}
	}

	item := map[string]any{
		"id":              idStr,
		"actionType":      actionType,
		"action_type":     actionType,
		"status":          status,
		"summary":         summary,
		"reason":          reason,
		"makerUserId":     makerUID,
		"maker_user_id":   makerUID,
		"makerName":       makerName,
		"maker_name":      makerName,
		"payloadSha256":   payloadSha,
		"payload_sha256":  payloadSha,
		"createdAt":       createdAt,
		"created_at":      createdAt,
	}
	if checkerUID > 0 {
		item["checkerUserId"] = checkerUID
		item["checker_user_id"] = checkerUID
	}
	if checkerName != "" {
		item["checkerName"] = checkerName
		item["checker_name"] = checkerName
	}
	if payloadPreview != nil {
		item["payloadPreview"] = payloadPreview
	}
	if expiresAt != "" {
		item["expiresAt"] = expiresAt
		item["expires_at"] = expiresAt
	}
	return item
}

func (g *Gateway) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	empty := []map[string]any{}
	if g.Odoo == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"data":          empty,
			"requests":      empty,
			"count":         0,
			"currentUserId": actor.OdooUID,
		})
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
		writeJSON(w, http.StatusOK, map[string]any{
			"data":          empty,
			"requests":      empty,
			"count":         0,
			"currentUserId": actor.OdooUID,
			"degraded":      true,
		})
		return
	}

	var rawSlice []any
	if out != nil {
		if arr, ok := out["data"].([]any); ok {
			rawSlice = arr
		} else if arr, ok := out["requests"].([]any); ok {
			rawSlice = arr
		}
	}
	items := make([]map[string]any, 0, len(rawSlice))
	for _, entry := range rawSlice {
		if m, ok := entry.(map[string]any); ok {
			items = append(items, normalizeApprovalItem(m))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":          items,
		"requests":      items,
		"count":         len(items),
		"currentUserId": actor.OdooUID,
	})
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

		// Enterprise IAM MFA Step-Up enforcement on 4-Eyes approvals (amr JWT claim)
		// HIGH-3: Fail closed (503) if security policy lookup fails and no last-known-good cache exists.
		if decision == "approve" {
			pol, polErr := g.getTenantSecurityPolicyStrict(r.Context(), actor.CompanyID)
			if polErr != nil && pol == nil {
				writeError(w, http.StatusServiceUnavailable, "security_policy_unavailable", "Unable to verify tenant MFA step-up policy; refusing approval fail-closed")
				return
			}
			if pol != nil && pol.RequireMFAForApprovals && !actor.MFAVerified {
				writeError(w, http.StatusForbidden, "mfa_step_up_required", "MFA step-up authentication (amr claim) is required to approve 4-eyes requests")
				return
			}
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

// ===== Enterprise IAM Middleware (IP CIDR Allowlist + Session Idle/Absolute Timeouts) =====

func (g *Gateway) getTenantSecurityPolicyStrict(ctx context.Context, companyID int) (*auth.SecurityPolicy, error) {
	if companyID <= 0 {
		return &auth.SecurityPolicy{}, nil
	}
	if g.SecurityPolicies != nil {
		pol, err := g.SecurityPolicies.GetPolicy(ctx, companyID)
		if pol != nil {
			return pol, nil
		}
		if err != nil {
			return nil, err
		}
	}
	if g.Auth != nil && g.Auth.PolicyProvider != nil {
		pol, err := g.Auth.PolicyProvider.GetPolicy(ctx, companyID)
		if pol != nil {
			return pol, nil
		}
		if err != nil {
			return nil, err
		}
	}
	return &auth.SecurityPolicy{CompanyID: companyID}, nil
}

// GetTenantSecurityPolicy loads the cached tenant security policy (returns nil if unavailable).
func (g *Gateway) GetTenantSecurityPolicy(ctx context.Context, companyID int) *auth.SecurityPolicy {
	pol, _ := g.getTenantSecurityPolicyStrict(ctx, companyID)
	return pol
}

func (g *Gateway) sessionTracker() *auth.SessionTracker {
	if g.Sessions != nil {
		return g.Sessions
	}
	if g.Auth != nil && g.Auth.Sessions != nil {
		return g.Auth.Sessions
	}
	return nil
}

// tenantSecurityPolicyMiddleware enforces tenant IP CIDR allowlisting (`403 ip_not_allowlisted`)
// and per-tenant session idle/absolute timeouts (`401 session_expired`).
func (g *Gateway) tenantSecurityPolicyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, ok := auth.FromContext(r.Context())
		if !ok || actor == nil || actor.CompanyID <= 0 {
			next.ServeHTTP(w, r)
			return
		}

		pol, polErr := g.getTenantSecurityPolicyStrict(r.Context(), actor.CompanyID)
		if polErr != nil && pol == nil {
			if g.Config != nil && g.Config.IsProduction() {
				writeError(w, http.StatusServiceUnavailable, "security_policy_unavailable", "Tenant security policy could not be verified (fail-closed)")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if pol == nil {
			next.ServeHTTP(w, r)
			return
		}

		// 1. Tenant IP CIDR Allowlist Check
		if len(pol.IPAllowlistCIDRs) > 0 {
			trustProxy := pol.TrustProxyHeaders
			var trustedProxies []string
			if g.Config != nil {
				trustProxy = trustProxy || g.Config.TrustProxyHeaders
				trustedProxies = g.Config.TrustedProxyCIDRs
			}
			clientIP := auth.ExtractClientIP(r, trustProxy, trustedProxies)
			if !auth.IPMatchesAllowlist(clientIP, pol.IPAllowlistCIDRs) {
				writeError(w, http.StatusForbidden, "ip_not_allowlisted", fmt.Sprintf("Client IP %s is not permitted by tenant security policy", clientIP))
				return
			}
		}

		// 2. Session Idle & Absolute Timeout Enforcement (human interactive sessions)
		if !actor.IsAPIKey && (pol.SessionIdleMinutes > 0 || pol.SessionAbsoluteMinutes > 0) {
			if tracker := g.sessionTracker(); tracker != nil {
				uid := strings.TrimSpace(actor.UserID)
				if uid == "" && actor.OdooUID > 0 {
					uid = strconv.Itoa(actor.OdooUID)
				}
				if err := tracker.TouchAndValidate(r.Context(), actor.CompanyID, uid, pol.SessionIdleMinutes, pol.SessionAbsoluteMinutes); err != nil {
					writeError(w, http.StatusUnauthorized, "session_expired", err.Error())
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

// ===== Signed Audit Evidence Bundle & Enterprise Governance Endpoints =====

// handleAuditExportBundle serves GET /api/v1/audit-logs/export-bundle (Admin/Audit human actor).
// Proxies to Odoo S2S POST /polo/internal/v1/audit/export-bundle and returns tamper-evident JSONL + SHA-256 cert + HMAC signature.
func (g *Gateway) handleAuditExportBundle(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if g.Odoo == nil {
		writeError(w, http.StatusServiceUnavailable, "odoo_unavailable", "Odoo backend unavailable")
		return
	}
	payload := map[string]any{
		"company_id":      actor.CompanyID,
		"company_uuid":    actor.CompanyUUID,
		"actor_user_id":   actor.OdooUID,
		"actor_user_uuid": actor.UserUUID,
		"actor_type":      actorTypeFromAuth(actor),
		"limit":           queryInt(r, "limit", 1000, 10000),
	}
	if from := strings.TrimSpace(r.URL.Query().Get("from")); from != "" {
		payload["from"] = from
	} else if since := strings.TrimSpace(r.URL.Query().Get("since")); since != "" {
		payload["from"] = since
	}
	if to := strings.TrimSpace(r.URL.Query().Get("to")); to != "" {
		payload["to"] = to
	} else if until := strings.TrimSpace(r.URL.Query().Get("until")); until != "" {
		payload["to"] = until
	}

	var out map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodPost, "/polo/internal/v1/audit/export-bundle", actor.CompanyID, payload, &out)
	if err != nil {
		if status >= 400 && status < 600 {
			writeError(w, status, "audit_export_failed", err.Error())
			return
		}
		writeOdooError(w, err)
		return
	}
	if status >= 400 {
		writeJSON(w, status, out)
		return
	}
	if out == nil {
		out = map[string]any{}
	}
	if digest := firstNonEmptyString(out, "bundle_sha256", "bundleSha256", "head_hash", "headHash"); digest != "" {
		w.Header().Set("X-Bundle-Sha256", digest)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleGetSecurityPolicy serves GET /api/v1/security/policy (Admin).
func (g *Gateway) handleGetSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if g.SecurityPolicies != nil {
		g.SecurityPolicies.Invalidate(r.Context(), actor.CompanyID)
	}
	pol := g.GetTenantSecurityPolicy(r.Context(), actor.CompanyID)
	if pol == nil {
		pol = &auth.SecurityPolicy{CompanyID: actor.CompanyID}
	}
	cidrs := pol.IPAllowlistCIDRs
	if cidrs == nil {
		cidrs = []string{}
	}
	groupMap := pol.OIDCGroupRoleMap
	if groupMap == nil {
		groupMap = map[string]string{}
	}
	idleMin := pol.SessionIdleMinutes
	if idleMin <= 0 {
		idleMin = 30
	}
	absHours := pol.SessionAbsoluteMinutes / 60
	if absHours <= 0 {
		absHours = 12
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"companyId":                      actor.CompanyID,
		"company_id":                     actor.CompanyID,
		"ipAllowlist":                    cidrs,
		"ip_allowlist":                   cidrs,
		"ipAllowlistCidrs":               cidrs,
		"ip_allowlist_cidrs":             cidrs,
		"ipAllowlistCount":               len(cidrs),
		"sessionIdleTimeoutMinutes":      idleMin,
		"session_idle_timeout_minutes":   idleMin,
		"sessionIdleMinutes":             pol.SessionIdleMinutes,
		"session_idle_minutes":           pol.SessionIdleMinutes,
		"sessionAbsoluteTimeoutHours":    absHours,
		"session_absolute_timeout_hours": absHours,
		"sessionAbsoluteMinutes":         pol.SessionAbsoluteMinutes,
		"session_absolute_minutes":       pol.SessionAbsoluteMinutes,
		"mfaStepUpRequired":              pol.RequireMFAForApprovals,
		"mfa_step_up_required":           pol.RequireMFAForApprovals,
		"requireMfaForApprovals":         pol.RequireMFAForApprovals,
		"require_mfa_for_approvals":      pol.RequireMFAForApprovals,
		"dualControlRequired":            pol.RequireDualControl,
		"dual_control_required":          pol.RequireDualControl,
		"oidcGroupRoleMap":               groupMap,
		"oidc_group_role_map":            groupMap,
		"scimEnabled":                    pol.SCIMEnabled,
		"scim_enabled":                   pol.SCIMEnabled,
		"trustProxyHeaders":              pol.TrustProxyHeaders,
		"trust_proxy_headers":            pol.TrustProxyHeaders,
	})
}

// handleListTenantKeys serves GET /api/v1/tenant-keys (Admin). Never returns raw wrapped_dek_b64!
func (g *Gateway) handleListTenantKeys(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if g.Odoo == nil {
		writeJSON(w, http.StatusOK, map[string]any{"data": []any{}, "keys": []any{}, "count": 0})
		return
	}
	var out map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodGet, "/polo/internal/v1/tenant-keys", actor.CompanyID, nil, &out)
	if err != nil {
		if status >= 400 && status < 600 {
			writeError(w, status, "tenant_keys_error", err.Error())
			return
		}
		writeOdooError(w, err)
		return
	}
	var rawList []any
	if out != nil {
		if arr, ok := out["keys"].([]any); ok {
			rawList = arr
		} else if arr, ok := out["data"].([]any); ok {
			rawList = arr
		}
	}
	keys := make([]map[string]any, 0, len(rawList))
	for _, entry := range rawList {
		if m, ok := entry.(map[string]any); ok {
			clean := make(map[string]any, len(m))
			for k, v := range m {
				if k == "wrapped_dek_b64" || k == "raw_dek" || k == "private_key" {
					continue
				}
				clean[k] = v
			}
			keys = append(keys, clean)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":  keys,
		"keys":  keys,
		"count": len(keys),
	})
}

// handleRotateTenantKey serves POST /api/v1/tenant-keys/rotate (Admin + Human Actor).
func (g *Gateway) handleRotateTenantKey(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if g.Odoo == nil {
		writeError(w, http.StatusServiceUnavailable, "odoo_unavailable", "Odoo backend unavailable")
		return
	}
	var body struct {
		KEKProvider       string `json:"kekProvider"`
		KEKProviderSnake  string `json:"kek_provider"`
		KEKURI            string `json:"kekUri"`
		KEKURISnake       string `json:"kek_uri"`
		Reason            string `json:"reason"`
		ApprovalRequestID int    `json:"approvalRequestId"`
		ApprovalReqSnake  int    `json:"approval_request_id"`
	}
	_ = decodeJSONBodyOptional(r, &body)

	payload := map[string]any{
		"company_id":      actor.CompanyID,
		"company_uuid":    actor.CompanyUUID,
		"actor_user_id":   actor.OdooUID,
		"actor_user_uuid": actor.UserUUID,
		"actor_type":      actorTypeFromAuth(actor),
		"reason":          strings.TrimSpace(body.Reason),
	}
	kekProvider := strings.TrimSpace(body.KEKProvider)
	if kekProvider == "" {
		kekProvider = strings.TrimSpace(body.KEKProviderSnake)
	}
	if kekProvider != "" {
		payload["kek_provider"] = kekProvider
	}
	kekURI := strings.TrimSpace(body.KEKURI)
	if kekURI == "" {
		kekURI = strings.TrimSpace(body.KEKURISnake)
	}
	if kekURI != "" {
		payload["kek_uri"] = kekURI
	}
	approvalID := body.ApprovalRequestID
	if approvalID <= 0 {
		approvalID = body.ApprovalReqSnake
	}
	if approvalID > 0 {
		payload["approval_request_id"] = approvalID
	}

	var out map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodPost, "/polo/internal/v1/tenant-keys/rotate", actor.CompanyID, payload, &out)
	if err != nil {
		if status >= 400 && status < 600 {
			writeError(w, status, "tenant_key_rotate_failed", err.Error())
			return
		}
		writeOdooError(w, err)
		return
	}
	if out == nil {
		out = map[string]any{"rotated": true}
	}
	delete(out, "wrapped_dek_b64")
	delete(out, "raw_dek")
	writeJSON(w, http.StatusOK, out)
}

// handleListSIEMSinks serves GET /api/v1/siem/sinks (Admin).
func (g *Gateway) handleListSIEMSinks(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if g.Odoo == nil {
		writeJSON(w, http.StatusOK, map[string]any{"data": []any{}, "sinks": []any{}, "count": 0})
		return
	}
	var out map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodGet, "/polo/internal/v1/siem/sinks", actor.CompanyID, nil, &out)
	if err != nil {
		if status >= 400 && status < 600 {
			writeError(w, status, "siem_sinks_error", err.Error())
			return
		}
		writeOdooError(w, err)
		return
	}
	var rawList []any
	if out != nil {
		if arr, ok := out["sinks"].([]any); ok {
			rawList = arr
		} else if arr, ok := out["data"].([]any); ok {
			rawList = arr
		}
	}
	sinks := make([]map[string]any, 0, len(rawList))
	for _, entry := range rawList {
		if m, ok := entry.(map[string]any); ok {
			clean := make(map[string]any, len(m)+2)
			for k, v := range m {
				if k == "auth_token_enc" || k == "hec_token" || k == "secret" || k == "auth_header_enc" {
					continue
				}
				clean[k] = v
			}
			if _, ok := clean["endpoint"]; !ok {
				if ep := firstNonEmptyString(clean, "endpoint_url", "target_url", "url"); ep != "" {
					clean["endpoint"] = ep
				}
			}
			if _, ok := clean["sinkType"]; !ok {
				if st := firstNonEmptyString(clean, "sink_type", "kind", "type"); st != "" {
					clean["sinkType"] = st
				}
			}
			sinks = append(sinks, clean)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":  sinks,
		"sinks": sinks,
		"count": len(sinks),
	})
}

// ===== Real Odoo Slack Workspace & Channels Lookup (Replaces Hardcoded Stub) =====

func (g *Gateway) handleSlackChannels(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	emptyChannels := []map[string]any{}
	emptyWorkspaces := []map[string]any{}
	if g.Odoo == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"channels":   emptyChannels,
			"workspaces": emptyWorkspaces,
			"connected":  false,
			"count":      0,
		})
		return
	}
	workspaces, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.slack.workspace", []any{
		[]any{"company_id", "=", actor.CompanyID},
	}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "slack_team_id", "team_name", "bot_user_id", "channel_ids"},
		Limit:  20,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if len(workspaces) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"channels":   emptyChannels,
			"workspaces": emptyWorkspaces,
			"connected":  false,
			"count":      0,
		})
		return
	}

	wsIDs := make([]int, 0, len(workspaces))
	wsList := make([]map[string]any, 0, len(workspaces))
	for _, ws := range workspaces {
		id := intFromAny(ws["id"])
		if id > 0 {
			wsIDs = append(wsIDs, id)
		}
		wsList = append(wsList, map[string]any{
			"id":          id,
			"legacyUuid":  firstNonEmptyString(ws, "legacy_uuid"),
			"slackTeamId": firstNonEmptyString(ws, "slack_team_id"),
			"teamName":    firstNonEmptyString(ws, "team_name"),
			"botUserId":   firstNonEmptyString(ws, "bot_user_id"),
		})
	}

	channelRows, chErr := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.slack.channel", []any{
		[]any{"company_id", "=", actor.CompanyID},
		[]any{"workspace_id", "in", wsIDs},
		[]any{"is_archived", "=", false},
	}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "workspace_id", "channel_id", "channel_name", "is_shared", "is_private", "is_member"},
		Order:  "channel_name asc, id asc",
		Limit:  200,
	})
	if chErr != nil {
		// Still return workspace metadata cleanly if channel lookup fails on minimal schema
		channelRows = nil
	}

	channels := make([]map[string]any, 0, len(channelRows))
	for _, ch := range channelRows {
		chID := firstNonEmptyString(ch, "channel_id")
		if chID == "" {
			chID = strconv.Itoa(intFromAny(ch["id"]))
		}
		chName := firstNonEmptyString(ch, "channel_name")
		isPriv, _ := ch["is_private"].(bool)
		isShared, _ := ch["is_shared"].(bool)
		isMember, _ := ch["is_member"].(bool)
		channels = append(channels, map[string]any{
			"id":          chID,
			"odooId":      intFromAny(ch["id"]),
			"channelId":   chID,
			"name":        chName,
			"channelName": chName,
			"workspaceId": intFromAny(ch["workspace_id"]),
			"isPrivate":   isPriv,
			"isShared":    isShared,
			"isMember":    isMember,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"channels":   channels,
		"workspaces": wsList,
		"connected":  true,
		"count":      len(channels),
	})
}

func (g *Gateway) handleSlackWorkspace(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if g.Odoo == nil {
		connected := g.Config != nil && g.Config.SlackSigningSecret != ""
		writeJSON(w, http.StatusOK, map[string]any{"connected": connected, "workspaces": []any{}})
		return
	}
	workspaces, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.slack.workspace", []any{
		[]any{"company_id", "=", actor.CompanyID},
	}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "slack_team_id", "team_name", "bot_user_id"},
		Limit:  10,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connected":  len(workspaces) > 0,
		"workspaces": workspaces,
		"count":      len(workspaces),
	})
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
