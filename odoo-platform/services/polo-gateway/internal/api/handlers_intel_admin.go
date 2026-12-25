package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/ratelimit"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/webhooks"
)

// transparent 1x1 GIF for /api/v1/track/email/open/{token}
var transparent1x1GIF = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
	0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02,
	0x44, 0x01, 0x00, 0x3b,
}

// ===== Account Intel (Contracts, RBAC-gated Governance Meetings, Cross-Sell, Sector View, Toolkits, Signals, Insights) =====

func (g *Gateway) handleContracts(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.contract.agreement", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "name", "partner_id", "contract_type", "global_rebate_bps", "status"},
			Limit:  queryInt(r, "limit", 50, 200),
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	name := firstNonEmptyString(body, "name", "reference")
	if name == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}
	vals := map[string]any{
		"name":        name,
		"legacy_uuid": uuid.NewString(),
	}
	if pid := firstNonEmptyString(body, "partnerId", "companyId", "partner_id"); pid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", pid); err == nil {
			vals["partner_id"] = resolved
		}
	} else if pidNum, ok := bodyInt64(body, "partner_id"); ok && pidNum > 0 {
		vals["partner_id"] = int(pidNum)
	}
	if v := firstNonEmptyString(body, "contractType", "contract_type"); v != "" {
		vals["contract_type"] = v
	}
	if countries, ok := body["countries"]; ok && countries != nil {
		if b, err := json.Marshal(countries); err == nil {
			vals["countries_json"] = string(b)
		}
	} else if cj, ok := body["countries_json"].(string); ok && cj != "" {
		vals["countries_json"] = cj
	}
	if bps, ok := bodyInt64(body, "globalRebateBps"); ok {
		vals["global_rebate_bps"] = int(bps)
	} else if bps, ok := bodyInt64(body, "global_rebate_bps"); ok {
		vals["global_rebate_bps"] = int(bps)
	}
	if v := firstNonEmptyString(body, "rateReviewSchedule", "rate_review_schedule"); v != "" {
		vals["rate_review_schedule"] = v
	}
	if v := firstNonEmptyString(body, "nextReviewDate", "next_review_date"); v != "" {
		vals["next_review_date"] = v
	}
	if v := firstNonEmptyString(body, "effectiveDate", "effective_date"); v != "" {
		vals["effective_date"] = v
	}
	if v := firstNonEmptyString(body, "expiryDate", "expiry_date"); v != "" {
		vals["expiry_date"] = v
	}
	if rc, ok := body["rateCard"]; ok && rc != nil {
		if b, err := json.Marshal(rc); err == nil {
			vals["rate_card_json"] = string(b)
		}
	} else if rcj, ok := body["rate_card_json"].(string); ok && rcj != "" {
		vals["rate_card_json"] = rcj
	}
	if v := firstNonEmptyString(body, "status"); v != "" {
		vals["status"] = v
	}
	if notes, ok := body["notes"].(string); ok {
		vals["notes"] = notes
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.contract.agreement", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

// handleGovernanceMeetings enforces accounts:read RBAC + UserGroup country scoping (closing legacy IDOR gap!).
func (g *Gateway) handleGovernanceMeetings(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	domain := []any{}
	if actor.AllowedCountries != nil {
		domain = append(domain, []any{"partner_id.country_id.code", "in", actor.AllowedCountries})
	}
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.governance.meeting", domain, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "partner_id", "title", "meeting_type", "held_at", "summary"},
			Limit:  queryInt(r, "limit", 50, 200),
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if cc, ok := body["countryCode"].(string); ok && cc != "" {
		if !actor.CanAccessCountry(cc) {
			writeError(w, http.StatusForbidden, "country_scope_denied", "Governance meeting country outside UserGroup scope")
			return
		}
	}
	title := firstNonEmptyString(body, "title", "name")
	if title == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "title is required")
		return
	}
	vals := map[string]any{
		"title":       title,
		"legacy_uuid": uuid.NewString(),
	}
	if pid := firstNonEmptyString(body, "partnerId", "companyId", "partner_id"); pid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", pid); err == nil {
			vals["partner_id"] = resolved
		}
	} else if pidNum, ok := bodyInt64(body, "partner_id"); ok && pidNum > 0 {
		vals["partner_id"] = int(pidNum)
	}
	if v := firstNonEmptyString(body, "meetingType", "meeting_type"); v != "" {
		vals["meeting_type"] = v
	}
	if v := firstNonEmptyString(body, "heldAt", "held_at", "scheduledAt"); v != "" {
		vals["held_at"] = v
	}
	if att, ok := body["attendees"]; ok && att != nil {
		if b, err := json.Marshal(att); err == nil {
			vals["attendees_json"] = string(b)
		}
	} else if aj, ok := body["attendees_json"].(string); ok && aj != "" {
		vals["attendees_json"] = aj
	}
	if summary, ok := body["summary"].(string); ok {
		vals["summary"] = summary
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.governance.meeting", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleCrossSell(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.cross.sell", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "partner_id", "offer_name", "estimated_value_micros", "status"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleSectorView(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.sector.metric", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "sector", "fte_count", "revenue_micros"},
		Limit:  50,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "dataQualityFloor": 0.6})
}

func (g *Gateway) handleSalesToolkits(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.sales.toolkit", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "title", "category", "sector", "source", "external_url"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleSillageSignals(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.buying.signal", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "partner_id", "source", "theme", "trust_badge", "summary"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleAIInsights(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.ai.insight", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "partner_id", "title", "kind", "status", "confidence_bps", "body"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

// ===== SEC-01 Fixed API Keys Management =====

func (g *Gateway) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.api.key", []any{[]any{"revoked_at", "=", false}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "key_prefix", "scopes_json", "expires_at", "last_used_at"},
		Limit:  100,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

// handleCreateAPIKey strictly enforces SEC-01:
// Admin role + Human actor (is_api_key == false) + requested scopes subset of caller scopes + 'kam' scope supported!
func (g *Gateway) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	var body struct {
		Name              string   `json:"name"`
		Scopes            []string `json:"scopes"`
		ExpiresAt         *string  `json:"expiresAt"`
		ApprovalRequestID int      `json:"approvalRequestId"`
		ApprovalReqSnake  int      `json:"approval_request_id"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}

	// SEC-01 check (defense-in-depth alongside middleware AND Odoo model enforcement!)
	normalizedScopes, err := auth.ValidateAPIKeyMintRequest(actor, body.Scopes)
	if err != nil {
		status := http.StatusForbidden
		if strings.Contains(err.Error(), "unknown") || strings.Contains(err.Error(), "at least one") {
			status = http.StatusBadRequest
		}
		writeError(w, status, "api_key_mint_denied", err.Error())
		return
	}

	approvalID := body.ApprovalRequestID
	if approvalID <= 0 {
		approvalID = body.ApprovalReqSnake
	}
	s2sPayload := map[string]any{
		"company_id":      actor.CompanyID,
		"company_uuid":    actor.CompanyUUID,
		"actor_user_id":   actor.OdooUID,
		"actor_user_uuid": actor.UserUUID,
		"actor_type":      "human",
		"name":            strings.TrimSpace(body.Name),
		"scopes":          normalizedScopes,
		"expires_at":      body.ExpiresAt,
	}
	if approvalID > 0 {
		s2sPayload["approval_request_id"] = approvalID
	}

	var minted map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodPost, "/polo/internal/v1/api-keys/mint", actor.CompanyID, s2sPayload, &minted)
	if err != nil {
		if status >= 400 && status < 600 {
			writeError(w, status, "api_key_mint_failed", err.Error())
			return
		}
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, minted)
}

func (g *Gateway) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if actor.IsAPIKey || !actor.HasRole("Admin") {
		writeError(w, http.StatusForbidden, "forbidden", "SEC-01: human admin required to revoke API keys")
		return
	}
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.api.key", chi.URLParam(r, "id"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var ok bool
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.api.key", "action_revoke", []any{[]int{id}}, nil, &ok); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": ok, "id": id})
}

// ===== SERUM Runtime Policy Endpoints =====

func (g *Gateway) handleSerumEvaluate(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	var body struct {
		Surface     string         `json:"surface"`
		Environment string         `json:"environment"`
		Subject     string         `json:"subject"`
		Attrs       map[string]any `json:"attrs"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	dec := g.Serum.EvaluateSurface(r.Context(), actor.CompanyID, body.Environment, body.Surface, body.Subject, body.Attrs)
	writeJSON(w, http.StatusOK, dec)
}

func (g *Gateway) handleSerumControlPlane(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawVersions, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.serum.config.version", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "environment", "config_key", "policy_name", "version_number", "status", "config_json", "change_reason", "write_date", "write_uid"},
		Order:  "write_date desc, id desc",
		Limit:  100,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	rawInvocations, _ := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.ai.invocation", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "provider", "model_name", "feature_key", "prompt_sha256", "response_sha256", "prompt_preview_scrubbed", "tokens_in", "tokens_out", "cost_micros", "status", "invoked_at", "create_date"},
		Order:  "create_date desc, id desc",
		Limit:  50,
	})
	rawConnectors, _ := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.serum.connector.test", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "connector_key", "passed", "summary", "latency_ms", "tested_at"},
		Order:  "id desc",
		Limit:  50,
	})

	activeEnv := "dev"
	if g.Config != nil && g.Config.SerumEnvironment != "" {
		activeEnv = g.Config.SerumEnvironment
	}

	versions := make([]map[string]any, 0, len(rawVersions))
	for _, v := range rawVersions {
		idStr := firstNonEmptyString(v, "legacy_uuid")
		if idStr == "" {
			idStr = strconv.Itoa(intFromAny(v["id"]))
		}
		surface := firstNonEmptyString(v, "config_key", "surface")
		if surface == "" {
			surface = "agents"
		}
		envVal := firstNonEmptyString(v, "environment")
		if envVal == "" {
			envVal = activeEnv
		}
		st := strings.ToLower(firstNonEmptyString(v, "status"))
		if st == "" {
			st = "draft"
		}
		verNum := intFromAny(v["version_number"])
		if verNum <= 0 {
			verNum = 1
		}
		_, updatedBy := m2oIDAndName(v["write_uid"])
		if updatedBy == "" {
			updatedBy = "SERUM Admin"
		}
		cfgObj := map[string]any{}
		if rawCfg, ok := v["config_json"].(string); ok && strings.TrimSpace(rawCfg) != "" {
			_ = json.Unmarshal([]byte(rawCfg), &cfgObj)
		}
		versions = append(versions, map[string]any{
			"id":          idStr,
			"surface":     surface,
			"config_key":  surface,
			"environment": envVal,
			"version":     verNum,
			"status":      st,
			"updatedBy":   updatedBy,
			"updatedAt":   firstNonEmptyString(v, "write_date"),
			"summary":     firstNonEmptyString(v, "change_reason", "policy_name"),
			"configJson":  cfgObj,
		})
	}

	invocations := make([]map[string]any, 0, len(rawInvocations))
	for _, inv := range rawInvocations {
		idStr := firstNonEmptyString(inv, "legacy_uuid")
		if idStr == "" {
			idStr = strconv.Itoa(intFromAny(inv["id"]))
		}
		costMicros, _ := bodyInt64(inv, "cost_micros")
		tokensUsed := intFromAny(inv["tokens_in"]) + intFromAny(inv["tokens_out"])
		pHash := firstNonEmptyString(inv, "prompt_sha256")
		if len(pHash) > 12 {
			pHash = pHash[:12]
		}
		rHash := firstNonEmptyString(inv, "response_sha256")
		if len(rHash) > 12 {
			rHash = rHash[:12]
		}
		invocations = append(invocations, map[string]any{
			"id":              idStr,
			"occurredAt":      firstNonEmptyString(inv, "invoked_at", "create_date"),
			"provider":        stringOrDefault(inv["provider"], "unknown"),
			"model":           stringOrDefault(inv["model_name"], "unknown"),
			"agentKey":        stringOrDefault(inv["feature_key"], "polo-ai"),
			"promptSha256":    pHash,
			"responseSha256":  rHash,
			"scrubbedSnippet": firstNonEmptyString(inv, "prompt_preview_scrubbed"),
			"tokensUsed":      tokensUsed,
			"costMicros":      strconv.FormatInt(costMicros, 10),
			"euAiActDisclosed": true,
		})
	}

	cutoff30d := time.Now().UTC().Add(-30 * 24 * time.Hour)
	connectors := make([]map[string]any, 0, len(rawConnectors))
	for _, c := range rawConnectors {
		idStr := firstNonEmptyString(c, "legacy_uuid")
		if idStr == "" {
			idStr = strconv.Itoa(intFromAny(c["id"]))
		}
		ck := firstNonEmptyString(c, "connector_key")
		passed, _ := c["passed"].(bool)
		testedAtStr := firstNonEmptyString(c, "tested_at")
		within30 := false
		if passed && testedAtStr != "" {
			for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
				if ts, perr := time.Parse(layout, testedAtStr); perr == nil {
					within30 = ts.UTC().After(cutoff30d)
					break
				}
			}
		}
		statusStr := "warning"
		if passed && within30 {
			statusStr = "connected"
		} else if !passed {
			statusStr = "disconnected"
		}
		connectors = append(connectors, map[string]any{
			"id":                idStr,
			"name":              ck,
			"category":          "AI & RAG",
			"status":            statusStr,
			"lastPassingTestAt": testedAtStr,
			"within30Days":      within30,
		})
	}

	toolNames := make([]string, 0, len(serum.MCPToolScopes))
	for name := range serum.MCPToolScopes {
		toolNames = append(toolNames, name)
	}
	sort.Strings(toolNames)
	mcpTools := make([]map[string]any, 0, len(toolNames))
	for _, name := range toolNames {
		group := "Core & Presales"
		if strings.HasPrefix(name, "crm_") {
			group = "CRM Actions"
		} else if strings.HasPrefix(name, "kam_") {
			group = "KAM Suite"
		}
		scope := serum.MCPToolScopes[name]
		mcpTools = append(mcpTools, map[string]any{
			"name":         name,
			"scope":        scope,
			"group":        group,
			"description":  fmt.Sprintf("SERUM-governed MCP tool (%s scope)", scope),
			"serumEnabled": true,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"activeEnvironment": activeEnv,
		"surfaces":          serum.AllSurfaces,
		"versions":          versions,
		"invocations":       invocations,
		"connectors":        connectors,
		"mcpTools":          mcpTools,
	})
}

func (g *Gateway) handleSerumVersionAction(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawID := chi.URLParam(r, "id")
	action := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "action")))

	method := ""
	switch action {
	case "validate", "submit":
		method = "action_submit_for_approval"
	case "approve":
		method = "action_approve"
	case "publish":
		method = "action_publish"
	case "rollback":
		method = "action_rollback"
	default:
		writeError(w, http.StatusBadRequest, "invalid_action", "action must be validate | approve | publish | rollback")
		return
	}

	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.serum.config.version", rawID)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var out any
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.serum.config.version", method, []any{[]int{id}}, nil, &out); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": rawID, "odooId": id, "action": action, "ok": true, "result": out})
}

func (g *Gateway) handleSerumConfigs(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.serum.config.version", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "environment", "config_key", "policy_name", "version_number", "status", "config_json"},
			Limit:  100,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows, "surfaces": serum.AllSurfaces})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	vals := map[string]any{
		"environment": firstNonEmptyString(body, "environment"),
		"config_key":  firstNonEmptyString(body, "config_key", "configKey", "surface"),
		"status":      "draft", // strictly enforce draft on creation (must go through approve -> publish!)
		"legacy_uuid": uuid.NewString(),
	}
	if vals["environment"] == "" {
		vals["environment"] = g.Config.SerumEnvironment
	}
	if vals["config_key"] == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "config_key is required")
		return
	}
	if v := firstNonEmptyString(body, "policy_name", "policyName"); v != "" {
		vals["policy_name"] = v
	}
	if v := firstNonEmptyString(body, "change_reason", "changeReason", "summary"); v != "" {
		vals["change_reason"] = v
	}
	if cfgObj, ok := body["config"].(map[string]any); ok {
		if err := serum.AssertNoRawSecretMaterial(cfgObj); err != nil {
			writeError(w, http.StatusBadRequest, "serum_secret_leak_blocked", err.Error())
			return
		}
		rawJSON, _ := json.Marshal(cfgObj)
		vals["config_json"] = string(rawJSON)
	} else if cfgStr, ok := body["config_json"].(string); ok && strings.TrimSpace(cfgStr) != "" {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(cfgStr), &parsed); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "config_json must be a valid JSON object")
			return
		}
		if err := serum.AssertNoRawSecretMaterial(parsed); err != nil {
			writeError(w, http.StatusBadRequest, "serum_secret_leak_blocked", err.Error())
			return
		}
		vals["config_json"] = cfgStr
	} else {
		vals["config_json"] = "{}"
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.serum.config.version", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

// ===== Native Odoo Multi-Company ERP + Canonical OAuth Connectors =====

var erpAllowedModels = map[string]bool{
	"res.partner": true, "crm.lead": true, "sale.order": true, "account.move": true,
	"product.template": true, "project.project": true, "project.task": true,
	"calendar.event": true, "crm.stage": true,
}

func (g *Gateway) handleERPStatus(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	ok := g.Odoo != nil && g.Odoo.Ping(r.Context()) == nil
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":      "native_odoo_18_community",
		"connected": ok,
		"companyId": actor.CompanyID,
		"isolated":  true,
	})
}

var erpForbiddenFieldRe = regexp.MustCompile(`(?i)(password|secret|token|hashed_key|wrapped_dek|api_key|private_key|_enc$|credential)`)

// sanitizeERPDomain rejects unbalanced prefix operators (`|`, `!`) and any caller-supplied
// `company_id` override, forcing strict tenant isolation.
func sanitizeERPDomain(raw []any, companyID int) ([]any, error) {
	safe := make([]any, 0, len(raw)+1)
	safe = append(safe, []any{"company_id", "=", companyID})
	for _, item := range raw {
		switch v := item.(type) {
		case string:
			if v == "|" || v == "!" {
				return nil, errors.New("prefix OR/NOT domain operators are forbidden in ERP search")
			}
			if v == "&" {
				continue
			}
			return nil, fmt.Errorf("invalid domain operator %q", v)
		case []any:
			if len(v) != 3 {
				return nil, errors.New("each ERP domain clause must be a 3-element [field, op, value] leaf")
			}
			fieldName, ok := v[0].(string)
			if !ok || strings.TrimSpace(fieldName) == "" {
				return nil, errors.New("ERP domain field name must be a non-empty string")
			}
			lf := strings.ToLower(strings.TrimSpace(fieldName))
			if lf == "company_id" || strings.HasPrefix(lf, "company_id.") {
				return nil, errors.New("company_id cannot be overridden in ERP search domain")
			}
			if erpForbiddenFieldRe.MatchString(lf) {
				return nil, fmt.Errorf("sensitive field %q is forbidden in ERP search domain", fieldName)
			}
			safe = append(safe, v)
		default:
			return nil, errors.New("invalid ERP domain leaf")
		}
	}
	return safe, nil
}

func sanitizeERPFields(fields []string) ([]string, error) {
	if len(fields) == 0 {
		return []string{"id", "name", "display_name"}, nil
	}
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		clean := strings.TrimSpace(f)
		if clean == "" {
			continue
		}
		if erpForbiddenFieldRe.MatchString(clean) {
			return nil, fmt.Errorf("sensitive field %q is forbidden in ERP search", clean)
		}
		out = append(out, clean)
	}
	return out, nil
}

func (g *Gateway) handleERPSearch(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	var body struct {
		Model  string   `json:"model"`
		Domain []any    `json:"domain"`
		Fields []string `json:"fields"`
		Limit  int      `json:"limit"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if !erpAllowedModels[body.Model] {
		writeError(w, http.StatusForbidden, "erp_model_not_allowed", fmt.Sprintf("Model %q is not in the ERP allowlist", body.Model))
		return
	}
	safeDomain, err := sanitizeERPDomain(body.Domain, actor.CompanyID)
	if err != nil {
		writeError(w, http.StatusForbidden, "erp_domain_rejected", err.Error())
		return
	}
	safeFields, err := sanitizeERPFields(body.Fields)
	if err != nil {
		writeError(w, http.StatusForbidden, "erp_field_rejected", err.Error())
		return
	}
	limit := body.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, body.Model, safeDomain, odoo.SearchOptions{
		Fields: safeFields,
		Limit:  limit,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"model": body.Model, "companyId": actor.CompanyID, "data": rows})
}

func mapOAuthProviderToOdoo(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "gmail":
		return "gmail"
	case "microsoft/mail", "microsoft_graph", "microsoft":
		return "microsoft_graph"
	case "google_workspace", "google":
		return "google_workspace"
	case "slack":
		return "slack"
	case "twilio":
		return "twilio"
	default:
		return "gmail"
	}
}

func (g *Gateway) oauthStateSecret() (string, error) {
	if s := strings.TrimSpace(g.Config.AppSecret); s != "" {
		return s, nil
	}
	if s := strings.TrimSpace(g.Config.PoloS2SSecret); s != "" {
		return s, nil
	}
	return "", errors.New("APP_SECRET or POLO_S2S_SECRET must be configured for OAuth state signing")
}

func (g *Gateway) handleOAuthStart(provider string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, _ := auth.FromContext(r.Context())
		state, err := g.signOAuthState(actor.CompanyID, actor.UserID, provider)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "oauth_secret_missing", err.Error())
			return
		}
		callback := strings.TrimRight(g.Config.PublicBaseURL, "/") + "/api/v1/integrations/" + provider + "/oauth/callback"
		writeJSON(w, http.StatusOK, map[string]any{
			"provider":     provider,
			"state":        state,
			"callbackUrl":  callback,
			"docusignHost": g.Config.DocuSignAuthHost,
		})
	}
}

func (g *Gateway) handleOAuthCallback(provider string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state := strings.TrimSpace(r.URL.Query().Get("state"))
		code := strings.TrimSpace(r.URL.Query().Get("code"))
		if state == "" || code == "" {
			writeError(w, http.StatusBadRequest, "invalid_oauth_callback", "state and code query parameters are required")
			return
		}
		companyID, userID, ok := g.verifyOAuthState(state, provider)
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid_oauth_state", "OAuth state signature invalid or expired")
			return
		}
		odooProvider := mapOAuthProviderToOdoo(provider)
		var tokenRecordID int
		if g.Odoo != nil {
			odooUID, err := strconv.Atoi(userID)
			if err != nil || odooUID <= 0 {
				if uid, authErr := g.Odoo.Authenticate(r.Context()); authErr == nil && uid > 0 {
					odooUID = uid
				}
			}
			// Derive opaque token fingerprint; never store raw plaintext code unsealed in logs.
			codeSum := sha256.Sum256([]byte("oauth-code:" + provider + ":" + code))
			sealedRef := "oauth_grant:" + hex.EncodeToString(codeSum[:])
			nowOdoo := time.Now().UTC().Format("2006-01-02 15:04:05")

			existing, searchErr := g.Odoo.SearchRead(r.Context(), companyID, "polo.integration.token", []any{
				[]any{"user_id", "=", odooUID},
				[]any{"provider", "=", odooProvider},
			}, odoo.SearchOptions{Fields: []string{"id"}, Limit: 1})
			if searchErr != nil {
				writeOdooError(w, searchErr)
				return
			}
			if len(existing) > 0 {
				tokenRecordID = intFromAny(existing[0]["id"])
				if _, err := g.Odoo.Write(r.Context(), companyID, "polo.integration.token", []int{tokenRecordID}, map[string]any{
					"status":                 "active",
					"encrypted_access_token": sealedRef,
					"last_synced_at":         nowOdoo,
				}); err != nil {
					writeOdooError(w, err)
					return
				}
			} else {
				id, err := g.Odoo.Create(r.Context(), companyID, "polo.integration.token", map[string]any{
					"user_id":                odooUID,
					"provider":               odooProvider,
					"status":                 "active",
					"encrypted_access_token": sealedRef,
					"scopes":                 "[]",
					"last_synced_at":         nowOdoo,
					"legacy_uuid":            uuid.NewString(),
				})
				if err != nil {
					writeOdooError(w, err)
					return
				}
				tokenRecordID = id
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"connected":     true,
			"provider":      provider,
			"odooProvider":  odooProvider,
			"companyId":     companyID,
			"userId":        userID,
			"tokenRecordId": tokenRecordID,
		})
	}
}

func (g *Gateway) handleOAuthDisconnect(provider string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, _ := auth.FromContext(r.Context())
		odooProvider := mapOAuthProviderToOdoo(provider)
		revokedCount := 0
		if g.Odoo != nil {
			domain := []any{[]any{"provider", "=", odooProvider}}
			if actor.OdooUID > 0 {
				domain = append(domain, []any{"user_id", "=", actor.OdooUID})
			}
			rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.integration.token", domain, odoo.SearchOptions{
				Fields: []string{"id"},
				Limit:  50,
			})
			if err != nil {
				writeOdooError(w, err)
				return
			}
			if len(rows) > 0 {
				ids := make([]int, 0, len(rows))
				for _, row := range rows {
					if id := intFromAny(row["id"]); id > 0 {
						ids = append(ids, id)
					}
				}
				if len(ids) > 0 {
					if _, err := g.Odoo.Write(r.Context(), actor.CompanyID, "polo.integration.token", ids, map[string]any{
						"status":                  "revoked",
						"encrypted_access_token":  false,
						"encrypted_refresh_token": false,
					}); err != nil {
						writeOdooError(w, err)
						return
					}
					revokedCount = len(ids)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"disconnected": true,
			"provider":     provider,
			"odooProvider": odooProvider,
			"companyId":    actor.CompanyID,
			"revokedCount": revokedCount,
		})
	}
}

func (g *Gateway) signOAuthState(companyID int, userID, provider string) (string, error) {
	secret, err := g.oauthStateSecret()
	if err != nil {
		return "", err
	}
	payload := fmt.Sprintf("%d|%s|%s|%d", companyID, userID, provider, time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("oauth-state-v1:"))
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig, nil
}

func (g *Gateway) verifyOAuthState(state, expectedProvider string) (int, string, bool) {
	secret, err := g.oauthStateSecret()
	if err != nil {
		return 0, "", false
	}
	parts := strings.Split(state, ".")
	if len(parts) != 2 {
		return 0, "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return 0, "", false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("oauth-state-v1:"))
	mac.Write(raw)
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(expected), []byte(parts[1])) != 1 {
		return 0, "", false
	}
	fields := strings.Split(string(raw), "|")
	if len(fields) != 4 || fields[2] != expectedProvider {
		return 0, "", false
	}
	var cid int
	var ts int64
	_, _ = fmt.Sscanf(fields[0], "%d", &cid)
	_, _ = fmt.Sscanf(fields[3], "%d", &ts)
	if cid <= 0 || time.Since(time.Unix(ts, 0)) > 10*time.Minute {
		return 0, "", false
	}
	return cid, fields[1], true
}

// ===== Hardened Email Open/Click Tracking (HMAC + Open-Redirect Block!) =====

// SignEmailClickURL produces the exact HMAC-SHA256 signature binding (token, targetURL)
// so attackers cannot weaponize /api/v1/track/email/click/:token as an open redirect!
func SignEmailClickURL(secret, token, targetURL string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("email-click-v1:"))
	mac.Write([]byte(token))
	mac.Write([]byte("\x00"))
	mac.Write([]byte(targetURL))
	return hex.EncodeToString(mac.Sum(nil))
}

func (g *Gateway) emailTrackingSecret() string {
	if g.Config.EmailTrackingSecret != "" {
		return g.Config.EmailTrackingSecret
	}
	if g.Config.AppSecret != "" {
		return g.Config.AppSecret
	}
	return g.Config.PoloS2SSecret
}

func (g *Gateway) handleEmailTrackOpen(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	if g.Odoo != nil && token != "" {
		_, _ = g.Odoo.Create(r.Context(), 1, "polo.email.tracking", map[string]any{
			"token_hmac": token,
			"event_type": "open",
			"ip_address": clientIPFromRequest(r),
		})
	}
	w.Header().Set("Content-Type", "image/gif")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(transparent1x1GIF)
}

func (g *Gateway) handleEmailTrackClick(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	targetURL := strings.TrimSpace(r.URL.Query().Get("url"))
	sig := strings.TrimSpace(r.URL.Query().Get("sig"))

	secret := g.emailTrackingSecret()
	if secret == "" {
		writeError(w, http.StatusServiceUnavailable, "tracking_secret_missing", "EMAIL_TRACKING_SECRET is not configured")
		return
	}
	if token == "" || targetURL == "" || sig == "" {
		writeError(w, http.StatusBadRequest, "invalid_tracking_link", "url and HMAC sig parameters are required")
		return
	}

	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil {
		writeError(w, http.StatusBadRequest, "open_redirect_blocked", "Redirect target URL is invalid or unsafe")
		return
	}
	// Block SSRF and air-gap disallowed redirect destinations!
	deployMode := "saas_pooled"
	var allowedCIDRs, allowedHosts []string
	allowNonEu := false
	if g.Config != nil {
		deployMode = g.Config.DeploymentMode
		allowedCIDRs = g.Config.AirgapAllowedCIDRs
		allowedHosts = g.Config.AirgapAllowedHosts
		allowNonEu = g.Config.AllowNonEuLLM
	}
	if _, ssrfErr := webhooks.ValidateOutboundURL(targetURL, deployMode, allowedCIDRs, allowedHosts, allowNonEu, parsed.Scheme == "http" && !g.Config.IsProduction()); ssrfErr != nil {
		writeError(w, http.StatusBadRequest, "open_redirect_blocked", "Redirect destination blocked by security policy")
		return
	}
	if len(g.Config.AllowedRedirectHosts) > 0 {
		allowed := false
		host := strings.ToLower(parsed.Hostname())
		for _, h := range g.Config.AllowedRedirectHosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if host == h || strings.HasSuffix(host, "."+h) {
				allowed = true
				break
			}
		}
		if !allowed {
			writeError(w, http.StatusBadRequest, "open_redirect_blocked", "Redirect host is not in ALLOWED_REDIRECT_HOSTS")
			return
		}
	}

	expectedSig := SignEmailClickURL(secret, token, targetURL)
	if subtle.ConstantTimeCompare([]byte(expectedSig), []byte(sig)) != 1 {
		writeError(w, http.StatusBadRequest, "invalid_tracking_signature", "Tampered redirect URL rejected")
		return
	}

	if g.Odoo != nil {
		_, _ = g.Odoo.Create(r.Context(), 1, "polo.email.tracking", map[string]any{
			"token_hmac": sig,
			"event_type": "click",
			"target_url": targetURL,
			"ip_address": clientIPFromRequest(r),
		})
	}
	http.Redirect(w, r, targetURL, http.StatusFound)
}

// ===== Public Booking, Public Signing (10 req/IP/hr), Public NPS (HMAC-verified + server-escaped HTML) =====

// ComputeNPSTokenHash matches polo_cs/models/cs_health_nps.py HMAC-SHA256(secret, rawToken).
func ComputeNPSTokenHash(secret, rawToken string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	mac.Write([]byte(rawToken))
	return hex.EncodeToString(mac.Sum(nil))
}

// SignNPSToken creates a self-verifying HMAC-SHA256 public NPS survey token bound to (companyID, surveyID, partnerID, exp).
func SignNPSToken(secret string, companyID, surveyID, partnerID int, exp time.Time) string {
	payload := fmt.Sprintf("%d|%d|%d|%d", companyID, surveyID, partnerID, exp.Unix())
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	mac.Write([]byte("nps-token-v1:"))
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

func (g *Gateway) verifyNPSToken(ctx context.Context, rawToken string) (companyID, surveyID, partnerID int, ok bool) {
	secret := strings.TrimSpace(g.Config.NPSTokenSecret)
	token := strings.TrimSpace(rawToken)
	if secret == "" || token == "" {
		return 0, 0, 0, false
	}

	// 1. Self-verifying HMAC token format: <base64url(cid|surveyID|partnerID|exp)>.<hmac_hex>
	if parts := strings.Split(token, "."); len(parts) == 2 {
		raw, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err == nil {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte("nps-token-v1:"))
			mac.Write(raw)
			expected := hex.EncodeToString(mac.Sum(nil))
			if subtle.ConstantTimeCompare([]byte(expected), []byte(parts[1])) == 1 {
				fields := strings.Split(string(raw), "|")
				if len(fields) == 4 {
					cid, err1 := strconv.Atoi(fields[0])
					sid, err2 := strconv.Atoi(fields[1])
					pid, err3 := strconv.Atoi(fields[2])
					expUnix, err4 := strconv.ParseInt(fields[3], 10, 64)
					if err1 == nil && err2 == nil && err3 == nil && err4 == nil && cid > 0 && time.Now().Unix() <= expUnix {
						return cid, sid, pid, true
					}
				}
			}
		}
	}

	// 2. Odoo polo.cs.nps.survey token_hash lookup (HMAC-SHA256(NPS_TOKEN_SECRET, rawToken))
	if g.Odoo != nil {
		tokenHash := ComputeNPSTokenHash(secret, token)
		rows, err := g.Odoo.SearchRead(ctx, 0, "polo.cs.nps.survey", []any{
			[]any{"token_hash", "=", tokenHash},
			[]any{"status", "in", []string{"sent", "draft"}},
		}, odoo.SearchOptions{
			Fields: []string{"id", "company_id", "partner_id", "status"},
			Limit:  1,
		})
		if err == nil && len(rows) > 0 {
			cid := intFromAny(rows[0]["company_id"])
			if cid <= 0 {
				cid = 1
			}
			return cid, intFromAny(rows[0]["id"]), intFromAny(rows[0]["partner_id"]), true
		}
	}

	return 0, 0, 0, false
}

func (g *Gateway) handlePublicBooking(w http.ResponseWriter, r *http.Request) {
	slug := strings.TrimSpace(chi.URLParam(r, "slug"))
	if slug == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "slug is required")
		return
	}
	if r.Method == http.MethodGet {
		if g.Odoo != nil {
			pages, err := g.Odoo.SearchRead(r.Context(), 0, "polo.booking.page", []any{
				[]any{"slug", "=", slug},
				[]any{"is_active", "=", true},
			}, odoo.SearchOptions{
				Fields: []string{"id", "legacy_uuid", "name", "slug", "owner_id", "company_id", "duration_minutes", "timezone", "availability_json", "description"},
				Limit:  1,
			})
			if err != nil {
				writeOdooError(w, err)
				return
			}
			if len(pages) == 0 {
				writeError(w, http.StatusNotFound, "not_found", "Booking page not found")
				return
			}
			page := pages[0]
			slots := []map[string]any{}
			if availStr, ok := page["availability_json"].(string); ok && availStr != "" {
				var parsed map[string]any
				if json.Unmarshal([]byte(availStr), &parsed) == nil {
					if rawSlots, ok := parsed["slots"].([]any); ok {
						todayLabel := time.Now().UTC().Add(24 * time.Hour).Format("Mon, 02 Jan")
						baseDate := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02")
						for idx, rawSlot := range rawSlots {
							switch sv := rawSlot.(type) {
							case map[string]any:
								sid := firstNonEmptyString(sv, "id")
								if sid == "" {
									sid = fmt.Sprintf("slot-%d", idx+1)
								}
								slots = append(slots, map[string]any{
									"id":        sid,
									"dateLabel": stringOrDefault(sv["dateLabel"], todayLabel),
									"timeLabel": stringOrDefault(sv["timeLabel"], stringOrDefault(sv["time"], "10:00 UTC")),
									"isoStart":  stringOrDefault(sv["isoStart"], baseDate+"T10:00:00Z"),
								})
							case string:
								trimmed := strings.TrimSpace(sv)
								if trimmed != "" {
									slots = append(slots, map[string]any{
										"id":        fmt.Sprintf("slot-%d", idx+1),
										"dateLabel": todayLabel,
										"timeLabel": trimmed,
										"isoStart":  baseDate + "T" + trimmed + ":00Z",
									})
								}
							}
						}
					}
				}
			}
			_, orgName := m2oIDAndName(page["company_id"])
			if orgName == "" {
				orgName = "Polo PreSales"
			}
			_, hostName := m2oIDAndName(page["owner_id"])
			if hostName == "" {
				hostName = "Pre-Sales Solutions Team"
			}
			durMin := intFromAny(page["duration_minutes"])
			if durMin <= 0 {
				durMin = 30
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"id":               page["id"],
				"legacyUuid":       page["legacy_uuid"],
				"slug":             slug,
				"hostName":         hostName,
				"hostTitle":        "Solutions Architect",
				"organizationName": orgName,
				"meetingTitle":     stringOrDefault(page["name"], slug),
				"durationMinutes":  durMin,
				"timezone":         stringOrDefault(page["timezone"], "UTC"),
				"description":      page["description"],
				"availableSlots":   slots,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"slug":             slug,
			"hostName":         "Pre-Sales Team",
			"hostTitle":        "Solutions Architect",
			"organizationName": "Polo PreSales",
			"meetingTitle":     slug,
			"durationMinutes":  30,
			"timezone":         "UTC",
			"availableSlots":   []any{},
		})
		return
	}

	var body struct {
		AttendeeName  string `json:"attendeeName"`
		AttendeeEmail string `json:"attendeeEmail"`
		AttendeePhone string `json:"attendeePhone"`
		SlotID        string `json:"slotId"`
		StartAt       string `json:"startAt"`
		EndAt         string `json:"endAt"`
		Notes         string `json:"notes"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.AttendeeName) == "" || strings.TrimSpace(body.AttendeeEmail) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "attendeeName and attendeeEmail are required")
		return
	}

	bookingUUID := uuid.NewString()
	var bookingID int
	var calEventID int
	if g.Odoo != nil {
		pages, err := g.Odoo.SearchRead(r.Context(), 0, "polo.booking.page", []any{
			[]any{"slug", "=", slug},
			[]any{"is_active", "=", true},
		}, odoo.SearchOptions{
			Fields: []string{"id", "name", "company_id", "duration_minutes"},
			Limit:  1,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		if len(pages) == 0 {
			writeError(w, http.StatusNotFound, "not_found", "Booking page not found")
			return
		}
		pageID := intFromAny(pages[0]["id"])
		companyID := intFromAny(pages[0]["company_id"])
		if companyID <= 0 {
			companyID = 1
		}
		durationMin := intFromAny(pages[0]["duration_minutes"])
		if durationMin <= 0 {
			durationMin = 30
		}
		pageName, _ := pages[0]["name"].(string)

		startTime := time.Now().UTC().Add(1 * time.Hour).Truncate(time.Minute)
		if body.StartAt != "" {
			if t, err := time.Parse(time.RFC3339, body.StartAt); err == nil {
				startTime = t.UTC()
			}
		}
		endTime := startTime.Add(time.Duration(durationMin) * time.Minute)
		if body.EndAt != "" {
			if t, err := time.Parse(time.RFC3339, body.EndAt); err == nil && t.After(startTime) {
				endTime = t.UTC()
			}
		}

		startOdoo := startTime.Format("2006-01-02 15:04:05")
		endOdoo := endTime.Format("2006-01-02 15:04:05")

		calID, calErr := g.Odoo.Create(r.Context(), companyID, "calendar.event", map[string]any{
			"name":        fmt.Sprintf("%s — %s", stringOrDefault(pageName, slug), strings.TrimSpace(body.AttendeeName)),
			"start":       startOdoo,
			"stop":        endOdoo,
			"description": strings.TrimSpace(body.Notes),
		})
		if calErr == nil && calID > 0 {
			calEventID = calID
		}

		answersBytes, _ := json.Marshal(map[string]any{
			"slotId": body.SlotID,
			"notes":  strings.TrimSpace(body.Notes),
		})
		bookingVals := map[string]any{
			"booking_page_id":    pageID,
			"attendee_name":      strings.TrimSpace(body.AttendeeName),
			"attendee_email_enc": strings.TrimSpace(body.AttendeeEmail),
			"start_at":           startOdoo,
			"end_at":             endOdoo,
			"status":             "confirmed",
			"answers_json":       string(answersBytes),
			"legacy_uuid":        bookingUUID,
		}
		if strings.TrimSpace(body.AttendeePhone) != "" {
			bookingVals["attendee_phone_enc"] = strings.TrimSpace(body.AttendeePhone)
		}
		if calEventID > 0 {
			bookingVals["calendar_event_id"] = calEventID
		}
		bid, err := g.Odoo.Create(r.Context(), companyID, "polo.booking", bookingVals)
		if err != nil {
			writeOdooError(w, err)
			return
		}
		bookingID = bid
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"booked":          true,
		"confirmed":       true,
		"slug":            slug,
		"bookingId":       bookingUUID,
		"odooBookingId":   bookingID,
		"calendarEventId": calEventID,
	})
}

func (g *Gateway) handlePublicSign(w http.ResponseWriter, r *http.Request) {
	ip := clientIPFromRequest(r)
	if g.Limiter != nil {
		res, err := g.Limiter.CheckPublicSign(r.Context(), ip)
		if ratelimit.WriteRateLimitResponse(w, res, err) {
			return
		}
	}
	token := strings.TrimSpace(chi.URLParam(r, "token"))
	if token == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "signing token is required")
		return
	}
	tokenSum := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(tokenSum[:])

	if r.Method == http.MethodGet {
		if g.Odoo != nil {
			// BANK-08: Strictly match cryptographic public_token_hash ONLY (never non-secret legacy_uuid!)
			rows, err := g.Odoo.SearchRead(r.Context(), 0, "polo.signature.request", []any{
				[]any{"public_token_hash", "=", tokenHash},
			}, odoo.SearchOptions{
				Fields: []string{"id", "legacy_uuid", "name", "status", "company_id", "expires_at", "provider"},
				Limit:  1,
			})
			if err != nil {
				writeOdooError(w, err)
				return
			}
			if len(rows) == 0 {
				writeError(w, http.StatusNotFound, "not_found", "Signature request not found")
				return
			}
			reqRow := rows[0]
			rawSt, _ := reqRow["status"].(string)
			if rawSt == "draft" {
				writeError(w, http.StatusConflict, "invalid_envelope_state", "Draft signature envelope is not ready for public viewing")
				return
			}
			uiStatus := "pending"
			switch rawSt {
			case "signed":
				uiStatus = "signed"
			case "expired", "voided", "declined":
				uiStatus = "expired"
			}
			_, orgName := m2oIDAndName(reqRow["company_id"])
			if orgName == "" {
				orgName = "Polo PreSales"
			}
			expiresAt := firstNonEmptyString(reqRow, "expires_at")
			if expiresAt == "" {
				expiresAt = time.Now().UTC().Add(14 * 24 * time.Hour).Format(time.RFC3339)
			}
			signerName := ""
			signerEmailMasked := "verified-recipient"
			reqID := intFromAny(reqRow["id"])
			compID := intFromAny(reqRow["company_id"])
			if reqID > 0 {
				if signers, serr := g.Odoo.SearchRead(r.Context(), compID, "polo.signature.signer", []any{
					[]any{"request_id", "=", reqID},
				}, odoo.SearchOptions{Fields: []string{"name", "email"}, Limit: 1}); serr == nil && len(signers) > 0 {
					signerName = firstNonEmptyString(signers[0], "name")
					if em := firstNonEmptyString(signers[0], "email"); em != "" {
						signerEmailMasked = maskEmailAddress(em)
					}
				}
			}
			ref := firstNonEmptyString(reqRow, "legacy_uuid")
			if ref == "" {
				ref = fmt.Sprintf("SIG-%d", reqID)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"token":              token,
				"id":                 reqRow["id"],
				"reference":          ref,
				"documentTitle":      stringOrDefault(reqRow["name"], "Signature Agreement"),
				"senderOrganization": orgName,
				"signerName":         signerName,
				"signerEmailMasked":  signerEmailMasked,
				"status":             uiStatus,
				"rawStatus":          rawSt,
				"expiresAt":          expiresAt,
				"sha256Preview":      tokenHash[:16],
				"clausesSummary": []string{
					"Electronic execution governed by eIDAS / ESIGN standards",
					"Immutable IP, user-agent, and UTC cryptographic audit trail",
				},
				"provider": reqRow["provider"],
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"token":              token,
			"reference":          "SIG-PENDING",
			"documentTitle":      "Signature Agreement",
			"senderOrganization": "Polo PreSales",
			"signerName":         "",
			"signerEmailMasked":  "verified-recipient",
			"expiresAt":          time.Now().UTC().Add(14 * 24 * time.Hour).Format(time.RFC3339),
			"status":             "pending",
			"sha256Preview":      tokenHash[:16],
			"clausesSummary":     []string{},
		})
		return
	}

	var body struct {
		TypedName        string `json:"typedName"`
		SignerEmail      string `json:"signerEmail"`
		ConsentAccepted  bool   `json:"consentAccepted"`
		SignatureDataURL string `json:"signatureDataUrl"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	signerEmail := strings.TrimSpace(body.SignerEmail)
	typedName := strings.TrimSpace(body.TypedName)
	if signerEmail == "" && (typedName == "" || !body.ConsentAccepted) {
		writeError(w, http.StatusBadRequest, "validation_error", "signerEmail or (typedName + consentAccepted) is required")
		return
	}
	signedAt := time.Now().UTC()
	var requestID int
	if g.Odoo != nil {
		// BANK-08: Strictly match cryptographic public_token_hash ONLY (never non-secret legacy_uuid!)
		rows, err := g.Odoo.SearchRead(r.Context(), 0, "polo.signature.request", []any{
			[]any{"public_token_hash", "=", tokenHash},
		}, odoo.SearchOptions{
			Fields: []string{"id", "company_id", "status"},
			Limit:  1,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		if len(rows) == 0 {
			writeError(w, http.StatusNotFound, "not_found", "Signature request not found")
			return
		}
		reqRow := rows[0]
		st, _ := reqRow["status"].(string)
		if st == "draft" || st == "signed" || st == "voided" || st == "expired" || st == "declined" {
			writeError(w, http.StatusConflict, "invalid_envelope_state", fmt.Sprintf("Envelope in status %q cannot be signed", st))
			return
		}
		requestID = intFromAny(reqRow["id"])
		companyID := intFromAny(reqRow["company_id"])
		if companyID <= 0 {
			companyID = 1
		}
		if signerEmail == "" {
			if signers, serr := g.Odoo.SearchRead(r.Context(), companyID, "polo.signature.signer", []any{
				[]any{"request_id", "=", requestID},
			}, odoo.SearchOptions{Fields: []string{"email"}, Limit: 1}); serr == nil && len(signers) > 0 {
				signerEmail = firstNonEmptyString(signers[0], "email")
			}
			if signerEmail == "" {
				signerEmail = "signer@ceremony.local"
			}
		}
		payloadBytes, _ := json.Marshal(map[string]any{
			"typed_name":       typedName,
			"consent_accepted": body.ConsentAccepted,
		})
		if _, err := g.Odoo.Create(r.Context(), companyID, "polo.signature.event", map[string]any{
			"request_id":   requestID,
			"event_type":   "signed",
			"signer_email": signerEmail,
			"ip_address":   ip,
			"user_agent":   r.UserAgent(),
			"payload_json": string(payloadBytes),
			"legacy_uuid":  uuid.NewString(),
		}); err != nil {
			writeOdooError(w, err)
			return
		}
		if _, err := g.Odoo.Write(r.Context(), companyID, "polo.signature.request", []int{requestID}, map[string]any{
			"status":       "signed",
			"completed_at": signedAt.Format("2006-01-02 15:04:05"),
		}); err != nil {
			writeOdooError(w, err)
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"token":     token,
		"requestId": requestID,
		"status":    "signed",
		"signedAt":  signedAt.Format(time.RFC3339),
	})
}

func maskEmailAddress(email string) string {
	parts := strings.SplitN(strings.TrimSpace(email), "@", 2)
	if len(parts) != 2 || len(parts[0]) == 0 {
		return "verified-recipient"
	}
	return parts[0][:1] + "***@" + parts[1]
}

func (g *Gateway) handlePublicNPS(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(chi.URLParam(r, "token"))
	companyID, surveyID, partnerID, ok := g.verifyNPSToken(r.Context(), token)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_nps_token", "NPS survey token is missing, invalid, or expired")
		return
	}

	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
		w.WriteHeader(http.StatusOK)
		safeToken := html.EscapeString(token)
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><h1>Polo NPS Survey</h1><form method="POST" action="/api/v1/public/nps/%s"><input type="number" name="score" min="0" max="10" required><textarea name="comment"></textarea><button type="submit">Submit</button></form></body></html>`, safeToken)
		return
	}

	var scoreStr, comment string
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var body struct {
			Score   int    `json:"score"`
			Comment string `json:"comment"`
		}
		if !decodeJSONBody(w, r, &body) {
			return
		}
		scoreStr = strconv.Itoa(body.Score)
		comment = body.Comment
	} else {
		_ = r.ParseForm()
		scoreStr = strings.TrimSpace(r.FormValue("score"))
		comment = strings.TrimSpace(r.FormValue("comment"))
	}

	scoreVal, err := strconv.Atoi(scoreStr)
	if err != nil || scoreVal < 0 || scoreVal > 10 {
		writeError(w, http.StatusBadRequest, "validation_error", "NPS score must be an integer between 0 and 10")
		return
	}

	if g.Odoo != nil {
		vals := map[string]any{
			"score":       scoreVal,
			"comment":     comment,
			"legacy_uuid": uuid.NewString(),
		}
		if surveyID > 0 {
			vals["survey_id"] = surveyID
		}
		if partnerID > 0 {
			vals["partner_id"] = partnerID
		}
		if _, err := g.Odoo.Create(r.Context(), companyID, "polo.cs.nps.response", vals); err != nil {
			writeOdooError(w, err)
			return
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html><html><body><p>Thank you for your feedback (score: %s).</p></body></html>`, html.EscapeString(strconv.Itoa(scoreVal)))
}

// ===== Customer Success, Service Desk, Analytics, Audit Logs, Migrations, GDPR, Search, Workflows, Webhooks =====

func (g *Gateway) handleCSDashboard(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	subs, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.cs.subscription", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "partner_id", "arr_micros", "renewal_date", "status"},
		Limit:  100,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscriptions": subs, "count": len(subs)})
}

func (g *Gateway) handleCSResource(model string, fields []string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, _ := auth.FromContext(r.Context())
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, model, nil, odoo.SearchOptions{
			Fields: fields,
			Limit:  queryInt(r, "limit", 50, 200),
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
	}
}

func (g *Gateway) handleServiceCases(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.service.case", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "name", "partner_id", "priority", "status", "sla_deadline"},
			Limit:  queryInt(r, "limit", 50, 200),
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	name := firstNonEmptyString(body, "name", "subject", "title")
	if name == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}
	vals := map[string]any{
		"name":        name,
		"status":      "new",
		"legacy_uuid": uuid.NewString(),
	}
	if pid := firstNonEmptyString(body, "partnerId", "companyId", "partner_id"); pid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", pid); err == nil {
			vals["partner_id"] = resolved
		}
	} else if pidNum, ok := bodyInt64(body, "partner_id"); ok && pidNum > 0 {
		vals["partner_id"] = int(pidNum)
	}
	if lid := firstNonEmptyString(body, "leadId", "opportunityId", "lead_id"); lid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", lid); err == nil {
			vals["lead_id"] = resolved
		}
	} else if lidNum, ok := bodyInt64(body, "lead_id"); ok && lidNum > 0 {
		vals["lead_id"] = int(lidNum)
	}
	if v := firstNonEmptyString(body, "priority"); v != "" {
		vals["priority"] = v
	}
	if v := firstNonEmptyString(body, "slaDeadline", "sla_deadline"); v != "" {
		vals["sla_deadline"] = v
	}
	if desc, ok := body["description"].(string); ok {
		vals["description"] = desc
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.service.case", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleAnalyticsPipeline(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	groups, err := g.Odoo.ReadGroup(r.Context(), actor.CompanyID, "crm.lead", []any{[]any{"type", "=", "opportunity"}}, odoo.ReadGroupOptions{
		Fields:  []string{"stage_key", "expected_revenue:sum"},
		GroupBy: []string{"stage_key"},
		Lazy:    false,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pipeline": groups})
}

func (g *Gateway) handleAnalyticsWorkload(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	groups, err := g.Odoo.ReadGroup(r.Context(), actor.CompanyID, "project.task", nil, odoo.ReadGroupOptions{
		Fields:  []string{"polo_task_status"},
		GroupBy: []string{"polo_task_status"},
		Lazy:    false,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"workload": groups})
}

func (g *Gateway) handleForecastsProjection(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.forecast", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "period", "category", "amount_micros"},
		Limit:  24,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"forecasts": rows})
}

func (g *Gateway) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.audit.log", nil, odoo.SearchOptions{
		Fields: []string{"id", "entry_uuid", "action", "model_name", "res_id", "actor_ref", "occurred_at"},
		Order:  "occurred_at desc, id desc",
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleMigrations(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.migration.job", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "source", "status", "processed_rows", "error_rows"},
			Limit:  50,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows, "redisAvailable": g.Redis != nil})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	source := strings.ToUpper(firstNonEmptyString(body, "source"))
	if source == "" {
		if strings.HasSuffix(r.URL.Path, "/start-hubspot") {
			source = "HUBSPOT_OAUTH"
		} else {
			source = "CSV"
		}
	}
	switch source {
	case "HUBSPOT", "HUBSPOT_OAUTH":
		source = "HUBSPOT_OAUTH"
	case "SALESFORCE", "SALESFORCE_CSV":
		source = "SALESFORCE_CSV"
	default:
		source = "CSV"
	}
	vals := map[string]any{
		"source":      source,
		"status":      "PENDING",
		"legacy_uuid": uuid.NewString(),
	}
	if meta, ok := body["meta"]; ok && meta != nil {
		if b, err := json.Marshal(meta); err == nil {
			vals["meta_json"] = string(b)
		}
	} else if mj, ok := body["meta_json"].(string); ok && mj != "" {
		vals["meta_json"] = mj
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.migration.job", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"jobId": id, "legacyUuid": vals["legacy_uuid"], "status": "PENDING"})
}

func (g *Gateway) handleGDPRErasure(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	// BLOCKER 1 (SEC-03): Strictly block cross-tenant GDPR IDOR!
	if orgID := chi.URLParam(r, "orgId"); orgID != "" && orgID != actor.CompanyUUID {
		writeError(w, http.StatusForbidden, "forbidden", "Cross-tenant GDPR operation prohibited")
		return
	}
	var body struct {
		Email                  string   `json:"email"`
		Reason                 string   `json:"reason"`
		MemoryDocumentIDs      []string `json:"memory_document_ids"`
		MemoryDocumentIDsCamel []string `json:"memoryDocumentIds"`
		ClearMemoryBank        bool     `json:"clear_memory_bank"`
		ClearMemoryBankCamel   bool     `json:"clearMemoryBank"`
		ApprovalRequestID      int      `json:"approvalRequestId"`
		ApprovalReqSnake       int      `json:"approval_request_id"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.Email) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "email is required for GDPR Art. 17 erasure")
		return
	}
	approvalID := body.ApprovalRequestID
	if approvalID <= 0 {
		approvalID = body.ApprovalReqSnake
	}
	s2sPayload := map[string]any{
		"company_id":      actor.CompanyID,
		"company_uuid":    actor.CompanyUUID,
		"actor_user_id":   actor.OdooUID,
		"actor_user_uuid": actor.UserUUID,
		"actor_type":      "human",
		"email":           strings.TrimSpace(body.Email),
		"reason":          strings.TrimSpace(body.Reason),
	}
	if approvalID > 0 {
		s2sPayload["approval_request_id"] = approvalID
	}
	var out map[string]any
	status, err := g.Odoo.CallS2S(r.Context(), http.MethodPost, "/polo/internal/v1/gdpr/erase", actor.CompanyID, s2sPayload, &out)
	if err != nil {
		if status < 400 || status >= 600 {
			status = http.StatusBadGateway
		}
		writeError(w, status, "gdpr_erasure_failed", err.Error())
		return
	}
	if out == nil {
		out = map[string]any{}
	}
	if _, ok := out["status"]; !ok {
		out["status"] = "completed"
	}
	if _, ok := out["jobId"]; !ok {
		if lu, ok := out["legacy_uuid"].(string); ok && lu != "" {
			out["jobId"] = lu
		} else if idVal, ok := out["erasure_log_id"]; ok {
			out["jobId"] = fmt.Sprint(idVal)
		}
	}

	// GDPR Art. 17 Hindsight Memory Sync: strictly use authenticated actor's tenant org_id
	// (never an untrusted parameter). Best-effort non-fatal if Hindsight is disabled.
	if g.Config != nil && strings.TrimSpace(g.Config.PoloAIURL) != "" {
		memoryDocIDs := body.MemoryDocumentIDs
		if len(memoryDocIDs) == 0 && len(body.MemoryDocumentIDsCamel) > 0 {
			memoryDocIDs = body.MemoryDocumentIDsCamel
		}
		if memoryDocIDs == nil {
			memoryDocIDs = []string{}
		}
		clearBank := body.ClearMemoryBank || body.ClearMemoryBankCamel
		out["hindsight_memory_erasure"] = g.forwardGDPRErasureToPoloAI(
			r.Context(),
			actor,
			actorMemoryOrgID(actor),
			memoryDocIDs,
			clearBank,
		)
	}

	writeJSON(w, http.StatusOK, out)
}

func (g *Gateway) handleGDPRExport(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	// BLOCKER 1 (SEC-03): Strictly block cross-tenant GDPR IDOR!
	if orgID := chi.URLParam(r, "orgId"); orgID != "" && orgID != actor.CompanyUUID {
		writeError(w, http.StatusForbidden, "forbidden", "Cross-tenant GDPR operation prohibited")
		return
	}
	exportUUID := uuid.NewString()
	vals := map[string]any{
		"legacy_uuid": exportUUID,
		"status":      "pending",
	}
	if actor.OdooUID > 0 {
		vals["requested_by_id"] = actor.OdooUID
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.gdpr.export", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"exportId": id, "jobId": exportUUID, "legacyUuid": exportUUID, "status": "pending"})
}

func (g *Gateway) handleSearch(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		writeJSON(w, http.StatusOK, map[string]any{"companies": []any{}, "opportunities": []any{}, "contacts": []any{}})
		return
	}
	var (
		companies, opps, contacts []map[string]any
		wg                        sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		companies, _ = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "res.partner", []any{[]any{"is_company", "=", true}, []any{"name", "ilike", q}}, odoo.SearchOptions{Fields: []string{"id", "legacy_uuid", "name"}, Limit: 10})
	}()
	go func() {
		defer wg.Done()
		opps, _ = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", []any{[]any{"type", "=", "opportunity"}, []any{"name", "ilike", q}}, odoo.SearchOptions{Fields: []string{"id", "legacy_uuid", "name", "stage_key"}, Limit: 10})
	}()
	go func() {
		defer wg.Done()
		contacts, _ = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "res.partner", []any{[]any{"is_company", "=", false}, []any{"name", "ilike", q}}, odoo.SearchOptions{Fields: []string{"id", "legacy_uuid", "name", "email"}, Limit: 10})
	}()
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"companies": companies, "opportunities": opps, "contacts": contacts})
}

func (g *Gateway) handleWorkflows(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.workflow", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "name", "trigger_kind", "active"},
			Limit:  50,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	name := firstNonEmptyString(body, "name")
	if name == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}
	vals := map[string]any{
		"name":        name,
		"legacy_uuid": uuid.NewString(),
	}
	if desc, ok := body["description"].(string); ok {
		vals["description"] = desc
	}
	if enabled, ok := boolFromBody(body, "enabled", "active"); ok {
		vals["enabled"] = enabled
	}
	if v := firstNonEmptyString(body, "triggerKind", "trigger_kind"); v != "" {
		vals["trigger_kind"] = v
	}
	if tc, ok := body["triggerConfig"]; ok && tc != nil {
		if b, err := json.Marshal(tc); err == nil {
			vals["trigger_config_json"] = string(b)
		}
	} else if tcj, ok := body["trigger_config_json"].(string); ok && tcj != "" {
		vals["trigger_config_json"] = tcj
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.workflow", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleWebhookSubscriptions(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.webhook.subscription", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "name", "url", "enabled", "consecutive_failures"},
			Limit:  50,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
		return
	}
	var body struct {
		Name      string   `json:"name"`
		TargetURL string   `json:"targetUrl"`
		URL       string   `json:"url"`
		Events    []string `json:"events"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	target := strings.TrimSpace(body.TargetURL)
	if target == "" {
		target = strings.TrimSpace(body.URL)
	}
	deployMode := "saas_pooled"
	var allowedCIDRs, allowedHosts []string
	allowNonEu := false
	if g.Config != nil {
		deployMode = g.Config.DeploymentMode
		allowedCIDRs = g.Config.AirgapAllowedCIDRs
		allowedHosts = g.Config.AirgapAllowedHosts
		allowNonEu = g.Config.AllowNonEuLLM
	}
	if _, err := webhooks.ValidateOutboundURL(target, deployMode, allowedCIDRs, allowedHosts, allowNonEu, false); err != nil {
		code := "ssrf_blocked"
		if errors.Is(err, webhooks.ErrAirgapEgressBlocked) {
			code = "airgap_egress_blocked"
		}
		writeError(w, http.StatusBadRequest, code, err.Error())
		return
	}
	body.TargetURL = target
	eventsJSON := "[]"
	if len(body.Events) > 0 {
		if b, err := json.Marshal(body.Events); err == nil {
			eventsJSON = string(b)
		}
	}
	subUUID := uuid.NewString()
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.webhook.subscription", map[string]any{
		"name":        strings.TrimSpace(body.Name),
		"url":         body.TargetURL,
		"events_json": eventsJSON,
		"enabled":     true,
		"legacy_uuid": subUUID,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": subUUID, "targetUrl": body.TargetURL})
}

// ===== Tenant-Pinned Hindsight Memory BFF & GDPR Erasure Sync =====

var safeMemoryModelIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

// actorMemoryOrgID resolves the authenticated tenant org_id strictly from Actor:
// actor.CompanyUUID first, falling back to fmt.Sprintf("%d", actor.CompanyID) ONLY if CompanyUUID is empty.
func actorMemoryOrgID(actor *auth.Actor) string {
	if actor == nil {
		return ""
	}
	if orgID := strings.TrimSpace(actor.CompanyUUID); orgID != "" {
		return orgID
	}
	if actor.CompanyID > 0 {
		return fmt.Sprintf("%d", actor.CompanyID)
	}
	return ""
}

func (g *Gateway) proxyHTTPClient() *http.Client {
	if g.ProxyClient != nil {
		return g.ProxyClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (g *Gateway) handleMemoryProxyPost(targetPath string, allowEmptyBody bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := auth.FromContext(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		orgID := actorMemoryOrgID(actor)
		if orgID == "" {
			writeError(w, http.StatusForbidden, "tenant_scope_missing", "Verified tenant org_id is required for memory operations")
			return
		}
		if g.Config == nil || strings.TrimSpace(g.Config.PoloAIURL) == "" {
			writeError(w, http.StatusServiceUnavailable, "polo_ai_unavailable", "POLO_AI_URL not configured")
			return
		}

		var payload map[string]any
		if r.Body == nil {
			if !allowEmptyBody {
				writeError(w, http.StatusBadRequest, "empty_body", "JSON request body is required")
				return
			}
			payload = map[string]any{}
		} else {
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
			dec.UseNumber()
			if err := dec.Decode(&payload); err != nil {
				if errors.Is(err, io.EOF) && allowEmptyBody {
					payload = map[string]any{}
				} else {
					writeError(w, http.StatusBadRequest, "invalid_json", fmt.Sprintf("Malformed JSON body: %v", err))
					return
				}
			}
			if payload == nil {
				writeError(w, http.StatusBadRequest, "invalid_json", "JSON object body is required")
				return
			}
		}

		// CRITICAL ANTI-IDOR & SERUM INTEGRITY: Unconditionally overwrite org_id with the verified
		// tenant's org_id and strip forged client policy/credential overrides!
		for _, forbidden := range []string{
			"orgId", "org_id", "companyId", "company_id",
			"serum_policy", "serumPolicy",
			"credentials", "base_url", "baseUrl",
			"daily_cost_cap_micros", "dailyCostCapMicros",
			"approval_confirmed", "approvalConfirmed",
		} {
			delete(payload, forbidden)
		}
		payload["org_id"] = orgID

		payloadBytes, err := json.Marshal(payload)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "marshal_error", "Failed to serialize memory payload")
			return
		}
		g.forwardSignedPoloAIMemory(w, r, actor, orgID, http.MethodPost, targetPath, payloadBytes)
	}
}

func (g *Gateway) handleMemoryGetMentalModel(w http.ResponseWriter, r *http.Request) {
	actor, ok := auth.FromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	modelID := chi.URLParam(r, "modelId")
	if !safeMemoryModelIDRe.MatchString(modelID) {
		writeError(w, http.StatusBadRequest, "invalid_model_id", "modelId must match ^[a-zA-Z0-9_-]{1,128}$")
		return
	}
	orgID := actorMemoryOrgID(actor)
	if orgID == "" || strings.Contains(orgID, "/") || strings.Contains(orgID, "\\") || strings.Contains(orgID, "..") || strings.ContainsAny(orgID, "?#%") {
		writeError(w, http.StatusForbidden, "invalid_tenant_scope", "Verified tenant org_id is invalid for memory lookup")
		return
	}
	if g.Config == nil || strings.TrimSpace(g.Config.PoloAIURL) == "" {
		writeError(w, http.StatusServiceUnavailable, "polo_ai_unavailable", "POLO_AI_URL not configured")
		return
	}
	targetPath := "/v1/memory/mental-models/" + url.PathEscape(orgID) + "/" + modelID
	g.forwardSignedPoloAIMemory(w, r, actor, orgID, http.MethodGet, targetPath, nil)
}

func (g *Gateway) forwardSignedPoloAIMemory(
	w http.ResponseWriter,
	r *http.Request,
	actor *auth.Actor,
	orgID string,
	method string,
	targetPath string,
	payloadBytes []byte,
) {
	baseURL := strings.TrimRight(strings.TrimSpace(g.Config.PoloAIURL), "/")
	var bodyReader io.Reader
	if len(payloadBytes) > 0 {
		bodyReader = bytes.NewReader(payloadBytes)
	}
	req, err := http.NewRequestWithContext(r.Context(), method, baseURL+targetPath, bodyReader)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "proxy_error", err.Error())
		return
	}
	if len(payloadBytes) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Polo-Company-Id", orgID)
	req.Header.Set("X-Polo-User-Id", actor.UserID)

	if err := odoo.SignS2SRequest(req, g.Config.PoloS2SSecret, payloadBytes); err != nil {
		writeError(w, http.StatusServiceUnavailable, "s2s_secret_missing", err.Error())
		return
	}
	resp, err := g.proxyHTTPClient().Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "polo_ai_unreachable", err.Error())
		return
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 8<<20))
}

func (g *Gateway) forwardGDPRErasureToPoloAI(
	ctx context.Context,
	actor *auth.Actor,
	orgID string,
	documentIDs []string,
	clearBank bool,
) map[string]any {
	if orgID == "" {
		return map[string]any{"ok": false, "skipped": true, "error": "missing tenant org_id"}
	}
	if documentIDs == nil {
		documentIDs = []string{}
	}
	payloadBytes, err := json.Marshal(map[string]any{
		"org_id":       orgID,
		"document_ids": documentIDs,
		"clear_bank":   clearBank,
	})
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	baseURL := strings.TrimRight(strings.TrimSpace(g.Config.PoloAIURL), "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/memory/gdpr/erase", bytes.NewReader(payloadBytes))
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Polo-Company-Id", orgID)
	req.Header.Set("X-Polo-User-Id", actor.UserID)

	if err := odoo.SignS2SRequest(req, g.Config.PoloS2SSecret, payloadBytes); err != nil {
		return map[string]any{"ok": false, "skipped": true, "error": err.Error()}
	}
	resp, err := g.proxyHTTPClient().Do(req)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	defer resp.Body.Close()

	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed map[string]any
	if err := json.Unmarshal(rawResp, &parsed); err == nil && parsed != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return parsed
		}
		return map[string]any{
			"ok":     false,
			"status": resp.StatusCode,
			"detail": parsed,
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return map[string]any{
			"ok":     true,
			"status": resp.StatusCode,
		}
	}
	return map[string]any{
		"ok":     false,
		"status": resp.StatusCode,
		"error":  strings.TrimSpace(string(rawResp)),
	}
}
