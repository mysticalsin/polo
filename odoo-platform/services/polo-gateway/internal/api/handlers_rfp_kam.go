package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

var safeAIActionRe = regexp.MustCompile(`^[a-z0-9-]+$`)

// ===== Bid Workspaces, RFP Pipeline, Compliance Matrix, BidFacts, Proposals & References =====

func (g *Gateway) handleListBidWorkspaces(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.bid.workspace", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "lead_id", "status", "write_date"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleGetBidWorkspace(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.bid.workspace", chi.URLParam(r, "workspaceId"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.bid.workspace", []any{[]any{"id", "=", id}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "lead_id", "status", "write_date"},
		Limit:  1,
	})
	if err != nil || len(rows) == 0 {
		writeError(w, http.StatusNotFound, "not_found", "Bid workspace not found")
		return
	}
	reqs, _ := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.rfp.requirement", []any{[]any{"workspace_id", "=", id}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "external_ref", "text", "priority", "status"},
		Limit:  200,
	})
	writeJSON(w, http.StatusOK, map[string]any{"workspace": rows[0], "requirements": reqs})
}

func (g *Gateway) handleBidWorkspaceMatrix(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	wid, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.bid.workspace", chi.URLParam(r, "workspaceId"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.compliance.row", []any{[]any{"workspace_id", "=", wid}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "requirement_id", "status", "answer_draft", "citations_json"},
		Limit:  200,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleBidWorkspaceGate(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawWorkspaceID := chi.URLParam(r, "workspaceId")
	gateParam := strings.TrimSpace(chi.URLParam(r, "gate"))

	gateKey := ""
	switch gateParam {
	case "approve-drafting", "approve_drafting":
		gateKey = "approve_drafting"
	case "rfp-approve", "rfp_approve":
		gateKey = "rfp_approve"
	default:
		writeError(w, http.StatusBadRequest, "invalid_gate", "gate must be 'approve-drafting' or 'rfp-approve'")
		return
	}

	wid, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.bid.workspace", rawWorkspaceID)
	if err != nil {
		writeOdooError(w, err)
		return
	}

	var body struct {
		ApprovalConfirmed bool   `json:"approval_confirmed"`
		DecisionNotes     string `json:"decisionNotes"`
		DecisionNotesSnk  string `json:"decision_notes"`
		Reject            bool   `json:"reject"`
	}
	if r.Body != nil {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", "Malformed JSON body")
			return
		}
	}
	notes := strings.TrimSpace(body.DecisionNotes)
	if notes == "" {
		notes = strings.TrimSpace(body.DecisionNotesSnk)
	}

	gates, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.approval.gate", []any{
		[]any{"workspace_id", "=", wid},
		[]any{"gate_key", "=", gateKey},
		[]any{"status", "=", "pending"},
	}, odoo.SearchOptions{Fields: []string{"id", "legacy_uuid", "status"}, Limit: 1})
	if err != nil {
		writeOdooError(w, err)
		return
	}

	var gateID int
	if len(gates) > 0 {
		gateID = intFromAny(gates[0]["id"])
	} else {
		gateID, err = g.Odoo.Create(r.Context(), actor.CompanyID, "polo.approval.gate", map[string]any{
			"workspace_id": wid,
			"gate_key":     gateKey,
			"status":       "pending",
			"legacy_uuid":  uuid.NewString(),
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
	}

	method := "action_approve"
	if body.Reject {
		method = "action_reject"
	}
	kwargs := map[string]any{}
	if notes != "" {
		kwargs["decision_notes"] = notes
	}
	var out any
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.approval.gate", method, []any{[]int{gateID}}, kwargs, &out); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"gate":        gateParam,
		"gateKey":     gateKey,
		"gateId":      gateID,
		"workspaceId": rawWorkspaceID,
		"rejected":    body.Reject,
	})
}

func (g *Gateway) handleListBidFacts(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	domain := []any{}
	if wid := strings.TrimSpace(r.URL.Query().Get("workspaceId")); wid != "" {
		if id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.bid.workspace", wid); err == nil {
			domain = append(domain, []any{"workspace_id", "=", id})
		}
	}
	if st := strings.TrimSpace(r.URL.Query().Get("status")); st != "" {
		domain = append(domain, []any{"status", "=", st})
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.bid.fact", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "workspace_id", "claim", "value_hash", "status", "score_bps", "band", "evidence_kinds_json"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleDecideBidFact(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawID := chi.URLParam(r, "id")
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.bid.fact", rawID)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var body struct {
		Decision             string   `json:"decision"` // accept | dismiss
		Reason               string   `json:"reason"`
		EvidenceKinds        []string `json:"evidenceKinds"`
		EvidenceKindsSnake   []string `json:"evidence_kinds"`
		ExpectedRowWriteDate string   `json:"expectedRowWriteDate"`
	}
	if r.Body != nil {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", "Malformed JSON body")
			return
		}
	}
	decision := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "decision")))
	if decision == "" || decision == "decide" {
		decision = strings.ToLower(strings.TrimSpace(body.Decision))
	}
	if decision != "accept" && decision != "dismiss" {
		writeError(w, http.StatusBadRequest, "validation_error", "decision must be 'accept' or 'dismiss'")
		return
	}

	evidenceKinds := body.EvidenceKinds
	if len(evidenceKinds) == 0 {
		evidenceKinds = body.EvidenceKindsSnake
	}

	var out any
	if decision == "accept" {
		kwargs := map[string]any{}
		if strings.TrimSpace(body.ExpectedRowWriteDate) != "" {
			kwargs["expected_row_write_date"] = strings.TrimSpace(body.ExpectedRowWriteDate)
		}
		if len(evidenceKinds) > 0 {
			kwargs["context"] = map[string]any{"polo_evidence_kinds": evidenceKinds}
		}
		if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.bid.fact", "accept_fact", []any{[]int{id}}, kwargs, &out); err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id":            rawID,
			"odooId":        id,
			"status":        "APPLIED",
			"decision":      "accept",
			"evidenceKinds": evidenceKinds,
			"result":        out,
		})
		return
	}

	kwargs := map[string]any{}
	if strings.TrimSpace(body.Reason) != "" {
		kwargs["reason"] = strings.TrimSpace(body.Reason)
	}
	if len(evidenceKinds) > 0 {
		kwargs["context"] = map[string]any{"polo_evidence_kinds": evidenceKinds}
	}
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.bid.fact", "dismiss_fact", []any{[]int{id}}, kwargs, &out); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":            rawID,
		"odooId":        id,
		"status":        "DISMISSED",
		"decision":      "dismiss",
		"reason":        strings.TrimSpace(body.Reason),
		"evidenceKinds": evidenceKinds,
		"result":        out,
	})
}

func (g *Gateway) handleProposals(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.proposal", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "name", "lead_id", "status", "qa_score_bps", "qa_assessment_status"},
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
	name := firstNonEmptyString(body, "name", "title")
	if name == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}
	vals := map[string]any{
		"name":                  name,
		"status":                "draft",
		"human_review_required": true,
		"legacy_uuid":           uuid.NewString(),
	}
	if wid := firstNonEmptyString(body, "workspaceId", "workspace_id"); wid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.bid.workspace", wid); err == nil {
			vals["workspace_id"] = resolved
		}
	} else if widNum, ok := bodyInt64(body, "workspace_id"); ok && widNum > 0 {
		// Always verify tenant ownership via ResolveIDByUUID (never bind raw foreign int FKs!)
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.bid.workspace", strconv.FormatInt(widNum, 10)); err == nil {
			vals["workspace_id"] = resolved
		} else {
			writeError(w, http.StatusForbidden, "tenant_fk_denied", "workspace_id does not belong to caller tenant")
			return
		}
	}
	if lid := firstNonEmptyString(body, "opportunityId", "leadId", "lead_id"); lid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", lid); err == nil {
			vals["lead_id"] = resolved
		}
	} else if lidNum, ok := bodyInt64(body, "lead_id"); ok && lidNum > 0 {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", strconv.FormatInt(lidNum, 10)); err == nil {
			vals["lead_id"] = resolved
		} else {
			writeError(w, http.StatusForbidden, "tenant_fk_denied", "lead_id does not belong to caller tenant")
			return
		}
	}
	if v := firstNonEmptyString(body, "version"); v != "" {
		vals["version"] = v
	}
	if v := firstNonEmptyString(body, "dueDate", "due_date"); v != "" {
		vals["due_date"] = v
	}
	if v := firstNonEmptyString(body, "compiledContent", "compiled_content"); v != "" {
		vals["compiled_content"] = v
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.proposal", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleReferences(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.reference", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "title", "partner_id", "industry", "status", "business_summary"},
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
	title := firstNonEmptyString(body, "title", "name")
	if title == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "title is required")
		return
	}
	vals := map[string]any{
		"title":       title,
		"status":      "draft",
		"legacy_uuid": uuid.NewString(),
	}
	if pid := firstNonEmptyString(body, "partnerId", "companyId", "partner_id"); pid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", pid); err == nil {
			vals["partner_id"] = resolved
		}
	} else if pidNum, ok := bodyInt64(body, "partner_id"); ok && pidNum > 0 {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", strconv.FormatInt(pidNum, 10)); err == nil {
			vals["partner_id"] = resolved
		} else {
			writeError(w, http.StatusForbidden, "tenant_fk_denied", "partner_id does not belong to caller tenant")
			return
		}
	}
	if v := firstNonEmptyString(body, "description"); v != "" {
		vals["description"] = v
	}
	if v := firstNonEmptyString(body, "technicalSummary", "technical_summary"); v != "" {
		vals["technical_summary"] = v
	}
	if v := firstNonEmptyString(body, "businessSummary", "business_summary"); v != "" {
		vals["business_summary"] = v
	}
	if v := firstNonEmptyString(body, "industry"); v != "" {
		vals["industry"] = v
	}
	if micros, ok := bodyInt64(body, "valueMicros"); ok {
		vals["value_micros"] = micros
	} else if micros, ok := bodyInt64(body, "value_micros"); ok {
		vals["value_micros"] = micros
	}
	if v := firstNonEmptyString(body, "contactName", "contact_name"); v != "" {
		vals["contact_name"] = v
	}
	if v := firstNonEmptyString(body, "documentUrl", "document_url"); v != "" {
		vals["document_url"] = v
	}
	if tags, ok := body["tags"]; ok && tags != nil {
		if b, err := json.Marshal(tags); err == nil {
			vals["tags_json"] = string(b)
		}
	} else if tj, ok := body["tags_json"].(string); ok && tj != "" {
		vals["tags_json"] = tj
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.reference", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleProxyToPoloAIAction(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(chi.URLParam(r, "action"))
	if action == "" || !safeAIActionRe.MatchString(action) {
		writeError(w, http.StatusBadRequest, "invalid_action", "AI Assistant action must match [a-z0-9-]+")
		return
	}
	g.proxyToPoloAI(w, r, "/v1/ai-assistant/"+action)
}

func (g *Gateway) handleProxyToPoloAI(targetPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.proxyToPoloAI(w, r, targetPath)
	}
}

// sanitizePoloAIPayload closes BANK-05 & BANK-10: pins org_id to verified caller tenant
// and strips untrusted client overrides (credentials, base_url, serum_policy, daily_cost_cap_micros).
func sanitizePoloAIPayload(rawBody []byte, verifiedOrgID string) ([]byte, error) {
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return json.Marshal(map[string]any{"org_id": verifiedOrgID})
	}
	var payload map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil || payload == nil {
		return nil, errors.New("JSON object body is required")
	}
	for _, forbidden := range []string{
		"orgId", "org_id", "companyId", "company_id",
		"credentials", "base_url", "baseUrl",
		"serum_policy", "serumPolicy",
		"daily_cost_cap_micros", "dailyCostCapMicros",
		"approval_confirmed", "approvalConfirmed",
	} {
		delete(payload, forbidden)
	}
	payload["org_id"] = verifiedOrgID
	return json.Marshal(payload)
}

func (g *Gateway) proxyToPoloAI(w http.ResponseWriter, r *http.Request, targetPath string) {
	actor, _ := auth.FromContext(r.Context())
	if strings.TrimSpace(g.Config.PoloAIURL) == "" {
		writeError(w, http.StatusServiceUnavailable, "polo_ai_unavailable", "POLO_AI_URL not configured")
		return
	}
	if !g.checkTenantAICostQuota(r.Context(), actor.CompanyID) {
		w.Header().Set("Retry-After", "3600")
		writeError(w, http.StatusTooManyRequests, "ai_cost_cap_exceeded", "Tenant daily AI cost cap (ai_cost_cap_daily_micros) exceeded")
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read_error", "Failed to read request body")
		return
	}
	verifiedOrgID := actorMemoryOrgID(actor)
	if verifiedOrgID == "" {
		writeError(w, http.StatusForbidden, "tenant_scope_missing", "Verified tenant org_id is required")
		return
	}
	safeBody, err := sanitizePoloAIPayload(rawBody, verifiedOrgID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	baseURL := strings.TrimRight(g.Config.PoloAIURL, "/")
	req, err := http.NewRequestWithContext(r.Context(), r.Method, baseURL+targetPath, bytes.NewReader(safeBody))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "proxy_error", err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Polo-Company-Id", verifiedOrgID)
	req.Header.Set("X-Polo-User-Id", actor.UserID)
	// BLOCKER 2: Sign EVERY outbound HTTP request to polo-ai with canonical S2S HMAC!
	if err := odoo.SignS2SRequest(req, g.Config.PoloS2SSecret, safeBody); err != nil {
		writeError(w, http.StatusServiceUnavailable, "s2s_secret_missing", err.Error())
		return
	}
	resp, err := g.ProxyClient.Do(req)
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

// ===== KAM Suite (/api/v1/kam/{workspace,accounts,initiatives,sessions,drafts,handoffs,prospections,reports}) =====

func (g *Gateway) handleKAMWorkspace(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	accDomain := []any{[]any{"is_company", "=", true}, []any{"account_tier", "in", []string{"key", "top"}}}
	if actor.AllowedCountries != nil {
		accDomain = append(accDomain, []any{"country_code", "in", actor.AllowedCountries})
	}
	var (
		accounts, initiatives, drafts, handoffs, prospections []map[string]any
		errAcc, errInit, errDraft, errHandoff, errProsp       error
	)
	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		accounts, errAcc = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "res.partner", accDomain, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "name", "account_tier", "top_account_rank", "kam_status", "kam_owner_model", "director_sponsor_id", "country_code"},
			Limit:  100,
		})
	}()
	go func() {
		defer wg.Done()
		initiatives, errInit = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.initiative", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "title", "partner_id", "stage", "estimated_value_micros", "owner_id", "converted_lead_id", "write_date"},
			Limit:  100,
		})
	}()
	go func() {
		defer wg.Done()
		drafts, errDraft = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.session.draft", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "partner_id", "session_id", "status", "source", "note_draft_json", "task_drafts_json", "initiative_drafts_json", "create_date"},
			Limit:  100,
		})
	}()
	go func() {
		defer wg.Done()
		handoffs, errHandoff = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.handoff", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "partner_id", "initiative_id", "lead_id", "status", "external_ref", "export_payload_json", "exported_at", "write_date"},
			Limit:  100,
		})
	}()
	go func() {
		defer wg.Done()
		prospections, errProsp = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.prospection", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "partner_id", "source", "external_id", "notes", "action_type", "occurred_at"},
			Limit:  100,
		})
	}()
	wg.Wait()
	for _, err := range []error{errAcc, errInit, errDraft, errHandoff, errProsp} {
		if err != nil {
			writeOdooError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accounts":     accounts,
		"initiatives":  initiatives,
		"drafts":       drafts,
		"handoffs":     handoffs,
		"prospections": prospections,
	})
}

func (g *Gateway) handleKAMAccounts(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	domain := []any{[]any{"is_company", "=", true}, []any{"account_tier", "in", []string{"key", "top"}}}
	if actor.AllowedCountries != nil {
		domain = append(domain, []any{"country_code", "in", actor.AllowedCountries})
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "res.partner", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "account_tier", "kam_status", "kam_owner_model", "country_code"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleKAMInitiatives(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.initiative", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "title", "partner_id", "stage", "owner_id", "write_date"},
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
	title := firstNonEmptyString(body, "title", "name")
	if title == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "title is required")
		return
	}
	vals := map[string]any{
		"title":       title,
		"stage":       "initiative", // strictly enforce initial stage on creation
		"legacy_uuid": uuid.NewString(),
	}
	if pid := firstNonEmptyString(body, "partnerId", "companyId", "partner_id"); pid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", pid); err == nil {
			vals["partner_id"] = resolved
		}
	} else if pidNum, ok := bodyInt64(body, "partner_id"); ok && pidNum > 0 {
		vals["partner_id"] = int(pidNum)
	}
	if sid := firstNonEmptyString(body, "sessionId", "session_id"); sid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.kam.session", sid); err == nil {
			vals["session_id"] = resolved
		}
	} else if sidNum, ok := bodyInt64(body, "session_id"); ok && sidNum > 0 {
		vals["session_id"] = int(sidNum)
	}
	if v := firstNonEmptyString(body, "description"); v != "" {
		vals["description"] = v
	}
	if v := firstNonEmptyString(body, "priority"); v != "" {
		vals["priority"] = v
	}
	if micros, ok := bodyInt64(body, "estimatedValueMicros"); ok {
		vals["estimated_value_micros"] = micros
	} else if micros, ok := bodyInt64(body, "estimated_value_micros"); ok {
		vals["estimated_value_micros"] = micros
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.kam.initiative", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleKAMInitiativeStage(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawID := chi.URLParam(r, "id")
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.kam.initiative", rawID)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var body struct {
		Stage         string `json:"stage"`
		ExpectedStage string `json:"expectedStage"`
		DroppedReason string `json:"droppedReason"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	stage := strings.TrimSpace(body.Stage)
	if stage != "initiative" && stage != "lead" && stage != "opportunity" && stage != "dropped" {
		writeError(w, http.StatusBadRequest, "invalid_stage", "stage must be initiative | lead | opportunity | dropped")
		return
	}
	kwargs := map[string]any{}
	if strings.TrimSpace(body.ExpectedStage) != "" {
		kwargs["expected_stage"] = strings.TrimSpace(body.ExpectedStage)
	}
	if strings.TrimSpace(body.DroppedReason) != "" {
		kwargs["dropped_reason"] = strings.TrimSpace(body.DroppedReason)
	}
	var out any
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.kam.initiative", "transition_stage", []any{[]int{id}, stage}, kwargs, &out); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": rawID, "odooId": id, "stage": stage, "result": out})
}

func (g *Gateway) handleKAMSessions(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.session", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "title", "partner_id", "source_type", "ai_note_status", "create_date"},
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
	txt := firstNonEmptyString(body, "transcriptText", "transcript_text")
	if len(txt) > 500_000 {
		writeError(w, http.StatusBadRequest, "validation_error", "transcriptText exceeds 500,000 characters")
		return
	}
	title := firstNonEmptyString(body, "title", "name")
	if title == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "title is required")
		return
	}
	vals := map[string]any{
		"title":          title,
		"ai_note_status": "pending",
		"legacy_uuid":    uuid.NewString(),
	}
	if pid := firstNonEmptyString(body, "partnerId", "companyId", "partner_id"); pid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", pid); err == nil {
			vals["partner_id"] = resolved
		}
	} else if pidNum, ok := bodyInt64(body, "partner_id"); ok && pidNum > 0 {
		vals["partner_id"] = int(pidNum)
	}
	if txt != "" {
		vals["transcript_text"] = txt
	}
	if v := firstNonEmptyString(body, "sourceType", "source_type"); v != "" {
		vals["source_type"] = v
	}
	if v := firstNonEmptyString(body, "sourceRef", "source_ref"); v != "" {
		vals["source_ref"] = v
	}
	if v := firstNonEmptyString(body, "heldAt", "held_at"); v != "" {
		vals["held_at"] = v
	}
	if att, ok := body["attendees"]; ok && att != nil {
		if b, err := json.Marshal(att); err == nil {
			vals["attendees_json"] = string(b)
		}
	} else if aj, ok := body["attendees_json"].(string); ok && aj != "" {
		vals["attendees_json"] = aj
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.kam.session", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleKAMDrafts(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.session.draft", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "session_id", "status", "note_draft_json", "low_confidence_json"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleKAMDraftApprove(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	// RequireHumanActor middleware already rejected API keys with 403!
	rawID := chi.URLParam(r, "id")
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.kam.session.draft", rawID)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var out any
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.kam.session.draft", "approve_draft", []any{[]int{id}}, nil, &out); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": rawID, "odooId": id, "status": "approved", "result": out})
}

func (g *Gateway) handleKAMDraftReject(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawID := chi.URLParam(r, "id")
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.kam.session.draft", rawID)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_json", "Malformed JSON body")
			return
		}
	}
	kwargs := map[string]any{}
	if strings.TrimSpace(body.Reason) != "" {
		kwargs["reason"] = strings.TrimSpace(body.Reason)
	}
	var out any
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.kam.session.draft", "reject_draft", []any{[]int{id}}, kwargs, &out); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": rawID, "odooId": id, "status": "rejected", "reason": strings.TrimSpace(body.Reason), "result": out})
}

func (g *Gateway) handleKAMHandoffs(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.handoff", nil, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "initiative_id", "lead_id", "status", "external_ref", "exported_at"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleKAMHandoffConfirm(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawID := chi.URLParam(r, "id")
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.kam.handoff", rawID)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var body struct {
		ABCReferenceCode string `json:"abcReferenceCode"`
		ExternalRef      string `json:"externalRef"`
		ExternalRefSnake string `json:"external_ref"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	ref := strings.TrimSpace(body.ABCReferenceCode)
	if ref == "" {
		ref = strings.TrimSpace(body.ExternalRef)
	}
	if ref == "" {
		ref = strings.TrimSpace(body.ExternalRefSnake)
	}
	if ref == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "abcReferenceCode / external_ref is required")
		return
	}
	var out any
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "polo.kam.handoff", "action_confirm", []any{[]int{id}}, map[string]any{"external_ref": ref}, &out); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":               rawID,
		"odooId":           id,
		"status":           "confirmed",
		"abcReferenceCode": ref,
		"result":           out,
	})
}

func (g *Gateway) handleKAMProspections(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.kam.prospection", nil, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "partner_id", "source", "external_id", "notes", "action_type"},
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
	vals := map[string]any{
		"source":      "manual",
		"legacy_uuid": uuid.NewString(),
	}
	if pid := firstNonEmptyString(body, "partnerId", "companyId", "partner_id"); pid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", pid); err == nil {
			vals["partner_id"] = resolved
		}
	} else if pidNum, ok := bodyInt64(body, "partner_id"); ok && pidNum > 0 {
		vals["partner_id"] = int(pidNum)
	}
	if v := firstNonEmptyString(body, "actionType", "action_type", "channel"); v != "" {
		vals["action_type"] = v
	}
	if v := firstNonEmptyString(body, "occurredAt", "occurred_at"); v != "" {
		vals["occurred_at"] = v
	}
	if v := firstNonEmptyString(body, "externalId", "external_id"); v != "" {
		vals["external_id"] = v
	}
	if v := firstNonEmptyString(body, "notes", "summary"); v != "" {
		vals["notes"] = v
	}
	if tid := firstNonEmptyString(body, "linkedTaskId", "linked_task_id"); tid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "project.task", tid); err == nil {
			vals["linked_task_id"] = resolved
		}
	} else if tidNum, ok := bodyInt64(body, "linked_task_id"); ok && tidNum > 0 {
		vals["linked_task_id"] = int(tidNum)
	}
	if iid := firstNonEmptyString(body, "linkedInitiativeId", "linked_initiative_id"); iid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.kam.initiative", iid); err == nil {
			vals["linked_initiative_id"] = resolved
		}
	} else if iidNum, ok := bodyInt64(body, "linked_initiative_id"); ok && iidNum > 0 {
		vals["linked_initiative_id"] = int(iidNum)
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.kam.prospection", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleKAMReports(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	byStage, err := g.Odoo.ReadGroup(r.Context(), actor.CompanyID, "polo.kam.initiative", nil, odoo.ReadGroupOptions{
		Fields:  []string{"stage"},
		GroupBy: []string{"stage"},
		Lazy:    false,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"initiativesByStage": byStage})
}
