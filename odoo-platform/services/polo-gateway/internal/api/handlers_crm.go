package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

var canonicalPipelineStages = map[string]bool{
	"s1_lead":                true,
	"s1_ongoing":             true,
	"s2_sent":                true,
	"s3_technical_iteration": true,
	"s4_negotiation":         true,
	"closed_won":             true,
	"closed_lost":            true,
}

// ===== Executive Dashboard =====

func (g *Gateway) handleDashboardExecutive(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	oppDomain := []any{[]any{"type", "=", "opportunity"}}
	if actor.AllowedCountries != nil {
		oppDomain = append(oppDomain, []any{"country_id.code", "in", actor.AllowedCountries})
	}
	var (
		opps         []map[string]any
		oppErr       error
		pendingGates int
		currencyCode = "EUR"
		recentAudit  []map[string]any
	)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		opps, oppErr = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", oppDomain, odoo.SearchOptions{
			Fields: []string{"id", "stage_key", "value_micros", "probability"},
			Limit:  2000,
		})
	}()
	go func() {
		defer wg.Done()
		pendingGates, _ = g.Odoo.SearchCount(r.Context(), actor.CompanyID, "polo.approval.gate", []any{
			[]any{"status", "=", "pending"},
		})
	}()
	go func() {
		defer wg.Done()
		if compRows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "res.company", []any{[]any{"id", "=", actor.CompanyID}}, odoo.SearchOptions{
			Fields: []string{"currency_id"},
			Limit:  1,
		}); err == nil && len(compRows) > 0 {
			if pair, ok := compRows[0]["currency_id"].([]any); ok && len(pair) >= 2 {
				if name, ok := pair[1].(string); ok && len(name) >= 3 {
					currencyCode = name
				}
			}
		}
	}()
	// SEC-06: Only read polo.audit.log if the caller explicitly holds audit-log:read!
	if actor.HasPermission("audit-log:read") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recentAudit, _ = g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.audit.log", nil, odoo.SearchOptions{
				Fields: []string{"id", "entry_uuid", "action", "model_name", "actor_ref", "occurred_at"},
				Order:  "occurred_at desc, id desc",
				Limit:  10,
			})
		}()
	}
	wg.Wait()
	if oppErr != nil {
		writeOdooError(w, oppErr)
		return
	}

	type stageAgg struct {
		count          int
		valueMicros    int64
		weightedMicros int64
	}
	byStage := make(map[string]*stageAgg)
	var totalMicros, weightedMicros int64
	activeBids := 0
	wonCount := 0
	closedCount := 0

	for _, opp := range opps {
		sk, _ := opp["stage_key"].(string)
		if sk == "" {
			sk = "s1_lead"
		}
		val, _ := bodyInt64(opp, "value_micros")
		prob := floatFromAny(opp["probability"])
		if prob < 0 {
			prob = 0
		} else if prob > 100 {
			prob = 100
		}
		// Exact integer basis-point half-up arithmetic (avoids IEEE-754 float64 precision loss)
		bps := int64(prob*100.0 + 0.5)
		wVal := (val*bps + 5000) / 10000

		agg, ok := byStage[sk]
		if !ok {
			agg = &stageAgg{}
			byStage[sk] = agg
		}
		agg.count++
		agg.valueMicros += val
		agg.weightedMicros += wVal

		switch sk {
		case "closed_won":
			wonCount++
			closedCount++
		case "closed_lost":
			closedCount++
		default:
			activeBids++
			totalMicros += val
			weightedMicros += wVal
		}
	}

	winRate := 0.0
	if closedCount > 0 {
		winRate = (float64(wonCount) * 100.0) / float64(closedCount)
	}

	stageOrder := []struct{ key, label string }{
		{"s1_lead", "S1 · Lead"},
		{"s1_ongoing", "S1 · Ongoing Qualif."},
		{"s2_sent", "S2 · Proposal Sent"},
		{"s3_technical_iteration", "S3 · Tech Iteration"},
		{"s4_negotiation", "S4 · Negotiation"},
		{"closed_won", "Closed Won"},
		{"closed_lost", "Closed Lost"},
	}
	breakdown := make([]map[string]any, 0, len(stageOrder))
	for _, st := range stageOrder {
		agg := byStage[st.key]
		if agg == nil {
			agg = &stageAgg{}
		}
		breakdown = append(breakdown, map[string]any{
			"stageKey":       st.key,
			"label":          st.label,
			"count":          agg.count,
			"valueMicros":    strconv.FormatInt(agg.valueMicros, 10),
			"weightedMicros": strconv.FormatInt(agg.weightedMicros, 10),
		})
	}

	activity := make([]map[string]any, 0, len(recentAudit))
	for _, a := range recentAudit {
		activity = append(activity, map[string]any{
			"id":         stringOrDefault(a["entry_uuid"], strconv.Itoa(intFromAny(a["id"]))),
			"actor":      stringOrDefault(a["actor_ref"], "system"),
			"action":     stringOrDefault(a["action"], ""),
			"target":     stringOrDefault(a["model_name"], ""),
			"occurredAt": stringOrDefault(a["occurred_at"], ""),
			"category":   "bid",
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"currency":               currencyCode,
		"weightedPipelineMicros": strconv.FormatInt(weightedMicros, 10),
		"totalPipelineMicros":    strconv.FormatInt(totalMicros, 10),
		"winRatePct":             winRate,
		"activeBidsCount":        activeBids,
		"pendingHumanGates":      pendingGates,
		"freshnessUpdatedAt":     time.Now().UTC().Format(time.RFC3339),
		"serumStatus":            "healthy",
		"serumEnvironment":       g.Config.SerumEnvironment,
		"stageBreakdown":         breakdown,
		"recentActivity":         activity,
	})
}

// resolveStageID resolves a canonical stage_key to the tenant-scoped crm.stage record ID
// so writes to crm.lead mutate the authoritative stage_id FK rather than readonly stage_key.
func (g *Gateway) resolveStageID(r *http.Request, companyID int, stageKey string) int {
	if g.Odoo == nil || stageKey == "" {
		return 0
	}
	rows, err := g.Odoo.SearchRead(r.Context(), companyID, "crm.stage", []any{
		[]any{"stage_key", "=", stageKey},
		"|",
		[]any{"company_id", "=", companyID},
		[]any{"company_id", "=", false},
	}, odoo.SearchOptions{Fields: []string{"id", "company_id"}, Order: "company_id asc, sequence asc, id asc", Limit: 2})
	if err != nil || len(rows) == 0 {
		return 0
	}
	for _, row := range rows {
		if intFromAny(row["company_id"]) == companyID {
			return intFromAny(row["id"])
		}
	}
	return intFromAny(rows[0]["id"])
}

// ===== Opportunities =====

func (g *Gateway) handleListOpportunities(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	domain := []any{[]any{"type", "=", "opportunity"}}
	if stage := strings.TrimSpace(r.URL.Query().Get("stage")); stage != "" {
		domain = append(domain, []any{"stage_key", "=", stage})
	}
	if q := strings.TrimSpace(r.URL.Query().Get("search")); q != "" {
		domain = append(domain, []any{"name", "ilike", q})
	}
	if actor.AllowedCountries != nil {
		domain = append(domain, []any{"country_id.code", "in", actor.AllowedCountries})
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "opp_code", "name", "partner_id", "stage_id", "stage_key", "probability", "expected_revenue", "value_micros", "write_date"},
		Limit:  queryInt(r, "limit", 50, 200),
		Offset: queryInt(r, "offset", 0, 100000),
		Order:  "write_date desc, id desc",
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleCreateOpportunity(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	name, _ := body["name"].(string)
	if strings.TrimSpace(name) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}
	stage := stringOrDefault(body["stage"], stringOrDefault(body["stageKey"], "s1_lead"))
	if !canonicalPipelineStages[stage] {
		writeError(w, http.StatusBadRequest, "invalid_stage", "Unknown canonical pipeline stage")
		return
	}
	vals := map[string]any{
		"name":        strings.TrimSpace(name),
		"type":        "opportunity",
		"legacy_uuid": uuid.NewString(),
	}
	if stageID := g.resolveStageID(r, actor.CompanyID, stage); stageID > 0 {
		vals["stage_id"] = stageID
	} else {
		vals["stage_key"] = stage
	}
	if desc, ok := body["description"].(string); ok {
		vals["description"] = desc
	}
	if micros, ok := bodyInt64(body, "valueMicros"); ok {
		// value_micros is canonical; Odoo crm.lead derives expected_revenue deterministically
		vals["value_micros"] = micros
	}
	if cid, ok := body["companyId"].(string); ok && cid != "" {
		if pid, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", cid); err == nil {
			vals["partner_id"] = pid
		}
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "crm.lead", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"], "name": vals["name"], "stage": stage, "stageKey": stage})
}

func (g *Gateway) handleGetOpportunity(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", chi.URLParam(r, "id"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", []any{[]any{"id", "=", id}, []any{"type", "=", "opportunity"}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "opp_code", "name", "partner_id", "stage_id", "stage_key", "probability", "expected_revenue", "value_micros", "description", "country_id", "write_date"},
		Limit:  1,
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if len(rows) == 0 {
		writeError(w, http.StatusNotFound, "not_found", "Opportunity not found")
		return
	}
	if !g.checkOpportunityCountryScope(r, actor, rows[0]) {
		writeError(w, http.StatusForbidden, "country_scope_denied", "Opportunity outside allowed UserGroup countries")
		return
	}
	writeJSON(w, http.StatusOK, rows[0])
}

func (g *Gateway) checkOpportunityCountryScope(r *http.Request, actor *auth.Actor, row map[string]any) bool {
	if actor.AllowedCountries == nil {
		return true
	}
	if cidPair, ok := row["country_id"].([]any); ok && len(cidPair) >= 1 {
		if cid, ok := cidPair[0].(float64); ok && int(cid) > 0 {
			if cRows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "res.country", []any{[]any{"id", "=", int(cid)}}, odoo.SearchOptions{Fields: []string{"code"}, Limit: 1}); err == nil && len(cRows) > 0 {
				if cc, ok := cRows[0]["code"].(string); ok && cc != "" {
					return actor.CanAccessCountry(cc)
				}
			}
		}
	}
	return true
}

func (g *Gateway) handleUpdateOpportunity(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", chi.URLParam(r, "id"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if actor.AllowedCountries != nil {
		if rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", []any{[]any{"id", "=", id}}, odoo.SearchOptions{Fields: []string{"id", "country_id"}, Limit: 1}); err == nil && len(rows) > 0 {
			if !g.checkOpportunityCountryScope(r, actor, rows[0]) {
				writeError(w, http.StatusForbidden, "country_scope_denied", "Opportunity outside allowed UserGroup countries")
				return
			}
		}
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	vals := map[string]any{}
	if v, ok := body["name"].(string); ok && v != "" {
		vals["name"] = v
	}
	if v, ok := body["description"].(string); ok {
		vals["description"] = v
	}
	if v, ok := body["probability"]; ok {
		vals["probability"] = v
	}
	if micros, ok := bodyInt64(body, "valueMicros"); ok {
		vals["value_micros"] = micros
	}
	if _, err := g.Odoo.Write(r.Context(), actor.CompanyID, "crm.lead", []int{id}, vals); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "updated": true})
}

func (g *Gateway) handleOpportunityStage(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawID := chi.URLParam(r, "id")
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", rawID)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var body struct {
		Stage    string `json:"stage"`
		StageKey string `json:"stageKey"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	stage := strings.TrimSpace(body.Stage)
	if stage == "" {
		stage = strings.TrimSpace(body.StageKey)
	}
	if stage == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "stage or stageKey is required")
		return
	}
	if !canonicalPipelineStages[stage] {
		writeError(w, http.StatusBadRequest, "invalid_stage", "Unknown canonical pipeline stage")
		return
	}
	writeVals := map[string]any{}
	if stageID := g.resolveStageID(r, actor.CompanyID, stage); stageID > 0 {
		writeVals["stage_id"] = stageID
	} else {
		writeVals["stage_key"] = stage
	}
	if _, err := g.Odoo.Write(r.Context(), actor.CompanyID, "crm.lead", []int{id}, writeVals); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": rawID, "odooId": id, "stage": stage, "stageKey": stage})
}

func (g *Gateway) handleOpportunityBrief(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", chi.URLParam(r, "id"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", []any{[]any{"id", "=", id}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "stage_key", "value_micros", "probability", "description"},
		Limit:  1,
	})
	if err != nil || len(rows) == 0 {
		writeError(w, http.StatusNotFound, "not_found", "Opportunity not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"opportunity": rows[0], "generatedBy": "polo-gateway"})
}

func (g *Gateway) handleOpportunityBidScore(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", chi.URLParam(r, "id"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.bid.score", []any{[]any{"lead_id", "=", id}}, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "lead_id", "total_score", "recommendation", "override_reason", "version"},
			Order:  "version desc, id desc",
			Limit:  10,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	overrideReason := firstNonEmptyString(body, "overrideReason", "override_reason", "overrideRationale")
	overrideVerdict := firstNonEmptyString(body, "overrideVerdict", "override_verdict", "finalDecision")
	if overrideReason != "" && len(overrideReason) < 30 {
		writeError(w, http.StatusBadRequest, "validation_error", "Bid/No-Bid override requires >=30 char justification")
		return
	}
	vals := map[string]any{
		"lead_id":     id,
		"legacy_uuid": uuid.NewString(),
	}
	allowedScoreFields := []string{
		"score_strategic_fit", "score_relationship", "score_competitive",
		"score_tech_capability", "score_resource_avail", "score_solution_ready",
		"score_deal_size", "score_payment_terms", "score_financial_risk",
		"score_timeline_risk",
	}
	for _, f := range allowedScoreFields {
		if v, ok := body[f]; ok && v != nil {
			vals[f] = floatFromAny(v)
		}
	}
	if ratings, ok := body["ratings"].(map[string]any); ok {
		for k, v := range ratings {
			field := "score_" + strings.TrimPrefix(k, "score_")
			for _, af := range allowedScoreFields {
				if field == af {
					vals[field] = floatFromAny(v)
					break
				}
			}
		}
		if rawRatings, err := json.Marshal(ratings); err == nil {
			vals["criteria_json"] = string(rawRatings)
		}
	}
	if cj, ok := body["criteria_json"].(string); ok && cj != "" {
		vals["criteria_json"] = cj
	}
	if overrideVerdict != "" {
		vals["override_verdict"] = overrideVerdict
	}
	if overrideReason != "" {
		vals["override_reason"] = overrideReason
	}
	if notes, ok := body["notes"].(string); ok {
		vals["notes"] = notes
	}
	if aiSug, ok := body["ai_suggested"].(bool); ok {
		vals["ai_suggested"] = aiSug
	}
	scoreID, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.bid.score", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": scoreID, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleOpportunityDecisionUnit(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", chi.URLParam(r, "id"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.decision.unit", []any{[]any{"lead_id", "=", id}}, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "partner_id", "role", "sentiment", "influence"},
			Limit:  50,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	vals := map[string]any{
		"lead_id":     id,
		"legacy_uuid": uuid.NewString(),
	}
	if pid := firstNonEmptyString(body, "partnerId", "partner_id"); pid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", pid); err == nil {
			vals["partner_id"] = resolved
		}
	} else if pidNum, ok := bodyInt64(body, "partner_id"); ok && pidNum > 0 {
		vals["partner_id"] = int(pidNum)
	}
	if v := firstNonEmptyString(body, "role"); v != "" {
		vals["role"] = v
	}
	if v, ok := bodyInt64(body, "influence"); ok {
		vals["influence"] = int(v)
	}
	if v := firstNonEmptyString(body, "sentiment"); v != "" {
		vals["sentiment"] = v
	}
	if v, ok := boolFromBody(body, "is_champion", "isChampion"); ok {
		vals["is_champion"] = v
	}
	if v, ok := boolFromBody(body, "is_blocker", "isBlocker"); ok {
		vals["is_blocker"] = v
	}
	if v, ok := boolFromBody(body, "is_primary", "isPrimary"); ok {
		vals["is_primary"] = v
	}
	if notes, ok := body["notes"].(string); ok {
		vals["notes"] = notes
	}
	recID, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.decision.unit", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": recID, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleOpportunityWinLoss(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", chi.URLParam(r, "id"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.win.loss", []any{[]any{"lead_id", "=", id}}, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid", "outcome", "reason_code", "competitor_id", "note"},
			Limit:  1,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": rows})
		return
	}
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	vals := map[string]any{
		"lead_id":     id,
		"legacy_uuid": uuid.NewString(),
	}
	if v := firstNonEmptyString(body, "outcome"); v != "" {
		vals["outcome"] = v
	}
	if v := firstNonEmptyString(body, "reason_code", "reasonCode"); v != "" {
		vals["reason_code"] = v
	}
	if v, ok := bodyInt64(body, "lost_reason_id"); ok && v > 0 {
		vals["lost_reason_id"] = int(v)
	}
	if cid := firstNonEmptyString(body, "competitorId", "competitor_id"); cid != "" {
		if resolved, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "polo.competitor", cid); err == nil {
			vals["competitor_id"] = resolved
		}
	} else if v, ok := bodyInt64(body, "competitor_id"); ok && v > 0 {
		vals["competitor_id"] = int(v)
	}
	if v := firstNonEmptyString(body, "competitor_name", "competitorName"); v != "" {
		vals["competitor_name"] = v
	}
	if note, ok := body["note"].(string); ok {
		vals["note"] = note
	}
	recID, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.win.loss", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": recID, "legacyUuid": vals["legacy_uuid"]})
}

// ===== Companies / Accounts, Contacts, Leads =====

func (g *Gateway) handleListCompanies(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	domain := []any{[]any{"is_company", "=", true}}
	if q := strings.TrimSpace(r.URL.Query().Get("search")); q != "" {
		domain = append(domain, []any{"name", "ilike", q})
	}
	if actor.AllowedCountries != nil {
		domain = append(domain, []any{"country_code", "in", actor.AllowedCountries})
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "res.partner", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "website", "country_id", "country_code", "account_tier", "kam_status"},
		Limit:  queryInt(r, "limit", 50, 200),
		Offset: queryInt(r, "offset", 0, 100000),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleCreateCompany(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	name, _ := body["name"].(string)
	if strings.TrimSpace(name) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}
	vals := map[string]any{
		"name":        strings.TrimSpace(name),
		"is_company":  true,
		"legacy_uuid": uuid.NewString(),
	}
	if website, ok := body["website"].(string); ok && strings.TrimSpace(website) != "" {
		vals["website"] = strings.TrimSpace(website)
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "res.partner", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"], "name": vals["name"]})
}

func (g *Gateway) handleAccountOverride(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	rawAccountID := chi.URLParam(r, "id")
	partnerID, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "res.partner", rawAccountID)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var body struct {
		FieldKey      string `json:"fieldKey"`
		FieldName     string `json:"field_name"`
		Value         string `json:"value"`
		OverrideValue string `json:"override_value"`
		Reason        string `json:"reason"`
	}
	if !decodeJSONBody(w, r, &body) {
		return
	}
	fieldName := strings.TrimSpace(body.FieldKey)
	if fieldName == "" {
		fieldName = strings.TrimSpace(body.FieldName)
	}
	val := strings.TrimSpace(body.Value)
	if val == "" {
		val = strings.TrimSpace(body.OverrideValue)
	}
	if fieldName == "" || val == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "fieldKey and value are required")
		return
	}

	existing, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.company.field.override", []any{
		[]any{"partner_id", "=", partnerID},
		[]any{"field_name", "=", fieldName},
	}, odoo.SearchOptions{Fields: []string{"id", "legacy_uuid"}, Limit: 1})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	if len(existing) > 0 {
		recID := intFromAny(existing[0]["id"])
		updateVals := map[string]any{"override_value": val}
		if strings.TrimSpace(body.Reason) != "" {
			updateVals["reason"] = strings.TrimSpace(body.Reason)
		}
		if _, err := g.Odoo.Write(r.Context(), actor.CompanyID, "polo.company.field.override", []int{recID}, updateVals); err != nil {
			writeOdooError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": recID, "accountId": rawAccountID, "fieldKey": fieldName, "value": val})
		return
	}

	createVals := map[string]any{
		"partner_id":     partnerID,
		"field_name":     fieldName,
		"override_value": val,
		"legacy_uuid":    uuid.NewString(),
	}
	if strings.TrimSpace(body.Reason) != "" {
		createVals["reason"] = strings.TrimSpace(body.Reason)
	}
	recID, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.company.field.override", createVals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": recID, "legacyUuid": createVals["legacy_uuid"], "accountId": rawAccountID, "fieldKey": fieldName, "value": val})
}

func (g *Gateway) handleListContacts(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	domain := []any{[]any{"is_company", "=", false}}
	if q := strings.TrimSpace(r.URL.Query().Get("search")); q != "" {
		domain = append(domain, []any{"name", "ilike", q})
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "res.partner", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "email", "phone", "function", "parent_id"},
		Limit:  queryInt(r, "limit", 50, 200),
		Offset: queryInt(r, "offset", 0, 100000),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleCreateContact(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	name, _ := body["name"].(string)
	if strings.TrimSpace(name) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}
	vals := map[string]any{
		"name":        strings.TrimSpace(name),
		"is_company":  false,
		"email":       body["email"],
		"phone":       body["phone"],
		"function":    body["title"],
		"legacy_uuid": uuid.NewString(),
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "res.partner", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"], "name": vals["name"]})
}

func (g *Gateway) handleListLeads(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	domain := []any{[]any{"type", "=", "lead"}}
	if st := strings.TrimSpace(r.URL.Query().Get("status")); st != "" {
		domain = append(domain, []any{"polo_lead_status", "=", st})
	}
	rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "contact_name", "email_from", "partner_name", "polo_lead_status", "lead_score"},
		Limit:  queryInt(r, "limit", 50, 200),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "count": len(rows)})
}

func (g *Gateway) handleCreateLead(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	var body map[string]any
	if !decodeJSONBody(w, r, &body) {
		return
	}
	name, _ := body["name"].(string)
	if strings.TrimSpace(name) == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "name is required")
		return
	}
	vals := map[string]any{
		"name":             strings.TrimSpace(name),
		"type":             "lead",
		"contact_name":     body["contactName"],
		"email_from":       body["email"],
		"partner_name":     body["companyName"],
		"polo_lead_status": "new",
		"legacy_uuid":      uuid.NewString(),
	}
	id, err := g.Odoo.Create(r.Context(), actor.CompanyID, "crm.lead", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]})
}

func (g *Gateway) handleConvertLead(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	id, err := g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", chi.URLParam(r, "id"))
	if err != nil {
		writeOdooError(w, err)
		return
	}
	var out map[string]any
	if err := g.Odoo.ExecuteKW(r.Context(), actor.CompanyID, "crm.lead", "convert_lead_atomic", []any{[]int{id}}, nil, &out); err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func queryInt(r *http.Request, name string, def, max int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return def
	}
	if max > 0 && n > max {
		return max
	}
	return n
}

func stringOrDefault(v any, def string) string {
	if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	return def
}

func bodyInt64(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch tv := v.(type) {
	case int64:
		return tv, true
	case int:
		return int64(tv), true
	case float64:
		return int64(tv), true
	case json.Number:
		i, err := tv.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func intFromAny(v any) int {
	switch tv := v.(type) {
	case int:
		return tv
	case int64:
		return int(tv)
	case float64:
		return int(tv)
	case json.Number:
		i, _ := tv.Int64()
		return int(i)
	case []any:
		if len(tv) > 0 {
			return intFromAny(tv[0])
		}
		return 0
	default:
		return 0
	}
}

func floatFromAny(v any) float64 {
	switch tv := v.(type) {
	case float64:
		return tv
	case int:
		return float64(tv)
	case int64:
		return float64(tv)
	case json.Number:
		f, _ := tv.Float64()
		return f
	default:
		return 0
	}
}

func firstNonEmptyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func boolFromBody(m map[string]any, keys ...string) (bool, bool) {
	for _, k := range keys {
		if b, ok := m[k].(bool); ok {
			return b, true
		}
	}
	return false, false
}
