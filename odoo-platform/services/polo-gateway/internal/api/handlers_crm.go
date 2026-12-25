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
		modelName := stringOrDefault(a["model_name"], "")
		cat := "bid"
		lm := strings.ToLower(modelName)
		switch {
		case strings.Contains(lm, "rfp") || strings.Contains(lm, "bid.fact") || strings.Contains(lm, "proposal"):
			cat = "rfp"
		case strings.Contains(lm, "kam"):
			cat = "kam"
		case strings.Contains(lm, "serum") || strings.Contains(lm, "approval") || strings.Contains(lm, "ai.invocation"):
			cat = "serum"
		case strings.Contains(lm, "partner") || strings.Contains(lm, "account") || strings.Contains(lm, "contract"):
			cat = "account"
		}
		activity = append(activity, map[string]any{
			"id":         stringOrDefault(a["entry_uuid"], strconv.Itoa(intFromAny(a["id"]))),
			"actor":      stringOrDefault(a["actor_ref"], "system"),
			"action":     stringOrDefault(a["action"], ""),
			"target":     modelName,
			"occurredAt": stringOrDefault(a["occurred_at"], ""),
			"category":   cat,
		})
	}

	serumEnv := "dev"
	if g.Config != nil && g.Config.SerumEnvironment != "" {
		serumEnv = g.Config.SerumEnvironment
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
		"serumEnvironment":       serumEnv,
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
		Fields: []string{"id", "legacy_uuid", "opp_code", "name", "partner_id", "stage_id", "stage_key", "probability", "expected_revenue", "value_micros", "write_date", "country_id", "user_id", "bid_deadline", "win_probability_ml"},
		Limit:  queryInt(r, "limit", 50, 200),
		Offset: queryInt(r, "offset", 0, 100000),
		Order:  "write_date desc, id desc",
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}
	normalized := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		odooID := intFromAny(row["id"])
		idStr := firstNonEmptyString(row, "legacy_uuid")
		if idStr == "" {
			idStr = strconv.Itoa(odooID)
		}
		oppCode := firstNonEmptyString(row, "opp_code")
		if oppCode == "" {
			oppCode = "OPP-" + strconv.Itoa(odooID)
		}
		stageKey := firstNonEmptyString(row, "stage_key")
		if !canonicalPipelineStages[stageKey] {
			stageKey = "s1_lead"
		}
		valMicros, okMicros := bodyInt64(row, "value_micros")
		if !okMicros {
			if rev := floatFromAny(row["expected_revenue"]); rev > 0 {
				valMicros = int64(rev*1_000_000.0 + 0.5)
			}
		}
		prob := floatFromAny(row["probability"])
		winProbML := floatFromAny(row["win_probability_ml"])
		if winProbML <= 0 {
			winProbML = prob
		}
		accountID, accountName := m2oIDAndName(row["partner_id"])
		_, ownerName := m2oIDAndName(row["user_id"])
		if ownerName == "" {
			ownerName = "Unassigned"
		}
		countryCode := extractCountryCode(row)
		bidDeadline := firstNonEmptyString(row, "bid_deadline")
		if bidDeadline == "" {
			bidDeadline = "TBD"
		}
		normalized = append(normalized, map[string]any{
			"id":               idStr,
			"odooLeadId":       odooID,
			"legacy_uuid":      idStr,
			"oppCode":          oppCode,
			"opp_code":         oppCode,
			"name":             stringOrDefault(row["name"], oppCode),
			"accountId":        accountID,
			"accountName":      accountName,
			"countryCode":      countryCode,
			"stageKey":         stageKey,
			"stage_key":        stageKey,
			"valueMicros":      strconv.FormatInt(valMicros, 10),
			"value_micros":     valMicros,
			"currency":         "EUR",
			"probability":      prob,
			"winProbabilityMl": winProbML,
			"expected_revenue": floatFromAny(row["expected_revenue"]),
			"bidDeadline":      bidDeadline,
			"ownerName":        ownerName,
			"ndaTier":          "A",
			"decisionUnit":     []any{},
			"competitors":      []any{},
			"partner_id":       row["partner_id"],
			"stage_id":         row["stage_id"],
			"write_date":       row["write_date"],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": normalized, "count": len(normalized)})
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
	rawOppID := strings.TrimSpace(chi.URLParam(r, "id"))
	var (
		id  int
		err error
	)
	if rawOppID == "" || strings.EqualFold(rawOppID, "default") {
		leadRows, lerr := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", []any{
			[]any{"type", "=", "opportunity"},
		}, odoo.SearchOptions{
			Fields: []string{"id", "legacy_uuid"},
			Order:  "write_date desc, id desc",
			Limit:  1,
		})
		if lerr != nil {
			writeOdooError(w, lerr)
			return
		}
		if len(leadRows) == 0 {
			if r.Method == http.MethodGet {
				writeJSON(w, http.StatusOK, map[string]any{
					"id":                "bs-empty-v0",
					"opportunityId":     "",
					"oppCode":           "NONE",
					"opportunityName":   "No active opportunity yet",
					"version":           0,
					"ratings": map[string]float64{
						"strategic_fit": 0, "relationship": 0, "competitive": 0,
						"tech_capability": 0, "resource_avail": 0, "solution_ready": 0,
						"deal_size": 0, "payment_terms": 0, "financial_risk": 0, "timeline_risk": 0,
					},
					"totalScore":        0,
					"verdict":           "no_bid",
					"finalDecision":     "no_bid",
					"overrideRationale": "",
					"scoredBy":          actor.Name,
					"updatedAt":         time.Now().UTC().Format(time.RFC3339),
					"memosHistory":      []any{},
					"data":              []any{},
					"count":             0,
				})
				return
			}
			writeError(w, http.StatusNotFound, "not_found", "No active opportunity found in tenant")
			return
		}
		id = intFromAny(leadRows[0]["id"])
		rawOppID = firstNonEmptyString(leadRows[0], "legacy_uuid")
		if rawOppID == "" {
			rawOppID = strconv.Itoa(id)
		}
	} else {
		id, err = g.Odoo.ResolveIDByUUID(r.Context(), actor.CompanyID, "crm.lead", rawOppID)
		if err != nil {
			writeOdooError(w, err)
			return
		}
	}
	if r.Method == http.MethodGet {
		rows, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.bid.score", []any{[]any{"lead_id", "=", id}}, odoo.SearchOptions{
			Fields: []string{
				"id", "legacy_uuid", "lead_id", "version", "total_score", "verdict", "recommendation",
				"override_verdict", "override_reason", "scored_by_id", "criteria_json", "write_date",
				"score_strategic_fit", "score_relationship", "score_competitive",
				"score_tech_capability", "score_resource_avail", "score_solution_ready",
				"score_deal_size", "score_payment_terms", "score_financial_risk", "score_timeline_risk",
			},
			Order: "version desc, id desc",
			Limit: 10,
		})
		if err != nil {
			writeOdooError(w, err)
			return
		}
		oppCode := "OPP-" + strconv.Itoa(id)
		oppName := oppCode
		if leadRows, lerr := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "crm.lead", []any{[]any{"id", "=", id}}, odoo.SearchOptions{
			Fields: []string{"id", "opp_code", "name"},
			Limit:  1,
		}); lerr == nil && len(leadRows) > 0 {
			if c := firstNonEmptyString(leadRows[0], "opp_code"); c != "" {
				oppCode = c
			}
			if n := firstNonEmptyString(leadRows[0], "name"); n != "" {
				oppName = n
			}
		}

		ratings := map[string]float64{
			"strategic_fit":   0,
			"relationship":    0,
			"competitive":     0,
			"tech_capability": 0,
			"resource_avail":  0,
			"solution_ready":  0,
			"deal_size":       0,
			"payment_terms":   0,
			"financial_risk":  0,
			"timeline_risk":   0,
		}
		record := map[string]any{
			"id":                "bs-" + strconv.Itoa(id) + "-v0",
			"opportunityId":     rawOppID,
			"oppCode":           oppCode,
			"opportunityName":   oppName,
			"version":           0,
			"ratings":           ratings,
			"totalScore":        0,
			"verdict":           "no_bid",
			"finalDecision":     "no_bid",
			"overrideRationale": "",
			"scoredBy":          actor.Name,
			"updatedAt":         time.Now().UTC().Format(time.RFC3339),
			"memosHistory":      []any{},
		}
		if len(rows) > 0 {
			latest := rows[0]
			if cj, ok := latest["criteria_json"].(string); ok && strings.TrimSpace(cj) != "" {
				var parsed map[string]any
				if json.Unmarshal([]byte(cj), &parsed) == nil {
					for k := range ratings {
						if v, exists := parsed[k]; exists {
							ratings[k] = floatFromAny(v)
						}
					}
				}
			}
			for k := range ratings {
				if v, exists := latest["score_"+k]; exists && v != nil {
					ratings[k] = floatFromAny(v)
				}
			}
			verdict := firstNonEmptyString(latest, "verdict", "recommendation")
			if verdict != "bid" && verdict != "caution" && verdict != "no_bid" {
				verdict = "no_bid"
			}
			finalDec := firstNonEmptyString(latest, "override_verdict", "verdict", "recommendation")
			if finalDec != "bid" && finalDec != "caution" && finalDec != "no_bid" {
				finalDec = verdict
			}
			_, scoredBy := m2oIDAndName(latest["scored_by_id"])
			if scoredBy == "" {
				scoredBy = actor.Name
			}
			scoreID := firstNonEmptyString(latest, "legacy_uuid")
			if scoreID == "" {
				scoreID = strconv.Itoa(intFromAny(latest["id"]))
			}
			ver := intFromAny(latest["version"])
			if ver <= 0 {
				ver = 1
			}
			record["id"] = scoreID
			record["version"] = ver
			record["ratings"] = ratings
			record["totalScore"] = intFromAny(latest["total_score"])
			record["verdict"] = verdict
			record["finalDecision"] = finalDec
			record["overrideRationale"] = firstNonEmptyString(latest, "override_reason")
			record["scoredBy"] = scoredBy
			if wd := firstNonEmptyString(latest, "write_date"); wd != "" {
				record["updatedAt"] = wd
			}
		}
		if rows == nil {
			rows = []map[string]any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"data":   record,
			"scores": rows,
			"count":  len(rows),
		})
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
	nextVersion := 1
	if existing, err := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.bid.score", []any{[]any{"lead_id", "=", id}}, odoo.SearchOptions{
		Fields: []string{"version"},
		Order:  "version desc, id desc",
		Limit:  1,
	}); err == nil && len(existing) > 0 {
		if v := intFromAny(existing[0]["version"]); v > 0 {
			nextVersion = v + 1
		}
	}
	scoreID, err := g.Odoo.Create(r.Context(), actor.CompanyID, "polo.bid.score", vals)
	if err != nil {
		writeOdooError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": scoreID, "legacyUuid": vals["legacy_uuid"], "version": nextVersion})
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
		Fields: []string{"id", "legacy_uuid", "name", "website", "country_id", "country_code", "account_tier", "top_account_rank", "kam_status", "user_id"},
		Limit:  queryInt(r, "limit", 50, 200),
		Offset: queryInt(r, "offset", 0, 100000),
	})
	if err != nil {
		writeOdooError(w, err)
		return
	}

	partnerIDs := make([]int, 0, len(rows))
	for _, row := range rows {
		if pid := intFromAny(row["id"]); pid > 0 {
			partnerIDs = append(partnerIDs, pid)
		}
	}

	// Best-effort parallel Account 360 enrichment for live SPA parity (never 500s on empty/minimal DB!)
	overridesByPartner := make(map[int][]map[string]any)
	contractsByPartner := make(map[int][]map[string]any)
	meetingsByPartner := make(map[int][]map[string]any)
	crossSellByPartner := make(map[int][]map[string]any)
	signalsByPartner := make(map[int][]map[string]any)

	if len(partnerIDs) > 0 {
		var wg sync.WaitGroup
		var emu sync.Mutex
		pDom := []any{[]any{"partner_id", "in", partnerIDs}}
		wg.Add(5)
		go func() {
			defer wg.Done()
			if ovs, e := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.company.field.override", pDom, odoo.SearchOptions{
				Fields: []string{"id", "partner_id", "field_name", "override_value", "overridden_by_id", "overridden_at"},
				Limit:  200,
			}); e == nil {
				emu.Lock()
				for _, ov := range ovs {
					pid := intFromAny(ov["partner_id"])
					_, by := m2oIDAndName(ov["overridden_by_id"])
					fk := firstNonEmptyString(ov, "field_name")
					overridesByPartner[pid] = append(overridesByPartner[pid], map[string]any{
						"key":        fk,
						"label":      fk,
						"value":      firstNonEmptyString(ov, "override_value"),
						"source":     "override",
						"verifiedBy": by,
						"verifiedAt": firstNonEmptyString(ov, "overridden_at"),
					})
				}
				emu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if ctrs, e := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.contract.agreement", pDom, odoo.SearchOptions{
				Fields: []string{"id", "legacy_uuid", "partner_id", "name", "contract_type", "status", "global_rebate_bps", "expiry_date", "countries_json"},
				Limit:  200,
			}); e == nil {
				emu.Lock()
				for _, c := range ctrs {
					pid := intFromAny(c["partner_id"])
					var countries []string
					if cj, ok := c["countries_json"].(string); ok && cj != "" {
						_ = json.Unmarshal([]byte(cj), &countries)
					}
					if countries == nil {
						countries = []string{}
					}
					contractsByPartner[pid] = append(contractsByPartner[pid], map[string]any{
						"id":              firstNonEmptyString(c, "legacy_uuid", "name"),
						"reference":       firstNonEmptyString(c, "name"),
						"kind":            stringOrDefault(c["contract_type"], "MSA"),
						"status":          stringOrDefault(c["status"], "active"),
						"countries":       countries,
						"globalRebateBps": intFromAny(c["global_rebate_bps"]),
						"validUntil":      firstNonEmptyString(c, "expiry_date"),
						"rateCardSummary": []any{},
					})
				}
				emu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if mtgs, e := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.governance.meeting", pDom, odoo.SearchOptions{
				Fields: []string{"id", "legacy_uuid", "partner_id", "title", "meeting_type", "held_at"},
				Limit:  200,
			}); e == nil {
				emu.Lock()
				for _, m := range mtgs {
					pid := intFromAny(m["partner_id"])
					meetingsByPartner[pid] = append(meetingsByPartner[pid], map[string]any{
						"id":               firstNonEmptyString(m, "legacy_uuid", "title"),
						"title":            firstNonEmptyString(m, "title"),
						"cadence":          stringOrDefault(m["meeting_type"], "QBR"),
						"countryCode":      "EU",
						"scheduledAt":      firstNonEmptyString(m, "held_at"),
						"owner":            "Account Team",
						"openActionsCount": 0,
						"actions":          []any{},
					})
				}
				emu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if cs, e := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.cross.sell", pDom, odoo.SearchOptions{
				Fields: []string{"id", "legacy_uuid", "partner_id", "offer_name", "status", "estimated_value_micros"},
				Limit:  200,
			}); e == nil {
				emu.Lock()
				for _, item := range cs {
					pid := intFromAny(item["partner_id"])
					est, _ := bodyInt64(item, "estimated_value_micros")
					crossSellByPartner[pid] = append(crossSellByPartner[pid], map[string]any{
						"id":                 firstNonEmptyString(item, "legacy_uuid", "offer_name"),
						"practice":           firstNonEmptyString(item, "offer_name"),
						"status":             stringOrDefault(item["status"], "whitespace"),
						"estimatedArrMicros": strconv.FormatInt(est, 10),
						"owner":              "Unassigned",
					})
				}
				emu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if sigs, e := g.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.buying.signal", pDom, odoo.SearchOptions{
				Fields: []string{"id", "legacy_uuid", "partner_id", "source", "theme", "summary", "create_date"},
				Limit:  200,
			}); e == nil {
				emu.Lock()
				for _, s := range sigs {
					pid := intFromAny(s["partner_id"])
					signalsByPartner[pid] = append(signalsByPartner[pid], map[string]any{
						"id":             firstNonEmptyString(s, "legacy_uuid", "theme"),
						"source":         stringOrDefault(s["source"], "Internal Note"),
						"provenance":     "external",
						"headline":       firstNonEmptyString(s, "summary", "theme"),
						"relevanceScore": 80,
						"detectedAt":     firstNonEmptyString(s, "create_date"),
					})
				}
				emu.Unlock()
			}
		}()
		wg.Wait()
	}

	normalized := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		pid := intFromAny(row["id"])
		idStr := firstNonEmptyString(row, "legacy_uuid")
		if idStr == "" {
			idStr = strconv.Itoa(pid)
		}
		tier := strings.ToLower(firstNonEmptyString(row, "account_tier"))
		if tier != "key" && tier != "top" && tier != "standard" {
			tier = "standard"
		}
		kamStatus := strings.ToLower(firstNonEmptyString(row, "kam_status"))
		if kamStatus == "" {
			kamStatus = "active"
		}
		cc := extractCountryCode(row)
		website := firstNonEmptyString(row, "website")
		domain := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(website, "https://"), "http://"), "www.")
		if idx := strings.Index(domain, "/"); idx > 0 {
			domain = domain[:idx]
		}
		_, ownerName := m2oIDAndName(row["user_id"])
		if ownerName == "" {
			ownerName = "Unassigned"
		}
		prov := overridesByPartner[pid]
		if prov == nil {
			prov = []map[string]any{}
		}
		ctrs := contractsByPartner[pid]
		if ctrs == nil {
			ctrs = []map[string]any{}
		}
		mtgs := meetingsByPartner[pid]
		if mtgs == nil {
			mtgs = []map[string]any{}
		}
		cs := crossSellByPartner[pid]
		if cs == nil {
			cs = []map[string]any{}
		}
		sigs := signalsByPartner[pid]
		if sigs == nil {
			sigs = []map[string]any{}
		}

		acc := map[string]any{
			"id":                  idStr,
			"odooPartnerId":       pid,
			"legacy_uuid":         idStr,
			"name":                stringOrDefault(row["name"], "Account #"+strconv.Itoa(pid)),
			"domain":              domain,
			"website":             website,
			"countryCode":         cc,
			"country_code":        cc,
			"industry":            "Enterprise",
			"accountTier":         tier,
			"account_tier":        tier,
			"kamStatus":           kamStatus,
			"kam_status":          kamStatus,
			"kamOwner":            ownerName,
			"annualRevenueMicros": "0",
			"currency":            "EUR",
			"openPipelineMicros":  "0",
			"provenanceFields":    prov,
			"contracts":           ctrs,
			"governanceMeetings":  mtgs,
			"crossSell":           cs,
			"signals":             sigs,
		}
		if rank := intFromAny(row["top_account_rank"]); rank > 0 {
			acc["topAccountRank"] = rank
		}
		normalized = append(normalized, acc)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": normalized, "count": len(normalized)})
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

// m2oIDAndName unpacks an Odoo Many2one `[id, "Display Name"]` tuple safely.
func m2oIDAndName(v any) (idStr string, name string) {
	switch tv := v.(type) {
	case []any:
		if len(tv) >= 1 {
			if n := intFromAny(tv[0]); n > 0 {
				idStr = strconv.Itoa(n)
			}
		}
		if len(tv) >= 2 {
			if s, ok := tv[1].(string); ok {
				name = strings.TrimSpace(s)
			}
		}
	case float64:
		if int(tv) > 0 {
			idStr = strconv.Itoa(int(tv))
		}
	case int:
		if tv > 0 {
			idStr = strconv.Itoa(tv)
		}
	case string:
		name = strings.TrimSpace(tv)
	}
	return idStr, name
}

func extractCountryCode(row map[string]any) string {
	if cc := firstNonEmptyString(row, "country_code", "countryCode"); cc != "" {
		return strings.ToUpper(cc)
	}
	_, name := m2oIDAndName(row["country_id"])
	if len(name) == 2 {
		return strings.ToUpper(name)
	}
	switch strings.ToLower(name) {
	case "france":
		return "FR"
	case "germany", "deutschland":
		return "DE"
	case "spain", "españa":
		return "ES"
	case "united kingdom":
		return "GB"
	case "united states":
		return "US"
	case "italy":
		return "IT"
	case "netherlands":
		return "NL"
	case "belgium":
		return "BE"
	case "switzerland":
		return "CH"
	case "luxembourg":
		return "LU"
	}
	return "EU"
}

