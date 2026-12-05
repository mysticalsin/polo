package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
)

// ToolDefinition describes one of the 34 registered MCP tools with its exact scope and JSON Schema.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Scope       string         `json:"-"` // exact non-hierarchical scope: read | write | kam
	InputSchema map[string]any `json:"inputSchema"`
	Handler     ToolHandler    `json:"-"`
}

// ToolHandler executes a validated MCP tool call against Odoo / Polo services.
type ToolHandler func(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error)

// EnrichmentDispatcher triggers asynchronous company enrichment jobs (used by crm_enrich_company).
type EnrichmentDispatcher interface {
	EnqueueCompanyEnrich(ctx context.Context, companyID int, partnerID int, name, domain string) (string, error)
}

// ToolDependencies injects backend clients for all 34 MCP tool handlers.
type ToolDependencies struct {
	Odoo          odoo.Client
	Enricher      EnrichmentDispatcher
	PoloAIURL     string
	PoloS2SSecret string
	HTTPClient    *http.Client
}

// BuildRegistry creates the ordered registry of all 34 exact Polo PreSales MCP tools
// matching apps/mcp-server/src/tools/index.ts (19 dotted/core + 7 crm_* + 8 kam_* = 34;
// 18 read, 12 write, 4 kam).
func BuildRegistry(deps ToolDependencies) ([]*ToolDefinition, map[string]*ToolDefinition) {
	h := &toolHandlers{deps: deps}

	defs := []*ToolDefinition{
		// ===== 19 Legacy Dotted / Core Tools =====
		{
			Name:        "opportunities.list",
			Description: "List CRM opportunities for the authenticated company with optional stage, owner, or search filter.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"stage":  strProp("Optional canonical stage key (e.g. s1_lead, s2_sent, closed_won)"),
				"search": strProp("Optional opportunity name search query"),
				"limit":  intProp("Max records to return (default 25, max 200)"),
				"offset": intProp("Pagination offset"),
			}, nil),
			Handler: h.opportunitiesList,
		},
		{
			Name:        "opportunities.get",
			Description: "Fetch a single CRM opportunity by legacy_uuid or Odoo ID with stage, micros value, and linked account.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"id": strProp("Opportunity legacy_uuid or numeric ID"),
			}, []string{"id"}),
			Handler: h.opportunitiesGet,
		},
		{
			Name:        "opportunity.update",
			Description: "Update an existing opportunity's stage, probability, expected value in micros, or description.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"id":          strProp("Opportunity legacy_uuid or numeric ID"),
				"name":        strProp("Updated opportunity title"),
				"stage":       strProp("Target canonical stage key"),
				"probability": numProp("Win probability 0..100"),
				"valueMicros": intProp("Exact monetary amount in micros (integer x 1e6)"),
				"dryRun":      boolProp("If true, validates and simulates update without mutating Odoo"),
			}, []string{"id"}),
			Handler: h.opportunityUpdate,
		},
		{
			Name:        "contacts.list",
			Description: "List CRM contacts (res.partner with is_company=false) for the authenticated company.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"companyId": strProp("Optional parent company legacy_uuid or ID"),
				"search":    strProp("Optional name or email search"),
				"limit":     intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.contactsList,
		},
		{
			Name:        "contacts.get",
			Description: "Fetch a single contact by legacy_uuid or numeric ID.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"id": strProp("Contact legacy_uuid or numeric ID"),
			}, []string{"id"}),
			Handler: h.contactsGet,
		},
		{
			Name:        "contacts.create",
			Description: "Create a new contact linked to an optional parent company in Odoo.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"name":      strProp("Full contact name"),
				"email":     strProp("Contact email address"),
				"phone":     strProp("Contact phone number"),
				"title":     strProp("Job title / function"),
				"companyId": strProp("Optional parent company legacy_uuid or ID"),
				"dryRun":    boolProp("Simulate creation without mutating Odoo"),
			}, []string{"name"}),
			Handler: h.contactsCreate,
		},
		{
			Name:        "tasks.create",
			Description: "Create a follow-up project.task linked to an opportunity, account, or initiative.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"title":         strProp("Task title"),
				"description":   strProp("Detailed task instructions"),
				"opportunityId": strProp("Optional opportunity ID"),
				"dueDate":       strProp("Optional ISO 8601 due date"),
				"dryRun":        boolProp("Simulate task creation without mutating Odoo"),
			}, []string{"title"}),
			Handler: h.tasksCreate,
		},
		{
			Name:        "tasks.list",
			Description: "List tasks for the authenticated company, optionally filtered by opportunity or status.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"opportunityId": strProp("Optional opportunity ID filter"),
				"status":        strProp("Optional task status filter"),
				"limit":         intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.tasksList,
		},
		{
			Name:        "tasks.update",
			Description: "Update an existing task's title, status, or due date.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"id":      strProp("Task legacy_uuid or numeric ID"),
				"title":   strProp("Updated title"),
				"status":  strProp("Updated task status"),
				"dueDate": strProp("Updated ISO due date"),
				"dryRun":  boolProp("Simulate update without mutating Odoo"),
			}, []string{"id"}),
			Handler: h.tasksUpdate,
		},
		{
			Name:        "proposal.draft",
			Description: "Assemble grounded opportunity context, references, and redaction-safe notes to draft a proposal section.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"opportunityId": strProp("Opportunity legacy_uuid or numeric ID"),
				"sectionTitle":  strProp("Target proposal section title"),
				"instructions":  strProp("Optional drafting guidance"),
			}, []string{"opportunityId"}),
			Handler: h.proposalDraft,
		},
		{
			Name:        "spotlight_ref",
			Description: "Hybrid search over validated project references matching a requirement or industry query.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"query":  strProp("Requirement or capability search text"),
				"sector": strProp("Optional industry sector filter"),
				"topK":   intProp("Number of references to return (default 5, max 20)"),
			}, []string{"query"}),
			Handler: h.spotlightRef,
		},
		{
			Name:        "leads.list",
			Description: "List CRM leads (crm.lead type='lead') with optional status, source, or search filter.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"status": strProp("Optional lead status"),
				"search": strProp("Optional lead name or company search"),
				"limit":  intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.leadsList,
		},
		{
			Name:        "leads.get",
			Description: "Fetch a single CRM lead by legacy_uuid or numeric ID including BANT fields.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"id": strProp("Lead legacy_uuid or numeric ID"),
			}, []string{"id"}),
			Handler: h.leadsGet,
		},
		{
			Name:        "leads.create",
			Description: "Create a new BANT CRM lead.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"name":        strProp("Lead title / summary"),
				"contactName": strProp("Primary contact name"),
				"email":       strProp("Primary contact email"),
				"companyName": strProp("Prospect company name"),
				"source":      strProp("Lead source"),
				"dryRun":      boolProp("Simulate lead creation without mutating Odoo"),
			}, []string{"name"}),
			Handler: h.leadsCreate,
		},
		{
			Name:        "leads.update",
			Description: "Update an existing lead's status, score, or BANT qualification fields.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"id":     strProp("Lead legacy_uuid or numeric ID"),
				"status": strProp("Updated lead status"),
				"score":  intProp("Updated lead score"),
				"dryRun": boolProp("Simulate update without mutating Odoo"),
			}, []string{"id"}),
			Handler: h.leadsUpdate,
		},
		{
			Name:        "leads.convert",
			Description: "Atomically convert a qualified lead into a CRM opportunity and contact.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"id":     strProp("Lead legacy_uuid or numeric ID"),
				"dryRun": boolProp("Simulate conversion without mutating Odoo"),
			}, []string{"id"}),
			Handler: h.leadsConvert,
		},
		{
			Name:        "notes.list",
			Description: "List account or opportunity notes for the authenticated company.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"companyId": strProp("Optional company/account ID"),
				"limit":     intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.notesList,
		},
		{
			Name:        "notes.create",
			Description: "Create a markdown note linked to a canonical company or opportunity.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"companyId": strProp("Target company legacy_uuid or ID"),
				"title":     strProp("Note title"),
				"content":   strProp("Markdown note body"),
				"pinned":    boolProp("Whether to pin the note"),
				"dryRun":    boolProp("Simulate note creation without mutating Odoo"),
			}, []string{"content"}),
			Handler: h.notesCreate,
		},
		{
			Name:        "sales_toolkits_list",
			Description: "List sales enablement toolkits filtered by sector, category, or source (read-only scope).",
			Scope:       "read", // EXPLICITLY FIXED: read scope!
			InputSchema: objSchema(map[string]any{
				"sector":   strProp("Optional sector tag"),
				"category": strProp("Optional toolkit category"),
				"search":   strProp("Optional title search"),
				"limit":    intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.salesToolkitsList,
		},

		// ===== 7 Canonical crm_* Tools =====
		{
			Name:        "crm_search_companies",
			Description: "Search companies across unified res.partner (is_company=true), account enrichments, and linked crm.lead records.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"query":  strProp("Company name, domain, or industry search query"),
				"sector": strProp("Optional sector filter"),
				"limit":  intProp("Max companies to return (default 25, max 200)"),
			}, nil),
			Handler: h.crmSearchCompanies,
		},
		{
			Name:        "crm_create_deal",
			Description: "Create a new CRM opportunity (deal) linked to a canonical company with exact valueMicros.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"name":        strProp("Deal title"),
				"companyId":   strProp("Target company legacy_uuid or ID"),
				"stage":       strProp("Initial canonical stage key (default s1_lead)"),
				"valueMicros": intProp("Deal value in integer micros (amount x 1e6)"),
				"currency":    strProp("ISO currency code (default EUR)"),
				"dryRun":      boolProp("Simulate deal creation without mutating Odoo"),
			}, []string{"name"}),
			Handler: h.crmCreateDeal,
		},
		{
			Name:        "crm_update_deal",
			Description: "Update an existing CRM deal's stage, valueMicros, probability, or next step.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"id":          strProp("Deal legacy_uuid or numeric ID"),
				"stage":       strProp("Target canonical stage key"),
				"valueMicros": intProp("Updated monetary amount in micros"),
				"probability": numProp("Updated probability 0..100"),
				"dryRun":      boolProp("Simulate deal update without mutating Odoo"),
			}, []string{"id"}),
			Handler: h.crmUpdateDeal,
		},
		{
			Name:        "crm_enrich_company",
			Description: "Upsert baseline enrichment for a canonical res.partner company and trigger asynchronous multi-provider enrichment.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"companyId": strProp("Optional company legacy_uuid or ID"),
				"name":      strProp("Company name"),
				"domain":    strProp("Company website domain (e.g. acme.com)"),
				"dryRun":    boolProp("Simulate enrichment trigger without writing or enqueueing"),
			}, []string{"name"}),
			Handler: h.crmEnrichCompany,
		},
		{
			Name:        "crm_list_activities",
			Description: "List unified CRM activities across tasks, scheduled activities, and notes for an opportunity or account.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"opportunityId": strProp("Optional opportunity ID"),
				"companyId":     strProp("Optional company ID"),
				"limit":         intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.crmListActivities,
		},
		{
			Name:        "crm_create_activity",
			Description: "Create a CRM activity / follow-up linked to an opportunity or account.",
			Scope:       "write",
			InputSchema: objSchema(map[string]any{
				"summary":       strProp("Activity summary"),
				"activityType":  strProp("Activity type (call, email, meeting, todo)"),
				"opportunityId": strProp("Optional opportunity ID"),
				"dueDate":       strProp("Optional ISO due date"),
				"dryRun":        boolProp("Simulate activity creation without mutating Odoo"),
			}, []string{"summary"}),
			Handler: h.crmCreateActivity,
		},
		{
			Name:        "crm_generate_insights",
			Description: "Retrieve grounded CRM insights from persisted polo.ai.insight and opportunity records.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"companyId":     strProp("Optional company ID"),
				"opportunityId": strProp("Optional opportunity ID"),
				"limit":         intProp("Max insights (default 10)"),
			}, nil),
			Handler: h.crmGenerateInsights,
		},

		// ===== 8 KAM Suite Tools (4 read + 4 kam staging) =====
		{
			Name:        "kam_list_accounts",
			Description: "List designated Key Accounts (res.partner with KAM status/tier).",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"status": strProp("Optional kam_status filter"),
				"limit":  intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.kamListAccounts,
		},
		{
			Name:        "kam_list_initiatives",
			Description: "List KAM initiatives by account and 4-stage lifecycle (initiative|lead|opportunity|dropped).",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"companyId": strProp("Optional KAM account ID"),
				"stage":     strProp("Optional stage filter (initiative|lead|opportunity|dropped)"),
				"limit":     intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.kamListInitiatives,
		},
		{
			Name:        "kam_ingest_transcript",
			Description: "Stage a KAM workshop transcript (<=500k chars, <=100 attendees) into polo.kam.session without canonical commits.",
			Scope:       "kam",
			InputSchema: objSchema(map[string]any{
				"companyId":      strProp("Target KAM account ID"),
				"title":          strProp("Workshop session title"),
				"transcriptText": strProp("Transcript text (max 500,000 chars)"),
				"attendees":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": 100},
			}, []string{"companyId", "transcriptText"}),
			Handler: h.kamIngestTranscript,
		},
		{
			Name:        "kam_propose_session_draft",
			Description: "Stage an AI-proposed KAM session draft (status='pending') awaiting strictly human approval.",
			Scope:       "kam",
			InputSchema: objSchema(map[string]any{
				"sessionId":        strProp("Target polo.kam.session ID"),
				"noteDraft":        strProp("Proposed markdown summary note"),
				"taskDrafts":       map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				"initiativeDrafts": map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				"lowConfidence":    boolProp("Flag if transcript extraction had low confidence"),
			}, []string{"sessionId"}),
			Handler: h.kamProposeSessionDraft,
		},
		{
			Name:        "kam_update_task_status",
			Description: "Update status of a task strictly bound to a KAM initiative or KAM account (rejects non-KAM tasks).",
			Scope:       "kam",
			InputSchema: objSchema(map[string]any{
				"taskId": strProp("KAM-linked task legacy_uuid or numeric ID"),
				"status": strProp("Target status (todo|in_progress|done|blocked)"),
			}, []string{"taskId", "status"}),
			Handler: h.kamUpdateTaskStatus,
		},
		{
			Name:        "kam_get_kpis",
			Description: "Compute KAM KPI rollups: initiatives by stage, open/done tasks, prospections, and stale count (>=14d).",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"companyId": strProp("Optional KAM account ID to scope KPIs"),
			}, nil),
			Handler: h.kamGetKpis,
		},
		{
			Name:        "kam_read_prospections",
			Description: "Read ABC-mirrored and manual prospection entries for a KAM account.",
			Scope:       "read",
			InputSchema: objSchema(map[string]any{
				"companyId": strProp("Optional KAM account ID"),
				"limit":     intProp("Max results (default 25, max 200)"),
			}, nil),
			Handler: h.kamReadProspections,
		},
		{
			Name:        "kam_log_prospection",
			Description: "Stage a manual prospection log entry (source='manual') with deduplication on external_id.",
			Scope:       "kam",
			InputSchema: objSchema(map[string]any{
				"companyId":  strProp("Target KAM account ID"),
				"summary":    strProp("Prospection action summary"),
				"externalId": strProp("Optional idempotency/dedup external ID"),
				"channel":    strProp("Outreach channel (email|call|linkedin|event)"),
			}, []string{"companyId", "summary"}),
			Handler: h.kamLogProspection,
		},
	}

	byName := make(map[string]*ToolDefinition, len(defs))
	for _, d := range defs {
		// Cross-verify against canonical serum.MCPToolScopes manifest so scopes can never drift.
		if canonicalScope, ok := serum.MCPToolScopes[d.Name]; ok && canonicalScope != d.Scope {
			panic(fmt.Sprintf("MCP tool scope mismatch for %s: registry=%s serum=%s", d.Name, d.Scope, canonicalScope))
		}
		byName[d.Name] = d
	}
	return defs, byName
}

type toolHandlers struct {
	deps ToolDependencies
}

func (h *toolHandlers) requireOdoo() (odoo.Client, error) {
	if h.deps.Odoo == nil {
		return nil, errors.New("odoo backend client not configured")
	}
	return h.deps.Odoo, nil
}

func (h *toolHandlers) opportunitiesList(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{[]any{"type", "=", "opportunity"}}
	if s := strArg(args, "stage"); s != "" {
		domain = append(domain, []any{"stage_key", "=", s})
	}
	if q := strArg(args, "search"); q != "" {
		domain = append(domain, []any{"name", "ilike", q})
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "crm.lead", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "partner_id", "stage_id", "probability", "expected_revenue", "value_micros", "write_date"},
		Limit:  intArg(args, "limit", 25),
		Offset: intArg(args, "offset", 0),
		Order:  "write_date desc, id desc",
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) opportunitiesGet(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", strArg(args, "id"))
	if err != nil {
		return nil, err
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "crm.lead", []any{[]any{"id", "=", id}, []any{"type", "=", "opportunity"}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "partner_id", "stage_id", "probability", "expected_revenue", "value_micros", "description", "write_date"},
		Limit:  1,
	})
	if err != nil || len(rows) == 0 {
		return nil, odoo.ErrNotFound
	}
	return rows[0], nil
}

func (h *toolHandlers) opportunityUpdate(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", strArg(args, "id"))
	if err != nil {
		return nil, err
	}
	vals := map[string]any{}
	if v := strArg(args, "name"); v != "" {
		vals["name"] = v
	}
	if v := strArg(args, "stage"); v != "" {
		vals["stage_key"] = v
	}
	if v, ok := args["probability"]; ok {
		vals["probability"] = v
	}
	if v, ok := int64Arg(args, "valueMicros"); ok {
		vals["value_micros"] = v
		vals["expected_revenue"] = float64(v) / 1_000_000.0
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldUpdateId": id, "changes": vals}, nil
	}
	ok, err := oc.Write(ctx, actor.CompanyID, "crm.lead", []int{id}, vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"updated": ok, "id": id, "changes": vals}, nil
}

func (h *toolHandlers) contactsList(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{[]any{"is_company", "=", false}}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			domain = append(domain, []any{"parent_id", "=", pid})
		}
	}
	if q := strArg(args, "search"); q != "" {
		domain = append(domain, []any{"name", "ilike", q})
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "res.partner", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "email", "phone", "function", "parent_id"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) contactsGet(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", strArg(args, "id"))
	if err != nil {
		return nil, err
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "res.partner", []any{[]any{"id", "=", id}, []any{"is_company", "=", false}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "email", "phone", "function", "parent_id"},
		Limit:  1,
	})
	if err != nil || len(rows) == 0 {
		return nil, odoo.ErrNotFound
	}
	return rows[0], nil
}

func (h *toolHandlers) contactsCreate(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	name := strArg(args, "name")
	if name == "" {
		return nil, errors.New("name is required")
	}
	vals := map[string]any{
		"name":        name,
		"is_company":  false,
		"legacy_uuid": uuid.NewString(),
	}
	if v := strArg(args, "email"); v != "" {
		vals["email"] = v
	}
	if v := strArg(args, "phone"); v != "" {
		vals["phone"] = v
	}
	if v := strArg(args, "title"); v != "" {
		vals["function"] = v
	}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			vals["parent_id"] = pid
		}
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldCreate": vals}, nil
	}
	id, err := oc.Create(ctx, actor.CompanyID, "res.partner", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"], "name": name}, nil
}

func (h *toolHandlers) tasksList(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if oid := strArg(args, "opportunityId"); oid != "" {
		if id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", oid); err == nil {
			domain = append(domain, []any{"opportunity_id", "=", id})
		}
	}
	if st := strArg(args, "status"); st != "" {
		domain = append(domain, []any{"polo_task_status", "=", st})
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "project.task", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "polo_task_status", "date_deadline", "opportunity_id", "kam_initiative_id"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) tasksCreate(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	title := strArg(args, "title")
	if title == "" {
		return nil, errors.New("title is required")
	}
	vals := map[string]any{
		"name":             title,
		"description":      strArg(args, "description"),
		"polo_task_status": "todo",
		"legacy_uuid":      uuid.NewString(),
	}
	if dd := strArg(args, "dueDate"); dd != "" {
		vals["date_deadline"] = dd
	}
	if oid := strArg(args, "opportunityId"); oid != "" {
		if id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", oid); err == nil {
			vals["opportunity_id"] = id
		}
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldCreate": vals}, nil
	}
	id, err := oc.Create(ctx, actor.CompanyID, "project.task", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"], "title": title}, nil
}

func (h *toolHandlers) tasksUpdate(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "project.task", strArg(args, "id"))
	if err != nil {
		return nil, err
	}
	vals := map[string]any{}
	if v := strArg(args, "title"); v != "" {
		vals["name"] = v
	}
	if v := strArg(args, "status"); v != "" {
		vals["polo_task_status"] = v
	}
	if v := strArg(args, "dueDate"); v != "" {
		vals["date_deadline"] = v
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldUpdateId": id, "changes": vals}, nil
	}
	ok, err := oc.Write(ctx, actor.CompanyID, "project.task", []int{id}, vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"updated": ok, "id": id}, nil
}

func (h *toolHandlers) proposalDraft(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	opp, err := h.opportunitiesGet(ctx, actor, map[string]any{"id": strArg(args, "opportunityId")}, false)
	if err != nil {
		return nil, err
	}
	oppMap, _ := opp.(map[string]any)
	// Shallow copy so we never mutate shared maps.
	safeOpp := make(map[string]any, len(oppMap))
	for k, v := range oppMap {
		safeOpp[k] = v
	}

	sectionTitle := strArg(args, "sectionTitle")
	if sectionTitle == "" {
		sectionTitle = "Executive Summary"
	}
	instructions := strArg(args, "instructions")

	// Query res.partner.ai_opt_out for the opportunity's partner before drafting or calling polo-ai!
	partnerID := extractMany2OneID(safeOpp["partner_id"])
	aiOptOut := false
	partnerName := ""
	policyStatus := "no_partner_linked"
	if partnerID > 0 {
		pRows, pErr := oc.SearchRead(ctx, actor.CompanyID, "res.partner", []any{[]any{"id", "=", partnerID}}, odoo.SearchOptions{
			Fields: []string{"id", "name", "ai_opt_out"},
			Limit:  1,
		})
		if pErr != nil {
			return nil, fmt.Errorf("failed to verify partner ai_opt_out policy: %w", pErr)
		}
		if len(pRows) > 0 {
			partnerName, _ = pRows[0]["name"].(string)
			if opt, ok := pRows[0]["ai_opt_out"].(bool); ok && opt {
				aiOptOut = true
			}
		}
		policyStatus = "ai_opt_out_verified_allowed"
	}

	refs, _ := oc.SearchRead(ctx, actor.CompanyID, "polo.reference", []any{[]any{"status", "=", "validated"}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "title", "industry", "business_summary"},
		Limit:  5,
	})

	if aiOptOut {
		// Strictly redact/block partner confidential details before returning or invoking any AI.
		safeOpp["partner_id"] = []any{partnerID, "[REDACTED — AI OPT-OUT]"}
		safeOpp["description"] = "[REDACTED — AI OPT-OUT]"
		delete(safeOpp, "email_from")
		delete(safeOpp, "contact_name")
		delete(safeOpp, "phone")
		if partnerName != "" {
			if n, ok := safeOpp["name"].(string); ok {
				safeOpp["name"] = redactCaseInsensitive(n, partnerName, "[REDACTED_PARTNER]")
			}
		}
		oppName, _ := safeOpp["name"].(string)
		return map[string]any{
			"opportunity":       safeOpp,
			"sectionTitle":      sectionTitle,
			"groundedRefs":      refs,
			"aiOptOut":          true,
			"partnerRedacted":   true,
			"externalAiBlocked": true,
			"aiGenerated":       false,
			"source":            "redacted_local_fallback",
			"draftMarkdown":     fmt.Sprintf("## %s\n\nPartner AI opt-out enforced for **%s**; partner confidential details redacted and external AI generation blocked (%d validated references attached).", sectionTitle, oppName, len(refs)),
			"redactionPolicy":   "ai_opt_out_enforced",
		}, nil
	}

	oppName, _ := safeOpp["name"].(string)

	// If POLO_AI_URL is configured, invoke polo-ai with canonical S2S HMAC signature.
	if aiBase := strings.TrimRight(strings.TrimSpace(h.deps.PoloAIURL), "/"); aiBase != "" {
		const aiPath = "/v1/ai-assistant/bid-defense"
		ctxItems := make([]map[string]any, 0, len(refs)+1)
		oppDesc, _ := safeOpp["description"].(string)
		ctxItems = append(ctxItems, map[string]any{
			"id":     fmt.Sprintf("opp-%v", safeOpp["id"]),
			"source": "crm.lead",
			"text":   fmt.Sprintf("Opportunity: %s. %s", oppName, oppDesc),
		})
		for _, ref := range refs {
			title, _ := ref["title"].(string)
			summary, _ := ref["business_summary"].(string)
			ctxItems = append(ctxItems, map[string]any{
				"id":     fmt.Sprintf("ref-%v", ref["id"]),
				"source": "polo.reference",
				"text":   fmt.Sprintf("%s: %s", title, summary),
			})
		}
		orgID := actor.CompanyUUID
		if orgID == "" {
			orgID = fmt.Sprintf("company-%d", actor.CompanyID)
		}
		prompt := fmt.Sprintf("Draft proposal section '%s' for opportunity '%s'.", sectionTitle, oppName)
		if instructions != "" {
			prompt += " Guidance: " + instructions
		}
		reqBody, _ := json.Marshal(map[string]any{
			"org_id":        orgID,
			"context_items": ctxItems,
			"user_prompt":   prompt,
			"nda_tier":      "standard",
			"stream":        false,
		})
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, aiBase+aiPath, bytes.NewReader(reqBody))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Polo-Company-Id", orgID)
		req.Header.Set("X-Polo-User-Id", actor.UserID)
		if err := odoo.SignS2SRequest(req, h.deps.PoloS2SSecret, reqBody); err != nil {
			return nil, fmt.Errorf("cannot sign outbound polo-ai request: %w", err)
		}
		hc := h.deps.HTTPClient
		if hc == nil {
			hc = &http.Client{Timeout: 20 * time.Second}
		}
		resp, doErr := hc.Do(req)
		if doErr != nil {
			return nil, fmt.Errorf("polo-ai proposal.draft request failed: %w", doErr)
		}
		defer resp.Body.Close()
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("polo-ai returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
		}
		var aiOut map[string]any
		if err := json.Unmarshal(respBytes, &aiOut); err != nil {
			return nil, fmt.Errorf("invalid polo-ai response: %w", err)
		}
		draftMD, _ := aiOut["content"].(string)
		if draftMD == "" {
			draftMD, _ = aiOut["draftMarkdown"].(string)
		}
		return map[string]any{
			"opportunity":     safeOpp,
			"sectionTitle":    sectionTitle,
			"groundedRefs":    refs,
			"aiOptOut":        false,
			"aiGenerated":     true,
			"source":          "polo-ai",
			"draftMarkdown":   draftMD,
			"citations":       aiOut["citations"],
			"redactionPolicy": policyStatus,
		}, nil
	}

	return map[string]any{
		"opportunity":     safeOpp,
		"sectionTitle":    sectionTitle,
		"groundedRefs":    refs,
		"aiOptOut":        false,
		"aiGenerated":     false,
		"source":          "local_fallback",
		"fallbackReason":  "POLO_AI_URL not configured",
		"draftMarkdown":   fmt.Sprintf("## %s\n\nGrounded outline for **%s** citing %d validated references (POLO_AI_URL not configured).", sectionTitle, oppName, len(refs)),
		"redactionPolicy": policyStatus,
	}, nil
}

func (h *toolHandlers) spotlightRef(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if q := strArg(args, "query"); q != "" {
		domain = append(domain, []any{"title", "ilike", q})
	}
	if sector := strArg(args, "sector"); sector != "" {
		domain = append(domain, []any{"industry", "=", sector})
	}
	topK := intArg(args, "topK", 5)
	if topK > 20 {
		topK = 20
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "polo.reference", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "title", "partner_id", "industry", "status", "business_summary"},
		Limit:  topK,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"matches": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) leadsList(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{[]any{"type", "=", "lead"}}
	if st := strArg(args, "status"); st != "" {
		domain = append(domain, []any{"polo_lead_status", "=", st})
	}
	if q := strArg(args, "search"); q != "" {
		domain = append(domain, []any{"name", "ilike", q})
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "crm.lead", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "contact_name", "email_from", "partner_name", "polo_lead_status", "lead_score"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) leadsGet(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", strArg(args, "id"))
	if err != nil {
		return nil, err
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "crm.lead", []any{[]any{"id", "=", id}, []any{"type", "=", "lead"}}, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "contact_name", "email_from", "partner_name", "polo_lead_status", "lead_score", "bant_budget", "bant_authority", "bant_need", "bant_timeline"},
		Limit:  1,
	})
	if err != nil || len(rows) == 0 {
		return nil, odoo.ErrNotFound
	}
	return rows[0], nil
}

func (h *toolHandlers) leadsCreate(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	name := strArg(args, "name")
	if name == "" {
		return nil, errors.New("name is required")
	}
	vals := map[string]any{
		"name":             name,
		"type":             "lead",
		"contact_name":     strArg(args, "contactName"),
		"email_from":       strArg(args, "email"),
		"partner_name":     strArg(args, "companyName"),
		"polo_lead_status": "new",
		"legacy_uuid":      uuid.NewString(),
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldCreate": vals}, nil
	}
	id, err := oc.Create(ctx, actor.CompanyID, "crm.lead", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"], "name": name}, nil
}

func (h *toolHandlers) leadsUpdate(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", strArg(args, "id"))
	if err != nil {
		return nil, err
	}
	vals := map[string]any{}
	if v := strArg(args, "status"); v != "" {
		vals["polo_lead_status"] = v
	}
	if v, ok := args["score"]; ok {
		vals["lead_score"] = v
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldUpdateId": id, "changes": vals}, nil
	}
	ok, err := oc.Write(ctx, actor.CompanyID, "crm.lead", []int{id}, vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"updated": ok, "id": id}, nil
}

func (h *toolHandlers) leadsConvert(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", strArg(args, "id"))
	if err != nil {
		return nil, err
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldConvertLeadId": id}, nil
	}
	var res map[string]any
	if err := oc.ExecuteKW(ctx, actor.CompanyID, "crm.lead", "convert_lead_atomic", []any{[]int{id}}, nil, &res); err != nil {
		return nil, err
	}
	return res, nil
}

func (h *toolHandlers) notesList(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			domain = append(domain, []any{"res_model", "=", "res.partner"}, []any{"res_id", "=", pid})
		}
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "polo.comment", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "body_md", "res_model", "res_id", "create_date"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) notesCreate(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	content := strArg(args, "content")
	if content == "" {
		return nil, errors.New("content is required")
	}
	vals := map[string]any{
		"body_md":     content,
		"res_model":   "res.partner",
		"res_id":      0,
		"legacy_uuid": uuid.NewString(),
	}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			vals["res_model"] = "res.partner"
			vals["res_id"] = pid
		}
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldCreate": vals}, nil
	}
	id, err := oc.Create(ctx, actor.CompanyID, "polo.comment", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"]}, nil
}

func (h *toolHandlers) salesToolkitsList(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if sector := strArg(args, "sector"); sector != "" {
		domain = append(domain, []any{"sector", "ilike", sector})
	}
	if cat := strArg(args, "category"); cat != "" {
		domain = append(domain, []any{"category", "=", cat})
	}
	if q := strArg(args, "search"); q != "" {
		domain = append(domain, []any{"title", "ilike", q})
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "polo.sales.toolkit", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "title", "category", "sector", "source", "external_url"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

// crmSearchCompanies fixes the legacy gap by querying BOTH canonical res.partner (is_company=True)
// AND crm.lead customer records (merging without duplicates).
func (h *toolHandlers) crmSearchCompanies(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	q := strArg(args, "query")
	limit := intArg(args, "limit", 25)

	partnerDomain := []any{[]any{"is_company", "=", true}}
	if q != "" {
		partnerDomain = append(partnerDomain, []any{"name", "ilike", q})
	}
	partners, err := oc.SearchRead(ctx, actor.CompanyID, "res.partner", partnerDomain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "website", "country_id", "industry_id", "account_tier"},
		Limit:  limit,
	})
	if err != nil {
		return nil, err
	}

	leadDomain := []any{}
	if q != "" {
		leadDomain = append(leadDomain, []any{"partner_name", "ilike", q})
	}
	leads, err := oc.SearchRead(ctx, actor.CompanyID, "crm.lead", leadDomain, odoo.SearchOptions{
		Fields: []string{"id", "partner_id", "partner_name", "stage_id", "expected_revenue"},
		Limit:  limit,
	})
	if err != nil {
		// Non-fatal fallback if crm.lead search fails; still return partners.
		leads = nil
	}

	seenNames := make(map[string]bool, len(partners))
	results := make([]map[string]any, 0, len(partners)+len(leads))
	for _, p := range partners {
		name, _ := p["name"].(string)
		seenNames[strings.ToLower(strings.TrimSpace(name))] = true
		p["source"] = "res.partner"
		results = append(results, p)
	}
	for _, l := range leads {
		pname, _ := l["partner_name"].(string)
		key := strings.ToLower(strings.TrimSpace(pname))
		if key == "" || seenNames[key] {
			continue
		}
		seenNames[key] = true
		results = append(results, map[string]any{
			"name":    pname,
			"lead_id": l["id"],
			"source":  "crm.lead",
		})
	}

	return map[string]any{
		"items":         results,
		"count":         len(results),
		"partnerCount":  len(partners),
		"leadLinkCount": len(leads),
	}, nil
}

func (h *toolHandlers) crmCreateDeal(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	name := strArg(args, "name")
	if name == "" {
		return nil, errors.New("name is required")
	}
	vals := map[string]any{
		"name":        name,
		"type":        "opportunity",
		"legacy_uuid": uuid.NewString(),
	}
	if stage := strArg(args, "stage"); stage != "" {
		vals["stage_key"] = stage
	} else {
		vals["stage_key"] = "s1_lead"
	}
	if micros, ok := int64Arg(args, "valueMicros"); ok {
		vals["value_micros"] = micros
		vals["expected_revenue"] = float64(micros) / 1_000_000.0
	}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			vals["partner_id"] = pid
		}
	}
	if dryRun {
		return map[string]any{"dryRun": true, "wouldCreate": vals}, nil
	}
	id, err := oc.Create(ctx, actor.CompanyID, "crm.lead", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"], "name": name}, nil
}

func (h *toolHandlers) crmUpdateDeal(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	return h.opportunityUpdate(ctx, actor, args, dryRun)
}

// crmEnrichCompany upserts baseline polo.account.enrichment linked to res.partner AND triggers enrichment!
// Removes legacy mantu.com 9900 confidence bias completely.
func (h *toolHandlers) crmEnrichCompany(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	name := strArg(args, "name")
	domain := strArg(args, "domain")
	if name == "" && domain == "" {
		return nil, errors.New("name or domain is required")
	}
	var partnerID int
	if cid := strArg(args, "companyId"); cid != "" {
		partnerID, _ = oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid)
	}
	if partnerID == 0 && name != "" {
		existing, err := oc.SearchRead(ctx, actor.CompanyID, "res.partner", []any{
			[]any{"is_company", "=", true},
			[]any{"name", "=ilike", name},
		}, odoo.SearchOptions{Fields: []string{"id"}, Limit: 1})
		if err == nil && len(existing) > 0 {
			partnerID = intFromAny(existing[0]["id"])
		}
	}
	if dryRun {
		return map[string]any{
			"dryRun":    true,
			"partnerId": partnerID,
			"name":      name,
			"domain":    domain,
			"enqueued":  false,
		}, nil
	}
	if partnerID == 0 {
		pid, err := oc.Create(ctx, actor.CompanyID, "res.partner", map[string]any{
			"name":        name,
			"website":     domain,
			"is_company":  true,
			"legacy_uuid": uuid.NewString(),
		})
		if err != nil {
			return nil, err
		}
		partnerID = pid
	}
	payloadJSON, _ := json.Marshal(map[string]any{"domain": domain, "status": "queued"})
	enrichID, err := oc.Create(ctx, actor.CompanyID, "polo.account.enrichment", map[string]any{
		"partner_id":     partnerID,
		"provider":       "apollo",
		"source_trust":   "external",
		"payload_json":   string(payloadJSON),
		"confidence_bps": 0, // zero fabricated confidence until provider responds
		"legacy_uuid":    uuid.NewString(),
	})
	if err != nil {
		return nil, err
	}

	jobID := fmt.Sprintf("enrich-%d-%d", partnerID, time.Now().UnixNano())
	if h.deps.Enricher != nil {
		if dispatched, derr := h.deps.Enricher.EnqueueCompanyEnrich(ctx, actor.CompanyID, partnerID, name, domain); derr == nil && dispatched != "" {
			jobID = dispatched
		}
	}
	return map[string]any{
		"partnerId":    partnerID,
		"enrichmentId": enrichID,
		"jobId":        jobID,
		"status":       "queued",
	}, nil
}

func (h *toolHandlers) crmListActivities(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if oid := strArg(args, "opportunityId"); oid != "" {
		if id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", oid); err == nil {
			domain = append(domain, []any{"res_id", "=", id})
		}
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "mail.activity", domain, odoo.SearchOptions{
		Fields: []string{"id", "summary", "date_deadline", "activity_type_id", "res_model", "res_id"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) crmCreateActivity(ctx context.Context, actor *auth.Actor, args map[string]any, dryRun bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	summary := strArg(args, "summary")
	if summary == "" {
		return nil, errors.New("summary is required")
	}
	vals := map[string]any{
		"summary": summary,
	}
	if dd := strArg(args, "dueDate"); dd != "" {
		vals["date_deadline"] = dd
	}
	if actor.OdooUID > 0 {
		vals["user_id"] = actor.OdooUID
	}

	resModel := ""
	resID := 0
	if oid := strArg(args, "opportunityId"); oid != "" {
		id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "crm.lead", oid)
		if err != nil {
			return nil, fmt.Errorf("resolve opportunityId for activity: %w", err)
		}
		resModel = "crm.lead"
		resID = id
	} else if cid := strArg(args, "companyId"); cid != "" {
		id, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid)
		if err != nil {
			return nil, fmt.Errorf("resolve companyId for activity: %w", err)
		}
		resModel = "res.partner"
		resID = id
	}

	// Resolve mandatory ir.model res_model_id before creating mail.activity in Odoo 18!
	if resModel != "" {
		modelRows, err := oc.SearchRead(ctx, actor.CompanyID, "ir.model", []any{[]any{"model", "=", resModel}}, odoo.SearchOptions{
			Fields: []string{"id", "model"},
			Limit:  1,
		})
		if err != nil {
			return nil, fmt.Errorf("resolve ir.model for %s: %w", resModel, err)
		}
		if len(modelRows) == 0 {
			return nil, fmt.Errorf("ir.model record not found for %q", resModel)
		}
		modelID := intFromAny(modelRows[0]["id"])
		if modelID <= 0 {
			return nil, fmt.Errorf("invalid ir.model id for %q", resModel)
		}
		vals["res_model_id"] = modelID
		vals["res_model"] = resModel
		vals["res_id"] = resID
	}

	// Resolve mail.activity.type activity_type_id before creating mail.activity!
	actType := strings.ToLower(strArg(args, "activityType"))
	if actType == "" {
		actType = "todo"
	}
	typeRows, err := oc.SearchRead(ctx, actor.CompanyID, "mail.activity.type", []any{
		"|",
		[]any{"category", "=", actType},
		[]any{"name", "ilike", actType},
	}, odoo.SearchOptions{
		Fields: []string{"id", "name", "category"},
		Limit:  1,
	})
	if err != nil {
		return nil, fmt.Errorf("resolve mail.activity.type for %s: %w", actType, err)
	}
	if len(typeRows) == 0 {
		// Fallback to default first available mail.activity.type
		typeRows, err = oc.SearchRead(ctx, actor.CompanyID, "mail.activity.type", nil, odoo.SearchOptions{
			Fields: []string{"id", "name"},
			Limit:  1,
		})
		if err != nil {
			return nil, fmt.Errorf("resolve default mail.activity.type: %w", err)
		}
	}
	if len(typeRows) > 0 {
		if typeID := intFromAny(typeRows[0]["id"]); typeID > 0 {
			vals["activity_type_id"] = typeID
		}
	}

	if dryRun {
		return map[string]any{"dryRun": true, "wouldCreate": vals}, nil
	}
	id, err := oc.Create(ctx, actor.CompanyID, "mail.activity", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"id":             id,
		"summary":        summary,
		"resModelId":     vals["res_model_id"],
		"activityTypeId": vals["activity_type_id"],
	}, nil
}

func (h *toolHandlers) crmGenerateInsights(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			domain = append(domain, []any{"partner_id", "=", pid})
		}
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "polo.ai.insight", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "title", "kind", "status", "confidence_bps", "body"},
		Limit:  intArg(args, "limit", 10),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"insights": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) kamListAccounts(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{[]any{"is_company", "=", true}, []any{"account_tier", "in", []string{"key", "top"}}}
	if st := strArg(args, "status"); st != "" {
		domain = append(domain, []any{"kam_status", "=", st})
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "res.partner", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "name", "account_tier", "kam_status", "kam_owner_model", "key_account_owner_id"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) kamListInitiatives(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			domain = append(domain, []any{"partner_id", "=", pid})
		}
	}
	if st := strArg(args, "stage"); st != "" {
		domain = append(domain, []any{"stage", "=", st})
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "polo.kam.initiative", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "title", "partner_id", "stage", "owner_id", "write_date"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) kamIngestTranscript(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	transcript := strArg(args, "transcriptText")
	if transcript == "" {
		return nil, errors.New("transcriptText is required")
	}
	if len(transcript) > 500_000 {
		return nil, errors.New("transcriptText exceeds 500,000 char safety limit")
	}
	if attendees, ok := args["attendees"].([]any); ok && len(attendees) > 100 {
		return nil, errors.New("attendees exceeds 100 participant limit")
	}
	pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", strArg(args, "companyId"))
	if err != nil {
		return nil, err
	}
	title := strArg(args, "title")
	if title == "" {
		title = "KAM Workshop Transcript"
	}
	vals := map[string]any{
		"partner_id":      pid,
		"title":           title,
		"transcript_text": transcript,
		"source_type":     "dust_push",
		"ai_note_status":  "pending",
		"legacy_uuid":     uuid.NewString(),
	}
	id, err := oc.Create(ctx, actor.CompanyID, "polo.kam.session", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"sessionId": id, "legacyUuid": vals["legacy_uuid"], "status": "staged_pending"}, nil
}

func (h *toolHandlers) kamProposeSessionDraft(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	sid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "polo.kam.session", strArg(args, "sessionId"))
	if err != nil {
		return nil, err
	}
	taskDraftsJSON, _ := json.Marshal(args["taskDrafts"])
	initDraftsJSON, _ := json.Marshal(args["initiativeDrafts"])
	noteDraftJSON, _ := json.Marshal(map[string]any{"markdown": strArg(args, "noteDraft")})
	lowConf, _ := args["lowConfidence"].(bool)
	lowConfJSON, _ := json.Marshal(map[string]any{"lowConfidence": lowConf})
	vals := map[string]any{
		"session_id":             sid,
		"status":                 "pending", // strictly human-gated approval required!
		"note_draft_json":        string(noteDraftJSON),
		"task_drafts_json":       string(taskDraftsJSON),
		"initiative_drafts_json": string(initDraftsJSON),
		"low_confidence_json":    string(lowConfJSON),
		"legacy_uuid":            uuid.NewString(),
	}
	id, err := oc.Create(ctx, actor.CompanyID, "polo.kam.session.draft", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"draftId": id, "legacyUuid": vals["legacy_uuid"], "status": "pending", "requiresHumanApproval": true}, nil
}

func (h *toolHandlers) kamUpdateTaskStatus(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	tid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "project.task", strArg(args, "taskId"))
	if err != nil {
		return nil, err
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "project.task", []any{[]any{"id", "=", tid}}, odoo.SearchOptions{
		Fields: []string{"id", "kam_initiative_id", "partner_id"},
		Limit:  1,
	})
	if err != nil || len(rows) == 0 {
		return nil, odoo.ErrNotFound
	}
	hasInitiative := rows[0]["kam_initiative_id"] != nil
	partnerID := extractMany2OneID(rows[0]["partner_id"])
	// Strictly forbid mutating non-KAM tasks via KAM scope!
	if !hasInitiative && partnerID <= 0 {
		return nil, fmt.Errorf("%w: task %d is not bound to a KAM initiative or KAM account", odoo.ErrAccessDenied, tid)
	}
	if partnerID > 0 {
		pRows, pErr := oc.SearchRead(ctx, actor.CompanyID, "res.partner", []any{[]any{"id", "=", partnerID}}, odoo.SearchOptions{
			Fields: []string{"id", "account_tier"},
			Limit:  1,
		})
		if pErr != nil || len(pRows) == 0 {
			return nil, fmt.Errorf("%w: unable to verify KAM account tier for task %d partner %d", odoo.ErrAccessDenied, tid, partnerID)
		}
		tier, _ := pRows[0]["account_tier"].(string)
		if tier != "key" && tier != "top" {
			return nil, fmt.Errorf("%w: task %d partner %d has account_tier %q (only 'key' or 'top' KAM accounts permitted)", odoo.ErrAccessDenied, tid, partnerID, tier)
		}
	}
	status := strArg(args, "status")
	ok, err := oc.Write(ctx, actor.CompanyID, "project.task", []int{tid}, map[string]any{"polo_task_status": status})
	if err != nil {
		return nil, err
	}
	return map[string]any{"updated": ok, "taskId": tid, "status": status}, nil
}

func (h *toolHandlers) kamGetKpis(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			domain = append(domain, []any{"partner_id", "=", pid})
		}
	}
	byStage, err := oc.ReadGroup(ctx, actor.CompanyID, "polo.kam.initiative", domain, odoo.ReadGroupOptions{
		Fields:  []string{"stage"},
		GroupBy: []string{"stage"},
		Lazy:    false,
	})
	if err != nil {
		return nil, err
	}
	prospCount, _ := oc.SearchCount(ctx, actor.CompanyID, "polo.kam.prospection", domain)
	return map[string]any{
		"initiativesByStage": byStage,
		"prospectionsCount":  prospCount,
	}, nil
}

func (h *toolHandlers) kamReadProspections(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	domain := []any{}
	if cid := strArg(args, "companyId"); cid != "" {
		if pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", cid); err == nil {
			domain = append(domain, []any{"partner_id", "=", pid})
		}
	}
	rows, err := oc.SearchRead(ctx, actor.CompanyID, "polo.kam.prospection", domain, odoo.SearchOptions{
		Fields: []string{"id", "legacy_uuid", "partner_id", "source", "external_id", "notes", "action_type", "create_date"},
		Limit:  intArg(args, "limit", 25),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": rows, "count": len(rows)}, nil
}

func (h *toolHandlers) kamLogProspection(ctx context.Context, actor *auth.Actor, args map[string]any, _ bool) (any, error) {
	oc, err := h.requireOdoo()
	if err != nil {
		return nil, err
	}
	pid, err := oc.ResolveIDByUUID(ctx, actor.CompanyID, "res.partner", strArg(args, "companyId"))
	if err != nil {
		return nil, err
	}
	summary := strArg(args, "summary")
	if summary == "" {
		return nil, errors.New("summary is required")
	}
	vals := map[string]any{
		"partner_id":  pid,
		"source":      "manual",
		"notes":       summary,
		"action_type": strArg(args, "channel"),
		"external_id": strArg(args, "externalId"),
		"legacy_uuid": uuid.NewString(),
	}
	id, err := oc.Create(ctx, actor.CompanyID, "polo.kam.prospection", vals)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "legacyUuid": vals["legacy_uuid"], "source": "manual"}, nil
}

func objSchema(props map[string]any, required []string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any  { return map[string]any{"type": "string", "description": desc} }
func intProp(desc string) map[string]any  { return map[string]any{"type": "integer", "description": desc} }
func numProp(desc string) map[string]any  { return map[string]any{"type": "number", "description": desc} }
func boolProp(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }

func strArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	s, _ := args[key].(string)
	return strings.TrimSpace(s)
}

func intArg(args map[string]any, key string, def int) int {
	if args == nil {
		return def
	}
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	n := intFromAny(v)
	if n <= 0 {
		return def
	}
	return n
}

func int64Arg(args map[string]any, key string) (int64, bool) {
	if args == nil {
		return 0, false
	}
	v, ok := args[key]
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
	default:
		return 0
	}
}

func extractMany2OneID(v any) int {
	if v == nil {
		return 0
	}
	switch tv := v.(type) {
	case []any:
		if len(tv) > 0 {
			return intFromAny(tv[0])
		}
		return 0
	default:
		return intFromAny(v)
	}
}

func redactCaseInsensitive(src, needle, replacement string) string {
	if src == "" || needle == "" {
		return src
	}
	lowerSrc := strings.ToLower(src)
	lowerNeedle := strings.ToLower(needle)
	var b strings.Builder
	i := 0
	for {
		idx := strings.Index(lowerSrc[i:], lowerNeedle)
		if idx < 0 {
			b.WriteString(src[i:])
			break
		}
		b.WriteString(src[i : i+idx])
		b.WriteString(replacement)
		i += idx + len(needle)
	}
	return b.String()
}
