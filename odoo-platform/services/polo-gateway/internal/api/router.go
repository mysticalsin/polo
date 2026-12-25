package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/ratelimit"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/realtime"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/scim"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/webhooks"
)

// nonVersionedAPIPaths are strictly EXEMPT from /api/* -> /api/v1/* rewriting
// (eliminates the legacy Fastify rewriteUrl collision bug!).
var nonVersionedAPIPaths = map[string]bool{
	"/api/realtime":     true,
	"/api/yjs-sync":     true,
	"/api/docs":         true,
	"/api/openapi.json": true,
	"/api/openapi.yaml": true,
}

// Gateway owns the REST API BFF router, SCIM 2.0 server, webhook ingress, realtime hub, and Odoo/Rust/Python bridges.
type Gateway struct {
	Config           *config.Config
	Odoo             odoo.Client
	Redis            *redis.Client
	Auth             *auth.Authenticator
	SecurityPolicies *auth.OdooSecurityPolicyStore
	Sessions         *auth.SessionTracker
	SCIM             *scim.Server
	Limiter          *ratelimit.Limiter
	Serum            *serum.Evaluator
	Webhooks         *webhooks.IngressHandler
	Dispatcher       *webhooks.Dispatcher
	Realtime         *realtime.Hub
	Metrics          *metrics.Registry
	ProxyClient      *http.Client
	APIRateMax       int
	APIRateWin       time.Duration
}

// NewGateway creates a wired API gateway instance.
func NewGateway(
	cfg *config.Config,
	oc odoo.Client,
	rdb *redis.Client,
	authenticator *auth.Authenticator,
	limiter *ratelimit.Limiter,
	serumEval *serum.Evaluator,
	ingress *webhooks.IngressHandler,
	dispatcher *webhooks.Dispatcher,
	rtHub *realtime.Hub,
	reg *metrics.Registry,
) *Gateway {
	if cfg != nil && rtHub != nil && rtHub.S2SSecret == "" {
		rtHub.ConfigureSecurity(cfg.PoloS2SSecret, cfg.AllowedOrigins, cfg.IsProduction())
	}
	policyStore := auth.NewOdooSecurityPolicyStore(oc, rdb)
	var sessions *auth.SessionTracker
	if authenticator != nil {
		if existing, ok := authenticator.PolicyProvider.(*auth.OdooSecurityPolicyStore); ok && existing != nil {
			policyStore = existing
		} else {
			authenticator.ConfigureEnterpriseIAM(rdb, policyStore)
		}
		sessions = authenticator.Sessions
	}
	if sessions == nil {
		sessions = auth.NewSessionTracker(rdb)
	}
	return &Gateway{
		Config:           cfg,
		Odoo:             oc,
		Redis:            rdb,
		Auth:             authenticator,
		SecurityPolicies: policyStore,
		Sessions:         sessions,
		SCIM:             scim.NewServer(authenticator, oc, rdb),
		Limiter:          limiter,
		Serum:            serumEval,
		Webhooks:         ingress,
		Dispatcher:       dispatcher,
		Realtime:         rtHub,
		Metrics:          reg,
		ProxyClient:      &http.Client{Timeout: 30 * time.Second},
		APIRateMax:       300,
		APIRateWin:       time.Minute,
	}
}

// Handler builds the full chi HTTP handler wrapped with the non-colliding /api/* -> /api/v1/* alias middleware.
func (g *Gateway) Handler() http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(g.securityHeadersMiddleware)
	r.Use(g.metricsMiddleware)

	// ===== Ops, Probes, Metrics & OpenAPI (Unversioned — NEVER rewritten!) =====
	r.Get("/livez", g.handleLivez)
	r.Get("/readyz", g.handleReadyz)
	r.Get("/healthz", g.handleReadyz)
	r.Get("/health", g.handleHealth)
	r.Get("/metrics", g.handleMetrics)
	r.Get("/api/openapi.json", g.handleOpenAPIJSON)
	r.Get("/api/openapi.yaml", g.handleOpenAPIYAML)
	r.Get("/api/docs", g.handleOpenAPIDocs)

	// ===== Unversioned Public Webhooks (Raw-Byte HMAC) =====
	r.Post("/webhooks/dust", g.Webhooks.HandleDustWebhook)
	r.Post("/webhooks/clerk", g.Webhooks.HandleClerkWebhook)

	// ===== RFC 7643/7644 SCIM 2.0 Provisioning Server (Bearer "scim"/"admin" scope — NEVER public!) =====
	if g.SCIM != nil {
		r.Mount("/scim/v2", g.SCIM.Routes())
	}

	// ===== Unversioned Realtime WebSockets (EXEMPT from /api/* rewrite!) =====
	r.With(g.Auth.RequireAuth, g.tenantSecurityPolicyMiddleware).Get("/api/realtime", g.Realtime.HandleRealtimeWS)
	r.With(g.Auth.RequireAuth, g.tenantSecurityPolicyMiddleware).Get("/api/yjs-sync", g.Realtime.HandleYjsSyncWS)
	r.With(g.Auth.RequireAuth, g.tenantSecurityPolicyMiddleware).Get("/api/v1/realtime", g.Realtime.HandleRealtimeWS)
	r.With(g.Auth.RequireAuth, g.tenantSecurityPolicyMiddleware).Get("/api/v1/yjs-sync", g.Realtime.HandleYjsSyncWS)

	// ===== Unversioned Public Booking & Signing Aliases =====
	r.Get("/book/{slug}", g.handlePublicBooking)
	r.Post("/book/{slug}", g.handlePublicBooking)
	r.Get("/sign/{token}", g.handlePublicSign)
	r.Post("/sign/{token}", g.handlePublicSign)

	// ===== Canonical /api/v1 Surface =====
	r.Route("/api/v1", func(v1 chi.Router) {
		// Public Email Tracking (HMAC + Open-Redirect Protection!)
		v1.Get("/track/email/open/{token}", g.handleEmailTrackOpen)
		v1.Get("/track/email/click/{token}", g.handleEmailTrackClick)

		// Public Booking, Public Signing (10/IP/hr), Public NPS (HMAC-verified, HTML-escaped)
		v1.Get("/book/{slug}", g.handlePublicBooking)
		v1.Post("/book/{slug}", g.handlePublicBooking)
		v1.Get("/public/book/{slug}", g.handlePublicBooking)
		v1.Post("/public/book/{slug}", g.handlePublicBooking)
		v1.Get("/sign/{token}", g.handlePublicSign)
		v1.Post("/sign/{token}", g.handlePublicSign)
		v1.Get("/public/sign/{token}", g.handlePublicSign)
		v1.Post("/public/sign/{token}", g.handlePublicSign)
		v1.Post("/public/sign/{token}/complete", g.handlePublicSign)
		v1.Get("/public/nps/{token}", g.handlePublicNPS)
		v1.Post("/public/nps/{token}", g.handlePublicNPS)

		// Public OAuth Callbacks (authenticated via signed state — fixes browser redirect 401!)
		v1.Get("/integrations/gmail/oauth/callback", g.handleOAuthCallback("gmail"))
		v1.Get("/integrations/microsoft/mail/oauth/callback", g.handleOAuthCallback("microsoft/mail"))
		v1.Get("/integrations/slack/oauth/callback", g.handleOAuthCallback("slack"))

		// Public Inbound External Webhooks (Raw-Byte HMAC, canonical single prefix — fixes 14 double-prefixed routes!)
		v1.Post("/integrations/slack/events", g.Webhooks.HandleSlackEvents)
		v1.Post("/integrations/slack/commands", g.Webhooks.HandleSlackCommands)
		v1.Post("/integrations/twilio/webhook/inbound", g.Webhooks.HandleTwilioInbound)
		v1.Post("/integrations/twilio/webhook/status", g.Webhooks.HandleTwilioStatus)
		v1.Post("/integrations/twilio-voice/webhook", g.Webhooks.HandleTwilioStatus)
		v1.Post("/integrations/twilio-voice/twiml/{callSessionId}", g.Webhooks.HandleTwilioVoiceTwiML)
		v1.Post("/integrations/zoom/webhook", g.Webhooks.HandleZoomWebhook)
		v1.Get("/integrations/teams/webhook", g.Webhooks.HandleMicrosoftGraphWebhook)
		v1.Post("/integrations/teams/webhook", g.Webhooks.HandleMicrosoftGraphWebhook)
		v1.Get("/integrations/microsoft/webhook", g.Webhooks.HandleMicrosoftGraphWebhook)
		v1.Post("/integrations/microsoft/webhook", g.Webhooks.HandleMicrosoftGraphWebhook)
		v1.Get("/integrations/microsoft/webhook/notifications", g.Webhooks.HandleMicrosoftGraphWebhook)
		v1.Post("/integrations/microsoft/webhook/notifications", g.Webhooks.HandleMicrosoftGraphWebhook)
		v1.Post("/integrations/docusign/webhook", g.Webhooks.HandleDocuSignWebhook)
		v1.Post("/signatures/webhook/docusign", g.Webhooks.HandleDocuSignWebhook)
		v1.Post("/integrations/hubspot/webhook", g.Webhooks.HandleHubSpotWebhook)

		// Authenticated /api/v1 Endpoints
		v1.Group(func(authed chi.Router) {
			authed.Use(g.Auth.RequireAuth)
			authed.Use(g.tenantSecurityPolicyMiddleware)
			authed.Use(g.apiRateLimitMiddleware)
			authed.Use(g.idempotencyMiddleware)

			// Bank-Grade System Posture, Security Policy, BYOK Keys, SIEM & 4-Eyes Maker-Checker Approval Queue
			authed.Get("/system/posture", g.handleSystemPosture)
			authed.With(auth.RequireRole("Admin")).Get("/security/policy", g.handleGetSecurityPolicy)
			authed.With(auth.RequireRole("Admin")).Get("/tenant-keys", g.handleListTenantKeys)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/tenant-keys/rotate", g.handleRotateTenantKey)
			authed.With(auth.RequireRole("Admin")).Get("/siem/sinks", g.handleListSIEMSinks)
			authed.Get("/approvals", g.handleListApprovals)
			authed.With(auth.RequireHumanActor).Post("/approvals", g.handleCreateApproval)
			authed.With(auth.RequireHumanActor).Post("/approvals/{id}/approve", g.handleDecideApproval("approve"))
			authed.With(auth.RequireHumanActor).Post("/approvals/{id}/reject", g.handleDecideApproval("reject"))

			// Realtime Presence & Distributed Locks REST helpers
			authed.Get("/presence", func(w http.ResponseWriter, r *http.Request) {
				actor, _ := auth.FromContext(r.Context())
				writeJSON(w, http.StatusOK, map[string]any{"users": g.Realtime.ListPresence(actor.CompanyID)})
			})
			authed.Post("/entities/{entityType}/{entityId}/lock", func(w http.ResponseWriter, r *http.Request) {
				actor, _ := auth.FromContext(r.Context())
				lock, acquired, _ := g.Realtime.AcquireLock(r.Context(), actor.CompanyID, chi.URLParam(r, "entityType"), chi.URLParam(r, "entityId"), actor.UserID, actor.Name, 2*time.Minute)
				status := http.StatusOK
				if !acquired {
					status = http.StatusConflict
				}
				writeJSON(w, status, map[string]any{"acquired": acquired, "lock": lock})
			})
			authed.Delete("/entities/{entityType}/{entityId}/lock", func(w http.ResponseWriter, r *http.Request) {
				actor, _ := auth.FromContext(r.Context())
				released := g.Realtime.ReleaseLock(r.Context(), actor.CompanyID, chi.URLParam(r, "entityType"), chi.URLParam(r, "entityId"), actor.UserID, actor.IsAdmin)
				writeJSON(w, http.StatusOK, map[string]any{"released": released})
			})

			// Executive Dashboard
			authed.With(auth.RequirePermission("reports:read")).Get("/dashboard/executive", g.handleDashboardExecutive)

			// Opportunities
			authed.With(auth.RequirePermission("opportunities:read")).Get("/opportunities", g.handleListOpportunities)
			authed.With(auth.RequirePermission("opportunities:write")).Post("/opportunities", g.handleCreateOpportunity)
			authed.With(auth.RequirePermission("opportunities:read")).Get("/opportunities/{id}", g.handleGetOpportunity)
			authed.With(auth.RequirePermission("opportunities:write")).Patch("/opportunities/{id}", g.handleUpdateOpportunity)
			authed.With(auth.RequirePermission("opportunities:write")).Post("/opportunities/{id}/stage", g.handleOpportunityStage)
			authed.With(auth.RequirePermission("opportunities:write")).Patch("/opportunities/{id}/stage", g.handleOpportunityStage)
			authed.With(auth.RequirePermission("opportunities:read")).Get("/opportunities/{id}/brief", g.handleOpportunityBrief)
			authed.With(auth.RequirePermission("opportunities:read")).Post("/opportunities/{id}/brief", g.handleOpportunityBrief)
			authed.With(auth.RequirePermission("bid-scores:read")).Get("/opportunities/{id}/bid-score", g.handleOpportunityBidScore)
			authed.With(auth.RequirePermission("bid-scores:write")).Post("/opportunities/{id}/bid-score", g.handleOpportunityBidScore)
			authed.With(auth.RequirePermission("opportunities:read")).Get("/opportunities/{id}/decision-unit", g.handleOpportunityDecisionUnit)
			authed.With(auth.RequirePermission("opportunities:write")).Post("/opportunities/{id}/decision-unit", g.handleOpportunityDecisionUnit)
			authed.With(auth.RequirePermission("opportunities:read")).Get("/opportunities/{id}/win-loss", g.handleOpportunityWinLoss)
			authed.With(auth.RequirePermission("opportunities:write")).Post("/opportunities/{id}/win-loss", g.handleOpportunityWinLoss)

			// Companies / Accounts, Contacts, Leads
			authed.With(auth.RequirePermission("companies:read")).Get("/companies", g.handleListCompanies)
			authed.With(auth.RequirePermission("companies:write")).Post("/companies", g.handleCreateCompany)
			authed.With(auth.RequirePermission("accounts:read")).Get("/accounts", g.handleListCompanies)
			authed.With(auth.RequirePermission("accounts:write")).Post("/accounts", g.handleCreateCompany)
			authed.With(auth.RequirePermission("accounts:write")).Post("/accounts/{id}/overrides", g.handleAccountOverride)
			authed.With(auth.RequirePermission("contacts:read")).Get("/contacts", g.handleListContacts)
			authed.With(auth.RequirePermission("contacts:write")).Post("/contacts", g.handleCreateContact)
			authed.With(auth.RequirePermission("leads:read")).Get("/leads", g.handleListLeads)
			authed.With(auth.RequirePermission("leads:write")).Post("/leads", g.handleCreateLead)
			authed.With(auth.RequirePermission("leads:write")).Post("/leads/{id}/convert", g.handleConvertLead)

			// Bid Workspaces, RFP Pipeline, SSE Stream, Compliance Matrix, BidFacts, Proposals, References
			authed.With(auth.RequirePermission("proposals:read")).Get("/bid-workspaces", g.handleListBidWorkspaces)
			authed.With(auth.RequirePermission("proposals:read")).Get("/bid-workspaces/{workspaceId}", g.handleGetBidWorkspace)
			authed.With(auth.RequirePermission("proposals:read")).Get("/bid-workspaces/{workspaceId}/matrix", g.handleBidWorkspaceMatrix)
			authed.With(auth.RequirePermission("proposals:write"), auth.RequireHumanActor).Patch("/bid-workspaces/{workspaceId}/review-issues/{issueId}", g.handleUpdateReviewIssue)
			authed.With(auth.RequirePermission("proposals:write"), auth.RequireHumanActor).Post("/bid-workspaces/{workspaceId}/gates/{gate}", g.handleBidWorkspaceGate)
			authed.With(auth.RequirePermission("proposals:read")).Get("/bid-workspaces/{workspaceId}/rfp/{orchestrationId}/stream", g.Realtime.HandleRFPStreamSSE)
			authed.With(auth.RequirePermission("proposals:read")).Get("/bid-facts", g.handleListBidFacts)
			authed.With(auth.RequirePermission("proposals:write"), auth.RequireHumanActor).Post("/bid-facts/{id}/decide", g.handleDecideBidFact)
			authed.With(auth.RequirePermission("proposals:write"), auth.RequireHumanActor).Post("/bid-facts/{id}/{decision}", g.handleDecideBidFact)
			authed.With(auth.RequirePermission("proposals:read")).Get("/proposals", g.handleProposals)
			authed.With(auth.RequirePermission("proposals:write")).Post("/proposals", g.handleProposals)
			authed.With(auth.RequirePermission("proposals:read")).Get("/references", g.handleReferences)
			authed.With(auth.RequirePermission("proposals:write")).Post("/references", g.handleReferences)
			authed.With(auth.RequirePermission("agents:write"), auth.RequireHumanActor).Post("/ai-assistant/chat", g.handleProxyToPoloAI("/v1/ai-assistant/chat"))
			authed.With(auth.RequirePermission("agents:write"), auth.RequireHumanActor).Post("/ai-assistant/{action}", g.handleProxyToPoloAIAction)

			// Hindsight Memory BFF (tenant-pinned org_id + S2S HMAC signed)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/memory/banks/bootstrap", g.handleMemoryProxyPost("/v1/memory/banks/bootstrap", true))
			authed.With(auth.RequirePermission("agents:write")).Post("/memory/retain", g.handleMemoryProxyPost("/v1/memory/retain", false))
			authed.With(auth.RequirePermission("agents:read")).Post("/memory/recall", g.handleMemoryProxyPost("/v1/memory/recall", false))
			authed.With(auth.RequirePermission("agents:write"), auth.RequireHumanActor).Post("/memory/reflect", g.handleMemoryProxyPost("/v1/memory/reflect", false))
			authed.With(auth.RequirePermission("agents:write"), auth.RequireHumanActor).Post("/memory/mental-models", g.handleMemoryProxyPost("/v1/memory/mental-models", false))
			authed.With(auth.RequirePermission("agents:read")).Get("/memory/mental-models/{modelId}", g.handleMemoryGetMentalModel)

			// KAM Suite (human-only approval on drafts!)
			authed.With(auth.RequirePermission("kam:read")).Get("/kam/workspace", g.handleKAMWorkspace)
			authed.With(auth.RequirePermission("kam:read")).Get("/kam/accounts", g.handleKAMAccounts)
			authed.With(auth.RequirePermission("kam:read")).Get("/kam/initiatives", g.handleKAMInitiatives)
			authed.With(auth.RequirePermission("kam:write")).Post("/kam/initiatives", g.handleKAMInitiatives)
			authed.With(auth.RequirePermission("kam:write")).Patch("/kam/initiatives/{id}/stage", g.handleKAMInitiativeStage)
			authed.With(auth.RequirePermission("kam:read")).Get("/kam/sessions", g.handleKAMSessions)
			authed.With(auth.RequirePermission("kam:write")).Post("/kam/sessions", g.handleKAMSessions)
			authed.With(auth.RequirePermission("kam:read")).Get("/kam/drafts", g.handleKAMDrafts)
			authed.With(auth.RequirePermission("kam:write"), auth.RequireHumanActor).Post("/kam/drafts/{id}/approve", g.handleKAMDraftApprove)
			authed.With(auth.RequirePermission("kam:write"), auth.RequireHumanActor).Post("/kam/drafts/{id}/reject", g.handleKAMDraftReject)
			authed.With(auth.RequirePermission("kam:read")).Get("/kam/handoffs", g.handleKAMHandoffs)
			authed.With(auth.RequirePermission("kam:write"), auth.RequireHumanActor).Post("/kam/handoffs/{id}/confirm", g.handleKAMHandoffConfirm)
			authed.With(auth.RequirePermission("kam:read")).Get("/kam/prospections", g.handleKAMProspections)
			authed.With(auth.RequirePermission("kam:write")).Post("/kam/prospections", g.handleKAMProspections)
			authed.With(auth.RequirePermission("kam:read")).Get("/kam/reports", g.handleKAMReports)

			// Account Intel (governance-meetings RBAC-gated!)
			authed.With(auth.RequirePermission("accounts:read")).Get("/contracts", g.handleContracts)
			authed.With(auth.RequirePermission("accounts:write")).Post("/contracts", g.handleContracts)
			authed.With(auth.RequirePermission("accounts:read")).Get("/governance-meetings", g.handleGovernanceMeetings)
			authed.With(auth.RequirePermission("accounts:write")).Post("/governance-meetings", g.handleGovernanceMeetings)
			authed.With(auth.RequirePermission("accounts:read")).Get("/cross-sell", g.handleCrossSell)
			authed.With(auth.RequirePermission("accounts:read")).Get("/sector-view", g.handleSectorView)
			authed.With(auth.RequirePermission("accounts:read")).Get("/sales-toolkits", g.handleSalesToolkits)
			authed.With(auth.RequirePermission("accounts:read")).Get("/sillage-signals", g.handleSillageSignals)
			authed.With(auth.RequirePermission("accounts:read")).Get("/ai-insights", g.handleAIInsights)

			// SERUM Control Plane
			authed.With(auth.RequirePermission("agents:read")).Get("/serum/control-plane", g.handleSerumControlPlane)
			authed.With(auth.RequirePermission("agents:read")).Get("/serum/configs", g.handleSerumConfigs)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/serum/configs", g.handleSerumConfigs)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/serum/versions/{id}/{action}", g.handleSerumVersionAction)
			authed.With(auth.RequirePermission("agents:read")).Post("/serum/runtime-policy/evaluate", g.handleSerumEvaluate)

			// API Keys — SEC-01 FIXED: Admin + Human Actor + Scope Subset + 'kam' scope!
			authed.With(auth.RequirePermission("integrations:read")).Get("/integrations/api-keys", g.handleListAPIKeys)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/integrations/api-keys", g.handleCreateAPIKey)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Delete("/integrations/api-keys/{id}", g.handleRevokeAPIKey)

			// Canonical Integrations (ERP native Odoo, OAuth starts/disconnects, Webhooks list w/ RBAC)
			authed.With(auth.RequirePermission("integrations:read")).Get("/integrations/erp/status", g.handleERPStatus)
			authed.With(auth.RequirePermission("integrations:read")).Post("/integrations/erp/search", g.handleERPSearch)
			authed.With(auth.RequirePermission("integrations:write")).Get("/integrations/gmail/oauth/start", g.handleOAuthStart("gmail"))
			authed.With(auth.RequirePermission("integrations:write")).Delete("/integrations/gmail/disconnect", g.handleOAuthDisconnect("gmail"))
			authed.With(auth.RequirePermission("integrations:write")).Get("/integrations/microsoft/mail/oauth/start", g.handleOAuthStart("microsoft/mail"))
			authed.With(auth.RequirePermission("integrations:write")).Delete("/integrations/microsoft/mail/disconnect", g.handleOAuthDisconnect("microsoft/mail"))
			authed.With(auth.RequirePermission("integrations:write")).Get("/integrations/slack/oauth/start", g.handleOAuthStart("slack"))
			authed.With(auth.RequirePermission("integrations:write")).Delete("/integrations/slack/disconnect", g.handleOAuthDisconnect("slack"))
			authed.With(auth.RequirePermission("integrations:read")).Get("/integrations/slack/channels", g.handleSlackChannels)
			authed.With(auth.RequirePermission("integrations:read")).Get("/integrations/slack/workspace", g.handleSlackWorkspace)
			authed.With(auth.RequirePermission("integrations:read")).Get("/integrations/webhooks", g.handleWebhookSubscriptions)

			// Customer Success & Service Desk
			authed.With(auth.RequirePermission("accounts:read")).Get("/cs/dashboard", g.handleCSDashboard)
			authed.With(auth.RequirePermission("accounts:read")).Get("/cs/health-scores", g.handleCSResource("polo.cs.health.score", []string{"id", "legacy_uuid", "partner_id", "score", "band"}))
			authed.With(auth.RequirePermission("accounts:read")).Get("/cs/renewals", g.handleCSResource("polo.cs.renewal", []string{"id", "legacy_uuid", "partner_id", "renewal_date", "status"}))
			authed.With(auth.RequirePermission("accounts:read")).Get("/cs/churn-signals", g.handleCSResource("polo.cs.churn.signal", []string{"id", "legacy_uuid", "partner_id", "signal_type", "severity"}))
			authed.With(auth.RequirePermission("service-desk:read")).Get("/service-cases", g.handleServiceCases)
			authed.With(auth.RequirePermission("service-desk:write")).Post("/service-cases", g.handleServiceCases)

			// Analytics, Reports, Workload, Forecasts
			authed.With(auth.RequirePermission("reports:read")).Get("/reports/pipeline", g.handleAnalyticsPipeline)
			authed.With(auth.RequirePermission("reports:read")).Get("/analytics/workload", g.handleAnalyticsWorkload)
			authed.With(auth.RequirePermission("reports:read")).Get("/forecasts/projection", g.handleForecastsProjection)

			// Audit Logs & Signed Evidence Bundle (Read-Only role NEVER has audit-log:read!)
			authed.With(auth.RequirePermission("audit-log:read")).Get("/audit-logs", g.handleAuditLogs)
			authed.With(auth.RequirePermission("audit-log:read")).Post("/audit-logs/verify-chain", g.handleVerifyAuditChain)
			authed.With(auth.RequirePermission("audit-log:read"), auth.RequireHumanActor).Get("/audit-logs/export-bundle", g.handleAuditExportBundle)

			// Migrations (no undecorated server.redis crash!)
			authed.With(auth.RequirePermission("settings:write")).Get("/migrations", g.handleMigrations)
			authed.With(auth.RequirePermission("settings:write")).Post("/migrations/start-csv", g.handleMigrations)
			authed.With(auth.RequirePermission("settings:write")).Post("/migrations/start-hubspot", g.handleMigrations)

			// GDPR Art. 17 & 20 — RequireRole("Admin") + RequireHumanActor + Strict Tenant Binding!
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/orgs/{orgId}/erasure", g.handleGDPRErasure)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/orgs/{orgId}/export", g.handleGDPRExport)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/admin/gdpr/erase", g.handleGDPRErasure)
			authed.With(auth.RequireRole("Admin"), auth.RequireHumanActor).Post("/admin/gdpr/export", g.handleGDPRExport)

			// Global Search (explicitly RBAC-gated!), Workflows, Outbound Webhook Subscriptions
			authed.With(auth.RequirePermission("opportunities:read")).Get("/search", g.handleSearch)
			authed.With(auth.RequirePermission("workflows:read")).Get("/workflows", g.handleWorkflows)
			authed.With(auth.RequirePermission("workflows:write")).Post("/workflows", g.handleWorkflows)
			authed.With(auth.RequirePermission("webhooks:read")).Get("/webhook-subscriptions", g.handleWebhookSubscriptions)
			authed.With(auth.RequirePermission("webhooks:write"), auth.RequireHumanActor).Post("/webhook-subscriptions", g.handleWebhookSubscriptions)
		})
	})

	// Wrap the entire router in the non-colliding URL rewrite middleware!
	return g.rewriteAliasMiddleware(r)
}

// rewriteAliasMiddleware handles:
//  1. Clean /api/* -> /api/v1/* compatibility alias WHILE EXEMPTING /api/realtime, /api/yjs-sync,
//     /api/docs, /api/openapi.json, /api/openapi.yaml (fixing legacy rewriteUrl collisions!).
//  2. Optional sunset alias for the 14 legacy double-prefixed /api/v1/integrations/integrations/* routes.
func (g *Gateway) rewriteAliasMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path

		// Sunset alias (opt-in only) for legacy double-prefixed routes
		if g.Config.LegacyDoublePrefixAlias && strings.HasPrefix(p, "/api/v1/integrations/integrations/") {
			if g.Metrics != nil {
				g.Metrics.IncLegacyDoublePrefix()
			}
			w.Header().Set("Deprecation", "true")
			clone := r.Clone(r.Context())
			clone.URL.Path = "/api/v1/integrations/" + strings.TrimPrefix(p, "/api/v1/integrations/integrations/")
			next.ServeHTTP(w, clone)
			return
		}

		// Rewrite /api/<foo> -> /api/v1/<foo> EXCEPT for exempt unversioned paths & /api/v*
		if strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/api/v") && !nonVersionedAPIPaths[p] {
			clone := r.Clone(r.Context())
			clone.URL.Path = "/api/v1" + strings.TrimPrefix(p, "/api")
			next.ServeHTTP(w, clone)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (g *Gateway) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if g.Config.IsProduction() {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		}
		origin := r.Header.Get("Origin")
		if origin != "" && g.isOriginAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, Idempotency-Key, Mcp-Session-Id")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (g *Gateway) isOriginAllowed(origin string) bool {
	if !g.Config.IsProduction() && len(g.Config.AllowedOrigins) == 0 {
		return true
	}
	for _, o := range g.Config.AllowedOrigins {
		if strings.EqualFold(o, origin) {
			return true
		}
	}
	return false
}

func (g *Gateway) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.Metrics == nil {
			next.ServeHTTP(w, r)
			return
		}
		// Never wrap WebSocket upgrade requests with a ResponseWriter that drops http.Hijacker!
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		status := ww.Status()
		if status == 0 {
			status = http.StatusOK
		}
		routePattern := r.URL.Path
		if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.RoutePattern() != "" {
			routePattern = rctx.RoutePattern()
		}
		g.Metrics.ObserveHTTPRequest(routePattern, status, time.Since(start))
	})
}

func (g *Gateway) apiRateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.Limiter == nil {
			next.ServeHTTP(w, r)
			return
		}
		actor, _ := auth.FromContext(r.Context())
		cid := 0
		uid := ""
		if actor != nil {
			cid = actor.CompanyID
			uid = actor.UserID
		}
		res, err := g.Limiter.CheckAPI(r.Context(), cid, uid, clientIPFromRequest(r), g.APIRateMax, g.APIRateWin)
		if ratelimit.WriteRateLimitResponse(w, res, err) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ===== Health, Metrics & OpenAPI Handlers =====

func (g *Gateway) handleLivez(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "polo-gateway"})
}

func (g *Gateway) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	odooOK := g.Odoo == nil || g.Odoo.Ping(ctx) == nil
	redisOK := g.Redis == nil || g.Redis.Ping(ctx).Err() == nil
	if g.Redis == nil && g.Config.IsProduction() {
		redisOK = false
	}
	ok := odooOK && redisOK
	status := http.StatusOK
	if !ok {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{
		"ok":    ok,
		"odoo":  odooOK,
		"redis": redisOK,
	})
}

func (g *Gateway) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"service":     "polo-gateway",
		"environment": g.Config.Environment,
		"version":     "2.0.0",
	})
}

func (g *Gateway) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if g.Config.IsProduction() && g.Config.MetricsBearerToken == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if g.Config.MetricsBearerToken != "" {
		expected := "Bearer " + g.Config.MetricsBearerToken
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if g.Metrics != nil {
		g.Metrics.WritePrometheus(w)
	}
}

func (g *Gateway) handleOpenAPIJSON(w http.ResponseWriter, _ *http.Request) {
	if !g.Config.OpenAPIDocsEnabled {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":   "Polo PreSales Edge Gateway API",
			"version": "2.0.0",
		},
		"paths": map[string]any{
			"/api/v1/opportunities":              map[string]any{"get": map[string]any{"summary": "List opportunities"}, "post": map[string]any{"summary": "Create opportunity"}},
			"/api/v1/companies":                  map[string]any{"get": map[string]any{"summary": "List companies"}, "post": map[string]any{"summary": "Create company"}},
			"/api/v1/contacts":                   map[string]any{"get": map[string]any{"summary": "List contacts"}, "post": map[string]any{"summary": "Create contact"}},
			"/api/v1/leads":                      map[string]any{"get": map[string]any{"summary": "List leads"}, "post": map[string]any{"summary": "Create lead"}},
			"/api/v1/bid-facts":                  map[string]any{"get": map[string]any{"summary": "List BidFacts"}},
			"/api/v1/kam/accounts":               map[string]any{"get": map[string]any{"summary": "List KAM accounts"}},
			"/api/v1/governance-meetings":        map[string]any{"get": map[string]any{"summary": "List governance meetings (RBAC + country scoped)"}},
			"/api/v1/integrations/api-keys":      map[string]any{"get": map[string]any{"summary": "List API keys"}, "post": map[string]any{"summary": "Mint API key (SEC-01 hardened)"}},
			"/api/v1/serum/runtime-policy/evaluate": map[string]any{"post": map[string]any{"summary": "Evaluate SERUM runtime policy"}},
		},
	})
}

func (g *Gateway) handleOpenAPIYAML(w http.ResponseWriter, _ *http.Request) {
	if !g.Config.OpenAPIDocsEnabled {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("openapi: 3.1.0\ninfo:\n  title: Polo PreSales Edge Gateway API\n  version: 2.0.0\n"))
}

func (g *Gateway) handleOpenAPIDocs(w http.ResponseWriter, _ *http.Request) {
	if !g.Config.OpenAPIDocsEnabled {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<!doctype html><html><body><h1>Polo PreSales OpenAPI 3.1</h1><p><a href="/api/openapi.json">OpenAPI JSON</a> | <a href="/api/openapi.yaml">OpenAPI YAML</a></p></body></html>`))
}

// ===== Shared Response Helpers =====

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "empty_body", "JSON request body is required")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", fmt.Sprintf("Malformed JSON body: %v", err))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error":   code,
		"message": msg,
	})
}

func writeOdooError(w http.ResponseWriter, err error) {
	var rpcErr *odoo.RPCError
	if errors.As(err, &rpcErr) && rpcErr.StatusCode >= 400 {
		writeError(w, rpcErr.StatusCode, "odoo_error", rpcErr.Message)
		return
	}
	switch {
	case errors.Is(err, odoo.ErrAccessDenied):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, odoo.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, odoo.ErrValidation):
		writeError(w, http.StatusBadRequest, "validation_error", err.Error())
	case errors.Is(err, odoo.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, odoo.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
	default:
		writeError(w, http.StatusBadGateway, "odoo_unavailable", err.Error())
	}
}

func clientIPFromRequest(r *http.Request) string {
	// Never blindly trust raw spoofable X-Forwarded-For unless explicitly behind trusted proxy;
	// use r.RemoteAddr directly (matching SECURITY remediation).
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
