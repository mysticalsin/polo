"""Authoritative 156-Model Legacy Polo -> Odoo 18.0 Community Migration Catalog.

Ground truth verified against docs/odoo-architecture/MIGRATION_AND_CUTOVER_PLAN.md:
- 149 active Prisma models across Waves 1..14 (exact topological dependency order)
- 7 confirmed dead Prisma models quarantined & archived in Wave 0 (NOT loaded to Odoo)
- 13 monetary BigInt *_micros columns (12 active + 1 archived DustRun.costMicros)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

LoadPath = Literal["A", "B", "A+B", "ARCHIVE"]


@dataclass(frozen=True)
class ModelMapping:
    wave: int
    prisma_model: str
    source_table: str
    odoo_model: str
    target_table: str
    load_path: LoadPath
    has_soft_delete: bool = True
    micros_columns: tuple[str, ...] = ()
    parent_models: tuple[str, ...] = ()


@dataclass(frozen=True)
class MicrosColumnSpec:
    prisma_model: str
    source_table: str
    source_column: str
    odoo_model: str
    target_table: str
    target_column: str
    active: bool = True


# Wave 0 — 7 confirmed dead Prisma models (archived to read-only NDJSON, NEVER loaded into Odoo)
DEAD_MODELS: tuple[ModelMapping, ...] = (
    ModelMapping(0, "DustRun", "dust_runs", "ARCHIVE", "ARCHIVE", "ARCHIVE", False, ("cost_micros",)),
    ModelMapping(0, "AiPromptTemplate", "ai_prompt_templates", "ARCHIVE", "ARCHIVE", "ARCHIVE", True),
    ModelMapping(0, "VoiceCommandLog", "voice_command_logs", "ARCHIVE", "ARCHIVE", "ARCHIVE", False),
    ModelMapping(0, "ZapierTrigger", "zapier_triggers", "ARCHIVE", "ARCHIVE", "ARCHIVE", True),
    ModelMapping(0, "ZapierAction", "zapier_actions", "ARCHIVE", "ARCHIVE", "ARCHIVE", True),
    ModelMapping(0, "SubscriptionEvent", "subscription_events", "ARCHIVE", "ARCHIVE", "ARCHIVE", False),
    ModelMapping(0, "NativePushToken", "native_push_tokens", "ARCHIVE", "ARCHIVE", "ARCHIVE", False),
)

# Waves 1..14 — Exact 149 active Prisma models in strict topological dependency order
# Counts per wave: 2 + 9 + 3 + 1 + 10 + 3 + 12 + 8 + 6 + 7 + 20 + 21 + 9 + 38 = 149
ACTIVE_MODELS: tuple[ModelMapping, ...] = (
    # Wave 1: Tenants / Orgs & Settings (2)
    ModelMapping(1, "Org", "orgs", "res.company", "res_company", "A", True),
    ModelMapping(1, "OrgSettings", "org_settings", "polo.org.settings", "polo_org_settings", "A", False, ("ai_cost_cap_daily_micros",), ("Org",)),
    # Wave 2: Users, Roles, RBAC, Access Groups & API Keys (9)
    ModelMapping(2, "Permission", "permissions", "polo.rbac.permission", "polo_rbac_permission", "A", False),
    ModelMapping(2, "Role", "roles", "polo.rbac.role", "polo_rbac_role", "A", True, (), ("Org",)),
    ModelMapping(2, "RolePermission", "role_permissions", "polo.rbac.role", "polo_rbac_role_permission_rel", "A", False, (), ("Role", "Permission")),
    ModelMapping(2, "User", "users", "res.users", "res_users", "A", True, (), ("Org",)),
    ModelMapping(2, "UserRole", "user_roles", "polo.rbac.role", "polo_rbac_role_user_rel", "A", False, (), ("User", "Role")),
    ModelMapping(2, "UserGroup", "user_groups", "polo.access.group", "polo_access_group", "A", True, (), ("Org",)),
    ModelMapping(2, "UserGroupMember", "user_group_members", "polo.access.group", "polo_access_group_user_rel", "A", False, (), ("UserGroup", "User")),
    ModelMapping(2, "ApiKey", "api_keys", "polo.api.key", "polo_api_key", "A", True, (), ("Org", "User")),
    ModelMapping(2, "NotificationPref", "notification_prefs", "polo.notification.pref", "polo_notification_pref", "A", False, (), ("User",)),
    # Wave 3: Companies (2-Pass Hierarchy), Enrichment & Overrides (3)
    ModelMapping(3, "Company", "companies", "res.partner", "res_partner", "A", True, (), ("Org",)),
    ModelMapping(3, "CompanyEnrichment", "company_enrichments", "polo.account.enrichment", "polo_account_enrichment", "A", True, ("annual_revenue_micros",), ("Company",)),
    ModelMapping(3, "CompanyFieldOverride", "company_field_overrides", "polo.company.field.override", "polo_company_field_override", "A", True, (), ("Company", "User")),
    # Wave 4: Contacts w/ PII Cipher (1)
    ModelMapping(4, "Contact", "contacts", "res.partner", "res_partner", "A", True, (), ("Org", "Company")),
    # Wave 5: Pipelines, Stages, Territories, Routing, Tags & Custom Schemas (10)
    ModelMapping(5, "Pipeline", "pipelines", "polo.pipeline", "polo_pipeline", "A", True, (), ("Org",)),
    ModelMapping(5, "PipelineStage", "pipeline_stages", "crm.stage", "crm_stage", "A", True, (), ("Pipeline",)),
    ModelMapping(5, "Territory", "territories", "polo.territory", "polo_territory", "A", True, (), ("Org",)),
    ModelMapping(5, "LeadRoutingRule", "lead_routing_rules", "polo.lead.routing", "polo_lead_routing", "A", True, (), ("Org", "Territory", "User")),
    ModelMapping(5, "LeadStageRotConfig", "lead_stage_rot_configs", "polo.lead.rot.config", "polo_lead_rot_config", "A", True, (), ("Org",)),
    ModelMapping(5, "Tag", "tags", "crm.tag", "crm_tag", "A", True, (), ("Org",)),
    ModelMapping(5, "EntityTag", "entity_tags", "polo.entity.tag", "polo_entity_tag", "A", False, (), ("Tag",)),
    ModelMapping(5, "CustomObjectDef", "custom_object_defs", "polo.custom.object", "polo_custom_object", "A", True, (), ("Org",)),
    ModelMapping(5, "CustomObjectRelation", "custom_object_relations", "polo.custom.object.relation", "polo_custom_object_relation", "A", True, (), ("CustomObjectDef",)),
    ModelMapping(5, "CustomFieldDefinition", "custom_field_definitions", "polo.custom.field", "polo_custom_field", "A", True, (), ("Org",)),
    # Wave 6: Leads, Opportunities (value_micros) & Tender Notices (3)
    ModelMapping(6, "Lead", "leads", "crm.lead", "crm_lead", "A", True, (), ("Org", "Company", "Contact", "Territory")),
    ModelMapping(6, "Opportunity", "opportunities", "crm.lead", "crm_lead", "A", True, ("value_micros",), ("Org", "Company", "PipelineStage", "Territory")),
    ModelMapping(6, "BidOpportunity", "bid_opportunities", "polo.bid.opportunity", "polo_bid_opportunity", "A", True, ("estimated_value_micros",), ("Org", "Company")),
    # Wave 7: Decision Units, Bid Scores, MemOS, Competitors, WinLoss & Predictive ML (12)
    ModelMapping(7, "OpportunityContact", "opportunity_contacts", "polo.decision.unit", "polo_decision_unit", "A", True, (), ("Opportunity", "Contact")),
    ModelMapping(7, "BidScore", "bid_scores", "polo.bid.score", "polo_bid_score", "A", True, (), ("Opportunity", "User")),
    ModelMapping(7, "MemosTrace", "memos_traces", "polo.memos.trace", "polo_memos_trace", "B", False, (), ("Org", "Opportunity")),
    ModelMapping(7, "MemosPolicy", "memos_policies", "polo.memos.policy", "polo_memos_policy", "A", True, (), ("Org",)),
    ModelMapping(7, "MemosWorldModel", "memos_world_models", "polo.memos.world.model", "polo_memos_world_model", "A", True, (), ("Org",)),
    ModelMapping(7, "CompetitorProfile", "competitor_profiles", "polo.competitor", "polo_competitor", "A", True, (), ("Org",)),
    ModelMapping(7, "CompetitorInsight", "competitor_insights", "polo.competitor.insight", "polo_competitor_insight", "A", True, (), ("CompetitorProfile", "Opportunity")),
    ModelMapping(7, "WinLossRecord", "win_loss_records", "polo.win.loss", "polo_win_loss", "A", True, (), ("Opportunity",)),
    ModelMapping(7, "RiskRegisterItem", "risk_register_items", "polo.review.issue", "polo_review_issue", "A", True, (), ("Opportunity",)),
    ModelMapping(7, "ComplianceCheck", "compliance_checks", "polo.compliance.row", "polo_compliance_row", "A", True, (), ("Opportunity",)),
    ModelMapping(7, "PredictiveModel", "predictive_models", "polo.predictive.model", "polo_predictive_model", "A", True, (), ("Org",)),
    ModelMapping(7, "PredictiveScore", "predictive_scores", "polo.predictive.score", "polo_predictive_score", "A", False, (), ("PredictiveModel", "Opportunity")),
    # Wave 8: Account Intel, Contracts, Governance, Cross-Sell, Toolkits & Insights (8)
    ModelMapping(8, "AccountSolution", "account_solutions", "polo.account.solution", "polo_account_solution", "A", True, (), ("Company",)),
    ModelMapping(8, "AccountProduct", "account_products", "polo.account.product", "polo_account_product", "A", True, ("price_range_micros",), ("Company",)),
    ModelMapping(8, "ContractAgreement", "contract_agreements", "polo.contract.agreement", "polo_contract_agreement", "A", True, (), ("Company",)),
    ModelMapping(8, "CrossSellAction", "cross_sell_actions", "polo.cross.sell", "polo_cross_sell", "A", True, (), ("Company",)),
    ModelMapping(8, "GovernanceMeeting", "governance_meetings", "polo.governance.meeting", "polo_governance_meeting", "A", True, (), ("Company",)),
    ModelMapping(8, "GovernanceAction", "governance_actions", "polo.governance.action", "polo_governance_action", "A", True, (), ("GovernanceMeeting",)),
    ModelMapping(8, "SalesToolkit", "sales_toolkits", "polo.sales.toolkit", "polo_sales_toolkit", "A", True, (), ("Org",)),
    ModelMapping(8, "AiInsight", "ai_insights", "polo.ai.insight", "polo_ai_insight", "A", True, (), ("Org", "Company")),
    # Wave 9: KAM Suite (6)
    ModelMapping(9, "KamConsultant", "kam_consultants", "polo.kam.consultant", "polo_kam_consultant", "A", True, (), ("Org", "Company")),
    ModelMapping(9, "KamSession", "kam_sessions", "polo.kam.session", "polo_kam_session", "A", True, (), ("Company", "KamConsultant")),
    ModelMapping(9, "KamInitiative", "kam_initiatives", "polo.kam.initiative", "polo_kam_initiative", "A", True, ("estimated_value_micros",), ("Company", "Opportunity")),
    ModelMapping(9, "KamSessionDraft", "kam_session_drafts", "polo.kam.session.draft", "polo_kam_session_draft", "A", True, (), ("KamSession",)),
    ModelMapping(9, "KamHandoff", "kam_handoffs", "polo.kam.handoff", "polo_kam_handoff", "A", True, (), ("KamInitiative",)),
    ModelMapping(9, "KamProspection", "kam_prospections", "polo.kam.prospection", "polo_kam_prospection", "A", True, (), ("Company",)),
    # Wave 10: Files, Attachments, Documents, Templates & E-Signatures (7)
    ModelMapping(10, "FileAttachment", "file_attachments", "ir.attachment", "ir_attachment", "A", True, (), ("Org",)),
    ModelMapping(10, "Document", "documents", "ir.attachment", "ir_attachment", "A", True, (), ("Org",)),
    ModelMapping(10, "DocumentExtraction", "document_extractions", "polo.document.extraction", "polo_document_extraction", "A", True, (), ("Document",)),
    ModelMapping(10, "DocumentTemplate", "document_templates", "polo.document.template", "polo_document_template", "A", True, (), ("Org",)),
    ModelMapping(10, "DocumentTemplateVersion", "document_template_versions", "polo.document.template.version", "polo_document_template_version", "A", False, (), ("DocumentTemplate",)),
    ModelMapping(10, "SignatureRequest", "signature_requests", "polo.signature.request", "polo_signature_request", "A", True, (), ("Opportunity", "DocumentTemplate")),
    ModelMapping(10, "SignatureEvent", "signature_events", "polo.signature.event", "polo_signature_event", "A", False, (), ("SignatureRequest",)),
    # Wave 11: Bid Workspaces, RFP Pipeline, BidFacts, Proposals, References & pgvector (20)
    ModelMapping(11, "BidDocument", "bid_documents", "polo.bid.document", "polo_bid_document", "A", True, (), ("Opportunity",)),
    ModelMapping(11, "DocumentVersion", "document_versions", "polo.document.version", "polo_document_version", "A", False, (), ("BidDocument",)),
    ModelMapping(11, "SourceChunk", "source_chunks", "polo.source.chunk", "polo_source_chunk", "B", False, (), ("DocumentVersion",)),
    ModelMapping(11, "Requirement", "requirements", "polo.rfp.requirement", "polo_rfp_requirement", "A", True, (), ("BidDocument",)),
    ModelMapping(11, "ComplianceMatrixRow", "compliance_matrix_rows", "polo.compliance.row", "polo_compliance_row", "A", True, (), ("Requirement",)),
    ModelMapping(11, "Proposal", "proposals", "polo.proposal", "polo_proposal", "A", True, (), ("Opportunity",)),
    ModelMapping(11, "ProposalSection", "proposal_sections", "polo.proposal.section", "polo_proposal_section", "A", True, (), ("Proposal",)),
    ModelMapping(11, "ReviewIssue", "review_issues", "polo.review.issue", "polo_review_issue", "A", True, (), ("Proposal",)),
    ModelMapping(11, "BidFact", "bid_facts", "polo.bid.fact", "polo_bid_fact", "A", False, (), ("ComplianceMatrixRow", "Requirement")),
    ModelMapping(11, "BidFactCitation", "bid_fact_citations", "polo.bid.fact.citation", "polo_bid_fact_citation", "A", False, (), ("BidFact", "SourceChunk")),
    ModelMapping(11, "BidFactDecision", "bid_fact_decisions", "polo.bid.fact.decision", "polo_bid_fact_decision", "A", False, (), ("BidFact", "User")),
    ModelMapping(11, "ApprovalGate", "approval_gates", "polo.approval.gate", "polo_approval_gate", "A", False, (), ("Opportunity",)),
    ModelMapping(11, "SubmissionPackage", "submission_packages", "polo.submission.package", "polo_submission_package", "A", True, (), ("Opportunity",)),
    ModelMapping(11, "Reference", "references", "polo.reference", "polo_reference", "A", True, ("value_micros",), ("Org",)),
    ModelMapping(11, "ProjectReference", "project_references", "polo.reference", "polo_reference", "A", True, (), ("Org", "Company")),
    ModelMapping(11, "RfpOrchestration", "rfp_orchestrations", "polo.rfp.orchestration", "polo_rfp_orchestration", "A", False, (), ("Opportunity",)),
    ModelMapping(11, "RfpCrewLayout", "rfp_crew_layouts", "polo.rfp.crew.layout", "polo_rfp_crew_layout", "A", True, (), ("Org",)),
    ModelMapping(11, "RequirementReferenceMatch", "requirement_reference_matches", "polo.requirement.reference.match", "polo_requirement_reference_match", "A", False, (), ("Requirement", "Reference")),
    ModelMapping(11, "ReferenceEmbedding", "reference_embeddings", "polo_vector_embeddings", "polo_vector_embeddings", "B", False, (), ("Reference",)),
    ModelMapping(11, "RequirementEmbedding", "requirement_embeddings", "polo_vector_embeddings", "polo_vector_embeddings", "B", False, (), ("Requirement",)),
    # Wave 12: Tasks, Notes, Activities, Collab, Yjs CRDT, Calendar, Bookings, Mail, SMS & Calls (21)
    ModelMapping(12, "Task", "tasks", "project.task", "project_task", "A", True, (), ("Org", "Opportunity", "KamInitiative")),
    ModelMapping(12, "Note", "notes", "mail.message", "mail_message", "A", True, (), ("Org",)),
    ModelMapping(12, "Comment", "comments", "polo.comment", "polo_comment", "A", True, (), ("Org", "User")),
    ModelMapping(12, "Mention", "mentions", "polo.mention", "polo_mention", "A", False, (), ("Comment", "User")),
    ModelMapping(12, "Activity", "activities", "mail.activity", "mail_activity", "A", True, (), ("Org", "User")),
    ModelMapping(12, "ActivityAttendee", "activity_attendees", "polo.activity.attendee", "polo_activity_attendee", "A", False, (), ("Activity",)),
    ModelMapping(12, "UserPresence", "user_presences", "EPHEMERAL_SKIP", "EPHEMERAL_SKIP", "A", False, (), ("User",)),
    ModelMapping(12, "EntityEditLock", "entity_edit_locks", "EPHEMERAL_SKIP", "EPHEMERAL_SKIP", "A", False, (), ("User",)),
    ModelMapping(12, "YjsDocument", "yjs_documents", "polo_yjs_documents", "polo_yjs_documents", "B", False, (), ("Org",)),
    ModelMapping(12, "YjsUpdate", "yjs_updates", "polo_yjs_updates", "polo_yjs_updates", "B", False, (), ("YjsDocument",)),
    ModelMapping(12, "CalendarEvent", "calendar_events", "calendar.event", "calendar_event", "A", True, (), ("Org", "User")),
    ModelMapping(12, "BookingPage", "booking_pages", "polo.booking.page", "polo_booking_page", "A", True, (), ("Org", "User")),
    ModelMapping(12, "Booking", "bookings", "polo.booking", "polo_booking", "A", True, (), ("BookingPage",)),
    ModelMapping(12, "EmailTemplate", "email_templates", "mail.template", "mail_template", "A", True, (), ("Org",)),
    ModelMapping(12, "EmailMessage", "email_messages", "polo.email.message", "polo_email_message", "A", True, (), ("Org",)),
    ModelMapping(12, "EmailTrackingPixel", "email_tracking_pixels", "polo.email.tracking", "polo_email_tracking", "A", False, (), ("EmailMessage",)),
    ModelMapping(12, "SmsConsent", "sms_consents", "polo.sms.consent", "polo_sms_consent", "A", True, (), ("Org",)),
    ModelMapping(12, "SmsMessage", "sms_messages", "polo.sms.message", "polo_sms_message", "A", True, ("cost_micros",), ("Org",)),
    ModelMapping(12, "CallSession", "call_sessions", "polo.call.session", "polo_call_session", "A", True, (), ("Org",)),
    ModelMapping(12, "CallSummary", "call_summaries", "polo.call.summary", "polo_call_summary", "A", True, (), ("CallSession",)),
    ModelMapping(12, "Notification", "notifications", "mail.notification", "mail_notification", "A", False, (), ("User",)),
    # Wave 13: Custom Values/Records, Forecasts, Analytics & Saved Views (9)
    ModelMapping(13, "CustomFieldValue", "custom_field_values", "polo.custom.field.value", "polo_custom_field_value", "A", True, (), ("CustomFieldDefinition",)),
    ModelMapping(13, "CustomObjectRecord", "custom_object_records", "polo.custom.object.record", "polo_custom_object_record", "A", True, (), ("CustomObjectDef",)),
    ModelMapping(13, "Forecast", "forecasts", "polo.forecast", "polo_forecast", "A", True, ("amount_micros",), ("Org", "User")),
    ModelMapping(13, "DashboardWidget", "dashboard_widgets", "polo.dashboard.widget", "polo_dashboard_widget", "A", True, (), ("Org", "User")),
    ModelMapping(13, "AnalyticsReport", "analytics_reports", "polo.analytics.report", "polo_analytics_report", "A", True, (), ("Org",)),
    ModelMapping(13, "AnalyticsReportRun", "analytics_report_runs", "polo.analytics.report.run", "polo_analytics_report_run", "B", False, (), ("AnalyticsReport",)),
    ModelMapping(13, "AnalyticsDashboard", "analytics_dashboards", "polo.analytics.dashboard", "polo_analytics_dashboard", "A", True, (), ("Org",)),
    ModelMapping(13, "AnalyticsDashboardWidget", "analytics_dashboard_widgets", "polo.analytics.dashboard.widget", "polo_analytics_dashboard_widget", "A", True, (), ("AnalyticsDashboard",)),
    ModelMapping(13, "SavedView", "saved_views", "polo.saved.view", "polo_saved_view", "A", True, (), ("Org", "User")),
    # Wave 14: Integrations, Workflows, Webhooks, SERUM, Crews, CS, ServiceDesk, Ops & Immutable AuditLog (38)
    ModelMapping(14, "IntegrationConfig", "integration_configs", "polo.integration.config", "polo_integration_config", "A", True, (), ("Org",)),
    ModelMapping(14, "IntegrationToken", "integration_tokens", "polo.integration.token", "polo_integration_token", "A", True, (), ("Org", "User")),
    ModelMapping(14, "GraphSubscription", "graph_subscriptions", "polo.graph.subscription", "polo_graph_subscription", "A", True, (), ("Org",)),
    ModelMapping(14, "SlackWorkspace", "slack_workspaces", "polo.slack.workspace", "polo_slack_workspace", "A", True, (), ("Org",)),
    ModelMapping(14, "SlackChannel", "slack_channels", "polo.slack.channel", "polo_slack_channel", "A", True, (), ("SlackWorkspace",)),
    ModelMapping(14, "SlackUserMapping", "slack_user_mappings", "polo.slack.user.mapping", "polo_slack_user_mapping", "A", False, (), ("SlackWorkspace", "User")),
    ModelMapping(14, "ZapierApp", "zapier_apps", "polo.zapier.app", "polo_zapier_app", "A", True, (), ("Org",)),
    ModelMapping(14, "ZapierSubscription", "zapier_subscriptions", "polo.zapier.subscription", "polo_zapier_subscription", "A", True, (), ("ZapierApp",)),
    ModelMapping(14, "WebhookSubscription", "webhook_subscriptions", "polo.webhook.subscription", "polo_webhook_subscription", "A", True, (), ("Org",)),
    ModelMapping(14, "WebhookDelivery", "webhook_deliveries", "polo.webhook.delivery", "polo_webhook_delivery", "B", False, (), ("Org", "WebhookSubscription")),
    ModelMapping(14, "SyncEvent", "sync_events", "polo.sync.event", "polo_sync_event", "A", False, (), ("Org",)),
    ModelMapping(14, "Workflow", "workflows", "polo.workflow", "polo_workflow", "A", True, (), ("Org",)),
    ModelMapping(14, "WorkflowAction", "workflow_actions", "polo.workflow.action", "polo_workflow_action", "A", True, (), ("Workflow",)),
    ModelMapping(14, "WorkflowRun", "workflow_runs", "polo.workflow.run", "polo_workflow_run", "A", False, (), ("Workflow",)),
    ModelMapping(14, "Plugin", "plugins", "polo.plugin", "polo_plugin", "A", True, (), ("Org",)),
    ModelMapping(14, "SerumConfigVersion", "serum_config_versions", "polo.serum.config.version", "polo_serum_config_version", "A", False, (), ("Org",)),
    ModelMapping(14, "SerumConnectorConnectionTest", "serum_connector_connection_tests", "polo.serum.connector.test", "polo_serum_connector_test", "A", False, (), ("Org",)),
    ModelMapping(14, "CrewAgent", "crew_agents", "polo.crew.agent", "polo_crew_agent", "A", True, (), ("Org",)),
    ModelMapping(14, "Crew", "crews", "polo.crew", "polo_crew", "A", True, (), ("Org",)),
    ModelMapping(14, "CrewTask", "crew_tasks", "polo.crew.task", "polo_crew_task", "A", True, (), ("Org", "Crew", "CrewAgent")),
    ModelMapping(14, "CrewRun", "crew_runs", "polo.crew.run", "polo_crew_run", "A", False, (), ("Org", "Crew")),
    ModelMapping(14, "AiAssistantSession", "ai_assistant_sessions", "polo.ai.assistant.session", "polo_ai_assistant_session", "A", True, ("cost_micros",), ("Org", "User")),
    ModelMapping(14, "AiAssistantFeedback", "ai_assistant_feedbacks", "polo.ai.assistant.feedback", "polo_ai_assistant_feedback", "A", False, (), ("AiAssistantSession",)),
    ModelMapping(14, "AiInvocation", "ai_invocations", "polo.ai.invocation", "polo_ai_invocation", "B", False, (), ("Org",)),
    ModelMapping(14, "ServiceCase", "service_cases", "polo.service.case", "polo_service_case", "A", True, (), ("Org", "Company")),
    ModelMapping(14, "Subscription", "subscriptions", "polo.cs.subscription", "polo_cs_subscription", "A", True, ("arr_amount_micros",), ("Org", "Company")),
    ModelMapping(14, "RenewalOpportunity", "renewal_opportunities", "polo.cs.renewal", "polo_cs_renewal", "A", True, (), ("Subscription", "Opportunity")),
    ModelMapping(14, "HealthScore", "health_scores", "polo.cs.health.score", "polo_cs_health_score", "A", False, (), ("Company",)),
    ModelMapping(14, "NpsSurvey", "nps_surveys", "polo.cs.nps.survey", "polo_cs_nps_survey", "A", True, (), ("Org", "Company")),
    ModelMapping(14, "ChurnSignal", "churn_signals", "polo.cs.churn.signal", "polo_cs_churn_signal", "A", True, (), ("Company",)),
    ModelMapping(14, "ExpansionOpportunity", "expansion_opportunities", "polo.cs.expansion", "polo_cs_expansion", "A", True, ("value_micros",), ("Company",)),
    ModelMapping(14, "MigrationJob", "migration_jobs", "polo.migration.job", "polo_migration_job", "A", True, (), ("Org",)),
    ModelMapping(14, "MigrationMapping", "migration_mappings", "polo.migration.mapping", "polo_migration_mapping", "A", False, (), ("MigrationJob",)),
    ModelMapping(14, "TenantExport", "tenant_exports", "polo.gdpr.export", "polo_gdpr_export", "A", False, (), ("Org",)),
    ModelMapping(14, "ProviderHealth", "provider_healths", "polo.provider.health", "polo_provider_health", "A", False, (), ("Org",)),
    ModelMapping(14, "QueueHealth", "queue_healths", "polo.queue.health", "polo_queue_health", "A", False, (), ("Org",)),
    ModelMapping(14, "ReleaseScore", "release_scores", "polo.release.score", "polo_release_score", "A", False, (), ("Org",)),
    ModelMapping(14, "AuditLog", "audit_log", "polo.audit.log", "polo_audit_log", "B", False, (), ("Org",)),
)

# Exact 13 monetary BigInt *_micros columns (12 active + 1 archived DustRun.costMicros)
MICROS_COLUMNS: tuple[MicrosColumnSpec, ...] = (
    MicrosColumnSpec("OrgSettings", "org_settings", "ai_cost_cap_daily_micros", "polo.org.settings", "polo_org_settings", "ai_cost_cap_daily_micros", True),
    MicrosColumnSpec("CompanyEnrichment", "company_enrichments", "annual_revenue_micros", "polo.account.enrichment", "polo_account_enrichment", "annual_revenue_micros", True),
    MicrosColumnSpec("Opportunity", "opportunities", "value_micros", "crm.lead", "crm_lead", "value_micros", True),
    MicrosColumnSpec("BidOpportunity", "bid_opportunities", "estimated_value_micros", "polo.bid.opportunity", "polo_bid_opportunity", "estimated_value_micros", True),
    MicrosColumnSpec("AccountProduct", "account_products", "price_range_micros", "polo.account.product", "polo_account_product", "price_range_micros", True),
    MicrosColumnSpec("KamInitiative", "kam_initiatives", "estimated_value_micros", "polo.kam.initiative", "polo_kam_initiative", "estimated_value_micros", True),
    MicrosColumnSpec("Reference", "references", "value_micros", "polo.reference", "polo_reference", "value_micros", True),
    MicrosColumnSpec("SmsMessage", "sms_messages", "cost_micros", "polo.sms.message", "polo_sms_message", "cost_micros", True),
    MicrosColumnSpec("Forecast", "forecasts", "amount_micros", "polo.forecast", "polo_forecast", "amount_micros", True),
    MicrosColumnSpec("AiAssistantSession", "ai_assistant_sessions", "cost_micros", "polo.ai.assistant.session", "polo_ai_assistant_session", "cost_micros", True),
    MicrosColumnSpec("Subscription", "subscriptions", "arr_amount_micros", "polo.cs.subscription", "polo_cs_subscription", "arr_micros", True),
    MicrosColumnSpec("ExpansionOpportunity", "expansion_opportunities", "value_micros", "polo.cs.expansion", "polo_cs_expansion", "estimated_arr_micros", True),
    MicrosColumnSpec("DustRun", "dust_runs", "cost_micros", "ARCHIVE", "ARCHIVE", "cost_micros", False),
)

# Strict compile-time catalog cardinality invariants
assert len(ACTIVE_MODELS) == 149, f"Expected 149 active models, got {len(ACTIVE_MODELS)}"
assert len(DEAD_MODELS) == 7, f"Expected 7 dead models, got {len(DEAD_MODELS)}"
assert len(ACTIVE_MODELS) + len(DEAD_MODELS) == 156
assert len(MICROS_COLUMNS) == 13, f"Expected 13 micros columns, got {len(MICROS_COLUMNS)}"
assert sum(1 for c in MICROS_COLUMNS if c.active) == 12
assert sum(1 for c in MICROS_COLUMNS if not c.active) == 1

ACTIVE_MODELS_BY_NAME: dict[str, ModelMapping] = {m.prisma_model: m for m in ACTIVE_MODELS}
DEAD_MODELS_BY_NAME: dict[str, ModelMapping] = {m.prisma_model: m for m in DEAD_MODELS}


def models_by_wave(wave: int) -> list[ModelMapping]:
    if wave == 0:
        return list(DEAD_MODELS)
    return [m for m in ACTIVE_MODELS if m.wave == wave]
