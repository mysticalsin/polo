# -*- coding: utf-8 -*-
"""Polo PreSales 360° Native In-Odoo Zero-Sidecar Engine.

Runs 100% inside plain Odoo 18 using Python stdlib + built-in Odoo packages only:
  - ADR-0004 Noisy-OR evidence scorer & Unicode NFKC + SHA-256 claim normalizer
  - 7-Rule PII & secret scrubber (with optional signed S2S delegation to Rust polo-engine)
  - Native MemOS / Hindsight memory client (fail-closed NDA Tier-D & ai_opt_out guards;
    works 100% offline via Odoo polo.memos.* models or accelerated via Hindsight REST v1)
  - Live company-scoped Cockpit Snapshot RPC & JSON-safe human-gated action wrappers
"""
from collections import Counter
import hashlib
import ipaddress
import json
import logging
import os
import re
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError
from odoo.osv import expression

from odoo.addons.polo_core.controllers.internal_api import (
    is_valid_s2s_secret,
    sign_s2s_request,
)
from odoo.addons.polo_core.models.mixins import (
    get_deployment_mode,
    is_url_allowed_by_egress_policy,
    set_rls_company,
)
from odoo.addons.polo_rfp.models.adr0004_scorer import (
    CEILING as ADR0004_CEILING,
    CONTRADICTED as ADR0004_CONTRADICTED,
    score_evidence_local as adr0004_score_evidence_local,
)
from odoo.addons.polo_serum.models.serum_config import MCP_TOOL_SCOPES

_logger = logging.getLogger(__name__)

# ─── ADR-0004 Normalization Constants ───────────────────────────────────────

_WHITESPACE_RUN = re.compile(r'\s+')

# ─── Fail-Closed NDA Tier & Hindsight Validation Constants ──────────────────

_ALLOWED_AI_NDA_TIERS = frozenset({
    'none',
    'public',
    'standard',
    'strict',
    'tier_a',
    'tier_a_public',
    'tier_b',
    'tier_b_confidential',
    'tier_c',
    'tier_c_strict_nda',
})
_BLOCKED_TIER_D_VALUES = frozenset({
    'd',
    'tier_d',
    'tier-d',
    'tier_d_no_ai',
    'no_ai',
})
_SAFE_BANK_PART_RE = re.compile(r'\A[a-zA-Z0-9_-]{1,96}\Z')
_SAFE_TAG_RE = re.compile(r'\A[a-zA-Z0-9_.:-]{1,160}\Z')
_SAFE_DOC_ID_RE = re.compile(r'\A[a-zA-Z0-9_.:-]{1,192}\Z')

# ─── 7-Rule Pure-Python PII & Secret Scrubber ───────────────────────────────

_PII_RULES = (
    (
        'token',
        '[REDACTED:TOKEN]',
        100,
        re.compile(
            r'(?:\bBearer\s+[A-Za-z0-9._~+/=-]{8,}|'
            r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b|'
            r'\bpolo_live_[A-Za-z0-9_-]{16,}\b|'
            r'\bsk-[A-Za-z0-9_-]{12,}\b|'
            r'\bgh[pousr]_[A-Za-z0-9]{16,}\b|'
            r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b|'
            r'\bAKIA[0-9A-Z]{16}\b|'
            r'\bwhsec_[A-Za-z0-9_-]{12,}\b)',
            re.IGNORECASE,
        ),
    ),
    (
        'email',
        '[REDACTED:EMAIL]',
        90,
        re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'),
    ),
    (
        'iban',
        '[REDACTED:IBAN]',
        85,
        re.compile(r'\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b'),
    ),
    (
        'credit_card',
        '[REDACTED:CREDIT_CARD]',
        80,
        re.compile(r'\b(?:\d[ -]?){13,19}\b'),
    ),
    (
        'national_id',
        '[REDACTED:NATIONAL_ID]',
        75,
        re.compile(
            r'(?:\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b|'
            r'\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2]|20)\s?(?:\d{2}|2[AB])\s?\d{3}\s?\d{3}(?:\s?\d{2})?\b)'
        ),
    ),
    (
        'private_ipv4',
        '[REDACTED:PRIVATE_IP]',
        72,
        re.compile(
            r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|'
            r'172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|'
            r'192\.168\.\d{1,3}\.\d{1,3}|'
            r'127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b'
        ),
    ),
    (
        'phone',
        '[REDACTED:PHONE]',
        70,
        re.compile(
            r'(?:\+[1-9]\d{0,2}[\s.\-]?(?:\(\d{1,4}\)[\s.\-]?)?(?:\d[\s.\-]?){7,13}\d|'
            r'\b(?:\(\d{3}\)[\s.\-]?\d{3}[\s.\-]?\d{4}|\d{3}[\s.\-]\d{3}[\s.\-]\d{4})\b)'
        ),
    ),
)


def _is_plausible_iban(candidate):
    compact = re.sub(r'[\s-]', '', candidate or '')
    digits = sum(ch.isdigit() for ch in compact)
    return 15 <= len(compact) <= 34 and digits >= 6


def _passes_luhn(candidate):
    digits = [int(ch) for ch in (candidate or '') if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    double = False
    for d in reversed(digits):
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


def _is_valid_private_ipv4(candidate):
    try:
        addr = ipaddress.IPv4Address(candidate)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback


def _parse_bool_param(raw, default=True):
    if raw is None or raw == '':
        return default
    return str(raw).strip().lower() not in ('0', 'false', 'no', 'off')


def _tokenize_search(text):
    normalized = unicodedata.normalize('NFKC', str(text or '')).lower()
    return {tok for tok in re.findall(r'[a-z0-9]{2,}', normalized)}


# ─── Canonical 11-Domain Directory Covering All 66 Polo Features (F01-F66) ──

POLO_66_FEATURE_DIRECTORY = (
    {
        'key': 'workspace',
        'title': 'Core Workspace & UX',
        'addon': 'polo_core',
        'feature_range': 'F01–F09',
        'description': 'Account 360° navigation, saved views, dense tables, onboarding templates, and workspace preferences.',
        'features': (
            {'code': 'F01', 'name': 'Org Dashboard & Account 360° Cockpit', 'res_model': 'res.partner', 'domain': [['is_company', '=', True]], 'description': 'Unified Account 360° directory and company cockpit views.'},
            {'code': 'F02', 'name': 'Navigation & Account Shortcuts', 'res_model': 'res.partner', 'domain': [['is_company', '=', True]], 'description': 'Direct access to Strategic, Global, and Key accounts.'},
            {'code': 'F03', 'name': 'Global Search & Quick Add', 'res_model': 'crm.lead', 'domain': [], 'description': 'Fast cross-entity search and record creation across CRM & Polo.'},
            {'code': 'F04', 'name': 'Saved Views & Shareable Filters', 'res_model': 'polo.saved.view', 'domain': [], 'description': 'Personal and team-shared saved list filters and views.'},
            {'code': 'F05', 'name': 'Dense Table-Kit & Bulk Actions', 'res_model': 'crm.lead', 'domain': [['type', '=', 'opportunity']], 'description': 'Multi-select dense list views with inline editing.'},
            {'code': 'F06', 'name': 'Record Inspection Forms & Drawers', 'res_model': 'crm.lead', 'domain': [['type', '=', 'opportunity']], 'description': 'Full record drilldown across deals, proposals, and accounts.'},
            {'code': 'F07', 'name': 'Responsive UI, i18n & Dark Mode', 'res_model': 'polo.org.settings', 'domain': [], 'description': 'Theme tokens, localization, and accessible Odoo 18 Web client.'},
            {'code': 'F08', 'name': 'Onboarding Templates & Sample Data', 'res_model': 'polo.onboarding', 'domain': [], 'description': 'Vertical templates (agency, SaaS, enterprise) and guided setup.'},
            {'code': 'F09', 'name': 'Help Center & Org Guidance', 'res_model': 'polo.org.settings', 'domain': [], 'description': 'Tenant guidance, links, and keyboard-navigable workspace.'},
        ),
    },
    {
        'key': 'crm',
        'title': 'Core CRM, Pipeline & Native ERP',
        'addon': 'polo_bid',
        'feature_range': 'F10–F19, F65',
        'description': 'Companies, contacts, decision units, BANT leads, 7-stage pipeline, tasks, territories, tags, and Odoo ERP.',
        'features': (
            {'code': 'F10', 'name': 'Companies & Corporate Hierarchies', 'res_model': 'res.partner', 'domain': [['is_company', '=', True]], 'description': 'Parent/subsidiary company tree with multi-country rollups.'},
            {'code': 'F11', 'name': 'Accounts Directory (All / Key / Top)', 'res_model': 'res.partner', 'domain': [['is_company', '=', True]], 'description': 'Tiered directory across Global, Top, Key, and Standard accounts.'},
            {'code': 'F12', 'name': 'Contacts & Opportunity Decision Unit', 'res_model': 'polo.decision.unit', 'domain': [], 'description': 'Buying-center stakeholder influence, roles, and sentiment.'},
            {'code': 'F13', 'name': 'BANT Leads, Conversion & Stage Rot', 'res_model': 'crm.lead', 'domain': [['type', '=', 'lead']], 'description': 'BANT lead scoring, atomic opportunity conversion, and rot alerts.'},
            {'code': 'F14', 'name': 'Duplicate Detection & Entity Merge', 'res_model': 'res.partner', 'domain': [], 'description': 'Deduplication and audited account/contact consolidation.'},
            {'code': 'F15', 'name': 'Opportunities 360° & Exact Micros', 'res_model': 'crm.lead', 'domain': [['type', '=', 'opportunity']], 'description': 'OPP-xxxx sequences with exact 64-bit integer value_micros.'},
            {'code': 'F16', 'name': '7-Stage Pipeline & Kanban Board', 'res_model': 'polo.pipeline', 'domain': [], 'description': 'Configurable 7-stage Pre-Sales & Bid Piloting pipeline.'},
            {'code': 'F17', 'name': 'Tasks, Activities, Notes & @Mentions', 'res_model': 'project.task', 'domain': [], 'description': 'Bid/KAM tasks, Odoo Chatter activities, and @mention threads.'},
            {'code': 'F18', 'name': 'Territories & Round-Robin Routing', 'res_model': 'polo.territory', 'domain': [], 'description': 'Geographic territories, country access scopes, and lead routing.'},
            {'code': 'F19', 'name': 'Unified Tags & Entity Tagging', 'res_model': 'polo.tag', 'domain': [], 'description': 'Consistent multi-entity tagging across accounts and deals.'},
            {'code': 'F65', 'name': 'Native Odoo ERP Quotes & Sales Orders', 'res_model': 'sale.order', 'domain': [], 'description': 'Multi-company native Odoo Quotations, Sales Orders & Invoicing.'},
        ),
    },
    {
        'key': 'gam',
        'title': 'GAM · Global Account Management',
        'addon': 'polo_kam',
        'feature_range': 'F31–F33',
        'description': 'Multi-country corporate hierarchies, global contracts & rebates, QBR comitology, cross-sell whitespace, and vertical presence.',
        'features': (
            {'code': 'F31', 'name': 'Sector / Vertical Presence & FTE Metrics', 'res_model': 'polo.sector.metric', 'domain': [], 'description': 'Vertical footprint, FTE counts, and revenue volumetrics.'},
            {'code': 'F32', 'name': 'Cross-Sell Whitespace Matrix & Actions', 'res_model': 'polo.cross.sell', 'domain': [], 'description': 'Whitespace offers by competency with estimated expansion value.'},
            {'code': 'F33', 'name': 'Global Contracts, Rebates & QBR Comitology', 'res_model': 'polo.contract.agreement', 'domain': [], 'description': 'Global MSAs/Frameworks, rebate tiers (bps), and QBR governance.'},
        ),
    },
    {
        'key': 'kam',
        'title': 'KAM · Key Account Management',
        'addon': 'polo_kam',
        'feature_range': 'F34–F35',
        'description': '4-stage KAM initiatives, deployed consultants, workshop transcripts, human-only draft approvals, ABC/OM handoffs, and prospections.',
        'features': (
            {'code': 'F34', 'name': 'KAM Cockpit, Initiatives & Consultants', 'res_model': 'polo.kam.initiative', 'domain': [], 'description': 'Strict 4-stage initiatives (initiative -> lead -> opportunity) & consultants.'},
            {'code': 'F35', 'name': 'KAM Sessions, Human Drafts & ABC Handoffs', 'res_model': 'polo.kam.session.draft', 'domain': [], 'description': 'Human-gated transcript draft commits, ABC/OM exports & prospections.'},
        ),
    },
    {
        'key': 'account_intel',
        'title': 'Account Intel 360° & Enablement',
        'addon': 'polo_account_intel',
        'feature_range': 'F30, F36',
        'description': 'Account enrichment provenance, human field overrides, tech stacks, buying signals, and sales enablement toolkits.',
        'features': (
            {'code': 'F30', 'name': 'Sales Toolkits & Enablement Store', 'res_model': 'polo.sales.toolkit', 'domain': [], 'description': 'Sector playbooks, battlecards, and 360Learning / SharePoint assets.'},
            {'code': 'F36', 'name': 'Buying Signals & Account Enrichment 360°', 'res_model': 'polo.buying.signal', 'domain': [], 'description': 'Intent signals, verified enrichment, tech stack & AI insights.'},
        ),
    },
    {
        'key': 'bid_piloting',
        'title': 'Bid Piloting, Forecasts & Win/Loss',
        'addon': 'polo_bid',
        'feature_range': 'F22, F28–F29, F39–F40, F43',
        'description': '10-criteria Bid/No-Bid scoring, competitor radar, win/loss analytics, workload capacity, forecasts, and predictive ML.',
        'features': (
            {'code': 'F22', 'name': 'Bid/No-Bid 10-Criteria Matrix & MemOS', 'res_model': 'polo.bid.score', 'domain': [], 'description': 'Weighted Go/No-Go qualification with manager override gates.'},
            {'code': 'F28', 'name': 'Competitor Radar & Verified Research', 'res_model': 'polo.competitor', 'domain': [], 'description': 'Competitor positioning, battlecards, and cited insights.'},
            {'code': 'F29', 'name': 'Win/Loss Review & Pattern Flagging', 'res_model': 'polo.win.loss', 'domain': [], 'description': 'Structured win/loss post-mortems and dominant loss-reason alerts.'},
            {'code': 'F39', 'name': 'Team Workload & Bid Capacity', 'res_model': 'polo.bid.opportunity', 'domain': [], 'description': 'Pre-sales workload tracking, deadlines, and owner allocation.'},
            {'code': 'F40', 'name': 'Sales Forecasts & Pipeline Projections', 'res_model': 'polo.forecast', 'domain': [], 'description': 'Exact micros forecast commitments and quota attainment.'},
            {'code': 'F43', 'name': 'Predictive ML Lead & Deal Scoring', 'res_model': 'polo.predictive.score', 'domain': [], 'description': 'Historical win-probability models and calibrated deal scores.'},
        ),
    },
    {
        'key': 'rfp',
        'title': 'RFP Automation, BidFacts & Proposals',
        'addon': 'polo_rfp',
        'feature_range': 'F23–F27',
        'description': 'NDA-tiered document intake, RFP orchestration, Evidence-Weighted Noisy-OR BidFacts, compliance matrix, proposals, and references.',
        'features': (
            {'code': 'F23', 'name': 'Smart Document Intake & OCR Extraction', 'res_model': 'polo.bid.document', 'domain': [], 'description': 'NDA Tier A–D document vault, chunking, and extraction ledger.'},
            {'code': 'F24', 'name': 'RFP Orchestration Pipelines', 'res_model': 'polo.rfp.orchestration', 'domain': [], 'description': 'Multi-stage RFP execution tracking and crew layouts.'},
            {'code': 'F25', 'name': 'Bid Workspace, Compliance & BidFacts', 'res_model': 'polo.bid.fact', 'domain': [], 'description': 'Propose-only Evidence-Weighted Noisy-OR BidFacts & compliance rows.'},
            {'code': 'F26', 'name': 'Proposals Composer & Approval Gates', 'res_model': 'polo.proposal', 'domain': [], 'description': 'Structured proposal sections, red-team review & submission packs.'},
            {'code': 'F27', 'name': 'Project References & Spotlight Ref', 'res_model': 'polo.reference', 'domain': [], 'description': 'Validated client reference library and requirement matching.'},
        ),
    },
    {
        'key': 'cs',
        'title': 'Customer Success & Service Desk',
        'addon': 'polo_cs',
        'feature_range': 'F58–F59',
        'description': 'Subscriptions & ARR, health scoring, churn risk signals, HMAC-verified NPS surveys, renewals, expansion, and SLA cases.',
        'features': (
            {'code': 'F58', 'name': 'CS Subscriptions, Health, Churn & NPS', 'res_model': 'polo.cs.subscription', 'domain': [], 'description': 'ARR subscriptions, 90/60/30d renewals, health scores & /polo/nps.'},
            {'code': 'F59', 'name': 'Service Desk SLA Case Management', 'res_model': 'polo.service.case', 'domain': [], 'description': 'Post-sale SLA ticketing, breach alerts, and CSAT tracking.'},
        ),
    },
    {
        'key': 'esign',
        'title': 'Document Templates & E-Signature',
        'addon': 'polo_esign',
        'feature_range': 'F52–F54',
        'description': 'Versioned document templates, QWeb PDF rendering, native & DocuSign e-signatures with immutable audit trails, and file vault.',
        'features': (
            {'code': 'F52', 'name': 'Document Templates & QWeb PDF Engine', 'res_model': 'polo.document.template', 'domain': [], 'description': 'Versioned contract/NDA templates with variable rendering.'},
            {'code': 'F53', 'name': 'E-Signatures (Internal & DocuSign)', 'res_model': 'polo.signature.request', 'domain': [], 'description': 'Public /polo/sign/<token> signing, reminders & immutable events.'},
            {'code': 'F54', 'name': 'Secure Attachments & File Vault', 'res_model': 'ir.attachment', 'domain': [], 'description': 'Company-scoped attachments across bids, contracts, and accounts.'},
        ),
    },
    {
        'key': 'comms',
        'title': 'Comms, Public Booking & Automation',
        'addon': 'polo_comms',
        'feature_range': 'F45–F51, F55–F57, F64, F66',
        'description': 'Calendar booking pages, calls, email sync & HMAC tracking, SMS consent, Slack, workflows, webhooks, Zapier, and 34-tool MCP.',
        'features': (
            {'code': 'F45', 'name': 'Calendar Sync & Public Booking Pages', 'res_model': 'polo.booking.page', 'domain': [], 'description': 'Public /polo/book/<slug> scheduling linked to calendar.event.'},
            {'code': 'F46', 'name': 'Voice/Video Calls & AI Summaries', 'res_model': 'polo.call.session', 'domain': [], 'description': 'Call session logs, transcripts, and structured summaries.'},
            {'code': 'F47', 'name': 'Email Sync, Templates & Outbound Send', 'res_model': 'polo.email.message', 'domain': [], 'description': 'Gmail/Outlook/SMTP synced messages linked to deals & accounts.'},
            {'code': 'F48', 'name': 'HMAC-Signed Email Open & Click Tracking', 'res_model': 'polo.email.tracking', 'domain': [], 'description': 'Signed email engagement tracking with redirect validation.'},
            {'code': 'F49', 'name': 'SMS Messaging, TCPA Consent & Caps', 'res_model': 'polo.sms.message', 'domain': [], 'description': 'Opt-in/STOP consent ledger and governed SMS dispatch.'},
            {'code': 'F50', 'name': 'Slack Workspaces & Channel Routing', 'res_model': 'polo.slack.workspace', 'domain': [], 'description': 'Deal room Slack channels and user mappings.'},
            {'code': 'F51', 'name': 'Notifications Center & Preferences', 'res_model': 'polo.notification', 'domain': [], 'description': 'In-app alerts, KAM staleness nudges, and channel preferences.'},
            {'code': 'F55', 'name': 'Workflow Automation Engine & Runs', 'res_model': 'polo.workflow', 'domain': [], 'description': 'Multi-action executable workflows with full run logs.'},
            {'code': 'F56', 'name': 'Collaborative Proposal Sections', 'res_model': 'polo.proposal.section', 'domain': [], 'description': 'Structured multi-author proposal section editing & locks.'},
            {'code': 'F57', 'name': 'AppFlowy Workspace Configuration', 'res_model': 'polo.org.settings', 'domain': [], 'description': 'Opt-in collaborative workspace embed configuration.'},
            {'code': 'F64', 'name': 'Outbound Webhooks, Plugins & Telemetry', 'res_model': 'polo.webhook.subscription', 'domain': [], 'description': 'SSRF-hardened HTTPS webhooks (auto-disable at 10 failures) & health.'},
            {'code': 'F66', 'name': '34-Tool Native MCP & Zapier REST-Hooks', 'res_model': 'polo.zapier.subscription', 'domain': [], 'description': 'Built-in POST /polo/mcp (34 tools) and Zapier subscriptions.'},
        ),
    },
    {
        'key': 'serum_governance',
        'title': 'SERUM AI, Memory, Schema, Analytics & Admin',
        'addon': 'polo_serum',
        'feature_range': 'F20–F21, F37–F38, F41–F42, F44, F60–F63',
        'description': 'Custom fields/objects, analytics dashboards, EU AI Act ledger, multi-agent crews, SERUM policies, RBAC, migration, and GDPR.',
        'features': (
            {'code': 'F20', 'name': 'Typed Custom Fields', 'res_model': 'polo.custom.field', 'domain': [], 'description': 'Per-company custom field definitions and validated values.'},
            {'code': 'F21', 'name': 'Custom Objects & Relations', 'res_model': 'polo.custom.object', 'domain': [], 'description': 'Tenant-defined custom business entities and relations.'},
            {'code': 'F37', 'name': 'Custom Analytics Reports & Schedules', 'res_model': 'polo.analytics.report', 'domain': [], 'description': 'Saved analytical queries, chart definitions, and scheduled runs.'},
            {'code': 'F38', 'name': 'Analytics Dashboards & Widgets', 'res_model': 'polo.analytics.dashboard', 'domain': [], 'description': 'Executive and team CRM reporting dashboards.'},
            {'code': 'F41', 'name': 'AI Assistant & EU AI Act Art. 50 Ledger', 'res_model': 'polo.ai.invocation', 'domain': [], 'description': 'Immutable PII-scrubbed AI invocation & cost audit ledger.'},
            {'code': 'F42', 'name': 'Multi-Agent Crews & Agent Studio', 'res_model': 'polo.crew', 'domain': [], 'description': 'Sequential/hierarchical agent crews with stuck-run reaper.'},
            {'code': 'F44', 'name': 'SERUM AI Governance Control Plane', 'res_model': 'polo.serum.config.version', 'domain': [], 'description': 'Versioned AI policies, secret-leak guard & connector checks.'},
            {'code': 'F60', 'name': 'RBAC (15 Roles / 53 Perms), Keys & Audit', 'res_model': 'polo.audit.log', 'domain': [], 'description': 'GAM/KAM/PreSales RBAC, scoped API keys & DB-immutable audit log.'},
            {'code': 'F61', 'name': 'Organization Settings & Feature Flags', 'res_model': 'polo.org.settings', 'domain': [], 'description': 'Per-company settings, multi-currency FX & runtime flags.'},
            {'code': 'F62', 'name': 'Data Migration & Import Jobs', 'res_model': 'polo.migration.job', 'domain': [], 'description': 'Audited CSV, Salesforce, and HubSpot import jobs & mappings.'},
            {'code': 'F63', 'name': 'GDPR Art. 17 Erasure & Art. 20 Export', 'res_model': 'polo.gdpr.erasure.log', 'domain': [], 'description': 'Human-gated subject erasure and tenant portability exports.'},
        ),
    },
)

# Fail-loud invariant check: exact 66/66 Polo features (F01..F66) with zero duplicates!
_ALL_DIR_CODES = [
    feat['code']
    for domain_def in POLO_66_FEATURE_DIRECTORY
    for feat in domain_def['features']
]
assert len(_ALL_DIR_CODES) == 66, f'Expected 66 Polo features in directory, got {len(_ALL_DIR_CODES)}'
assert set(_ALL_DIR_CODES) == {f'F{i:02d}' for i in range(1, 67)}, (
    'POLO_66_FEATURE_DIRECTORY must cover exact F01..F66 with zero gaps or duplicates.'
)


class PoloPresalesEngine(models.AbstractModel):
    _name = 'polo.presales.engine'
    _description = 'Polo PreSales 360° Native In-Odoo Zero-Sidecar Engine'

    # ─── 1. Pure-Python ADR-0004 Noisy-OR Scorer & NFKC Normalizer ──────────

    @api.model
    def score_evidence_noisy_or(self, weights, capped=False, contradicted=False):
        """Exact ADR-0004 Noisy-OR formula: 1.0 - prod(1.0 - clamp(w, 0.0, 1.0)).

        When capped=True, applies ADR-0004 CEILING=0.99 and CONTRADICTED=0.45 caps.
        """
        if not weights:
            return 0.0
        remaining = 1.0
        for raw_w in weights:
            val = float(raw_w)
            clamped = max(0.0, min(1.0, val))
            remaining *= (1.0 - clamped)
        score = 1.0 - remaining
        if capped:
            score = min(ADR0004_CEILING, score)
            if contradicted:
                score = min(score, ADR0004_CONTRADICTED)
        return score

    @api.model
    def score_evidence_observations(self, observations):
        """Canonical ADR-0004 observation scorer (CEILING=0.99, CONTRADICTED=0.45, ROUND_HALF_UP)."""
        return adr0004_score_evidence_local(observations)

    @api.model
    def normalize_and_hash(self, value):
        """Unicode NFKC + lowercase + P*/S*->space + collapse whitespace + SHA-256 hex.

        Matches Rust polo-engine and polo_rfp.models.adr0004_scorer bit-for-bit.
        """
        if not value:
            normalized = ''
        else:
            text = unicodedata.normalize('NFKC', str(value)).lower()
            replaced = ''.join(
                ' ' if unicodedata.category(ch)[0] in ('P', 'S') else ch
                for ch in text
            )
            normalized = _WHITESPACE_RUN.sub(' ', replaced).strip()
        digest = hashlib.sha256(normalized.encode('utf-8')).hexdigest()
        return {
            'normalized': normalized,
            'sha256': digest,
        }

    # ─── 2. Pure-Python 7-Rule PII Scrubber (Optional S2S Delegation) ───────

    @api.model
    def _scrub_pii_local(self, text):
        raw_text = '' if text is None else str(text)
        if not raw_text:
            return {
                'redacted_text': '',
                'has_pii': False,
                'total_findings': 0,
                'counts_by_type': {},
                'source': 'local_python',
            }

        candidates = []
        for kind, tag, priority, pattern in _PII_RULES:
            for match in pattern.finditer(raw_text):
                matched = match.group(0)
                if kind == 'iban' and not _is_plausible_iban(matched):
                    continue
                if kind == 'credit_card' and not _passes_luhn(matched):
                    continue
                if kind == 'private_ipv4' and not _is_valid_private_ipv4(matched):
                    continue
                candidates.append((match.start(), match.end(), kind, tag, priority))

        if not candidates:
            return {
                'redacted_text': raw_text,
                'has_pii': False,
                'total_findings': 0,
                'counts_by_type': {},
                'source': 'local_python',
            }

        # Sort by priority desc, span length desc, start asc; resolve overlaps greedily.
        candidates.sort(key=lambda c: (-c[4], -(c[1] - c[0]), c[0]))
        accepted = []
        for start, end, kind, tag, priority in candidates:
            if any(not (end <= a_start or start >= a_end) for a_start, a_end, _, _, _ in accepted):
                continue
            accepted.append((start, end, kind, tag, priority))
        accepted.sort(key=lambda c: c[0])

        counts = Counter()
        chunks = []
        cursor = 0
        for start, end, kind, tag, _ in accepted:
            counts[kind] += 1
            chunks.append(raw_text[cursor:start])
            chunks.append(tag)
            cursor = end
        chunks.append(raw_text[cursor:])

        return {
            'redacted_text': ''.join(chunks),
            'has_pii': True,
            'total_findings': len(accepted),
            'counts_by_type': dict(counts),
            'source': 'local_python',
        }

    @api.model
    def _get_s2s_secret(self):
        env_secret = os.environ.get('POLO_S2S_SECRET', '').strip()
        if env_secret:
            return env_secret
        return (
            self.env['ir.config_parameter']
            .sudo()
            .get_param('polo.s2s_secret', default='')
            .strip()
        )

    @api.model
    def scrub_pii(self, text, use_remote=True):
        """Scrub PII/secrets using optional Rust polo-engine S2S call with pure-Python fallback."""
        raw_text = '' if text is None else str(text)
        if not raw_text:
            return self._scrub_pii_local('')

        if use_remote:
            params = self.env['ir.config_parameter'].sudo()
            engine_url = (params.get_param('polo.engine_url', default='') or '').strip().rstrip('/')
            s2s_secret = self._get_s2s_secret()
            if engine_url and is_valid_s2s_secret(s2s_secret):
                path = '/v1/pii/scan'
                target_url = f'{engine_url}{path}'
                allowed, _reason = is_url_allowed_by_egress_policy(target_url, env=self.env)
                if allowed:
                    body = json.dumps({'text': raw_text, 'include_redacted': True}).encode('utf-8')
                    ts = int(time.time())
                    sig = sign_s2s_request(s2s_secret, ts, 'POST', path, body)
                    req = urllib.request.Request(
                        target_url,
                        data=body,
                        headers={
                            'Content-Type': 'application/json',
                            'Accept': 'application/json',
                            'X-Polo-S2S-Timestamp': str(ts),
                            'X-Polo-S2S-Signature': sig,
                        },
                        method='POST',
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=2.5) as resp:
                            data = json.loads(resp.read().decode('utf-8'))
                            if isinstance(data, dict) and data.get('redacted_text') is not None:
                                return {
                                    'redacted_text': data['redacted_text'],
                                    'has_pii': bool(data.get('has_pii', False)),
                                    'total_findings': int(data.get('total_findings', 0)),
                                    'counts_by_type': data.get('counts_by_type') or {},
                                    'source': 'polo_engine',
                                }
                    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
                        _logger.warning(
                            'polo-engine PII scan unreachable (%s); falling back to pure-Python 7-rule scrubber.',
                            exc,
                        )

        return self._scrub_pii_local(raw_text)

    # ─── 3. Native In-Odoo MemOS / Hindsight Client ─────────────────────────

    @api.model
    def _resolve_company(self, company_id=None):
        if company_id:
            if hasattr(company_id, 'id'):
                target = company_id
            else:
                target = self.env['res.company'].sudo().browse(int(company_id)).exists()
            if not target:
                raise ValidationError('Target company does not exist.')
            if not self.env.su and target not in self.env.user.company_ids and target != self.env.company:
                raise AccessError('Cross-company memory access is strictly forbidden.')
            return target
        return self.env.company

    @api.model
    def get_hindsight_bank_id(self, company=None):
        target = self._resolve_company(company)
        raw_part = str(target.sudo().legacy_uuid or target.id).strip()
        if not _SAFE_BANK_PART_RE.fullmatch(raw_part):
            raise ValidationError(f'Unsafe company identifier for Hindsight bank ID: {raw_part!r}')
        return f'polo-org-{raw_part}'

    @api.model
    def _assert_memory_policy_allowed(
        self,
        nda_tier='standard',
        ai_opt_out=False,
        partner_id=None,
        lead_id=None,
        company_id=None,
    ):
        """Fail-closed guard raising AccessError on missing/invalid/Tier-D nda_tier or ai_opt_out=True."""
        if bool(ai_opt_out):
            raise AccessError(
                'AI memory access forbidden (403): ai_opt_out is enabled for this record.'
            )

        # Fail-closed on None / empty string nda_tier (closes ONT-12 fail-open gap!)
        if nda_tier is None or str(nda_tier).strip() == '':
            raise AccessError(
                'AI memory access forbidden (403): NDA tier must be explicitly classified (fail-closed).'
            )
        normalized = str(nda_tier).strip().lower()
        if (
            normalized in _BLOCKED_TIER_D_VALUES
            or 'tier_d' in normalized
            or 'tier-d' in normalized
            or 'no_ai' in normalized
            or normalized not in _ALLOWED_AI_NDA_TIERS
        ):
            raise AccessError(
                f"AI memory access forbidden (403): NDA tier '{nda_tier}' blocks AI/memory storage."
            )

        expected_cid = (
            company_id.id
            if hasattr(company_id, 'id')
            else (int(company_id) if company_id else self.env.company.id)
        )

        if partner_id:
            partner = (
                partner_id
                if hasattr(partner_id, 'ai_opt_out')
                else self.env['res.partner'].sudo().browse(int(partner_id)).exists()
            )
            if partner:
                if (
                    not self.env.su
                    and partner.company_id
                    and partner.company_id.id != expected_cid
                ):
                    raise AccessError('Cross-tenant partner memory lookup is strictly forbidden.')
                if partner.ai_opt_out:
                    raise AccessError(
                        'AI memory access forbidden (403): partner has ai_opt_out enabled.'
                    )

        if lead_id:
            lead = (
                lead_id
                if hasattr(lead_id, 'partner_id')
                else self.env['crm.lead'].sudo().browse(int(lead_id)).exists()
            )
            if lead:
                if (
                    not self.env.su
                    and lead.company_id
                    and lead.company_id.id != expected_cid
                ):
                    raise AccessError('Cross-tenant opportunity memory lookup is strictly forbidden.')
                if lead.partner_id and lead.partner_id.ai_opt_out:
                    raise AccessError(
                        'AI memory access forbidden (403): opportunity partner has ai_opt_out enabled.'
                    )
                if any(ws.has_tier_d_document for ws in lead.workspace_ids.sudo()):
                    raise AccessError(
                        'AI memory access forbidden (403): opportunity contains NDA Tier-D document(s).'
                    )

    @api.model
    def _validate_memory_tags(self, tags):
        if tags is None:
            return []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(',') if t.strip()]
        if not isinstance(tags, (list, tuple, set)):
            raise ValidationError('Memory tags must be a list of strings.')
        validated = []
        seen = set()
        for raw in tags:
            if not isinstance(raw, str):
                raise ValidationError('Every memory tag must be a string.')
            tag = raw.strip()
            if not tag:
                continue
            if '@' in tag:
                raise ValidationError(
                    "Forbidden PII in memory tag: email addresses ('@') are strictly prohibited in tags."
                )
            if '..' in tag or not _SAFE_TAG_RE.fullmatch(tag):
                raise ValidationError(
                    f"Invalid memory tag '{tag}': only [a-zA-Z0-9_.:-] without '..' is permitted."
                )
            if tag not in seen:
                seen.add(tag)
                validated.append(tag)
        return validated

    @api.model
    def _hindsight_request(self, method, path, payload=None, allow_statuses=(200, 201, 202, 204)):
        params = self.env['ir.config_parameter'].sudo()
        base_url = (params.get_param('polo.hindsight_url', default='') or '').strip().rstrip('/')
        if not base_url:
            return None, None
        target_url = f'{base_url}{path}'
        allowed, reason = is_url_allowed_by_egress_policy(target_url, env=self.env)
        if not allowed:
            _logger.warning('Hindsight outbound call blocked by egress policy: %s', reason)
            return None, None
        api_key = (params.get_param('polo.hindsight_api_key', default='') or '').strip()
        headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
        }
        if api_key:
            headers['Authorization'] = f'Bearer {api_key}'
        data_bytes = json.dumps(payload).encode('utf-8') if payload is not None else None
        req = urllib.request.Request(
            target_url,
            data=data_bytes,
            headers=headers,
            method=method.upper(),
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                raw = resp.read().decode('utf-8') if resp else ''
                parsed = json.loads(raw) if raw else {}
                return resp.status, parsed
        except urllib.error.HTTPError as exc:
            if exc.code in allow_statuses:
                return exc.code, {}
            _logger.warning('Hindsight %s %s returned HTTP %s', method, path, exc.code)
            return exc.code, None
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            _logger.warning('Hindsight %s %s failed: %s', method, path, exc)
            return None, None

    @api.model
    def memory_retain(
        self,
        content,
        context='',
        tags=None,
        module='presales',
        entity_model='res.company',
        entity_res_id=None,
        nda_tier='standard',
        ai_opt_out=False,
        document_id=None,
        partner_id=None,
        lead_id=None,
        company_id=None,
    ):
        """Retain PII-scrubbed memory in Odoo polo.memos.trace and optionally Hindsight REST v1."""
        company = self._resolve_company(company_id)
        bank_id = self.get_hindsight_bank_id(company)

        # Fail-closed confidentiality guard BEFORE any scrubbing, write, or network call!
        self._assert_memory_policy_allowed(
            nda_tier=nda_tier,
            ai_opt_out=ai_opt_out,
            partner_id=partner_id,
            lead_id=lead_id,
        )

        if not isinstance(content, str) or not content.strip():
            raise ValidationError('Memory content must be a non-empty string.')

        clean_tags = self._validate_memory_tags(tags)

        if document_id is not None:
            doc_id = str(document_id).strip()
            if '..' in doc_id or not _SAFE_DOC_ID_RE.fullmatch(doc_id):
                raise ValidationError('Invalid document_id format.')
        else:
            doc_id = f'polo-mem-{uuid.uuid4().hex[:16]}'

        pii_content = self.scrub_pii(content)
        scrubbed_content = pii_content['redacted_text']
        scrubbed_context = self.scrub_pii(context)['redacted_text'] if context else ''

        hindsight_url = (
            self.env['ir.config_parameter']
            .sudo()
            .get_param('polo.hindsight_url', default='')
            or ''
        ).strip()

        sync_state = 'pending'
        if hindsight_url:
            item = {
                'content': scrubbed_content,
                'context': scrubbed_context,
                'document_id': doc_id,
                'tags': clean_tags,
            }
            status_code, _ = self._hindsight_request(
                'POST',
                f'/v1/default/banks/{bank_id}/memories',
                payload={'items': [item], 'async': False},
            )
            if status_code in (200, 201, 202):
                sync_state = 'retained'
            else:
                sync_state = 'error'

        payload_obj = {
            'content': scrubbed_content,
            'context': scrubbed_context,
            'tags': clean_tags,
            'pii_redacted_count': pii_content['total_findings'],
            'pii_source': pii_content['source'],
        }
        metadata_obj = {
            'tags': clean_tags,
            'nda_tier': str(nda_tier or 'standard'),
            'pii_counts': pii_content['counts_by_type'],
        }

        trace_vals = {
            'company_id': company.id,
            'tier': 'l1',
            'module': (module or 'presales').strip()[:64],
            'entity_model': (entity_model or 'res.company').strip()[:64],
            'entity_res_id': int(entity_res_id or company.id),
            'action': 'memory.retain',
            'user_id': self.env.user.id,
            'payload_json': json.dumps(payload_obj, sort_keys=True),
            'metadata_json': json.dumps(metadata_obj, sort_keys=True),
            'hindsight_document_id': doc_id,
            'hindsight_sync_state': sync_state,
        }
        trace = self.env['polo.memos.trace'].with_company(company).create(trace_vals)

        return {
            'trace_id': trace.id,
            'document_id': doc_id,
            'bank_id': bank_id,
            'hindsight_sync_state': sync_state,
            'mode': 'hindsight' if sync_state == 'retained' else 'standalone_local',
            'scrubbed_content': scrubbed_content,
            'pii_redacted_count': pii_content['total_findings'],
            'pii_counts': pii_content['counts_by_type'],
            'tags': clean_tags,
        }

    @api.model
    def memory_recall(
        self,
        query,
        tags=None,
        limit=10,
        nda_tier='standard',
        ai_opt_out=False,
        partner_id=None,
        lead_id=None,
        company_id=None,
    ):
        """Recall scoped memories from Hindsight (when configured) or local Odoo MemOS tables."""
        company = self._resolve_company(company_id)
        bank_id = self.get_hindsight_bank_id(company)

        self._assert_memory_policy_allowed(
            nda_tier=nda_tier,
            ai_opt_out=ai_opt_out,
            partner_id=partner_id,
            lead_id=lead_id,
        )

        if not isinstance(query, str) or not query.strip():
            raise ValidationError('Recall query must be a non-empty string.')

        clean_tags = self._validate_memory_tags(tags)
        max_results = max(1, min(int(limit or 10), 50))

        hindsight_url = (
            self.env['ir.config_parameter']
            .sudo()
            .get_param('polo.hindsight_url', default='')
            or ''
        ).strip()
        if hindsight_url:
            body = {
                'query': query.strip(),
                'tags_match': 'any_strict',
                'budget': 'mid',
            }
            if clean_tags:
                body['tags'] = clean_tags
            status_code, remote_data = self._hindsight_request(
                'POST',
                f'/v1/default/banks/{bank_id}/memories/recall',
                payload=body,
            )
            if status_code in (200, 201) and isinstance(remote_data, dict):
                return {
                    'bank_id': bank_id,
                    'mode': 'hindsight',
                    'query': query.strip(),
                    'results': (remote_data.get('results') or [])[:max_results],
                }

        # Standalone offline search across Odoo polo.memos.trace, polo.memos.policy, polo.memos.world.model
        query_tokens = _tokenize_search(query)
        query_lower = query.strip().lower()
        scored_hits = []

        # 1. L1 Traces
        Trace = self.env['polo.memos.trace'].with_company(company)
        if Trace.has_access('read'):
            traces = Trace.search(
                [
                    ('company_id', '=', company.id),
                    ('hindsight_sync_state', '!=', 'erased_gdpr'),
                ],
                order='create_date desc, id desc',
                limit=200,
            )
            for tr in traces:
                try:
                    payload = json.loads(tr.payload_json or '{}')
                except ValueError:
                    payload = {}
                try:
                    meta = json.loads(tr.metadata_json or '{}')
                except ValueError:
                    meta = {}
                rec_tags = payload.get('tags') or meta.get('tags') or []
                if clean_tags and not set(clean_tags).intersection(set(rec_tags)):
                    continue
                text_blob = ' '.join(
                    str(part)
                    for part in (
                        payload.get('content') or '',
                        payload.get('context') or '',
                        tr.module or '',
                        tr.action or '',
                    )
                    if part
                ).strip()
                hay_tokens = _tokenize_search(text_blob)
                overlap = len(query_tokens & hay_tokens)
                substring_bonus = 2 if (query_lower and query_lower in text_blob.lower()) else 0
                score = overlap + substring_bonus
                if score > 0:
                    scored_hits.append({
                        'id': tr.id,
                        'source_model': 'polo.memos.trace',
                        'tier': tr.tier,
                        'document_id': tr.hindsight_document_id or '',
                        'content': payload.get('content') or text_blob[:500],
                        'context': payload.get('context') or '',
                        'tags': rec_tags,
                        'sync_state': tr.hindsight_sync_state,
                        'score': round(float(score) / max(len(query_tokens) + 2, 1), 4),
                        'created_at': tr.create_date.isoformat() if tr.create_date else None,
                    })

        # 2. L2 Distilled Policies
        Policy = self.env['polo.memos.policy'].with_company(company)
        if Policy.has_access('read') and not clean_tags:
            policies = Policy.search(
                [('company_id', '=', company.id), ('active', '=', True)],
                limit=100,
            )
            for pol in policies:
                blob = f'{pol.key} {pol.category} {pol.insight}'
                overlap = len(query_tokens & _tokenize_search(blob))
                bonus = 2 if (query_lower and query_lower in blob.lower()) else 0
                score = overlap + bonus
                if score > 0:
                    scored_hits.append({
                        'id': pol.id,
                        'source_model': 'polo.memos.policy',
                        'tier': 'l2',
                        'document_id': pol.hindsight_directive_id or pol.key,
                        'content': pol.insight,
                        'context': f'Policy {pol.category}/{pol.key}',
                        'tags': [f'category:{pol.category}'],
                        'sync_state': 'local_policy',
                        'score': round(float(score) / max(len(query_tokens) + 2, 1), 4),
                        'created_at': pol.create_date.isoformat() if pol.create_date else None,
                    })

        # 3. L3 World Model Beliefs (unexpired only)
        World = self.env['polo.memos.world.model'].with_company(company)
        if World.has_access('read') and not clean_tags:
            beliefs = World.search(
                [
                    ('company_id', '=', company.id),
                    ('active', '=', True),
                    ('expires_at', '>', fields.Datetime.now()),
                ],
                limit=100,
            )
            for bel in beliefs:
                blob = f'{bel.domain} {bel.key} {bel.value_json}'
                overlap = len(query_tokens & _tokenize_search(blob))
                bonus = 2 if (query_lower and query_lower in blob.lower()) else 0
                score = overlap + bonus
                if score > 0:
                    scored_hits.append({
                        'id': bel.id,
                        'source_model': 'polo.memos.world.model',
                        'tier': 'l3',
                        'document_id': bel.hindsight_mental_model_id or f'{bel.domain}:{bel.key}',
                        'content': bel.value_json,
                        'context': f'World Model {bel.domain}/{bel.key} ({bel.trend})',
                        'tags': [f'domain:{bel.domain}'],
                        'sync_state': 'local_belief',
                        'score': round(float(score) / max(len(query_tokens) + 2, 1), 4),
                        'created_at': bel.create_date.isoformat() if bel.create_date else None,
                    })

        scored_hits.sort(key=lambda item: (-item['score'], item['created_at'] or ''))
        return {
            'bank_id': bank_id,
            'mode': 'standalone_local',
            'query': query.strip(),
            'results': scored_hits[:max_results],
        }

    @api.model
    def memory_gdpr_erase(self, document_ids=None, clear_bank=False, company_id=None):
        """GDPR Art. 17 erasure across local polo.memos.trace and remote Hindsight bank."""
        if not (self.env.su or self.env.user.has_group('polo_core.group_polo_admin')):
            raise AccessError('GDPR memory erasure requires Polo Administrator privileges.')

        company = self._resolve_company(company_id)
        bank_id = self.get_hindsight_bank_id(company)
        docs = [str(d).strip() for d in (document_ids or []) if str(d).strip()]
        if not clear_bank and not docs:
            raise ValidationError('memory_gdpr_erase requires at least one document_id or clear_bank=True.')

        for doc_id in docs:
            if '..' in doc_id or not _SAFE_DOC_ID_RE.fullmatch(doc_id):
                raise ValidationError(f'Invalid document_id for GDPR erasure: {doc_id!r}')

        hindsight_url = (
            self.env['ir.config_parameter']
            .sudo()
            .get_param('polo.hindsight_url', default='')
            or ''
        ).strip()
        remote_erased_docs = []
        remote_bank_cleared = False

        if hindsight_url:
            for doc_id in docs:
                encoded = urllib.parse.quote(doc_id, safe=':-_.')
                code, _ = self._hindsight_request(
                    'DELETE',
                    f'/v1/default/banks/{bank_id}/documents/{encoded}',
                    allow_statuses=(200, 204, 404),
                )
                if code in (200, 204, 404):
                    remote_erased_docs.append(doc_id)
            if clear_bank:
                code, _ = self._hindsight_request(
                    'DELETE',
                    f'/v1/default/banks/{bank_id}',
                    allow_statuses=(200, 204, 404),
                )
                remote_bank_cleared = code in (200, 204, 404)

        domain = [('company_id', '=', company.id)]
        if not clear_bank:
            domain.append(('hindsight_document_id', 'in', docs))
        traces = self.env['polo.memos.trace'].sudo().search(domain)
        erased_count = len(traces)
        if traces:
            traces.write({
                'hindsight_sync_state': 'erased_gdpr',
                'payload_json': '{"erased": true}',
                'metadata_json': '{"erased": true}',
            })

        self.env['polo.audit.log'].sudo().record(
            company_id=company.id,
            actor_user_id=self.env.user.id,
            action='memos.gdpr_erased',
            model_name='polo.memos.trace',
            res_id=0,
            payload={
                'bank_id': bank_id,
                'document_ids': docs,
                'clear_bank': bool(clear_bank),
                'erased_local_count': erased_count,
                'remote_erased_docs': remote_erased_docs,
                'remote_bank_cleared': remote_bank_cleared,
            },
        )
        return {
            'bank_id': bank_id,
            'status': 'erased',
            'erased_local_count': erased_count,
            'remote_erased_docs': remote_erased_docs,
            'remote_bank_cleared': remote_bank_cleared,
        }

    # ─── 4. Live Cockpit Snapshot RPC & JSON-Safe Action Wrappers ───────────

    @api.model
    def _compute_opportunity_nda_tier(self, opp):
        """Derive strictest NDA tier across an opportunity's active Bid Workspaces."""
        workspaces = opp.workspace_ids.sudo() if hasattr(opp, 'workspace_ids') else self.env['polo.bid.workspace']
        if any(ws.has_tier_d_document for ws in workspaces):
            return 'tier_d_no_ai'
        rank = {'public': 1, 'standard': 2, 'strict': 3, 'tier_d_no_ai': 4}
        strictest = 'standard'
        best_rank = 0
        for ws in workspaces:
            for doc in ws.document_ids.filtered('active'):
                tier = doc.nda_tier or 'tier_d_no_ai'
                r = rank.get(tier, 4)
                if r > best_rank:
                    best_rank = r
                    strictest = tier
        return strictest

    @api.model
    def get_cockpit_snapshot(self, tabs=None):
        """Return live company-scoped cockpit snapshot with batched SQL & optional tab scoping.

        Backward-compatible: when `tabs=None`, returns the complete snapshot in <=25 SQL queries
        (down from 150-180+ SQL). When `tabs=['overview']` (or any subset of
        {'overview', 'gam', 'kam', 'engagement', 'serum', 'approvals'}), executes <=12 SQL.
        """
        company = self.env.company
        cid = company.id
        set_rls_company(self.env, cid)
        cr = self.env.cr

        all_tabs = {'overview', 'gam', 'kam', 'engagement', 'serum', 'approvals'}
        if tabs is None:
            active_tabs = all_tabs
        elif isinstance(tabs, str):
            active_tabs = {t.strip().lower() for t in tabs.split(',') if t.strip()} & all_tabs or all_tabs
        else:
            active_tabs = {str(t).strip().lower() for t in tabs if t} & all_tabs or all_tabs

        params = self.env['ir.config_parameter'].sudo()
        hindsight_configured = bool((params.get_param('polo.hindsight_url', default='') or '').strip())
        rust_engine_configured = bool((params.get_param('polo.engine_url', default='') or '').strip())
        python_ai_configured = bool((params.get_param('polo.ai_url', default='') or '').strip())
        mcp_enabled = _parse_bool_param(params.get_param('polo.mcp_enabled', default='True'), default=True)
        mode = 'accelerated' if (hindsight_configured or rust_engine_configured or python_ai_configured) else 'standalone'
        deployment_mode = get_deployment_mode(self.env)
        bank_id = self.get_hindsight_bank_id(company)

        # Single combined KPI counts SQL respecting per-model read permissions (1 SQL instead of 22!)
        can = {
            m: (m in self.env and self.env[m].has_access('read'))
            for m in (
                'crm.lead',
                'res.partner',
                'polo.bid.fact',
                'polo.kam.session.draft',
                'polo.kam.initiative',
                'polo.kam.handoff',
                'polo.kam.prospection',
                'polo.kam.consultant',
                'polo.contract.agreement',
                'polo.governance.meeting',
                'polo.cross.sell',
                'polo.buying.signal',
                'polo.sales.toolkit',
                'polo.cs.subscription',
                'polo.cs.health.score',
                'polo.service.case',
                'polo.signature.request',
                'polo.booking.page',
                'polo.workflow',
                'polo.webhook.subscription',
                'polo.memos.trace',
                'polo.audit.log',
                'polo.serum.config.version',
                'polo.crew',
                'polo.crew.run',
                'polo.ai.invocation',
                'polo.approval.request',
            )
        }
        now_dt = fields.Datetime.now()
        count_keys = (
            'pending_bid_facts',
            'pending_kam_drafts',
            'active_kam_initiatives',
            'kam_prospections_count',
            'kam_consultants_count',
            'global_accounts_count',
            'key_accounts_count',
            'active_contracts_count',
            'upcoming_qbr_count',
            'open_buying_signals',
            'sales_toolkits_count',
            'active_subscriptions',
            'open_service_cases',
            'pending_signatures',
            'booking_pages_count',
            'active_workflows',
            'webhooks_count',
            'memos_traces_count',
            'audit_events_count',
            'published_count',
            'crews_count',
            'crew_runs_count',
            'ai_invocations_count',
            'pending_approvals_count',
        )
        cr.execute(
            """
            SELECT
                CASE WHEN %(c_bid_fact)s THEN (SELECT COUNT(*) FROM polo_bid_fact WHERE company_id = %(cid)s AND status = 'PROPOSED') ELSE 0 END,
                CASE WHEN %(c_kam_draft)s THEN (SELECT COUNT(*) FROM polo_kam_session_draft WHERE company_id = %(cid)s AND status = 'pending') ELSE 0 END,
                CASE WHEN %(c_kam_init)s THEN (SELECT COUNT(*) FROM polo_kam_initiative WHERE company_id = %(cid)s AND active = TRUE AND stage IN ('initiative', 'lead')) ELSE 0 END,
                CASE WHEN %(c_kam_prosp)s THEN (SELECT COUNT(*) FROM polo_kam_prospection WHERE company_id = %(cid)s AND active = TRUE) ELSE 0 END,
                CASE WHEN %(c_kam_cons)s THEN (SELECT COUNT(*) FROM polo_kam_consultant WHERE company_id = %(cid)s AND active = TRUE) ELSE 0 END,
                CASE WHEN %(c_partner)s THEN (SELECT COUNT(*) FROM res_partner WHERE (company_id = %(cid)s OR company_id IS NULL) AND is_company = TRUE AND active = TRUE AND (is_global_account = TRUE OR account_tier = 'top')) ELSE 0 END,
                CASE WHEN %(c_partner)s THEN (SELECT COUNT(*) FROM res_partner WHERE (company_id = %(cid)s OR company_id IS NULL) AND is_company = TRUE AND active = TRUE AND account_tier IN ('key', 'top')) ELSE 0 END,
                CASE WHEN %(c_contract)s THEN (SELECT COUNT(*) FROM polo_contract_agreement WHERE company_id = %(cid)s AND active = TRUE AND status = 'active') ELSE 0 END,
                CASE WHEN %(c_gov)s THEN (SELECT COUNT(*) FROM polo_governance_meeting WHERE company_id = %(cid)s AND active = TRUE AND held_at >= %(now)s) ELSE 0 END,
                CASE WHEN %(c_sig)s THEN (SELECT COUNT(*) FROM polo_buying_signal WHERE company_id = %(cid)s AND active = TRUE) ELSE 0 END,
                CASE WHEN %(c_tk)s THEN (SELECT COUNT(*) FROM polo_sales_toolkit WHERE company_id = %(cid)s AND active = TRUE) ELSE 0 END,
                CASE WHEN %(c_sub)s THEN (SELECT COUNT(*) FROM polo_cs_subscription WHERE company_id = %(cid)s AND active = TRUE AND status IN ('trial', 'active', 'at_risk')) ELSE 0 END,
                CASE WHEN %(c_case)s THEN (SELECT COUNT(*) FROM polo_service_case WHERE company_id = %(cid)s AND active = TRUE AND status IN ('new', 'in_progress', 'waiting')) ELSE 0 END,
                CASE WHEN %(c_esign)s THEN (SELECT COUNT(*) FROM polo_signature_request WHERE company_id = %(cid)s AND active = TRUE AND status IN ('draft', 'sent', 'viewed')) ELSE 0 END,
                CASE WHEN %(c_book)s THEN (SELECT COUNT(*) FROM polo_booking_page WHERE company_id = %(cid)s AND active = TRUE AND is_active = TRUE) ELSE 0 END,
                CASE WHEN %(c_wf)s THEN (SELECT COUNT(*) FROM polo_workflow WHERE company_id = %(cid)s AND active = TRUE AND enabled = TRUE) ELSE 0 END,
                CASE WHEN %(c_wh)s THEN (SELECT COUNT(*) FROM polo_webhook_subscription WHERE company_id = %(cid)s AND active = TRUE AND enabled = TRUE) ELSE 0 END,
                CASE WHEN %(c_memos)s THEN (SELECT COUNT(*) FROM polo_memos_trace WHERE company_id = %(cid)s AND COALESCE(hindsight_sync_state, '') <> 'erased_gdpr') ELSE 0 END,
                CASE WHEN %(c_audit)s THEN (SELECT COUNT(*) FROM polo_audit_log WHERE company_id = %(cid)s) ELSE 0 END,
                CASE WHEN %(c_serum)s THEN (SELECT COUNT(*) FROM polo_serum_config_version WHERE company_id = %(cid)s AND status = 'published') ELSE 0 END,
                CASE WHEN %(c_crew)s THEN (SELECT COUNT(*) FROM polo_crew WHERE company_id = %(cid)s AND active = TRUE) ELSE 0 END,
                CASE WHEN %(c_crun)s THEN (SELECT COUNT(*) FROM polo_crew_run WHERE company_id = %(cid)s) ELSE 0 END,
                CASE WHEN %(c_aiinv)s THEN (SELECT COUNT(*) FROM polo_ai_invocation WHERE company_id = %(cid)s) ELSE 0 END,
                CASE WHEN %(c_appr)s THEN (SELECT COUNT(*) FROM polo_approval_request WHERE company_id = %(cid)s AND status = 'pending') ELSE 0 END
            """,
            {
                'cid': cid,
                'now': now_dt,
                'c_bid_fact': can['polo.bid.fact'],
                'c_kam_draft': can['polo.kam.session.draft'],
                'c_kam_init': can['polo.kam.initiative'],
                'c_kam_prosp': can['polo.kam.prospection'],
                'c_kam_cons': can['polo.kam.consultant'],
                'c_partner': can['res.partner'],
                'c_contract': can['polo.contract.agreement'],
                'c_gov': can['polo.governance.meeting'],
                'c_sig': can['polo.buying.signal'],
                'c_tk': can['polo.sales.toolkit'],
                'c_sub': can['polo.cs.subscription'],
                'c_case': can['polo.service.case'],
                'c_esign': can['polo.signature.request'],
                'c_book': can['polo.booking.page'],
                'c_wf': can['polo.workflow'],
                'c_wh': can['polo.webhook.subscription'],
                'c_memos': can['polo.memos.trace'],
                'c_audit': can['polo.audit.log'],
                'c_serum': can['polo.serum.config.version'],
                'c_crew': can['polo.crew'],
                'c_crun': can['polo.crew.run'],
                'c_aiinv': can['polo.ai.invocation'],
                'c_appr': can['polo.approval.request'],
            },
        )
        counts = dict(zip(count_keys, [int(v or 0) for v in cr.fetchone()]))

        # Opportunities & Pipeline Stages (2 SQL total: 1 stage/KPI agg + 1 top-15 with lateral NDA tier)
        opportunities_data = []
        stages_data = []
        open_opps_count = 0
        total_value_micros = 0
        weighted_value_micros = 0

        if can['crm.lead']:
            lang = self.env.lang or 'en_US'
            cr.execute(
                """
                SELECT
                    COALESCE(l.stage_id, 0) AS st_id,
                    COALESCE(s.name->>%(lang)s, s.name->>'en_US', 'Unassigned') AS st_name,
                    COALESCE(s.stage_key, '') AS st_key,
                    COALESCE(s.sequence, 999) AS st_seq,
                    COALESCE(s.is_won, FALSE) AS is_won,
                    COALESCE(s.is_lost, FALSE) AS is_lost,
                    COUNT(*) AS cnt,
                    SUM(
                        CASE WHEN COALESCE(l.value_micros, 0) <> 0
                             THEN l.value_micros
                             ELSE ROUND(COALESCE(l.expected_revenue, 0)::numeric * 1000000)::bigint
                        END
                    ) AS val_micros,
                    SUM(
                        ROUND(
                            (
                                CASE WHEN COALESCE(l.value_micros, 0) <> 0
                                     THEN l.value_micros
                                     ELSE ROUND(COALESCE(l.expected_revenue, 0)::numeric * 1000000)::bigint
                                END
                            )::numeric * COALESCE(l.probability, 0)::numeric / 100.0
                        )::bigint
                    ) AS weighted_micros
                FROM crm_lead l
                LEFT JOIN crm_stage s ON s.id = l.stage_id
                WHERE l.type = 'opportunity'
                  AND l.active = TRUE
                  AND (l.company_id = %(cid)s OR l.company_id IS NULL)
                GROUP BY l.stage_id, s.name, s.stage_key, s.sequence, s.is_won, s.is_lost
                ORDER BY COALESCE(s.sequence, 999), COALESCE(l.stage_id, 0)
                """,
                {'cid': cid, 'lang': lang},
            )
            for st_id, st_name, st_key, _seq, is_won, is_lost, cnt, val_m, w_m in cr.fetchall():
                val_int = int(val_m or 0)
                w_int = int(w_m or 0)
                cnt_int = int(cnt or 0)
                is_closed = bool(is_won or is_lost or st_key in ('closed_won', 'closed_lost'))
                if not is_closed:
                    open_opps_count += cnt_int
                    total_value_micros += val_int
                    weighted_value_micros += w_int
                stages_data.append({
                    'id': int(st_id),
                    'name': st_name or 'Unassigned',
                    'stage_key': st_key or '',
                    'count': cnt_int,
                    'value_micros': val_int,
                })

            if 'overview' in active_tabs:
                cr.execute(
                    """
                    SELECT
                        l.id,
                        COALESCE(l.opp_code, 'CRM-' || l.id::text) AS opp_code,
                        l.name,
                        COALESCE(p.name, '') AS partner_name,
                        COALESCE(s.name->>%(lang)s, s.name->>'en_US', 'Unassigned') AS stage_name,
                        CASE WHEN COALESCE(l.value_micros, 0) <> 0
                             THEN l.value_micros
                             ELSE ROUND(COALESCE(l.expected_revenue, 0)::numeric * 1000000)::bigint
                        END AS val_micros,
                        COALESCE(l.probability, 0.0) AS prob,
                        COALESCE(
                            (
                                SELECT d.nda_tier
                                FROM polo_bid_document d
                                LEFT JOIN polo_bid_workspace w ON w.id = d.workspace_id
                                WHERE d.active = TRUE
                                  AND (d.lead_id = l.id OR w.lead_id = l.id)
                                ORDER BY CASE d.nda_tier
                                    WHEN 'tier_d_no_ai' THEN 4
                                    WHEN 'strict' THEN 3
                                    WHEN 'standard' THEN 2
                                    WHEN 'public' THEN 1
                                    ELSE 4
                                END DESC
                                LIMIT 1
                            ),
                            'standard'
                        ) AS nda_tier
                    FROM crm_lead l
                    LEFT JOIN res_partner p ON p.id = l.partner_id
                    LEFT JOIN crm_stage s ON s.id = l.stage_id
                    WHERE l.type = 'opportunity'
                      AND l.active = TRUE
                      AND (l.company_id = %(cid)s OR l.company_id IS NULL)
                    ORDER BY l.write_date DESC, l.id DESC
                    LIMIT 15
                    """,
                    {'cid': cid, 'lang': lang},
                )
                for oid, ocode, oname, pname, sname, vm, prob, nda in cr.fetchall():
                    opportunities_data.append({
                        'id': oid,
                        'opp_code': ocode,
                        'name': oname,
                        'partner_name': pname or '',
                        'stage_name': sname or 'Unassigned',
                        'value_micros': int(vm or 0),
                        'probability': float(prob or 0.0),
                        'nda_tier': nda or 'standard',
                    })

        # BidFacts (1 SQL)
        bid_facts_data = []
        if can['polo.bid.fact'] and 'overview' in active_tabs:
            cr.execute(
                """
                SELECT f.id, f.claim, f.verdict, f.status, f.band, f.score_bps,
                       f.evidence_kinds_json, f.subject_type, COALESCE(w.name, '')
                FROM polo_bid_fact f
                LEFT JOIN polo_bid_workspace w ON w.id = f.workspace_id
                WHERE f.company_id = %s
                ORDER BY f.create_date DESC, f.id DESC
                LIMIT 15
                """,
                (cid,),
            )
            for fid, claim, verdict, status, band, bps, ek_json, stype, wname in cr.fetchall():
                try:
                    ek = json.loads(ek_json or '[]')
                    if not isinstance(ek, list):
                        ek = []
                except ValueError:
                    ek = []
                bps_int = int(bps or 0)
                bid_facts_data.append({
                    'id': fid,
                    'claim': claim,
                    'claim_text': claim,
                    'verdict': verdict or 'COMPLIANT',
                    'status': status,
                    'band': band,
                    'score_bps': bps_int,
                    'confidence': round(float(bps_int) / 100.0, 1),
                    'evidence_kinds': ek,
                    'subject_type': stype,
                    'workspace_name': wname or '',
                })

        # KAM Drafts (1 SQL)
        kam_drafts_data = []
        if can['polo.kam.session.draft'] and ('overview' in active_tabs or 'kam' in active_tabs):
            cr.execute(
                """
                SELECT d.id, COALESCE(p.name, ''), COALESCE(s.title, ''), d.status,
                       d.source, d.confidence_bps, d.note_draft_json,
                       d.task_drafts_json, d.initiative_drafts_json, d.create_date
                FROM polo_kam_session_draft d
                LEFT JOIN res_partner p ON p.id = d.partner_id
                LEFT JOIN polo_kam_session s ON s.id = d.session_id
                WHERE d.company_id = %s AND d.status = 'pending'
                ORDER BY d.create_date DESC, d.id DESC
                LIMIT 10
                """,
                (cid,),
            )
            for did, pname, stitle, status, src, cbps, njson, tjson, ijson, cdate in cr.fetchall():
                try:
                    note_obj = json.loads(njson or '{}')
                except ValueError:
                    note_obj = {}
                try:
                    tasks_arr = json.loads(tjson or '[]')
                except ValueError:
                    tasks_arr = []
                try:
                    inits_arr = json.loads(ijson or '[]')
                except ValueError:
                    inits_arr = []
                summary = (
                    note_obj.get('summary')
                    or note_obj.get('markdown')
                    or note_obj.get('body')
                    or note_obj.get('title')
                    or ''
                ) if isinstance(note_obj, dict) else ''
                kam_drafts_data.append({
                    'id': did,
                    'partner_name': pname or '',
                    'session_title': stitle or '',
                    'status': status,
                    'source': src or 'dust_agent',
                    'confidence_bps': int(cbps or 0),
                    'summary': str(summary)[:240],
                    'task_count': len(tasks_arr) if isinstance(tasks_arr, list) else 0,
                    'initiative_count': len(inits_arr) if isinstance(inits_arr, list) else 0,
                    'create_date': cdate.isoformat() if cdate else None,
                })

        # KAM Initiatives & Handoffs (2 SQL, only when 'kam' requested)
        kam_initiatives_data = []
        if can['polo.kam.initiative'] and 'kam' in active_tabs:
            cr.execute(
                """
                SELECT i.id, i.title, i.partner_id, COALESCE(p.name, ''), i.stage,
                       i.priority, i.estimated_value_micros, COALESCE(up.name, ''), i.converted_lead_id
                FROM polo_kam_initiative i
                LEFT JOIN res_partner p ON p.id = i.partner_id
                LEFT JOIN res_users u ON u.id = i.owner_id
                LEFT JOIN res_partner up ON up.id = u.partner_id
                WHERE i.company_id = %s AND i.active = TRUE
                ORDER BY i.last_activity_at DESC, i.id DESC
                LIMIT 15
                """,
                (cid,),
            )
            for iid, title, pid, pname, stage, prio, est_m, oname, clid in cr.fetchall():
                kam_initiatives_data.append({
                    'id': iid,
                    'title': title,
                    'partner_id': pid or False,
                    'partner_name': pname or '',
                    'stage': stage,
                    'priority': prio,
                    'estimated_value_micros': int(est_m or 0),
                    'owner_name': oname or '',
                    'converted_lead_id': clid or False,
                })

        kam_handoffs_data = []
        if can['polo.kam.handoff'] and 'kam' in active_tabs:
            cr.execute(
                """
                SELECT h.id, COALESCE(i.title, ''), COALESCE(p.name, ''), h.status,
                       h.target_system, h.external_ref, COALESCE(l.opp_code, ''), h.exported_at
                FROM polo_kam_handoff h
                LEFT JOIN polo_kam_initiative i ON i.id = h.initiative_id
                LEFT JOIN res_partner p ON p.id = h.partner_id
                LEFT JOIN crm_lead l ON l.id = h.lead_id
                WHERE h.company_id = %s AND h.active = TRUE
                ORDER BY h.create_date DESC, h.id DESC
                LIMIT 10
                """,
                (cid,),
            )
            for hid, ititle, pname, status, tsys, extref, ocode, exp_at in cr.fetchall():
                kam_handoffs_data.append({
                    'id': hid,
                    'initiative_title': ititle or '',
                    'partner_name': pname or '',
                    'status': status,
                    'target_system': tsys or 'abc_om',
                    'external_ref': extref or '',
                    'opp_code': ocode or '',
                    'exported_at': exp_at.isoformat() if exp_at else None,
                })

        # Global Accounts (GAM) & Key Accounts (KAM)
        global_accounts_data = []
        key_accounts_data = []
        if can['res.partner']:
            if 'gam' in active_tabs:
                Partner = self.env['res.partner']
                company_or_shared = ['|', ('company_id', '=', cid), ('company_id', '=', False)]
                gam_domain = expression.AND([
                    [('is_company', '=', True), ('active', '=', True)],
                    ['|', ('is_global_account', '=', True), ('account_tier', '=', 'top')],
                    company_or_shared,
                ])
                gam_recs = Partner.search(
                    gam_domain,
                    order='is_global_account desc, top_account_rank asc, name asc',
                    limit=15,
                )
                # Uses batched _compute_gam_rollups (<=6 constant SQL for all 15 accounts!)
                for acc in gam_recs:
                    global_accounts_data.append({
                        'id': acc.id,
                        'name': acc.name,
                        'is_global_account': bool(acc.is_global_account),
                        'account_tier': acc.account_tier or 'standard',
                        'gam_region_scope': acc.gam_region_scope or 'global',
                        'global_account_owner': acc.global_account_owner_id.name if acc.global_account_owner_id else '',
                        'global_subsidiary_count': int(acc.global_subsidiary_count or 0),
                        'global_countries_summary': acc.global_countries_summary or '',
                        'global_open_pipeline_micros': int(acc.global_open_pipeline_micros or 0),
                        'global_open_initiatives_count': int(acc.global_open_initiatives_count or 0),
                        'global_active_contracts_count': int(acc.global_active_contracts_count or 0),
                        'global_whitespace_arr_micros': int(acc.global_whitespace_arr_micros or 0),
                        'kam_status': acc.kam_status or 'identified',
                    })

            if 'kam' in active_tabs:
                cr.execute(
                    """
                    SELECT p.id, p.name, p.account_tier, p.top_account_rank, p.kam_status,
                           p.kam_owner_model, COALESCE(up.name, ''), p.is_global_account,
                           (SELECT COUNT(*) FROM polo_kam_consultant kc
                            WHERE kc.partner_id = p.id AND kc.active = TRUE) AS c_cnt
                    FROM res_partner p
                    LEFT JOIN res_users u ON u.id = p.key_account_owner_id
                    LEFT JOIN res_partner up ON up.id = u.partner_id
                    WHERE p.is_company = TRUE
                      AND p.active = TRUE
                      AND p.account_tier IN ('key', 'top')
                      AND (p.company_id = %s OR p.company_id IS NULL)
                    ORDER BY p.top_account_rank ASC NULLS LAST, p.name ASC
                    LIMIT 15
                    """,
                    (cid,),
                )
                for aid, aname, atier, arank, kstat, kom, koname, is_gam, ccnt in cr.fetchall():
                    key_accounts_data.append({
                        'id': aid,
                        'name': aname,
                        'account_tier': atier or 'key',
                        'top_account_rank': int(arank or 0),
                        'kam_status': kstat or 'identified',
                        'kam_owner_model': kom or '',
                        'key_account_owner': koname or '',
                        'is_global_account': bool(is_gam),
                        'consultants_count': int(ccnt or 0),
                    })

        # GAM Governance (4 single SQL queries when 'gam' requested)
        gam_contracts_data = []
        gam_meetings_data = []
        gam_cross_sell_data = []
        gam_signals_data = []
        if 'gam' in active_tabs:
            if can['polo.contract.agreement']:
                cr.execute(
                    """
                    SELECT c.id, c.name, c.partner_id, COALESCE(p.name, ''), c.contract_type,
                           c.global_rebate_bps, c.rate_review_schedule, c.next_review_date,
                           c.expiry_date, c.status
                    FROM polo_contract_agreement c
                    LEFT JOIN res_partner p ON p.id = c.partner_id
                    WHERE c.company_id = %s AND c.active = TRUE
                    ORDER BY c.next_review_date ASC NULLS LAST, c.id DESC
                    LIMIT 12
                    """,
                    (cid,),
                )
                for r in cr.fetchall():
                    gam_contracts_data.append({
                        'id': r[0],
                        'name': r[1],
                        'partner_id': r[2] or False,
                        'partner_name': r[3] or '',
                        'contract_type': r[4],
                        'global_rebate_bps': int(r[5] or 0),
                        'rate_review_schedule': r[6],
                        'next_review_date': r[7].isoformat() if r[7] else None,
                        'expiry_date': r[8].isoformat() if r[8] else None,
                        'status': r[9],
                    })

            if can['polo.governance.meeting']:
                cr.execute(
                    """
                    SELECT m.id, m.title, m.partner_id, COALESCE(p.name, ''), m.meeting_type,
                           m.held_at, m.summary,
                           (SELECT COUNT(*) FROM polo_governance_action a
                            WHERE a.meeting_id = m.id AND a.active = TRUE AND a.status <> 'done')
                    FROM polo_governance_meeting m
                    LEFT JOIN res_partner p ON p.id = m.partner_id
                    WHERE m.company_id = %s AND m.active = TRUE
                    ORDER BY m.held_at DESC, m.id DESC
                    LIMIT 10
                    """,
                    (cid,),
                )
                for r in cr.fetchall():
                    gam_meetings_data.append({
                        'id': r[0],
                        'title': r[1],
                        'partner_id': r[2] or False,
                        'partner_name': r[3] or '',
                        'meeting_type': r[4],
                        'held_at': r[5].isoformat() if r[5] else None,
                        'summary': (r[6] or '')[:220],
                        'open_actions_count': int(r[7] or 0),
                    })

            if can['polo.cross.sell']:
                cr.execute(
                    """
                    SELECT x.id, x.offer_name, x.competency, x.partner_id, COALESCE(p.name, ''),
                           x.status, x.estimated_value_micros, x.due_date
                    FROM polo_cross_sell x
                    LEFT JOIN res_partner p ON p.id = x.partner_id
                    WHERE x.company_id = %s AND x.active = TRUE
                    ORDER BY x.estimated_value_micros DESC, x.id DESC
                    LIMIT 12
                    """,
                    (cid,),
                )
                for r in cr.fetchall():
                    gam_cross_sell_data.append({
                        'id': r[0],
                        'offer_name': r[1],
                        'competency': r[2],
                        'partner_id': r[3] or False,
                        'partner_name': r[4] or '',
                        'status': r[5],
                        'estimated_value_micros': int(r[6] or 0),
                        'due_date': r[7].isoformat() if r[7] else None,
                    })

            if can['polo.buying.signal']:
                cr.execute(
                    """
                    SELECT s.id, s.title, s.partner_id, COALESCE(p.name, ''), s.source,
                           s.theme, s.trust_badge, s.signal_date, s.recommended_action
                    FROM polo_buying_signal s
                    LEFT JOIN res_partner p ON p.id = s.partner_id
                    WHERE s.company_id = %s AND s.active = TRUE
                    ORDER BY s.signal_date DESC, s.id DESC
                    LIMIT 10
                    """,
                    (cid,),
                )
                for r in cr.fetchall():
                    gam_signals_data.append({
                        'id': r[0],
                        'title': r[1],
                        'partner_id': r[2] or False,
                        'partner_name': r[3] or '',
                        'source': r[4],
                        'theme': r[5] or '',
                        'trust_badge': r[6],
                        'signal_date': r[7].isoformat() if r[7] else None,
                        'recommended_action': (r[8] or '')[:180],
                    })

        # Engagement (4 single SQL queries when 'engagement' requested)
        subscriptions_data = []
        health_scores_data = []
        service_cases_data = []
        signatures_data = []
        if 'engagement' in active_tabs:
            if can['polo.cs.subscription']:
                cr.execute(
                    """
                    SELECT s.id, s.partner_id, COALESCE(p.name, ''), s.plan_name, s.arr_micros,
                           s.seats, s.renewal_date, s.status, COALESCE(up.name, ''), s.auto_renew
                    FROM polo_cs_subscription s
                    LEFT JOIN res_partner p ON p.id = s.partner_id
                    LEFT JOIN res_users u ON u.id = s.owner_id
                    LEFT JOIN res_partner up ON up.id = u.partner_id
                    WHERE s.company_id = %s AND s.active = TRUE
                    ORDER BY s.renewal_date ASC NULLS LAST, s.arr_micros DESC
                    LIMIT 12
                    """,
                    (cid,),
                )
                for r in cr.fetchall():
                    subscriptions_data.append({
                        'id': r[0],
                        'partner_id': r[1] or False,
                        'partner_name': r[2] or '',
                        'plan_name': r[3],
                        'arr_micros': int(r[4] or 0),
                        'seats': int(r[5] or 0),
                        'renewal_date': r[6].isoformat() if r[6] else None,
                        'status': r[7],
                        'owner_name': r[8] or '',
                        'auto_renew': bool(r[9]),
                    })

            if can['polo.cs.health.score']:
                cr.execute(
                    """
                    SELECT h.id, h.partner_id, COALESCE(p.name, ''), h.score, h.band, h.computed_at
                    FROM polo_cs_health_score h
                    LEFT JOIN res_partner p ON p.id = h.partner_id
                    WHERE h.company_id = %s
                    ORDER BY h.computed_at DESC, h.id DESC
                    LIMIT 12
                    """,
                    (cid,),
                )
                for r in cr.fetchall():
                    health_scores_data.append({
                        'id': r[0],
                        'partner_id': r[1] or False,
                        'partner_name': r[2] or '',
                        'score': int(r[3] or 0),
                        'band': r[4] or 'neutral',
                        'computed_at': r[5].isoformat() if r[5] else None,
                    })

            if can['polo.service.case']:
                cr.execute(
                    """
                    SELECT c.id, c.case_number, c.name, c.partner_id, COALESCE(p.name, ''),
                           c.priority, c.status,
                           (c.sla_deadline IS NOT NULL AND c.status NOT IN ('resolved', 'closed') AND c.sla_deadline < %s) AS is_sla_breached,
                           c.sla_deadline, COALESCE(up.name, '')
                    FROM polo_service_case c
                    LEFT JOIN res_partner p ON p.id = c.partner_id
                    LEFT JOIN res_users u ON u.id = c.assignee_id
                    LEFT JOIN res_partner up ON up.id = u.partner_id
                    WHERE c.company_id = %s AND c.active = TRUE
                    ORDER BY c.priority DESC, c.sla_deadline ASC NULLS LAST, c.id DESC
                    LIMIT 12
                    """,
                    (now_dt, cid),
                )
                for r in cr.fetchall():
                    service_cases_data.append({
                        'id': r[0],
                        'case_number': r[1],
                        'name': r[2],
                        'partner_id': r[3] or False,
                        'partner_name': r[4] or '',
                        'priority': r[5],
                        'status': r[6],
                        'is_sla_breached': bool(r[7]),
                        'sla_deadline': r[8].isoformat() if r[8] else None,
                        'assignee_name': r[9] or '',
                    })

            if can['polo.signature.request']:
                cr.execute(
                    """
                    SELECT r.id, r.name, r.partner_id, COALESCE(p.name, ''), r.provider, r.status,
                           (SELECT COUNT(*) FROM polo_signature_signer sg
                            WHERE sg.request_id = r.id AND sg.active = TRUE),
                           r.sent_at, r.expires_at
                    FROM polo_signature_request r
                    LEFT JOIN res_partner p ON p.id = r.partner_id
                    WHERE r.company_id = %s AND r.active = TRUE
                    ORDER BY r.create_date DESC, r.id DESC
                    LIMIT 12
                    """,
                    (cid,),
                )
                for r in cr.fetchall():
                    signatures_data.append({
                        'id': r[0],
                        'name': r[1],
                        'partner_id': r[2] or False,
                        'partner_name': r[3] or '',
                        'provider': r[4],
                        'status': r[5],
                        'signer_count': int(r[6] or 0),
                        'sent_at': r[7].isoformat() if r[7] else None,
                        'expires_at': r[8].isoformat() if r[8] else None,
                    })

        # SERUM latest published (1 SQL)
        latest_published = None
        if can['polo.serum.config.version'] and ('serum' in active_tabs or 'overview' in active_tabs):
            cr.execute(
                """
                SELECT id, environment, config_key, policy_name, version_number, published_at
                FROM polo_serum_config_version
                WHERE company_id = %s AND status = 'published'
                ORDER BY published_at DESC NULLS LAST, version_number DESC, id DESC
                LIMIT 1
                """,
                (cid,),
            )
            row = cr.fetchone()
            if row:
                latest_published = {
                    'id': row[0],
                    'environment': row[1],
                    'config_key': row[2],
                    'policy_name': row[3],
                    'version_number': row[4],
                    'published_at': row[5].isoformat() if row[5] else None,
                }

        feature_directory = [
            {
                'key': dom['key'],
                'title': dom['title'],
                'addon': dom['addon'],
                'feature_range': dom['feature_range'],
                'description': dom['description'],
                'features': [dict(f) for f in dom['features']],
            }
            for dom in POLO_66_FEATURE_DIRECTORY
        ]

        return {
            'mode': mode,
            'deployment_mode': deployment_mode,
            'current_user_id': self.env.user.id,
            'company': {
                'id': cid,
                'name': company.name,
                'currency_symbol': company.currency_id.symbol or '€',
                'hindsight_bank_id': bank_id,
            },
            'kpis': {
                'open_opportunities': open_opps_count,
                'total_value_micros': total_value_micros,
                'weighted_value_micros': weighted_value_micros,
                'pending_bid_facts': counts['pending_bid_facts'],
                'pending_kam_drafts': counts['pending_kam_drafts'],
                'active_kam_initiatives': counts['active_kam_initiatives'],
                'memos_traces': counts['memos_traces_count'],
                'audit_events': counts['audit_events_count'],
                'global_accounts_count': counts['global_accounts_count'],
                'key_accounts_count': counts['key_accounts_count'],
                'active_contracts_count': counts['active_contracts_count'],
                'upcoming_qbr_count': counts['upcoming_qbr_count'],
                'open_buying_signals': counts['open_buying_signals'],
                'open_service_cases': counts['open_service_cases'],
                'active_subscriptions': counts['active_subscriptions'],
                'pending_signatures': counts['pending_signatures'],
                'active_workflows': counts['active_workflows'],
                'pending_approvals': counts['pending_approvals_count'],
            },
            'stages': stages_data,
            'opportunities': opportunities_data,
            'bid_facts': bid_facts_data,
            'kam_drafts': kam_drafts_data,
            'gam': {
                'global_accounts': global_accounts_data,
                'contracts': gam_contracts_data,
                'governance_meetings': gam_meetings_data,
                'cross_sell': gam_cross_sell_data,
                'buying_signals': gam_signals_data,
                'sales_toolkits_count': counts['sales_toolkits_count'],
            },
            'kam': {
                'key_accounts': key_accounts_data,
                'initiatives': kam_initiatives_data,
                'drafts': kam_drafts_data,
                'handoffs': kam_handoffs_data,
                'prospections_count': counts['kam_prospections_count'],
                'consultants_count': counts['kam_consultants_count'],
            },
            'engagement': {
                'subscriptions': subscriptions_data,
                'health_scores': health_scores_data,
                'service_cases': service_cases_data,
                'signatures': signatures_data,
                'booking_pages_count': counts['booking_pages_count'],
                'workflows_count': counts['active_workflows'],
                'webhooks_count': counts['webhooks_count'],
            },
            'serum_status': {
                'latest_published_version': latest_published,
                'published_count': counts['published_count'],
                'mcp_enabled': mcp_enabled,
                'mcp_endpoint': '/polo/mcp',
                'mcp_tool_count': len(MCP_TOOL_SCOPES),
                'crews_count': counts['crews_count'],
                'crew_runs_count': counts['crew_runs_count'],
                'ai_invocations_count': counts['ai_invocations_count'],
            },
            'integrations': {
                'hindsight_configured': hindsight_configured,
                'rust_engine_configured': rust_engine_configured,
                'python_ai_configured': python_ai_configured,
                'mcp_enabled': mcp_enabled,
            },
            'feature_directory': feature_directory,
        }

    @api.model
    def action_accept_bid_fact(self, fact_id):
        """JSON-safe human-only wrapper around polo.bid.fact.accept_fact()."""
        fact = self.env['polo.bid.fact'].browse(int(fact_id)).exists()
        if not fact:
            raise ValidationError('BidFact record not found.')
        decision = fact.accept_fact()
        return {
            'ok': True,
            'fact_id': fact.id,
            'status': fact.status,
            'decision_id': decision.id,
        }

    @api.model
    def action_dismiss_bid_fact(self, fact_id, reason=None):
        """JSON-safe human-only wrapper around polo.bid.fact.dismiss_fact()."""
        fact = self.env['polo.bid.fact'].browse(int(fact_id)).exists()
        if not fact:
            raise ValidationError('BidFact record not found.')
        decision = fact.dismiss_fact(reason=reason)
        return {
            'ok': True,
            'fact_id': fact.id,
            'status': fact.status,
            'decision_id': decision.id,
        }

    @api.model
    def action_approve_kam_draft(self, draft_id):
        """JSON-safe human-only wrapper around polo.kam.session.draft.approve_draft()."""
        draft = self.env['polo.kam.session.draft'].browse(int(draft_id)).exists()
        if not draft:
            raise ValidationError('KAM session draft not found.')
        result = draft.approve_draft()
        return {
            'ok': True,
            'draft_id': draft.id,
            'status': draft.status,
            'created_initiative_ids': result['initiatives'].ids,
            'created_task_ids': result['tasks'].ids,
        }

    @api.model
    def action_reject_kam_draft(self, draft_id, reason=None):
        """JSON-safe human-only wrapper around polo.kam.session.draft.reject_draft()."""
        draft = self.env['polo.kam.session.draft'].browse(int(draft_id)).exists()
        if not draft:
            raise ValidationError('KAM session draft not found.')
        draft.reject_draft(reason=reason)
        return {
            'ok': True,
            'draft_id': draft.id,
            'status': draft.status,
        }

    # ─── 5. Bank Governance Cockpit RPCs (4-Eyes, Audit Chain, Posture) ─────

    @api.model
    def get_approval_queue(self, status=None, limit=50):
        """Return company-scoped 4-Eyes Maker-Checker approval requests for the cockpit."""
        company = self.env.company
        set_rls_company(self.env, company.id)
        Req = self.env['polo.approval.request']
        if not Req.has_access('read'):
            return {'items': [], 'requests': [], 'count': 0, 'current_user_id': self.env.user.id}
        domain = [('company_id', '=', company.id)]
        if status:
            domain.append(('status', '=', str(status).strip()))
        recs = Req.search(domain, order='create_date desc, id desc', limit=max(1, min(int(limit or 50), 200)))
        items = [
            {
                'id': r.id,
                'legacy_uuid': r.legacy_uuid,
                'action_type': r.action_type,
                'target_model': r.target_model,
                'target_res_id': r.target_res_id,
                'payload_sha256': r.payload_sha256,
                'maker_user_id': r.maker_user_id.id if r.maker_user_id else False,
                'maker_name': r.maker_user_id.name if r.maker_user_id else '',
                'checker_user_id': r.checker_user_id.id if r.checker_user_id else False,
                'checker_name': r.checker_user_id.name if r.checker_user_id else '',
                'status': r.status,
                'reason': r.reason or '',
                'decision_note': r.decision_note or '',
                'expires_at': r.expires_at.isoformat() if r.expires_at else None,
                'created_at': r.create_date.isoformat() if r.create_date else None,
                'can_approve': bool(
                    r.status == 'pending'
                    and r.maker_user_id.id != self.env.user.id
                ),
            }
            for r in recs
        ]
        return {
            'items': items,
            'requests': items,
            'count': len(items),
            'current_user_id': self.env.user.id,
        }

    @api.model
    def submit_approval_request(
        self,
        action_type,
        target_model=None,
        target_res_id=0,
        payload=None,
        reason='',
        summary='',
    ):
        """Submit a frozen 4-Eyes Maker approval request from the cockpit."""
        merged_payload = dict(payload) if isinstance(payload, dict) else {}
        if summary and 'summary' not in merged_payload:
            merged_payload['summary'] = str(summary).strip()
        rec = self.env['polo.approval.request'].submit_request(
            action_type=action_type,
            target_model=(target_model or 'polo.approval.request'),
            target_res_id=target_res_id,
            payload=merged_payload,
            reason=reason or '',
        )
        return {
            'ok': True,
            'id': rec.id,
            'legacy_uuid': rec.legacy_uuid,
            'status': rec.status,
            'payload_sha256': rec.payload_sha256,
        }

    @api.model
    def decide_approval_request(
        self,
        request_id,
        decision,
        note='',
        reason='',
        expected_payload_sha256=None,
    ):
        """Approve, reject, or cancel a 4-Eyes approval request from the cockpit."""
        rec = self.env['polo.approval.request'].browse(int(request_id)).exists()
        if not rec:
            raise ValidationError('4-Eyes approval request not found.')
        dec = str(decision or '').strip().lower()
        final_note = (note or reason or '').strip()
        if dec == 'approve':
            rec.action_approve(
                decision_note=final_note,
                expected_payload_sha256=expected_payload_sha256,
            )
        elif dec == 'reject':
            rec.action_reject(decision_note=final_note)
        elif dec == 'cancel':
            rec.action_cancel()
        else:
            raise ValidationError("decision must be 'approve', 'reject', or 'cancel'.")
        return {
            'ok': True,
            'id': rec.id,
            'status': rec.status,
            'checker_user_id': rec.checker_user_id.id if rec.checker_user_id else False,
        }

    @api.model
    def verify_audit_chain(self, company_id=None):
        """Cryptographically verify the company's SHA-256 hash-chained WORM audit log."""
        return self.env['polo.audit.log'].verify_audit_chain(company_id=company_id or self.env.company.id)

    @api.model
    def get_system_posture(self):
        """Return live enterprise security & deployment posture for the cockpit badge/drawer."""
        company = self.env.company
        set_rls_company(self.env, company.id)
        settings = self.env['polo.org.settings'].sudo().search(
            [('company_id', '=', company.id)], limit=1
        )
        active_key = self.env['polo.tenant.key'].sudo().search(
            [('company_id', '=', company.id), ('state', '=', 'active')], limit=1
        )
        self.env.cr.execute(
            'SELECT last_seq, last_hash FROM polo_audit_chain_head WHERE company_id = %s',
            (company.id,),
        )
        head = self.env.cr.fetchone()
        self.env.cr.execute(
            'SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user'
        )
        role_row = self.env.cr.fetchone() or (False, False)
        dep_mode = get_deployment_mode(self.env)
        rls_enforced = bool(not role_row[0] and not role_row[1])
        env_dual = (os.environ.get('POLO_REQUIRE_DUAL_CONTROL') or '').strip().lower() in ('1', 'true', 'yes', 'on')
        return {
            'company_id': company.id,
            'company_uuid': company.legacy_uuid,
            'company_name': company.name,
            'current_user_id': self.env.user.id,
            'deployment_mode': dep_mode,
            'rls_enforced': rls_enforced,
            'external_egress_blocked': dep_mode == 'onprem_airgapped',
            'encryption_version': 'enc:v2',
            'require_dual_control': bool(env_dual or (settings and settings.require_dual_control)),
            'dual_control_threshold_micros': int(settings.dual_control_threshold_micros) if settings else 500_000_000_000,
            'ai_cost_cap_daily_micros': int(settings.ai_cost_cap_daily_micros) if settings else 50_000_000,
            'active_tenant_key_kid': active_key.kid if active_key else None,
            'audit_chain_head_seq': int(head[0]) if head else 0,
            'audit_chain_head_hash': (head[1] or '').strip() if head else '0' * 64,
            'pg_user_is_superuser': bool(role_row[0]),
            'pg_user_bypass_rls': bool(role_row[1]),
        }

    @api.model
    def export_audit_bundle(self, company_id=None, since=None, until=None, limit=5000):
        """Export a signed canonical JSONL audit evidence bundle for the active or specified company."""
        target_cid = company_id or self.env.company.id
        set_rls_company(self.env, target_cid)
        return self.env['polo.audit.log'].export_evidence_bundle(
            company_id=target_cid,
            since=since,
            until=until,
            limit=limit,
        )

    @api.model
    def get_security_posture_summary(self):
        """Return comprehensive bank-grade security posture summary (RLS, KMS, SIEM, IAM, 4-Eyes, WORM)."""
        base_posture = self.get_system_posture()
        company = self.env.company
        set_rls_company(self.env, company.id)

        settings = self.env['polo.org.settings'].sudo().search(
            [('company_id', '=', company.id)], limit=1
        )
        policy = (
            settings.get_security_policy_dict()
            if settings
            else {
                'ip_allowlist_cidrs': [],
                'session_idle_timeout_minutes': 30,
                'session_absolute_timeout_hours': 12,
                'require_mfa_for_approvals': False,
                'scim_enabled': False,
                'oidc_group_role_map': {},
            }
        )
        active_key = self.env['polo.tenant.key'].sudo().search(
            [('company_id', '=', company.id), ('state', '=', 'active')], limit=1
        )
        siem_sinks = self.env['polo.siem.sink'].sudo().search([('company_id', '=', company.id)])
        siem_enabled = sum(1 for s in siem_sinks if s.enabled)
        siem_failing = sum(1 for s in siem_sinks if (s.consecutive_failures or 0) > 0)
        pending_approvals = self.env['polo.approval.request'].sudo().search_count([
            ('company_id', '=', company.id),
            ('status', '=', 'pending'),
        ])
        active_api_keys = self.env['polo.api.key'].sudo().search_count([
            ('company_id', '=', company.id),
            ('active', '=', True),
            ('revoked_at', '=', False),
        ])

        base_posture.update({
            'active_tenant_key_provider': active_key.kek_provider if active_key else None,
            'active_tenant_key_has_external_kms': bool(
                active_key and active_key.kek_provider != 'local_kek'
            ),
            'ip_allowlist_cidrs': policy['ip_allowlist_cidrs'],
            'ip_allowlist_count': len(policy['ip_allowlist_cidrs']),
            'session_idle_timeout_minutes': policy['session_idle_timeout_minutes'],
            'session_absolute_timeout_hours': policy['session_absolute_timeout_hours'],
            'require_mfa_for_approvals': policy['require_mfa_for_approvals'],
            'scim_enabled': policy['scim_enabled'],
            'oidc_group_role_map_count': len(policy['oidc_group_role_map']),
            'siem_sinks_total': len(siem_sinks),
            'siem_sinks_enabled': siem_enabled,
            'siem_sinks_failing': siem_failing,
            'pending_approvals': pending_approvals,
            'active_api_keys': active_api_keys,
        })
        return base_posture

