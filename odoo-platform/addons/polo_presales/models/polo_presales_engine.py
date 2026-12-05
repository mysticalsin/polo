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
        'description': 'NDA-tiered document intake, RFP orchestration, ADR-0004 Noisy-OR BidFacts, compliance matrix, proposals, and references.',
        'features': (
            {'code': 'F23', 'name': 'Smart Document Intake & OCR Extraction', 'res_model': 'polo.bid.document', 'domain': [], 'description': 'NDA Tier A–D document vault, chunking, and extraction ledger.'},
            {'code': 'F24', 'name': 'RFP Orchestration Pipelines', 'res_model': 'polo.rfp.orchestration', 'domain': [], 'description': 'Multi-stage RFP execution tracking and crew layouts.'},
            {'code': 'F25', 'name': 'Bid Workspace, Compliance & BidFacts', 'res_model': 'polo.bid.fact', 'domain': [], 'description': 'Propose-only ADR-0004 Noisy-OR BidFacts & compliance rows.'},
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
    def score_evidence_noisy_or(self, weights):
        """Exact ADR-0004 Noisy-OR formula: 1.0 - prod(1.0 - clamp(w, 0.0, 1.0))."""
        if not weights:
            return 0.0
        remaining = 1.0
        for raw_w in weights:
            val = float(raw_w)
            clamped = max(0.0, min(1.0, val))
            remaining *= (1.0 - clamped)
        return 1.0 - remaining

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
                body = json.dumps({'text': raw_text, 'include_redacted': True}).encode('utf-8')
                ts = int(time.time())
                sig = sign_s2s_request(s2s_secret, ts, 'POST', path, body)
                req = urllib.request.Request(
                    f'{engine_url}{path}',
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
    ):
        """Fail-closed guard raising AccessError on NDA Tier-D or ai_opt_out=True."""
        if bool(ai_opt_out):
            raise AccessError(
                'AI memory access forbidden (403): ai_opt_out is enabled for this record.'
            )

        if nda_tier is not None and str(nda_tier).strip() != '':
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

        if partner_id:
            partner = (
                partner_id
                if hasattr(partner_id, 'ai_opt_out')
                else self.env['res.partner'].sudo().browse(int(partner_id)).exists()
            )
            if partner and partner.ai_opt_out:
                raise AccessError(
                    f"AI memory access forbidden (403): partner '{partner.name}' has ai_opt_out enabled."
                )

        if lead_id:
            lead = (
                lead_id
                if hasattr(lead_id, 'partner_id')
                else self.env['crm.lead'].sudo().browse(int(lead_id)).exists()
            )
            if lead:
                if lead.partner_id and lead.partner_id.ai_opt_out:
                    raise AccessError(
                        f"AI memory access forbidden (403): opportunity partner '{lead.partner_id.name}' has ai_opt_out enabled."
                    )
                if any(ws.has_tier_d_document for ws in lead.workspace_ids.sudo()):
                    raise AccessError(
                        f"AI memory access forbidden (403): opportunity '{lead.name}' contains NDA Tier-D document(s)."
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
        api_key = (params.get_param('polo.hindsight_api_key', default='') or '').strip()
        headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
        }
        if api_key:
            headers['Authorization'] = f'Bearer {api_key}'
        data_bytes = json.dumps(payload).encode('utf-8') if payload is not None else None
        req = urllib.request.Request(
            f'{base_url}{path}',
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
    def get_cockpit_snapshot(self):
        """Return live company-scoped cockpit snapshot respecting user permissions."""
        company = self.env.company
        params = self.env['ir.config_parameter'].sudo()

        hindsight_configured = bool((params.get_param('polo.hindsight_url', default='') or '').strip())
        rust_engine_configured = bool((params.get_param('polo.engine_url', default='') or '').strip())
        python_ai_configured = bool((params.get_param('polo.ai_url', default='') or '').strip())
        mcp_enabled = _parse_bool_param(params.get_param('polo.mcp_enabled', default='True'), default=True)
        mode = 'accelerated' if (hindsight_configured or rust_engine_configured or python_ai_configured) else 'standalone'

        bank_id = self.get_hindsight_bank_id(company)

        # Opportunities & Pipeline Stages
        opportunities_data = []
        stages_data = []
        open_opps_count = 0
        total_value_micros = 0
        weighted_value_micros = 0

        Lead = self.env['crm.lead']
        if Lead.has_access('read'):
            opp_domain = [
                ('type', '=', 'opportunity'),
                ('active', '=', True),
                '|',
                ('company_id', '=', company.id),
                ('company_id', '=', False),
            ]
            all_opps = Lead.search(opp_domain, order='write_date desc, id desc')
            stage_buckets = {}
            for opp in all_opps:
                micros = int(opp.value_micros or round((opp.expected_revenue or 0.0) * 1_000_000))
                prob = float(opp.probability or 0.0)
                is_closed = bool(
                    (opp.stage_id and (opp.stage_id.is_won or opp.stage_id.is_lost))
                    or opp.stage_key in ('closed_won', 'closed_lost')
                )
                if not is_closed:
                    open_opps_count += 1
                    total_value_micros += micros
                    weighted_value_micros += int(round(micros * (prob / 100.0)))

                st_id = opp.stage_id.id if opp.stage_id else 0
                if st_id not in stage_buckets:
                    stage_buckets[st_id] = {
                        'id': st_id,
                        'name': opp.stage_id.name if opp.stage_id else 'Unassigned',
                        'stage_key': (opp.stage_id.stage_key if opp.stage_id else '') or '',
                        'sequence': opp.stage_id.sequence if opp.stage_id else 999,
                        'count': 0,
                        'value_micros': 0,
                    }
                stage_buckets[st_id]['count'] += 1
                stage_buckets[st_id]['value_micros'] += micros

            stages_data = [
                {
                    'id': item['id'],
                    'name': item['name'],
                    'stage_key': item['stage_key'],
                    'count': item['count'],
                    'value_micros': item['value_micros'],
                }
                for item in sorted(stage_buckets.values(), key=lambda s: (s['sequence'], s['id']))
            ]

            for opp in all_opps[:15]:
                micros = int(opp.value_micros or round((opp.expected_revenue or 0.0) * 1_000_000))
                opportunities_data.append({
                    'id': opp.id,
                    'opp_code': opp.opp_code or f'CRM-{opp.id}',
                    'name': opp.name,
                    'partner_name': opp.partner_id.name if opp.partner_id else '',
                    'stage_name': opp.stage_id.name if opp.stage_id else 'Unassigned',
                    'value_micros': micros,
                    'probability': float(opp.probability or 0.0),
                    'nda_tier': self._compute_opportunity_nda_tier(opp),
                })

        # BidFacts
        bid_facts_data = []
        pending_bid_facts = 0
        BidFact = self.env['polo.bid.fact']
        if BidFact.has_access('read'):
            fact_domain = [('company_id', '=', company.id)]
            pending_bid_facts = BidFact.search_count(fact_domain + [('status', '=', 'PROPOSED')])
            facts = BidFact.search(fact_domain, order='create_date desc, id desc', limit=15)
            for fact in facts:
                bid_facts_data.append({
                    'id': fact.id,
                    'claim': fact.claim,
                    'claim_text': fact.claim,
                    'verdict': fact.verdict or 'COMPLIANT',
                    'status': fact.status,
                    'band': fact.band,
                    'score_bps': int(fact.score_bps or 0),
                    'confidence': round(float(fact.score_bps or 0) / 100.0, 1),
                    'evidence_kinds': fact.get_evidence_kinds(),
                    'subject_type': fact.subject_type,
                    'workspace_name': fact.workspace_id.name if fact.workspace_id else '',
                })

        # KAM Drafts & Initiatives
        kam_drafts_data = []
        pending_kam_drafts = 0
        KamDraft = self.env['polo.kam.session.draft']
        if KamDraft.has_access('read'):
            draft_domain = [('company_id', '=', company.id), ('status', '=', 'pending')]
            pending_kam_drafts = KamDraft.search_count(draft_domain)
            drafts = KamDraft.search(draft_domain, order='create_date desc, id desc', limit=10)
            for dr in drafts:
                try:
                    note_obj = json.loads(dr.note_draft_json or '{}')
                except ValueError:
                    note_obj = {}
                try:
                    tasks_arr = json.loads(dr.task_drafts_json or '[]')
                except ValueError:
                    tasks_arr = []
                try:
                    inits_arr = json.loads(dr.initiative_drafts_json or '[]')
                except ValueError:
                    inits_arr = []
                summary = (
                    note_obj.get('summary')
                    or note_obj.get('markdown')
                    or note_obj.get('body')
                    or note_obj.get('title')
                    or ''
                )
                kam_drafts_data.append({
                    'id': dr.id,
                    'partner_name': dr.partner_id.name if dr.partner_id else '',
                    'session_title': dr.session_id.title if dr.session_id else '',
                    'status': dr.status,
                    'source': dr.source or 'dust_agent',
                    'confidence_bps': int(dr.confidence_bps or 0),
                    'summary': str(summary)[:240],
                    'task_count': len(tasks_arr) if isinstance(tasks_arr, list) else 0,
                    'initiative_count': len(inits_arr) if isinstance(inits_arr, list) else 0,
                    'create_date': dr.create_date.isoformat() if dr.create_date else None,
                })

        # Active KAM Initiatives & Full KAM Snapshot
        active_kam_initiatives = 0
        kam_initiatives_data = []
        KamInit = self.env['polo.kam.initiative']
        if KamInit.has_access('read'):
            init_base = [('company_id', '=', company.id), ('active', '=', True)]
            active_kam_initiatives = KamInit.search_count(
                init_base + [('stage', 'in', ('initiative', 'lead'))]
            )
            inits = KamInit.search(init_base, order='last_activity_at desc, id desc', limit=15)
            for rec in inits:
                kam_initiatives_data.append({
                    'id': rec.id,
                    'title': rec.title,
                    'partner_id': rec.partner_id.id if rec.partner_id else False,
                    'partner_name': rec.partner_id.name if rec.partner_id else '',
                    'stage': rec.stage,
                    'priority': rec.priority,
                    'estimated_value_micros': int(rec.estimated_value_micros or 0),
                    'owner_name': rec.owner_id.name if rec.owner_id else '',
                    'converted_lead_id': rec.converted_lead_id.id if rec.converted_lead_id else False,
                })

        kam_handoffs_data = []
        KamHandoff = self.env['polo.kam.handoff']
        if KamHandoff.has_access('read'):
            handoffs = KamHandoff.search(
                [('company_id', '=', company.id), ('active', '=', True)],
                order='create_date desc, id desc',
                limit=10,
            )
            for hf in handoffs:
                kam_handoffs_data.append({
                    'id': hf.id,
                    'initiative_title': hf.initiative_id.title if hf.initiative_id else '',
                    'partner_name': hf.partner_id.name if hf.partner_id else '',
                    'status': hf.status,
                    'target_system': hf.target_system or 'abc_om',
                    'external_ref': hf.external_ref or '',
                    'opp_code': hf.lead_id.opp_code if hf.lead_id else '',
                    'exported_at': hf.exported_at.isoformat() if hf.exported_at else None,
                })

        kam_prospections_count = 0
        KamProspection = self.env['polo.kam.prospection']
        if KamProspection.has_access('read'):
            kam_prospections_count = KamProspection.search_count([
                ('company_id', '=', company.id),
                ('active', '=', True),
            ])

        kam_consultants_count = 0
        KamConsultant = self.env['polo.kam.consultant']
        if KamConsultant.has_access('read'):
            kam_consultants_count = KamConsultant.search_count([
                ('company_id', '=', company.id),
                ('active', '=', True),
            ])

        # Global Accounts (GAM) & Key Accounts (KAM) on res.partner
        global_accounts_data = []
        key_accounts_data = []
        global_accounts_count = 0
        key_accounts_count = 0
        Partner = self.env['res.partner']
        if Partner.has_access('read'):
            company_or_shared = ['|', ('company_id', '=', company.id), ('company_id', '=', False)]
            gam_domain = expression.AND([
                [('is_company', '=', True), ('active', '=', True)],
                ['|', ('is_global_account', '=', True), ('account_tier', '=', 'top')],
                company_or_shared,
            ])
            global_accounts_count = Partner.search_count(gam_domain)
            gam_recs = Partner.search(
                gam_domain,
                order='is_global_account desc, top_account_rank asc, name asc',
                limit=15,
            )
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

            kam_acc_domain = expression.AND([
                [('is_company', '=', True), ('active', '=', True)],
                [('account_tier', 'in', ('key', 'top'))],
                company_or_shared,
            ])
            key_accounts_count = Partner.search_count(kam_acc_domain)
            kam_acc_recs = Partner.search(
                kam_acc_domain,
                order='top_account_rank asc, name asc',
                limit=15,
            )
            for acc in kam_acc_recs:
                key_accounts_data.append({
                    'id': acc.id,
                    'name': acc.name,
                    'account_tier': acc.account_tier or 'key',
                    'top_account_rank': int(acc.top_account_rank or 0),
                    'kam_status': acc.kam_status or 'identified',
                    'kam_owner_model': acc.kam_owner_model or '',
                    'key_account_owner': acc.key_account_owner_id.name if acc.key_account_owner_id else '',
                    'is_global_account': bool(acc.is_global_account),
                    'consultants_count': len(acc.kam_consultant_ids.filtered('active')),
                })

        # GAM Governance: Contracts, QBR Meetings, Cross-Sell Whitespace, Buying Signals, Toolkits
        active_contracts_count = 0
        gam_contracts_data = []
        Contract = self.env['polo.contract.agreement']
        if Contract.has_access('read'):
            contract_base = [('company_id', '=', company.id), ('active', '=', True)]
            active_contracts_count = Contract.search_count(contract_base + [('status', '=', 'active')])
            for ct in Contract.search(contract_base, order='next_review_date asc, id desc', limit=12):
                gam_contracts_data.append({
                    'id': ct.id,
                    'name': ct.name,
                    'partner_id': ct.partner_id.id if ct.partner_id else False,
                    'partner_name': ct.partner_id.name if ct.partner_id else '',
                    'contract_type': ct.contract_type,
                    'global_rebate_bps': int(ct.global_rebate_bps or 0),
                    'rate_review_schedule': ct.rate_review_schedule,
                    'next_review_date': ct.next_review_date.isoformat() if ct.next_review_date else None,
                    'expiry_date': ct.expiry_date.isoformat() if ct.expiry_date else None,
                    'status': ct.status,
                })

        upcoming_qbr_count = 0
        gam_meetings_data = []
        GovMeeting = self.env['polo.governance.meeting']
        if GovMeeting.has_access('read'):
            now_dt = fields.Datetime.now()
            meeting_base = [('company_id', '=', company.id), ('active', '=', True)]
            upcoming_qbr_count = GovMeeting.search_count(meeting_base + [('held_at', '>=', now_dt)])
            for mt in GovMeeting.search(meeting_base, order='held_at desc, id desc', limit=10):
                open_actions = len(mt.action_ids.filtered(lambda a: a.active and a.status != 'done'))
                gam_meetings_data.append({
                    'id': mt.id,
                    'title': mt.title,
                    'partner_id': mt.partner_id.id if mt.partner_id else False,
                    'partner_name': mt.partner_id.name if mt.partner_id else '',
                    'meeting_type': mt.meeting_type,
                    'held_at': mt.held_at.isoformat() if mt.held_at else None,
                    'summary': (mt.summary or '')[:220],
                    'open_actions_count': open_actions,
                })

        gam_cross_sell_data = []
        CrossSell = self.env['polo.cross.sell']
        if CrossSell.has_access('read'):
            for cs in CrossSell.search(
                [('company_id', '=', company.id), ('active', '=', True)],
                order='estimated_value_micros desc, id desc',
                limit=12,
            ):
                gam_cross_sell_data.append({
                    'id': cs.id,
                    'offer_name': cs.offer_name,
                    'competency': cs.competency,
                    'partner_id': cs.partner_id.id if cs.partner_id else False,
                    'partner_name': cs.partner_id.name if cs.partner_id else '',
                    'status': cs.status,
                    'estimated_value_micros': int(cs.estimated_value_micros or 0),
                    'due_date': cs.due_date.isoformat() if cs.due_date else None,
                })

        open_buying_signals = 0
        gam_signals_data = []
        BuyingSignal = self.env['polo.buying.signal']
        if BuyingSignal.has_access('read'):
            sig_base = [('company_id', '=', company.id), ('active', '=', True)]
            open_buying_signals = BuyingSignal.search_count(sig_base)
            for sig in BuyingSignal.search(sig_base, order='signal_date desc, id desc', limit=10):
                gam_signals_data.append({
                    'id': sig.id,
                    'title': sig.title,
                    'partner_id': sig.partner_id.id if sig.partner_id else False,
                    'partner_name': sig.partner_id.name if sig.partner_id else '',
                    'source': sig.source,
                    'theme': sig.theme or '',
                    'trust_badge': sig.trust_badge,
                    'signal_date': sig.signal_date.isoformat() if sig.signal_date else None,
                    'recommended_action': (sig.recommended_action or '')[:180],
                })

        sales_toolkits_count = 0
        SalesToolkit = self.env['polo.sales.toolkit']
        if SalesToolkit.has_access('read'):
            sales_toolkits_count = SalesToolkit.search_count([
                ('company_id', '=', company.id),
                ('active', '=', True),
            ])

        # Engagement: Customer Success, Service Desk, E-Sign, Booking, Workflows & Webhooks
        active_subscriptions = 0
        subscriptions_data = []
        CsSub = self.env['polo.cs.subscription']
        if CsSub.has_access('read'):
            sub_base = [('company_id', '=', company.id), ('active', '=', True)]
            active_subscriptions = CsSub.search_count(
                sub_base + [('status', 'in', ('trial', 'active', 'at_risk'))]
            )
            for sub in CsSub.search(sub_base, order='renewal_date asc, arr_micros desc', limit=12):
                subscriptions_data.append({
                    'id': sub.id,
                    'partner_id': sub.partner_id.id if sub.partner_id else False,
                    'partner_name': sub.partner_id.name if sub.partner_id else '',
                    'plan_name': sub.plan_name,
                    'arr_micros': int(sub.arr_micros or 0),
                    'seats': int(sub.seats or 0),
                    'renewal_date': sub.renewal_date.isoformat() if sub.renewal_date else None,
                    'status': sub.status,
                    'owner_name': sub.owner_id.name if sub.owner_id else '',
                    'auto_renew': bool(sub.auto_renew),
                })

        health_scores_data = []
        CsHealth = self.env['polo.cs.health.score']
        if CsHealth.has_access('read'):
            for hs in CsHealth.search(
                [('company_id', '=', company.id)],
                order='computed_at desc, id desc',
                limit=12,
            ):
                health_scores_data.append({
                    'id': hs.id,
                    'partner_id': hs.partner_id.id if hs.partner_id else False,
                    'partner_name': hs.partner_id.name if hs.partner_id else '',
                    'score': int(hs.score or 0),
                    'band': hs.band or 'neutral',
                    'computed_at': hs.computed_at.isoformat() if hs.computed_at else None,
                })

        open_service_cases = 0
        service_cases_data = []
        ServiceCase = self.env['polo.service.case']
        if ServiceCase.has_access('read'):
            case_base = [('company_id', '=', company.id), ('active', '=', True)]
            open_service_cases = ServiceCase.search_count(
                case_base + [('status', 'in', ('new', 'in_progress', 'waiting'))]
            )
            for sc in ServiceCase.search(case_base, order='priority desc, sla_deadline asc, id desc', limit=12):
                service_cases_data.append({
                    'id': sc.id,
                    'case_number': sc.case_number,
                    'name': sc.name,
                    'partner_id': sc.partner_id.id if sc.partner_id else False,
                    'partner_name': sc.partner_id.name if sc.partner_id else '',
                    'priority': sc.priority,
                    'status': sc.status,
                    'is_sla_breached': bool(sc.is_sla_breached),
                    'sla_deadline': sc.sla_deadline.isoformat() if sc.sla_deadline else None,
                    'assignee_name': sc.assignee_id.name if sc.assignee_id else '',
                })

        pending_signatures = 0
        signatures_data = []
        SigReq = self.env['polo.signature.request']
        if SigReq.has_access('read'):
            sig_req_base = [('company_id', '=', company.id), ('active', '=', True)]
            pending_signatures = SigReq.search_count(
                sig_req_base + [('status', 'in', ('draft', 'sent', 'viewed'))]
            )
            for sr in SigReq.search(sig_req_base, order='create_date desc, id desc', limit=12):
                signatures_data.append({
                    'id': sr.id,
                    'name': sr.name,
                    'partner_id': sr.partner_id.id if sr.partner_id else False,
                    'partner_name': sr.partner_id.name if sr.partner_id else '',
                    'provider': sr.provider,
                    'status': sr.status,
                    'signer_count': len(sr.signer_ids.filtered('active')),
                    'sent_at': sr.sent_at.isoformat() if sr.sent_at else None,
                    'expires_at': sr.expires_at.isoformat() if sr.expires_at else None,
                })

        booking_pages_count = 0
        BookingPage = self.env['polo.booking.page']
        if BookingPage.has_access('read'):
            booking_pages_count = BookingPage.search_count([
                ('company_id', '=', company.id),
                ('active', '=', True),
                ('is_active', '=', True),
            ])

        active_workflows = 0
        Workflow = self.env['polo.workflow']
        if Workflow.has_access('read'):
            active_workflows = Workflow.search_count([
                ('company_id', '=', company.id),
                ('active', '=', True),
                ('enabled', '=', True),
            ])

        webhooks_count = 0
        WebhookSub = self.env['polo.webhook.subscription']
        if WebhookSub.has_access('read'):
            webhooks_count = WebhookSub.search_count([
                ('company_id', '=', company.id),
                ('active', '=', True),
                ('enabled', '=', True),
            ])

        # MemOS Traces
        memos_traces_count = 0
        MemosTrace = self.env['polo.memos.trace']
        if MemosTrace.has_access('read'):
            memos_traces_count = MemosTrace.search_count([
                ('company_id', '=', company.id),
                ('hindsight_sync_state', '!=', 'erased_gdpr'),
            ])

        # Audit Log Count (only if caller has read access)
        audit_events_count = 0
        AuditLog = self.env['polo.audit.log']
        if AuditLog.has_access('read'):
            audit_events_count = AuditLog.search_count([('company_id', '=', company.id)])

        # SERUM Status, Multi-Agent Crews & EU AI Act Invocation Ledger
        latest_published = None
        published_count = 0
        SerumCfg = self.env['polo.serum.config.version']
        if SerumCfg.has_access('read'):
            pub_domain = [('company_id', '=', company.id), ('status', '=', 'published')]
            published_count = SerumCfg.search_count(pub_domain)
            latest_rec = SerumCfg.search(pub_domain, order='published_at desc, version_number desc, id desc', limit=1)
            if latest_rec:
                latest_published = {
                    'id': latest_rec.id,
                    'environment': latest_rec.environment,
                    'config_key': latest_rec.config_key,
                    'policy_name': latest_rec.policy_name,
                    'version_number': latest_rec.version_number,
                    'published_at': latest_rec.published_at.isoformat() if latest_rec.published_at else None,
                }

        crews_count = 0
        Crew = self.env['polo.crew']
        if Crew.has_access('read'):
            crews_count = Crew.search_count([('company_id', '=', company.id), ('active', '=', True)])

        crew_runs_count = 0
        CrewRun = self.env['polo.crew.run']
        if CrewRun.has_access('read'):
            crew_runs_count = CrewRun.search_count([('company_id', '=', company.id)])

        ai_invocations_count = 0
        AiInv = self.env['polo.ai.invocation']
        if AiInv.has_access('read'):
            ai_invocations_count = AiInv.search_count([('company_id', '=', company.id)])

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
            'company': {
                'id': company.id,
                'name': company.name,
                'currency_symbol': company.currency_id.symbol or '€',
                'hindsight_bank_id': bank_id,
            },
            'kpis': {
                'open_opportunities': open_opps_count,
                'total_value_micros': total_value_micros,
                'weighted_value_micros': weighted_value_micros,
                'pending_bid_facts': pending_bid_facts,
                'pending_kam_drafts': pending_kam_drafts,
                'active_kam_initiatives': active_kam_initiatives,
                'memos_traces': memos_traces_count,
                'audit_events': audit_events_count,
                'global_accounts_count': global_accounts_count,
                'key_accounts_count': key_accounts_count,
                'active_contracts_count': active_contracts_count,
                'upcoming_qbr_count': upcoming_qbr_count,
                'open_buying_signals': open_buying_signals,
                'open_service_cases': open_service_cases,
                'active_subscriptions': active_subscriptions,
                'pending_signatures': pending_signatures,
                'active_workflows': active_workflows,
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
                'sales_toolkits_count': sales_toolkits_count,
            },
            'kam': {
                'key_accounts': key_accounts_data,
                'initiatives': kam_initiatives_data,
                'drafts': kam_drafts_data,
                'handoffs': kam_handoffs_data,
                'prospections_count': kam_prospections_count,
                'consultants_count': kam_consultants_count,
            },
            'engagement': {
                'subscriptions': subscriptions_data,
                'health_scores': health_scores_data,
                'service_cases': service_cases_data,
                'signatures': signatures_data,
                'booking_pages_count': booking_pages_count,
                'workflows_count': active_workflows,
                'webhooks_count': webhooks_count,
            },
            'serum_status': {
                'latest_published_version': latest_published,
                'published_count': published_count,
                'mcp_enabled': mcp_enabled,
                'mcp_endpoint': '/polo/mcp',
                'mcp_tool_count': len(MCP_TOOL_SCOPES),
                'crews_count': crews_count,
                'crew_runs_count': crew_runs_count,
                'ai_invocations_count': ai_invocations_count,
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
