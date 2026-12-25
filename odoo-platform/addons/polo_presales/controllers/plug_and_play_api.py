# -*- coding: utf-8 -*-
"""Polo PreSales 360° Native Odoo-Hosted Plug-and-Play HTTP Endpoints.

Eliminates all mandatory external gateway sidecars by hosting directly inside Odoo 18:
  - POST /polo/mcp               : Canonical 34-Tool JSON-RPC 2.0 MCP Server
  - GET/POST /polo/book/<slug>   : Public Meeting Booking Pages (calendar.event + polo.booking)
  - GET/POST /polo/sign/<token>  : E-Signature Envelope Review & Immutable Signing
  - GET/POST /polo/nps/<token>   : Fail-Closed HMAC-Verified Customer Success NPS Capture
"""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
import os
import re
import secrets

from odoo import SUPERUSER_ID, fields, http
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.http import Response, request
from odoo.osv import expression

from odoo.addons.polo_core.models.mixins import set_rls_company
from odoo.addons.polo_cs.models.cs_health_nps import FORBIDDEN_WEAK_SECRETS
from odoo.addons.polo_serum.models.serum_config import MCP_TOOL_SCOPES

_logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = '2025-06-18'
MCP_SERVER_NAME = 'polo-odoo-native-mcp'
MCP_SERVER_VERSION = '18.0.1.0.0'


def _obj_schema(props, required=None):
    schema = {'type': 'object', 'properties': props}
    if required:
        schema['required'] = list(required)
    return schema


def _str_prop(desc):
    return {'type': 'string', 'description': desc}


def _int_prop(desc):
    return {'type': 'integer', 'description': desc}


def _num_prop(desc):
    return {'type': 'number', 'description': desc}


def _bool_prop(desc):
    return {'type': 'boolean', 'description': desc}


# Canonical 34 Polo PreSales MCP Tools (18 read + 12 write + 4 kam = 34).
# `sales_toolkits_list` is strictly classified as `read`.
MCP_TOOL_CATALOG = [
    # ─── 19 Core / Dotted Tools ──────────────────────────────────────────
    {
        'name': 'opportunities.list',
        'scope': 'read',
        'description': 'List CRM opportunities for the authenticated company with optional stage or search filter.',
        'inputSchema': _obj_schema({
            'stage': _str_prop('Optional canonical stage key (e.g. s1_lead, s2_sent, closed_won)'),
            'search': _str_prop('Optional opportunity name search query'),
            'limit': _int_prop('Max records to return (default 25, max 200)'),
            'offset': _int_prop('Pagination offset'),
        }),
    },
    {
        'name': 'opportunities.get',
        'scope': 'read',
        'description': 'Fetch a single CRM opportunity by legacy_uuid or numeric Odoo ID.',
        'inputSchema': _obj_schema({'id': _str_prop('Opportunity legacy_uuid or numeric ID')}, ['id']),
    },
    {
        'name': 'opportunity.update',
        'scope': 'write',
        'description': 'Update an opportunity stage, probability, expected value in micros, or title.',
        'inputSchema': _obj_schema({
            'id': _str_prop('Opportunity legacy_uuid or numeric ID'),
            'name': _str_prop('Updated opportunity title'),
            'stage': _str_prop('Target canonical stage key'),
            'probability': _num_prop('Win probability 0..100'),
            'valueMicros': _int_prop('Exact monetary amount in micros (currency x 1e6)'),
            'dryRun': _bool_prop('Simulate update without mutating Odoo'),
        }, ['id']),
    },
    {
        'name': 'contacts.list',
        'scope': 'read',
        'description': 'List CRM contacts (res.partner with is_company=false) for the authenticated company.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Optional parent company legacy_uuid or numeric ID'),
            'search': _str_prop('Optional name or email search'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    {
        'name': 'contacts.get',
        'scope': 'read',
        'description': 'Fetch a single CRM contact by legacy_uuid or numeric ID.',
        'inputSchema': _obj_schema({'id': _str_prop('Contact legacy_uuid or numeric ID')}, ['id']),
    },
    {
        'name': 'contacts.create',
        'scope': 'write',
        'description': 'Create a new CRM contact optionally linked to a parent company.',
        'inputSchema': _obj_schema({
            'name': _str_prop('Full contact name'),
            'email': _str_prop('Contact email address'),
            'phone': _str_prop('Contact phone number'),
            'title': _str_prop('Job title / function'),
            'companyId': _str_prop('Optional parent company legacy_uuid or numeric ID'),
            'dryRun': _bool_prop('Simulate creation without mutating Odoo'),
        }, ['name']),
    },
    {
        'name': 'tasks.create',
        'scope': 'write',
        'description': 'Create a follow-up project.task linked to an opportunity or account.',
        'inputSchema': _obj_schema({
            'title': _str_prop('Task title'),
            'description': _str_prop('Detailed task instructions'),
            'opportunityId': _str_prop('Optional opportunity ID'),
            'dueDate': _str_prop('Optional ISO 8601 due date'),
            'dryRun': _bool_prop('Simulate task creation without mutating Odoo'),
        }, ['title']),
    },
    {
        'name': 'tasks.list',
        'scope': 'read',
        'description': 'List project.task records for the authenticated company.',
        'inputSchema': _obj_schema({
            'opportunityId': _str_prop('Optional opportunity ID filter'),
            'status': _str_prop('Optional task status filter'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    {
        'name': 'tasks.update',
        'scope': 'write',
        'description': 'Update an existing task title, status, or due date.',
        'inputSchema': _obj_schema({
            'id': _str_prop('Task legacy_uuid or numeric ID'),
            'title': _str_prop('Updated title'),
            'status': _str_prop('Updated task status (open|in_progress|done|blocked)'),
            'dueDate': _str_prop('Updated ISO due date'),
            'dryRun': _bool_prop('Simulate update without mutating Odoo'),
        }, ['id']),
    },
    {
        'name': 'proposal.draft',
        'scope': 'read',
        'description': 'Assemble grounded opportunity context, validated references, and ai_opt_out-safe proposal draft.',
        'inputSchema': _obj_schema({
            'opportunityId': _str_prop('Opportunity legacy_uuid or numeric ID'),
            'sectionTitle': _str_prop('Target proposal section title'),
            'instructions': _str_prop('Optional drafting guidance'),
        }, ['opportunityId']),
    },
    {
        'name': 'spotlight_ref',
        'scope': 'read',
        'description': 'Search validated project references matching a capability or sector query.',
        'inputSchema': _obj_schema({
            'query': _str_prop('Requirement or capability search text'),
            'sector': _str_prop('Optional industry sector filter'),
            'topK': _int_prop('Number of references to return (default 5, max 20)'),
        }, ['query']),
    },
    {
        'name': 'leads.list',
        'scope': 'read',
        'description': 'List CRM leads (crm.lead type=lead) with optional status or search filter.',
        'inputSchema': _obj_schema({
            'status': _str_prop('Optional polo_lead_status filter'),
            'search': _str_prop('Optional lead name or company search'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    {
        'name': 'leads.get',
        'scope': 'read',
        'description': 'Fetch a single CRM lead including BANT qualification fields.',
        'inputSchema': _obj_schema({'id': _str_prop('Lead legacy_uuid or numeric ID')}, ['id']),
    },
    {
        'name': 'leads.create',
        'scope': 'write',
        'description': 'Create a new BANT CRM lead.',
        'inputSchema': _obj_schema({
            'name': _str_prop('Lead title / summary'),
            'contactName': _str_prop('Primary contact name'),
            'email': _str_prop('Primary contact email'),
            'companyName': _str_prop('Prospect company name'),
            'source': _str_prop('Lead source'),
            'dryRun': _bool_prop('Simulate creation without mutating Odoo'),
        }, ['name']),
    },
    {
        'name': 'leads.update',
        'scope': 'write',
        'description': 'Update an existing lead status, score, or BANT qualification fields.',
        'inputSchema': _obj_schema({
            'id': _str_prop('Lead legacy_uuid or numeric ID'),
            'status': _str_prop('Updated polo_lead_status'),
            'score': _int_prop('Updated lead score (0-100)'),
            'dryRun': _bool_prop('Simulate update without mutating Odoo'),
        }, ['id']),
    },
    {
        'name': 'leads.convert',
        'scope': 'write',
        'description': 'Atomically convert a qualified lead into a CRM opportunity.',
        'inputSchema': _obj_schema({
            'id': _str_prop('Lead legacy_uuid or numeric ID'),
            'dryRun': _bool_prop('Simulate conversion without mutating Odoo'),
        }, ['id']),
    },
    {
        'name': 'notes.list',
        'scope': 'read',
        'description': 'List account or opportunity internal notes for the authenticated company.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Optional account partner legacy_uuid or ID'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    {
        'name': 'notes.create',
        'scope': 'write',
        'description': 'Create an internal note linked to an account or opportunity.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Target account partner legacy_uuid or ID'),
            'title': _str_prop('Note title'),
            'content': _str_prop('Note body'),
            'pinned': _bool_prop('Whether to pin the note'),
            'dryRun': _bool_prop('Simulate note creation without mutating Odoo'),
        }, ['content']),
    },
    {
        'name': 'sales_toolkits_list',
        'scope': 'read',
        'description': 'List sales enablement toolkits filtered by sector, category, or search (read scope).',
        'inputSchema': _obj_schema({
            'sector': _str_prop('Optional sector tag'),
            'category': _str_prop('Optional toolkit category'),
            'search': _str_prop('Optional title search'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    # ─── 7 Canonical crm_* Tools ─────────────────────────────────────────
    {
        'name': 'crm_search_companies',
        'scope': 'read',
        'description': 'Search companies across res.partner (is_company=true) for the authenticated company.',
        'inputSchema': _obj_schema({
            'query': _str_prop('Company name, website, or email search query'),
            'sector': _str_prop('Optional sector filter'),
            'limit': _int_prop('Max companies to return (default 25, max 200)'),
        }),
    },
    {
        'name': 'crm_create_deal',
        'scope': 'write',
        'description': 'Create a new CRM opportunity linked to an account with exact valueMicros.',
        'inputSchema': _obj_schema({
            'name': _str_prop('Deal title'),
            'companyId': _str_prop('Target account legacy_uuid or ID'),
            'stage': _str_prop('Initial canonical stage key (default s1_lead)'),
            'valueMicros': _int_prop('Deal value in integer micros (amount x 1e6)'),
            'currency': _str_prop('ISO currency code'),
            'dryRun': _bool_prop('Simulate deal creation without mutating Odoo'),
        }, ['name']),
    },
    {
        'name': 'crm_update_deal',
        'scope': 'write',
        'description': 'Update an existing CRM deal stage, valueMicros, or probability.',
        'inputSchema': _obj_schema({
            'id': _str_prop('Deal legacy_uuid or numeric ID'),
            'stage': _str_prop('Target canonical stage key'),
            'valueMicros': _int_prop('Updated monetary amount in micros'),
            'probability': _num_prop('Updated win probability 0..100'),
            'dryRun': _bool_prop('Simulate deal update without mutating Odoo'),
        }, ['id']),
    },
    {
        'name': 'crm_enrich_company',
        'scope': 'write',
        'description': 'Upsert baseline enrichment for a res.partner company in Odoo.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Optional company legacy_uuid or ID'),
            'name': _str_prop('Company name'),
            'domain': _str_prop('Company website domain'),
            'dryRun': _bool_prop('Simulate enrichment without mutating Odoo'),
        }, ['name']),
    },
    {
        'name': 'crm_list_activities',
        'scope': 'read',
        'description': 'List unified CRM activities across tasks and scheduled activities.',
        'inputSchema': _obj_schema({
            'opportunityId': _str_prop('Optional opportunity ID'),
            'companyId': _str_prop('Optional company ID'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    {
        'name': 'crm_create_activity',
        'scope': 'write',
        'description': 'Create a CRM follow-up activity linked to an opportunity or account.',
        'inputSchema': _obj_schema({
            'summary': _str_prop('Activity summary'),
            'activityType': _str_prop('Activity type (call, email, meeting, todo)'),
            'opportunityId': _str_prop('Optional opportunity ID'),
            'dueDate': _str_prop('Optional ISO due date'),
            'dryRun': _bool_prop('Simulate activity creation without mutating Odoo'),
        }, ['summary']),
    },
    {
        'name': 'crm_generate_insights',
        'scope': 'read',
        'description': 'Retrieve persisted grounded CRM insights from polo.ai.insight.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Optional account ID'),
            'opportunityId': _str_prop('Optional opportunity ID'),
            'limit': _int_prop('Max insights (default 10)'),
        }),
    },
    # ─── 8 KAM Suite Tools (4 read + 4 kam) ──────────────────────────────
    {
        'name': 'kam_list_accounts',
        'scope': 'read',
        'description': 'List designated Global, Key & Top Accounts (res.partner with is_global_account=true or account_tier in key/top).',
        'inputSchema': _obj_schema({
            'status': _str_prop('Optional kam_status filter'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    {
        'name': 'kam_list_initiatives',
        'scope': 'read',
        'description': 'List KAM initiatives across the 4-stage lifecycle (initiative|lead|opportunity|dropped).',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Optional KAM account ID'),
            'stage': _str_prop('Optional stage filter'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    {
        'name': 'kam_ingest_transcript',
        'scope': 'kam',
        'description': 'Stage a KAM workshop transcript (<=500k chars, <=100 attendees) into polo.kam.session.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Target KAM account ID'),
            'title': _str_prop('Workshop session title'),
            'transcriptText': _str_prop('Transcript text (max 500,000 chars)'),
            'attendees': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': 100},
        }, ['companyId', 'transcriptText']),
    },
    {
        'name': 'kam_propose_session_draft',
        'scope': 'kam',
        'description': 'Stage a human-gated KAM session draft (status=pending) awaiting human approval.',
        'inputSchema': _obj_schema({
            'sessionId': _str_prop('Target polo.kam.session ID'),
            'noteDraft': _str_prop('Proposed markdown summary note'),
            'taskDrafts': {'type': 'array', 'items': {'type': 'object'}},
            'initiativeDrafts': {'type': 'array', 'items': {'type': 'object'}},
            'lowConfidence': _bool_prop('Flag if extraction had low confidence'),
        }, ['sessionId']),
    },
    {
        'name': 'kam_update_task_status',
        'scope': 'kam',
        'description': 'Update status of a task strictly bound to a Key/Top KAM account (rejects standard accounts).',
        'inputSchema': _obj_schema({
            'taskId': _str_prop('KAM-linked project.task legacy_uuid or numeric ID'),
            'status': _str_prop('Target status (open|todo|in_progress|done|blocked)'),
        }, ['taskId', 'status']),
    },
    {
        'name': 'kam_get_kpis',
        'scope': 'read',
        'description': 'Compute live KAM KPI rollups: initiatives by stage, tasks, prospections, and stale count.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Optional KAM account ID'),
        }),
    },
    {
        'name': 'kam_read_prospections',
        'scope': 'read',
        'description': 'Read ABC-mirrored and manual prospection entries for a KAM account.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Optional KAM account ID'),
            'limit': _int_prop('Max results (default 25, max 200)'),
        }),
    },
    {
        'name': 'kam_log_prospection',
        'scope': 'kam',
        'description': 'Stage a manual prospection entry (source=manual) with external_id deduplication.',
        'inputSchema': _obj_schema({
            'companyId': _str_prop('Target KAM account ID'),
            'summary': _str_prop('Prospection action summary'),
            'externalId': _str_prop('Optional idempotency external ID'),
            'channel': _str_prop('Outreach channel (email|call|linkedin|event)'),
        }, ['companyId', 'summary']),
    },
]

MCP_TOOLS_BY_NAME = {t['name']: t for t in MCP_TOOL_CATALOG}

# Fail-loud invariant check: exact 34-tool parity with canonical SERUM MCP_TOOL_SCOPES
assert len(MCP_TOOL_CATALOG) == 34, f'Expected 34 MCP tools, got {len(MCP_TOOL_CATALOG)}'
assert {t['name']: t['scope'] for t in MCP_TOOL_CATALOG} == MCP_TOOL_SCOPES, (
    'MCP_TOOL_CATALOG drifted from canonical polo_serum.MCP_TOOL_SCOPES'
)


def _parse_iso_dt(raw):
    """Parse ISO-8601 datetime converting any explicit timezone offset accurately to naive UTC."""
    if not raw:
        return None
    cleaned = str(raw).strip()
    if not cleaned:
        return None
    try:
        iso_candidate = cleaned[:-1] + '+00:00' if cleaned.endswith(('Z', 'z')) else cleaned
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except ValueError:
        pass
    for fmt in ('%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M', '%Y-%m-%d'):
        try:
            return datetime.strptime(cleaned.replace('T', ' '), fmt)
        except ValueError:
            continue
    return None


def _encrypt_booking_pii(env, company, field_name, plaintext):
    """Encrypt booking PII with per-tenant BYOK DEK (enc:v2:<kid>:<nonce_b64>:<ct_tag_b64>)."""
    if not plaintext:
        return False
    val = str(plaintext).strip()
    if not val:
        return False
    if val.startswith(('enc:v1:', 'enc:v2:')):
        return val
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    tenant_key = env['polo.tenant.key'].sudo().ensure_active_key(company_id=company.id)
    dek = tenant_key.unwrap_dek_for_runtime()
    tenant_uuid = (company.sudo().legacy_uuid or str(company.id)).strip()
    enc_subkey = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=tenant_uuid.encode('utf-8'),
        info=b'polo-enc-v2',
    ).derive(dek)
    nonce = secrets.token_bytes(12)
    aad = f'{tenant_uuid}|polo.booking|{field_name}|{tenant_key.kid}'.encode('utf-8')
    ct_tag = AESGCM(enc_subkey).encrypt(nonce, val.encode('utf-8'), aad)
    nonce_b64 = base64.urlsafe_b64encode(nonce).decode('ascii').rstrip('=')
    ct_b64 = base64.urlsafe_b64encode(ct_tag).decode('ascii').rstrip('=')
    return f'enc:v2:{tenant_key.kid}:{nonce_b64}:{ct_b64}'


def _redact_ci(src, needle, replacement):
    if not src or not needle:
        return src or ''
    return re.sub(re.escape(needle), replacement, src, flags=re.IGNORECASE)


class PoloPlugAndPlayController(http.Controller):
    """Native Odoo-hosted MCP, Public Booking, E-Sign, and Fail-Closed HMAC NPS controller."""

    # ─── Shared HTTP Helpers ─────────────────────────────────────────────

    def _json_response(self, payload, status=200):
        return Response(
            json.dumps(payload, default=str),
            status=status,
            content_type='application/json; charset=utf-8',
        )

    def _rpc_error(self, rpc_id, code, message, status=200, data=None):
        err = {'code': code, 'message': message}
        if data is not None:
            err['data'] = data
        return self._json_response(
            {'jsonrpc': '2.0', 'id': rpc_id, 'error': err},
            status=status,
        )

    def _rpc_tool_error(self, rpc_id, message):
        return self._json_response(
            {
                'jsonrpc': '2.0',
                'id': rpc_id,
                'result': {
                    'content': [{'type': 'text', 'text': str(message)}],
                    'isError': True,
                },
            },
            status=200,
        )

    def _parse_request_payload(self):
        raw = request.httprequest.get_data(cache=True) or b''
        if raw:
            try:
                parsed = json.loads(raw.decode('utf-8'))
                if isinstance(parsed, dict):
                    return parsed
            except (ValueError, UnicodeDecodeError):
                pass
        if request.httprequest.form:
            return dict(request.httprequest.form)
        return {}

    def _client_ip(self):
        forwarded = request.httprequest.headers.get('X-Forwarded-For', '')
        if forwarded:
            return forwarded.split(',')[0].strip()
        return request.httprequest.remote_addr or ''

    def _resolve_company_record(self, model_name, ref, company_id, extra_domain=None, allow_shared_company=False):
        su_env = request.env(
            user=SUPERUSER_ID,
            su=True,
            context={**request.env.context, 'allowed_company_ids': [int(company_id)]},
        )
        Model = su_env[model_name]
        if ref is None or str(ref).strip() == '':
            return Model.browse()
        ref_str = str(ref).strip()
        base_domain = (
            ['|', ('company_id', '=', company_id), ('company_id', '=', False)]
            if allow_shared_company
            else [('company_id', '=', company_id)]
        )
        if extra_domain:
            base_domain.extend(extra_domain)
        if ref_str.isdigit():
            rec = Model.search(base_domain + [('id', '=', int(ref_str))], limit=1)
            if rec:
                return rec
        if 'legacy_uuid' in Model._fields:
            rec = Model.search(base_domain + [('legacy_uuid', '=', ref_str)], limit=1)
            if rec:
                return rec
        return Model.browse()

    # ─── 1. Native Odoo 34-Tool MCP Server: POST /polo/mcp ───────────────

    @http.route('/polo/mcp', type='http', auth='none', methods=['POST'], csrf=False, readonly=False)
    def polo_mcp_endpoint(self, **kwargs):
        params_store = request.env['ir.config_parameter'].sudo()
        mcp_enabled_raw = params_store.get_param('polo.mcp_enabled', default='True')
        if str(mcp_enabled_raw).strip().lower() in ('0', 'false', 'no', 'off'):
            return self._rpc_error(
                None,
                -32000,
                'Polo native MCP server is disabled in Odoo Settings.',
                status=503,
            )

        # Authenticate strictly via Authorization: Bearer <raw_key>
        auth_header = (request.httprequest.headers.get('Authorization') or '').strip()
        if not auth_header.lower().startswith('bearer '):
            return self._rpc_error(
                None,
                -32001,
                'Unauthorized: missing Authorization Bearer API key.',
                status=401,
            )
        raw_key = auth_header[7:].strip()
        key_info = request.env['polo.api.key'].sudo().verify_key(raw_key)
        if not key_info:
            return self._rpc_error(
                None,
                -32001,
                'Unauthorized: invalid, revoked, or expired Polo API key.',
                status=401,
            )

        granted_scopes = set(key_info.get('scopes') or [])
        if 'mcp' not in granted_scopes:
            return self._rpc_error(
                None,
                -32003,
                "Forbidden: API key lacks required 'mcp' scope.",
                status=403,
            )

        raw_body = request.httprequest.get_data(cache=True) or b''
        try:
            rpc = json.loads(raw_body.decode('utf-8'))
        except (ValueError, UnicodeDecodeError):
            return self._rpc_error(None, -32700, 'Parse error: invalid JSON-RPC payload.', status=400)

        if not isinstance(rpc, dict) or not rpc.get('method'):
            return self._rpc_error(None, -32600, 'Invalid JSON-RPC request.', status=400)

        rpc_id = rpc.get('id')
        method = str(rpc.get('method')).strip()
        rpc_params = rpc.get('params') if isinstance(rpc.get('params'), dict) else {}

        if method == 'initialize':
            return self._json_response({
                'jsonrpc': '2.0',
                'id': rpc_id,
                'result': {
                    'protocolVersion': MCP_PROTOCOL_VERSION,
                    'capabilities': {'tools': {'listChanged': False}},
                    'serverInfo': {
                        'name': MCP_SERVER_NAME,
                        'version': MCP_SERVER_VERSION,
                    },
                },
            })

        if method == 'notifications/initialized':
            return self._json_response({}, status=202)

        if method == 'ping':
            return self._json_response({'jsonrpc': '2.0', 'id': rpc_id, 'result': {}})

        if method == 'tools/list':
            tools_payload = [
                {
                    'name': item['name'],
                    'description': item['description'],
                    'inputSchema': item['inputSchema'],
                    'annotations': {'scope': item['scope']},
                }
                for item in MCP_TOOL_CATALOG
            ]
            return self._json_response({
                'jsonrpc': '2.0',
                'id': rpc_id,
                'result': {'tools': tools_payload},
            })

        if method == 'tools/call':
            return self._handle_mcp_tool_call(rpc_id, key_info, granted_scopes, rpc_params)

        return self._rpc_error(rpc_id, -32601, f'Method not found: {method}', status=200)

    def _handle_mcp_tool_call(self, rpc_id, key_info, granted_scopes, rpc_params):
        tool_name = str(rpc_params.get('name') or '').strip()
        args = rpc_params.get('arguments') if isinstance(rpc_params.get('arguments'), dict) else {}
        if not tool_name:
            return self._rpc_error(rpc_id, -32602, "Invalid tools/call params: 'name' is required.")

        tool = MCP_TOOLS_BY_NAME.get(tool_name)
        if not tool:
            return self._rpc_error(rpc_id, -32602, f'Unknown MCP tool: {tool_name}')

        required_scope = tool['scope']
        company_id = int(key_info['company_id'])
        set_rls_company(request.env, company_id)
        actor_ref = f"apikey:{key_info.get('legacy_uuid') or key_info['id']}"

        # Strict NON-HIERARCHICAL scope enforcement ('kam' cannot call 'write', etc.)
        if required_scope not in granted_scopes:
            request.env['polo.audit.log'].sudo().record(
                company_id=company_id,
                actor_user_id=False,
                actor_ref=actor_ref,
                action='mcp.tool.denied',
                model_name='polo.api.key',
                res_id=key_info['id'],
                legacy_uuid=key_info.get('legacy_uuid'),
                payload={
                    'tool': tool_name,
                    'required_scope': required_scope,
                    'reason': 'missing_non_hierarchical_scope',
                },
                ip_address=self._client_ip(),
                user_agent=request.httprequest.headers.get('User-Agent'),
            )
            return self._rpc_tool_error(
                rpc_id,
                f"Forbidden: API key lacks required non-hierarchical scope '{required_scope}' for tool '{tool_name}'.",
            )

        dry_run = bool(
            rpc_params.get('dryRun')
            if rpc_params.get('dryRun') is not None
            else (args.get('dryRun') if args.get('dryRun') is not None else args.get('dry_run', False))
        )

        # BANK-09: Enforce SERUM evaluate_tool_policy() on native Odoo /polo/mcp!
        serum_env = (
            os.environ.get('POLO_SERUM_ENV')
            or request.env['ir.config_parameter'].sudo().get_param('polo.serum_env', default='production')
            or 'production'
        ).strip()
        serum_decision = request.env['polo.serum.config.version'].sudo().evaluate_tool_policy(
            company_id=company_id,
            env=serum_env,
            tool_name=tool_name,
            dry_run=dry_run,
        )
        strict_serum = (
            str(
                request.env['ir.config_parameter']
                .sudo()
                .get_param('polo.serum_strict_mcp', default='False')
                or ''
            )
            .strip()
            .lower()
            in ('1', 'true', 'yes', 'on')
        )
        if not strict_serum:
            org_cfg = request.env['polo.org.settings'].sudo().search(
                [('company_id', '=', company_id)], limit=1
            )
            strict_serum = bool(org_cfg and org_cfg.require_dual_control)

        if (serum_decision.get('status') != 'not_configured' or strict_serum) and not serum_decision.get('allowed'):
            deny_reason = serum_decision.get('reason') or 'Denied by active SERUM Tools policy.'
            request.env['polo.audit.log'].sudo().record(
                company_id=company_id,
                actor_user_id=False,
                actor_ref=actor_ref,
                action='mcp.tool.serum_denied',
                model_name='polo.api.key',
                res_id=key_info['id'],
                legacy_uuid=key_info.get('legacy_uuid'),
                payload={
                    'tool': tool_name,
                    'scope': required_scope,
                    'dry_run': dry_run,
                    'serum_status': serum_decision.get('status'),
                    'reason': deny_reason,
                },
                ip_address=self._client_ip(),
                user_agent=request.httprequest.headers.get('User-Agent'),
            )
            return self._rpc_tool_error(rpc_id, f'Forbidden (SERUM): {deny_reason}')

        try:
            output = self._dispatch_mcp_tool(tool_name, company_id, key_info, args, dry_run)
        except (AccessError, UserError, ValidationError, ValueError) as exc:
            request.env['polo.audit.log'].sudo().record(
                company_id=company_id,
                actor_user_id=False,
                actor_ref=actor_ref,
                action=f'mcp.tool.{tool_name}',
                model_name='polo.api.key',
                res_id=key_info['id'],
                legacy_uuid=key_info.get('legacy_uuid'),
                payload={'tool': tool_name, 'scope': required_scope, 'dry_run': dry_run, 'ok': False, 'error': str(exc)},
                ip_address=self._client_ip(),
                user_agent=request.httprequest.headers.get('User-Agent'),
            )
            return self._rpc_tool_error(rpc_id, str(exc))

        request.env['polo.audit.log'].sudo().record(
            company_id=company_id,
            actor_user_id=False,
            actor_ref=actor_ref,
            action=f'mcp.tool.{tool_name}',
            model_name='polo.api.key',
            res_id=key_info['id'],
            legacy_uuid=key_info.get('legacy_uuid'),
            payload={'tool': tool_name, 'scope': required_scope, 'dry_run': dry_run, 'ok': True},
            ip_address=self._client_ip(),
            user_agent=request.httprequest.headers.get('User-Agent'),
        )

        return self._json_response({
            'jsonrpc': '2.0',
            'id': rpc_id,
            'result': {
                'content': [{'type': 'text', 'text': json.dumps(output, default=str)}],
                'isError': False,
            },
        })

    def _dispatch_mcp_tool(self, tool_name, company_id, key_info, args, dry_run):
        env = request.env(
            user=SUPERUSER_ID,
            su=True,
            context={
                **request.env.context,
                'allowed_company_ids': [company_id],
                'polo_actor_type': 'api',
                'polo_api_key_id': key_info.get('legacy_uuid') or str(key_info['id']),
            },
        )
        limit = max(1, min(int(args.get('limit') or 25), 200))
        offset = max(0, int(args.get('offset') or 0))

        # ── Opportunities ──
        if tool_name == 'opportunities.list':
            domain = [('company_id', '=', company_id), ('type', '=', 'opportunity'), ('active', '=', True)]
            if args.get('stage'):
                domain.append(('stage_key', '=', str(args['stage']).strip()))
            if args.get('search'):
                domain.append(('name', 'ilike', str(args['search']).strip()))
            opps = env['crm.lead'].search(domain, limit=limit, offset=offset, order='write_date desc, id desc')
            items = [
                {
                    'id': o.id,
                    'legacy_uuid': o.legacy_uuid,
                    'opp_code': o.opp_code,
                    'name': o.name,
                    'partner_id': [o.partner_id.id, o.partner_id.name] if o.partner_id else False,
                    'stage_id': [o.stage_id.id, o.stage_id.name] if o.stage_id else False,
                    'stage_key': o.stage_key or '',
                    'probability': o.probability,
                    'expected_revenue': o.expected_revenue,
                    'value_micros': int(o.value_micros or 0),
                }
                for o in opps
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'opportunities.get':
            opp = self._resolve_company_record('crm.lead', args.get('id'), company_id, [('type', '=', 'opportunity')])
            if not opp:
                raise ValidationError('Opportunity not found in authenticated company.')
            return {
                'id': opp.id,
                'legacy_uuid': opp.legacy_uuid,
                'opp_code': opp.opp_code,
                'name': opp.name,
                'partner_id': [opp.partner_id.id, opp.partner_id.name] if opp.partner_id else False,
                'stage_id': [opp.stage_id.id, opp.stage_id.name] if opp.stage_id else False,
                'stage_key': opp.stage_key or '',
                'probability': opp.probability,
                'expected_revenue': opp.expected_revenue,
                'value_micros': int(opp.value_micros or 0),
                'description': opp.description or '',
            }

        if tool_name in ('opportunity.update', 'crm_update_deal'):
            opp = self._resolve_company_record('crm.lead', args.get('id'), company_id, [('type', '=', 'opportunity')])
            if not opp:
                raise ValidationError('Opportunity not found in authenticated company.')
            vals = {}
            if args.get('name'):
                vals['name'] = str(args['name']).strip()
            if args.get('stage'):
                stage = env['crm.stage'].search([('stage_key', '=', str(args['stage']).strip())], limit=1)
                if not stage:
                    raise ValidationError(f"Unknown stage_key: {args['stage']}")
                vals['stage_id'] = stage.id
            if args.get('probability') is not None:
                vals['probability'] = float(args['probability'])
            if args.get('valueMicros') is not None:
                vals['value_micros'] = int(args['valueMicros'])
            if dry_run:
                return {'dryRun': True, 'wouldUpdateId': opp.id, 'changes': vals}
            if vals:
                opp.write(vals)
            return {'updated': True, 'id': opp.id, 'legacy_uuid': opp.legacy_uuid}

        if tool_name == 'crm_create_deal':
            name = str(args.get('name') or '').strip()
            if not name:
                raise ValidationError('name is required.')
            stage_key = str(args.get('stage') or 's1_lead').strip()
            stage = env['crm.stage'].search([('stage_key', '=', stage_key)], limit=1)
            partner = self._resolve_company_record('res.partner', args.get('companyId'), company_id, allow_shared_company=True)
            vals = {
                'company_id': company_id,
                'type': 'opportunity',
                'name': name,
                'partner_id': partner.id if partner else False,
                'stage_id': stage.id if stage else False,
                'value_micros': int(args.get('valueMicros') or 0),
            }
            if dry_run:
                return {'dryRun': True, 'wouldCreate': vals}
            opp = env['crm.lead'].create(vals)
            return {'id': opp.id, 'legacy_uuid': opp.legacy_uuid, 'opp_code': opp.opp_code}

        # ── Leads ──
        if tool_name == 'leads.list':
            domain = [('company_id', '=', company_id), ('type', '=', 'lead'), ('active', '=', True)]
            if args.get('status'):
                domain.append(('polo_lead_status', '=', str(args['status']).strip()))
            if args.get('search'):
                q = str(args['search']).strip()
                domain.extend(['|', ('name', 'ilike', q), ('partner_name', 'ilike', q)])
            leads = env['crm.lead'].search(domain, limit=limit, offset=offset, order='write_date desc, id desc')
            items = [
                {
                    'id': l.id,
                    'legacy_uuid': l.legacy_uuid,
                    'name': l.name,
                    'contact_name': l.contact_name or '',
                    'partner_name': l.partner_name or '',
                    'polo_lead_status': l.polo_lead_status,
                    'lead_score': l.lead_score,
                }
                for l in leads
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'leads.get':
            lead = self._resolve_company_record('crm.lead', args.get('id'), company_id, [('type', '=', 'lead')])
            if not lead:
                raise ValidationError('Lead not found in authenticated company.')
            return {
                'id': lead.id,
                'legacy_uuid': lead.legacy_uuid,
                'name': lead.name,
                'contact_name': lead.contact_name or '',
                'email_from': lead.email_from or '',
                'partner_name': lead.partner_name or '',
                'polo_lead_status': lead.polo_lead_status,
                'lead_score': lead.lead_score,
                'bant_budget': lead.bant_budget or '',
                'bant_authority': lead.bant_authority or '',
                'bant_need': lead.bant_need or '',
                'bant_timeline': lead.bant_timeline or '',
            }

        if tool_name == 'leads.create':
            name = str(args.get('name') or '').strip()
            if not name:
                raise ValidationError('name is required.')
            vals = {
                'company_id': company_id,
                'type': 'lead',
                'name': name,
                'contact_name': str(args.get('contactName') or '').strip() or False,
                'email_from': str(args.get('email') or '').strip() or False,
                'partner_name': str(args.get('companyName') or '').strip() or False,
            }
            if dry_run:
                return {'dryRun': True, 'wouldCreate': vals}
            lead = env['crm.lead'].create(vals)
            return {'id': lead.id, 'legacy_uuid': lead.legacy_uuid, 'name': lead.name}

        if tool_name == 'leads.update':
            lead = self._resolve_company_record('crm.lead', args.get('id'), company_id, [('type', '=', 'lead')])
            if not lead:
                raise ValidationError('Lead not found in authenticated company.')
            vals = {}
            if args.get('status'):
                vals['polo_lead_status'] = str(args['status']).strip()
            if args.get('score') is not None:
                vals['lead_score'] = int(args['score'])
            if dry_run:
                return {'dryRun': True, 'wouldUpdateId': lead.id, 'changes': vals}
            if vals:
                lead.write(vals)
            return {'updated': True, 'id': lead.id}

        if tool_name == 'leads.convert':
            lead = self._resolve_company_record('crm.lead', args.get('id'), company_id, [('type', '=', 'lead')])
            if not lead:
                raise ValidationError('Lead not found in authenticated company.')
            if dry_run:
                return {'dryRun': True, 'wouldConvertLeadId': lead.id}
            opp = lead.convert_lead_atomic()
            return {'leadId': lead.id, 'opportunityId': opp.id, 'oppCode': opp.opp_code}

        # ── Contacts & Companies ──
        if tool_name == 'contacts.list':
            domain = [
                ('is_company', '=', False),
                ('active', '=', True),
                '|', ('company_id', '=', company_id), ('company_id', '=', False),
            ]
            if args.get('companyId'):
                parent = self._resolve_company_record('res.partner', args['companyId'], company_id, allow_shared_company=True)
                if parent:
                    domain.append(('parent_id', '=', parent.id))
            if args.get('search'):
                q = str(args['search']).strip()
                domain.extend(['|', ('name', 'ilike', q), ('email', 'ilike', q)])
            recs = env['res.partner'].search(domain, limit=limit, offset=offset, order='name asc, id asc')
            items = [
                {
                    'id': c.id,
                    'legacy_uuid': c.legacy_uuid,
                    'name': c.name,
                    'email': c.email or '',
                    'function': c.function or '',
                    'parent_id': [c.parent_id.id, c.parent_id.name] if c.parent_id else False,
                }
                for c in recs
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'contacts.get':
            contact = self._resolve_company_record(
                'res.partner', args.get('id'), company_id, [('is_company', '=', False)], allow_shared_company=True
            )
            if not contact:
                raise ValidationError('Contact not found.')
            return {
                'id': contact.id,
                'legacy_uuid': contact.legacy_uuid,
                'name': contact.name,
                'email': contact.email or '',
                'phone': contact.phone or '',
                'function': contact.function or '',
            }

        if tool_name == 'contacts.create':
            name = str(args.get('name') or '').strip()
            if not name:
                raise ValidationError('name is required.')
            parent = self._resolve_company_record('res.partner', args.get('companyId'), company_id, allow_shared_company=True)
            vals = {
                'company_id': company_id,
                'is_company': False,
                'name': name,
                'email': str(args.get('email') or '').strip() or False,
                'phone': str(args.get('phone') or '').strip() or False,
                'function': str(args.get('title') or '').strip() or False,
                'parent_id': parent.id if parent else False,
            }
            if dry_run:
                return {'dryRun': True, 'wouldCreate': vals}
            rec = env['res.partner'].create(vals)
            return {'id': rec.id, 'legacy_uuid': rec.legacy_uuid, 'name': rec.name}

        if tool_name == 'crm_search_companies':
            domain = [
                ('is_company', '=', True),
                ('active', '=', True),
                '|', ('company_id', '=', company_id), ('company_id', '=', False),
            ]
            if args.get('query'):
                q = str(args['query']).strip()
                domain.extend(['|', '|', ('name', 'ilike', q), ('website', 'ilike', q), ('email', 'ilike', q)])
            recs = env['res.partner'].search(domain, limit=limit, offset=offset, order='name asc, id asc')
            items = [
                {
                    'id': p.id,
                    'legacy_uuid': p.legacy_uuid,
                    'name': p.name,
                    'website': p.website or '',
                    'account_tier': p.account_tier,
                    'kam_status': p.kam_status,
                    'ai_opt_out': bool(p.ai_opt_out),
                }
                for p in recs
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'crm_enrich_company':
            name = str(args.get('name') or '').strip()
            if not name:
                raise ValidationError('name is required.')
            domain_val = str(args.get('domain') or '').strip()
            partner = self._resolve_company_record(
                'res.partner', args.get('companyId'), company_id, [('is_company', '=', True)], allow_shared_company=True
            )
            if dry_run:
                return {'dryRun': True, 'partnerId': partner.id if partner else None, 'name': name, 'domain': domain_val}
            if not partner:
                partner = env['res.partner'].create({
                    'company_id': company_id,
                    'is_company': True,
                    'name': name,
                    'website': f'https://{domain_val}' if domain_val and '://' not in domain_val else (domain_val or False),
                })
            enrichment = env['polo.account.enrichment'].create({
                'company_id': company_id,
                'partner_id': partner.id,
                'provider': 'odoo_native_mcp',
                'source_trust': 'internal',
                'confidence_bps': 7000,
                'payload_json': json.dumps({'name': name, 'domain': domain_val}),
            })
            return {'partnerId': partner.id, 'enrichmentId': enrichment.id, 'status': 'enriched'}

        # ── Tasks & Activities ──
        if tool_name == 'tasks.list':
            domain = [
                ('active', '=', True),
                '|', ('company_id', '=', company_id), ('company_id', '=', False),
            ]
            if args.get('opportunityId'):
                opp = self._resolve_company_record('crm.lead', args['opportunityId'], company_id)
                if opp:
                    domain.append(('opportunity_id', '=', opp.id))
            if args.get('status'):
                st = 'open' if args['status'] == 'todo' else str(args['status']).strip()
                domain.append(('polo_task_status', '=', st))
            tasks = env['project.task'].search(domain, limit=limit, offset=offset, order='write_date desc, id desc')
            items = [
                {
                    'id': t.id,
                    'legacy_uuid': t.legacy_uuid,
                    'name': t.name,
                    'polo_task_status': t.polo_task_status,
                    'task_kind': t.task_kind,
                    'opportunity_id': [t.opportunity_id.id, t.opportunity_id.name] if t.opportunity_id else False,
                    'kam_initiative_id': [t.kam_initiative_id.id, t.kam_initiative_id.title] if t.kam_initiative_id else False,
                }
                for t in tasks
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'tasks.create':
            title = str(args.get('title') or '').strip()
            if not title:
                raise ValidationError('title is required.')
            opp = self._resolve_company_record('crm.lead', args.get('opportunityId'), company_id)
            vals = {
                'company_id': company_id,
                'name': title,
                'description': args.get('description') or False,
                'opportunity_id': opp.id if opp else False,
                'partner_id': opp.partner_id.id if (opp and opp.partner_id) else False,
                'date_deadline': args.get('dueDate') or False,
                'polo_task_status': 'open',
            }
            if dry_run:
                return {'dryRun': True, 'wouldCreate': vals}
            task = env['project.task'].create(vals)
            return {'id': task.id, 'legacy_uuid': task.legacy_uuid, 'name': task.name}

        if tool_name == 'tasks.update':
            task = self._resolve_company_record('project.task', args.get('id'), company_id, allow_shared_company=True)
            if not task or (
                (task.partner_id and task.partner_id.company_id and task.partner_id.company_id.id != company_id)
                or (task.opportunity_id and task.opportunity_id.company_id and task.opportunity_id.company_id.id != company_id)
            ):
                raise ValidationError('Task not found in authenticated company.')
            vals = {}
            if args.get('title'):
                vals['name'] = str(args['title']).strip()
            if args.get('status'):
                st = 'open' if args['status'] == 'todo' else str(args['status']).strip()
                vals['polo_task_status'] = st
            if args.get('dueDate'):
                vals['date_deadline'] = args['dueDate']
            if dry_run:
                return {'dryRun': True, 'wouldUpdateId': task.id, 'changes': vals}
            if vals:
                task.write(vals)
            return {'updated': True, 'id': task.id}

        if tool_name == 'crm_list_activities':
            domain = [
                ('active', '=', True),
                '|', ('company_id', '=', company_id), ('company_id', '=', False),
            ]
            if args.get('opportunityId'):
                opp = self._resolve_company_record('crm.lead', args['opportunityId'], company_id)
                if opp:
                    domain.append(('opportunity_id', '=', opp.id))
            tasks = env['project.task'].search(domain, limit=limit, order='write_date desc, id desc')
            items = [
                {
                    'kind': 'task',
                    'id': t.id,
                    'summary': t.name,
                    'status': t.polo_task_status,
                    'dueDate': t.date_deadline.isoformat() if t.date_deadline else None,
                }
                for t in tasks
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'crm_create_activity':
            summary = str(args.get('summary') or '').strip()
            if not summary:
                raise ValidationError('summary is required.')
            opp = self._resolve_company_record('crm.lead', args.get('opportunityId'), company_id)
            res_model = 'crm.lead' if opp else 'res.company'
            res_id = opp.id if opp else company_id
            model_rec = env['ir.model'].search([('model', '=', res_model)], limit=1)
            act_type = env['mail.activity.type'].search([], limit=1)
            vals = {
                'res_model_id': model_rec.id,
                'res_id': res_id,
                'activity_type_id': act_type.id if act_type else False,
                'summary': summary,
                'date_deadline': args.get('dueDate') or fields.Date.today(),
            }
            if dry_run:
                return {'dryRun': True, 'wouldCreate': vals}
            act = env['mail.activity'].create(vals)
            return {'id': act.id, 'summary': act.summary}

        # ── Proposal, References, Toolkits, Notes, Insights ──
        if tool_name == 'proposal.draft':
            opp = self._resolve_company_record('crm.lead', args.get('opportunityId'), company_id, [('type', '=', 'opportunity')])
            if not opp:
                raise ValidationError('Opportunity not found in authenticated company.')
            section_title = str(args.get('sectionTitle') or 'Executive Summary').strip()
            partner = opp.partner_id
            ai_opt_out = bool(partner and partner.ai_opt_out)
            has_tier_d = any(ws.has_tier_d_document for ws in opp.workspace_ids)

            refs = env['polo.reference'].search(
                [('company_id', '=', company_id), ('status', 'in', ('validated', 'dispatched'))],
                limit=5,
            )
            grounded_refs = [
                {
                    'id': r.id,
                    'legacy_uuid': r.legacy_uuid,
                    'title': r.title,
                    'industry': r.industry or '',
                    'business_summary': r.business_summary or '',
                }
                for r in refs
            ]

            if ai_opt_out or has_tier_d:
                safe_name = _redact_ci(opp.name, partner.name, '[REDACTED_PARTNER]') if partner else opp.name
                reason = 'ai_opt_out_enforced' if ai_opt_out else 'nda_tier_d_enforced'
                return {
                    'opportunity': {
                        'id': opp.id,
                        'name': safe_name,
                        'partner_id': [partner.id, '[REDACTED — AI OPT-OUT]'] if partner else False,
                        'description': '[REDACTED — AI OPT-OUT]',
                    },
                    'sectionTitle': section_title,
                    'groundedRefs': grounded_refs,
                    'aiOptOut': ai_opt_out,
                    'ndaTierDBlocked': has_tier_d,
                    'partnerRedacted': True,
                    'externalAiBlocked': True,
                    'aiGenerated': False,
                    'redactionPolicy': reason,
                    'draftMarkdown': (
                        f'## {section_title}\n\n'
                        f'Confidentiality policy ({reason}) enforced for **{safe_name}**: '
                        f'partner details redacted and external AI generation blocked '
                        f'({len(grounded_refs)} validated references attached).'
                    ),
                }

            engine = env['polo.presales.engine']
            scrubbed_desc = engine.scrub_pii(opp.description or '')['redacted_text']
            ref_bullets = '\n'.join(f"- **{r['title']}** ({r['industry'] or 'Cross-sector'})" for r in grounded_refs)
            draft_md = (
                f'## {section_title}\n\n'
                f'**Opportunity:** {opp.name} ({opp.opp_code or opp.id})\n\n'
                f'{scrubbed_desc or "Grounded native Odoo proposal draft."}\n\n'
                f'### Validated References\n{ref_bullets or "- No validated references yet."}'
            )
            return {
                'opportunity': {'id': opp.id, 'opp_code': opp.opp_code, 'name': opp.name},
                'sectionTitle': section_title,
                'groundedRefs': grounded_refs,
                'aiOptOut': False,
                'externalAiBlocked': False,
                'source': 'odoo_native_standalone',
                'draftMarkdown': draft_md,
            }

        if tool_name == 'spotlight_ref':
            query = str(args.get('query') or '').strip()
            if not query:
                raise ValidationError('query is required.')
            top_k = max(1, min(int(args.get('topK') or 5), 20))
            sector = str(args.get('sector') or '').strip()
            # Use vanilla PG16 tsvector GIN index (zero extensions required!)
            fts_recs, rank_map = env['polo.reference'].search_fts_validated(
                company_id, query_text=query, limit=top_k * 3 if sector else top_k
            )
            if sector:
                s_low = sector.lower()
                fts_recs = fts_recs.filtered(lambda r: s_low in (r.industry or '').lower())[:top_k]
            items = [
                {
                    'id': r.id,
                    'legacy_uuid': r.legacy_uuid,
                    'title': r.title,
                    'industry': r.industry or '',
                    'business_summary': r.business_summary or '',
                    'status': r.status,
                    'score': round(float(rank_map.get(r.id, 0.0)), 4),
                }
                for r in fts_recs[:top_k]
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'sales_toolkits_list':
            domain = [('company_id', '=', company_id), ('active', '=', True)]
            if args.get('sector'):
                domain.append(('sector', 'ilike', str(args['sector']).strip()))
            if args.get('category'):
                domain.append(('category', '=', str(args['category']).strip()))
            if args.get('search'):
                domain.append(('title', 'ilike', str(args['search']).strip()))
            toolkits = env['polo.sales.toolkit'].search(domain, limit=limit, offset=offset)
            items = [
                {
                    'id': tk.id,
                    'legacy_uuid': tk.legacy_uuid,
                    'title': tk.title,
                    'sector': tk.sector or '',
                    'category': tk.category,
                    'source': tk.source,
                    'external_url': tk.external_url or '',
                }
                for tk in toolkits
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'notes.list':
            domain = [('company_id', '=', company_id), ('active', '=', True)]
            if args.get('companyId'):
                partner = self._resolve_company_record('res.partner', args['companyId'], company_id, allow_shared_company=True)
                if partner:
                    domain.extend([('res_model', '=', 'res.partner'), ('res_id', '=', partner.id)])
            comments = env['polo.comment'].search(domain, limit=limit, order='create_date desc, id desc')
            items = [
                {
                    'id': cm.id,
                    'res_model': cm.res_model,
                    'res_id': cm.res_id,
                    'body': cm.body,
                    'create_date': cm.create_date.isoformat() if cm.create_date else None,
                }
                for cm in comments
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'notes.create':
            content = str(args.get('content') or '').strip()
            if not content:
                raise ValidationError('content is required.')
            partner = self._resolve_company_record('res.partner', args.get('companyId'), company_id, allow_shared_company=True)
            vals = {
                'company_id': company_id,
                'res_model': 'res.partner' if partner else 'res.company',
                'res_id': partner.id if partner else company_id,
                'body': content,
            }
            if dry_run:
                return {'dryRun': True, 'wouldCreate': vals}
            note = env['polo.comment'].create(vals)
            return {'id': note.id, 'res_model': note.res_model, 'res_id': note.res_id}

        if tool_name == 'crm_generate_insights':
            domain = [('company_id', '=', company_id), ('active', '=', True)]
            if args.get('companyId'):
                partner = self._resolve_company_record('res.partner', args['companyId'], company_id, allow_shared_company=True)
                if partner:
                    domain.append(('partner_id', '=', partner.id))
            insights = env['polo.ai.insight'].search(domain, limit=min(limit, 50))
            items = [
                {
                    'id': ins.id,
                    'legacy_uuid': ins.legacy_uuid,
                    'title': ins.title,
                    'kind': ins.kind,
                    'status': ins.status,
                    'confidence_bps': ins.confidence_bps,
                    'body': ins.body,
                }
                for ins in insights
            ]
            return {'insights': items, 'count': len(items)}

        # ── GAM & KAM Suite (8 Tools) ──
        if tool_name == 'kam_list_accounts':
            domain_parts = [
                [('is_company', '=', True), ('active', '=', True)],
                ['|', ('is_global_account', '=', True), ('account_tier', 'in', ('key', 'top'))],
                ['|', ('company_id', '=', company_id), ('company_id', '=', False)],
            ]
            if args.get('status'):
                domain_parts.append([('kam_status', '=', str(args['status']).strip())])
            domain = expression.AND(domain_parts)
            accounts = env['res.partner'].search(
                domain,
                limit=limit,
                order='is_global_account desc, top_account_rank asc, name asc',
            )
            items = [
                {
                    'id': a.id,
                    'legacy_uuid': a.legacy_uuid,
                    'name': a.name,
                    'account_tier': a.account_tier,
                    'kam_status': a.kam_status,
                    'kam_owner_model': a.kam_owner_model or '',
                    'is_global_account': bool(a.is_global_account),
                    'global_account_owner': a.global_account_owner_id.name if a.global_account_owner_id else '',
                    'gam_region_scope': a.gam_region_scope or 'global',
                    'global_subsidiary_count': int(a.global_subsidiary_count or 0),
                    'global_open_pipeline_micros': int(a.global_open_pipeline_micros or 0),
                }
                for a in accounts
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'kam_list_initiatives':
            domain = [('company_id', '=', company_id), ('active', '=', True)]
            if args.get('companyId'):
                partner = self._resolve_company_record('res.partner', args['companyId'], company_id, allow_shared_company=True)
                if partner:
                    domain.append(('partner_id', '=', partner.id))
            if args.get('stage'):
                domain.append(('stage', '=', str(args['stage']).strip()))
            inits = env['polo.kam.initiative'].search(domain, limit=limit, order='last_activity_at desc, id desc')
            items = [
                {
                    'id': i.id,
                    'legacy_uuid': i.legacy_uuid,
                    'title': i.title,
                    'partner_id': [i.partner_id.id, i.partner_id.name] if i.partner_id else False,
                    'stage': i.stage,
                    'estimated_value_micros': int(i.estimated_value_micros or 0),
                }
                for i in inits
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'kam_ingest_transcript':
            transcript = str(args.get('transcriptText') or '')
            if not transcript.strip():
                raise ValidationError('transcriptText is required.')
            if len(transcript) > 500_000:
                raise ValidationError('transcriptText exceeds 500,000 character safety limit.')
            attendees = args.get('attendees') or []
            if isinstance(attendees, list) and len(attendees) > 100:
                raise ValidationError('attendees exceeds 100 participant limit.')
            partner = self._resolve_company_record('res.partner', args.get('companyId'), company_id, allow_shared_company=True)
            if not partner:
                raise ValidationError('Target KAM account not found.')
            session = env['polo.kam.session'].create({
                'company_id': company_id,
                'partner_id': partner.id,
                'title': str(args.get('title') or 'KAM Workshop Transcript').strip(),
                'transcript_text': transcript,
                'attendees_json': json.dumps(attendees if isinstance(attendees, list) else []),
                'source_type': 'dust_push',
                'ai_note_status': 'pending',
            })
            return {'sessionId': session.id, 'legacyUuid': session.legacy_uuid, 'status': 'staged_pending'}

        if tool_name == 'kam_propose_session_draft':
            session = self._resolve_company_record('polo.kam.session', args.get('sessionId'), company_id)
            if not session:
                raise ValidationError('Target KAM session not found.')
            draft = env['polo.kam.session.draft'].create({
                'company_id': company_id,
                'partner_id': session.partner_id.id,
                'session_id': session.id,
                'status': 'pending',
                'source': 'mcp_agent',
                'note_draft_json': json.dumps({'markdown': str(args.get('noteDraft') or '')}),
                'task_drafts_json': json.dumps(args.get('taskDrafts') or []),
                'initiative_drafts_json': json.dumps(args.get('initiativeDrafts') or []),
                'low_confidence_json': json.dumps({'lowConfidence': bool(args.get('lowConfidence'))}),
            })
            return {
                'draftId': draft.id,
                'legacyUuid': draft.legacy_uuid,
                'status': 'pending',
                'requiresHumanApproval': True,
            }

        if tool_name == 'kam_update_task_status':
            task = self._resolve_company_record('project.task', args.get('taskId'), company_id, allow_shared_company=True)
            if not task:
                raise ValidationError('Task not found in authenticated company.')
            partner = task.partner_id or (task.kam_initiative_id.partner_id if task.kam_initiative_id else env['res.partner'])
            if partner and partner.company_id and partner.company_id.id != company_id:
                raise AccessError('Forbidden: cross-company KAM task update blocked.')
            if task.kam_initiative_id and task.kam_initiative_id.company_id.id != company_id:
                raise AccessError('Forbidden: cross-company KAM task update blocked.')
            if not partner or partner.account_tier not in ('key', 'top'):
                raise AccessError(
                    "Forbidden: kam_update_task_status requires a task bound to a partner with account_tier in ('key', 'top')."
                )
            raw_status = str(args.get('status') or '').strip()
            mapped_status = 'open' if raw_status == 'todo' else raw_status
            if mapped_status not in ('open', 'in_progress', 'done', 'blocked'):
                raise ValidationError(f"Invalid task status: '{raw_status}'.")
            task.write({'polo_task_status': mapped_status})
            return {'updated': True, 'taskId': task.id, 'status': mapped_status}

        if tool_name == 'kam_get_kpis':
            domain = [('company_id', '=', company_id), ('active', '=', True)]
            prosp_domain = [('company_id', '=', company_id), ('active', '=', True)]
            if args.get('companyId'):
                partner = self._resolve_company_record('res.partner', args['companyId'], company_id, allow_shared_company=True)
                if partner:
                    domain.append(('partner_id', '=', partner.id))
                    prosp_domain.append(('partner_id', '=', partner.id))
            by_stage = {'initiative': 0, 'lead': 0, 'opportunity': 0, 'dropped': 0}
            for stage_val, cnt in env['polo.kam.initiative']._read_group(
                domain, groupby=['stage'], aggregates=['__count']
            ):
                if stage_val:
                    by_stage[stage_val] = int(cnt or 0)
            cutoff = fields.Datetime.now() - timedelta(days=14)
            stale_count = env['polo.kam.initiative'].search_count(
                domain + [('stage', 'in', ('initiative', 'lead')), ('last_activity_at', '<=', cutoff)]
            )
            prosp_count = env['polo.kam.prospection'].search_count(prosp_domain)
            return {
                'initiativesByStage': by_stage,
                'staleInitiativesCount': stale_count,
                'prospectionsCount': prosp_count,
            }

        if tool_name == 'kam_read_prospections':
            domain = [('company_id', '=', company_id), ('active', '=', True)]
            if args.get('companyId'):
                partner = self._resolve_company_record('res.partner', args['companyId'], company_id, allow_shared_company=True)
                if partner:
                    domain.append(('partner_id', '=', partner.id))
            rows = env['polo.kam.prospection'].search(domain, limit=limit, order='occurred_at desc, id desc')
            items = [
                {
                    'id': p.id,
                    'legacy_uuid': p.legacy_uuid,
                    'partner_id': [p.partner_id.id, p.partner_id.name] if p.partner_id else False,
                    'source': p.source,
                    'action_type': p.action_type,
                    'notes': p.notes or '',
                }
                for p in rows
            ]
            return {'items': items, 'count': len(items)}

        if tool_name == 'kam_log_prospection':
            partner = self._resolve_company_record('res.partner', args.get('companyId'), company_id, allow_shared_company=True)
            if not partner:
                raise ValidationError('Target KAM account not found.')
            summary = str(args.get('summary') or '').strip()
            if not summary:
                raise ValidationError('summary is required.')
            ext_id = str(args.get('externalId') or '').strip() or False
            if ext_id:
                existing = env['polo.kam.prospection'].search([
                    ('company_id', '=', company_id),
                    ('source', '=', 'manual'),
                    ('external_id', '=', ext_id),
                ], limit=1)
                if existing:
                    return {'id': existing.id, 'legacyUuid': existing.legacy_uuid, 'source': 'manual', 'deduplicated': True}
            rec = env['polo.kam.prospection'].create({
                'company_id': company_id,
                'partner_id': partner.id,
                'source': 'manual',
                'action_type': str(args.get('channel') or 'outreach').strip(),
                'external_id': ext_id,
                'notes': summary,
            })
            return {'id': rec.id, 'legacyUuid': rec.legacy_uuid, 'source': 'manual', 'deduplicated': False}

        raise ValidationError(f'Unhandled MCP tool: {tool_name}')

    # ─── 2. Public Meeting Booking: GET/POST /polo/book/<slug> ───────────

    @http.route('/polo/book/<string:slug>', type='http', auth='none', methods=['GET', 'POST'], csrf=False, readonly=False)
    def polo_public_booking(self, slug, **kwargs):
        page = request.env['polo.booking.page'].sudo().search([
            ('slug', '=', (slug or '').strip()),
            ('active', '=', True),
            ('is_active', '=', True),
        ], limit=1)
        if not page:
            return self._json_response({'error': 'Booking page not found.'}, status=404)

        if request.httprequest.method == 'GET':
            try:
                availability = json.loads(page.availability_json or '{}')
            except ValueError:
                availability = {}
            return self._json_response({
                'id': page.id,
                'legacy_uuid': page.legacy_uuid,
                'name': page.name,
                'slug': page.slug,
                'duration_minutes': page.duration_minutes,
                'timezone': page.timezone,
                'description': page.description or '',
                'host_name': page.owner_id.name if page.owner_id else '',
                'availability': availability,
            })

        payload = self._parse_request_payload()
        attendee_name = str(payload.get('attendee_name') or payload.get('name') or '').strip()
        attendee_email = str(payload.get('attendee_email') or payload.get('email') or '').strip()
        attendee_phone = str(payload.get('attendee_phone') or payload.get('phone') or '').strip()
        start_dt = _parse_iso_dt(payload.get('start_at'))
        if not attendee_name or not attendee_email or not start_dt:
            return self._json_response(
                {'error': 'attendee_name, attendee_email, and valid ISO start_at are required.'},
                status=400,
            )

        end_dt = _parse_iso_dt(payload.get('end_at')) or (start_dt + timedelta(minutes=page.duration_minutes or 30))
        if end_dt <= start_dt:
            return self._json_response({'error': 'end_at must be strictly after start_at.'}, status=400)

        answers = payload.get('answers') if isinstance(payload.get('answers'), dict) else {}

        set_rls_company(request.env, page.company_id.id)
        norm_email = attendee_email.strip().lower()
        email_hash = hashlib.sha256(norm_email.encode('utf-8')).hexdigest()
        encrypted_email = _encrypt_booking_pii(request.env, page.company_id, 'attendee_email_enc', attendee_email)
        encrypted_phone = (
            _encrypt_booking_pii(request.env, page.company_id, 'attendee_phone_enc', attendee_phone)
            if attendee_phone
            else False
        )

        cal_event = request.env['calendar.event'].sudo().with_company(page.company_id).create({
            'company_id': page.company_id.id,
            'name': f'{page.name} — {attendee_name}',
            'start': fields.Datetime.to_string(start_dt),
            'stop': fields.Datetime.to_string(end_dt),
            'user_id': page.owner_id.id,
            'external_provider': 'internal',
            'description': f'Public booking via /polo/book/{page.slug} ({attendee_name})',
        })
        booking = request.env['polo.booking'].sudo().with_company(page.company_id).create({
            'company_id': page.company_id.id,
            'booking_page_id': page.id,
            'attendee_name': attendee_name,
            'attendee_email_enc': encrypted_email,
            'attendee_phone_enc': encrypted_phone,
            'email_hash': email_hash,
            'start_at': fields.Datetime.to_string(start_dt),
            'end_at': fields.Datetime.to_string(end_dt),
            'status': 'confirmed',
            'calendar_event_id': cal_event.id,
            'answers_json': json.dumps(answers, sort_keys=True),
        })

        request.env['polo.audit.log'].sudo().record(
            company_id=page.company_id.id,
            actor_user_id=False,
            actor_ref=f'public_booking:{page.slug}',
            action='booking.created',
            model_name='polo.booking',
            res_id=booking.id,
            legacy_uuid=booking.legacy_uuid,
            payload={'slug': page.slug, 'calendar_event_id': cal_event.id},
            ip_address=self._client_ip(),
            user_agent=request.httprequest.headers.get('User-Agent'),
        )

        return self._json_response(
            {
                'booking_id': booking.id,
                'legacy_uuid': booking.legacy_uuid,
                'calendar_event_id': cal_event.id,
                'cancel_token': booking.cancel_token,
                'status': booking.status,
                'start_at': fields.Datetime.to_string(start_dt),
                'end_at': fields.Datetime.to_string(end_dt),
            },
            status=201,
        )

    # ─── 3. Public E-Signature: GET/POST /polo/sign/<token> ──────────────

    def _find_signature_request(self, token):
        """BANK-08: Strictly verify secret signing token via SHA-256 public_token_hash (or access_token).
        NEVER accept non-secret legacy_uuid as a signing credential!"""
        cleaned = (token or '').strip()
        if not cleaned:
            return request.env['polo.signature.request'].sudo().browse()
        SigReq = request.env['polo.signature.request'].sudo()
        token_hash = hashlib.sha256(cleaned.encode('utf-8')).hexdigest()
        rec = SigReq.search([('public_token_hash', '=', token_hash), ('active', '=', True)], limit=1)
        if rec:
            return rec
        return SigReq.search([('access_token', '=', cleaned), ('active', '=', True)], limit=1)

    @http.route('/polo/sign/<string:token>', type='http', auth='none', methods=['GET', 'POST'], csrf=False, readonly=False)
    def polo_public_sign(self, token, **kwargs):
        sig_req = self._find_signature_request(token)
        if not sig_req:
            return self._json_response({'error': 'Signature request not found.'}, status=404)
        set_rls_company(request.env, sig_req.company_id.id)

        now = fields.Datetime.now()
        is_expired = bool(sig_req.expires_at and sig_req.expires_at < now)
        ip_addr = self._client_ip()
        user_agent = request.httprequest.headers.get('User-Agent') or ''

        if request.httprequest.method == 'GET':
            if sig_req.status == 'draft':
                return self._json_response({'error': 'Draft signature request is not available for public review.'}, status=409)
            if sig_req.status == 'sent' and not is_expired:
                sig_req.write({'status': 'viewed'})
                request.env['polo.signature.event'].sudo().create({
                    'company_id': sig_req.company_id.id,
                    'request_id': sig_req.id,
                    'event_type': 'viewed',
                    'occurred_at': now,
                    'ip_address': ip_addr,
                    'user_agent': user_agent,
                    'payload_json': '{"source": "polo_public_sign"}',
                })
            return self._json_response({
                'id': sig_req.id,
                'legacy_uuid': sig_req.legacy_uuid,
                'name': sig_req.name,
                'status': 'expired' if is_expired and sig_req.status in ('sent', 'viewed') else sig_req.status,
                'rendered_body_html': sig_req.rendered_body_html or '',
                'expires_at': sig_req.expires_at.isoformat() if sig_req.expires_at else None,
                'signers': [
                    {
                        'id': s.id,
                        'name': s.name,
                        'email': s.email,
                        'status': s.status,
                        'sign_order': s.sign_order,
                    }
                    for s in sig_req.signer_ids.sorted('sign_order')
                ],
            })

        # POST: record signature (or decline)
        if sig_req.status == 'draft':
            return self._json_response(
                {'error': 'Draft signature request has not been sent and cannot be signed.'},
                status=409,
            )
        if is_expired or sig_req.status in ('voided', 'expired'):
            return self._json_response({'error': 'Signature request is expired or voided.'}, status=410)
        if sig_req.status == 'signed':
            return self._json_response({'error': 'Signature request is already signed.'}, status=409)

        payload = self._parse_request_payload()
        signer_email = str(payload.get('signer_email') or payload.get('email') or '').strip().lower()
        action = str(payload.get('action') or 'sign').strip().lower()

        if not signer_email:
            return self._json_response(
                {'error': 'signer_email is strictly required to sign or decline an envelope.'},
                status=400,
            )

        unsigned = sig_req.signer_ids.sorted('sign_order').filtered(lambda s: s.status != 'signed')
        target_signer = unsigned.filtered(lambda s: (s.email or '').strip().lower() == signer_email)[:1]
        if sig_req.signer_ids and not target_signer:
            return self._json_response({'error': 'No matching pending signer found for email.'}, status=400)

        if action == 'decline':
            if target_signer:
                target_signer.write({'status': 'declined'})
            sig_req.write({'status': 'declined'})
            request.env['polo.signature.event'].sudo().create({
                'company_id': sig_req.company_id.id,
                'request_id': sig_req.id,
                'event_type': 'declined',
                'signer_email': target_signer.email if target_signer else (signer_email or False),
                'occurred_at': now,
                'ip_address': ip_addr,
                'user_agent': user_agent,
                'payload_json': json.dumps({'reason': str(payload.get('reason') or '')}),
            })
        else:
            if target_signer:
                sig_req.record_signer_signature(target_signer, ip_address=ip_addr, user_agent=user_agent)
            else:
                request.env['polo.signature.event'].sudo().create({
                    'company_id': sig_req.company_id.id,
                    'request_id': sig_req.id,
                    'event_type': 'signed',
                    'signer_email': signer_email or False,
                    'occurred_at': now,
                    'ip_address': ip_addr,
                    'user_agent': user_agent,
                    'payload_json': '{"source": "polo_public_sign"}',
                })
                sig_req.write({'status': 'signed', 'completed_at': now})

        request.env['polo.audit.log'].sudo().record(
            company_id=sig_req.company_id.id,
            actor_user_id=False,
            actor_ref=f'public_sign:{sig_req.legacy_uuid}',
            action=f'esign.{action}',
            model_name='polo.signature.request',
            res_id=sig_req.id,
            legacy_uuid=sig_req.legacy_uuid,
            payload={'status': sig_req.status, 'signer_email': target_signer.email if target_signer else signer_email},
            ip_address=ip_addr,
            user_agent=user_agent,
        )

        return self._json_response({
            'id': sig_req.id,
            'legacy_uuid': sig_req.legacy_uuid,
            'status': sig_req.status,
            'completed_at': sig_req.completed_at.isoformat() if sig_req.completed_at else None,
            'event_count': len(sig_req.event_ids),
        })

    # ─── 4. Fail-Closed HMAC NPS Endpoint: GET/POST /polo/nps/<token> ────

    def _get_validated_nps_secret(self):
        params = request.env['ir.config_parameter'].sudo()
        secret = (
            params.get_param('polo.nps_token_secret', default='')
            or params.get_param('polo_cs.nps_token_secret', default='')
            or os.environ.get('NPS_TOKEN_SECRET', '')
            or ''
        ).strip()
        if (
            not secret
            or len(secret) < 32
            or secret.lower() in FORBIDDEN_WEAK_SECRETS
            or set(secret) == {'0'}
        ):
            return None
        return secret

    def _verify_nps_token_and_survey(self, token):
        secret = self._get_validated_nps_secret()
        if not secret:
            return None, 'NPS token secret is not configured or fails minimum entropy requirements.'

        raw_token = (token or '').strip()
        if not raw_token:
            return None, 'Missing NPS token.'

        Survey = request.env['polo.cs.nps.survey'].sudo()

        # Format A: Canonical raw_token whose HMAC-SHA256 matches survey.token_hash
        computed_hash = hmac.new(
            secret.encode('utf-8'),
            raw_token.encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()
        survey = Survey.search([('token_hash', '=', computed_hash), ('active', '=', True)], limit=1)
        if survey and hmac.compare_digest(survey.token_hash or '', computed_hash):
            return survey, None

        # Format B: Signed "<survey_id_or_uuid>.<hmac_hex>" token
        if '.' in raw_token:
            ref_part, sig_part = raw_token.rsplit('.', 1)
            expected_sig = hmac.new(
                secret.encode('utf-8'),
                ref_part.encode('utf-8'),
                hashlib.sha256,
            ).hexdigest()
            if hmac.compare_digest(expected_sig, sig_part):
                if ref_part.isdigit():
                    survey = Survey.search([('id', '=', int(ref_part)), ('active', '=', True)], limit=1)
                else:
                    survey = Survey.search([('legacy_uuid', '=', ref_part), ('active', '=', True)], limit=1)
                if survey:
                    return survey, None

        return None, 'Invalid or forged NPS HMAC token.'

    @http.route('/polo/nps/<string:token>', type='http', auth='none', methods=['GET', 'POST'], csrf=False, readonly=False)
    def polo_public_nps(self, token, **kwargs):
        survey, err = self._verify_nps_token_and_survey(token)
        if err or not survey:
            return self._json_response({'error': err or 'Unauthorized NPS token.'}, status=401)

        if request.httprequest.method == 'GET':
            return self._json_response({
                'survey_id': survey.id,
                'legacy_uuid': survey.legacy_uuid,
                'partner_name': survey.partner_id.name if survey.partner_id else '',
                'status': survey.status,
                'already_responded': bool(survey.response_ids or survey.status == 'responded'),
            })

        if survey.response_ids or survey.status == 'responded':
            return self._json_response({'error': 'NPS survey already responded.'}, status=409)

        payload = self._parse_request_payload()
        raw_score = payload.get('score')
        try:
            score = int(raw_score)
        except (TypeError, ValueError):
            return self._json_response({'error': 'Integer score between 0 and 10 is required.'}, status=400)
        if score < 0 or score > 10:
            return self._json_response({'error': 'NPS score must be between 0 and 10.'}, status=400)

        comment = str(payload.get('comment') or '').strip()
        response_rec = request.env['polo.cs.nps.response'].sudo().with_company(survey.company_id).create({
            'company_id': survey.company_id.id,
            'survey_id': survey.id,
            'partner_id': survey.partner_id.id,
            'score': score,
            'comment': comment or False,
        })

        request.env['polo.audit.log'].sudo().record(
            company_id=survey.company_id.id,
            actor_user_id=False,
            actor_ref=f'public_nps:{survey.legacy_uuid}',
            action='cs.nps.responded',
            model_name='polo.cs.nps.response',
            res_id=response_rec.id,
            legacy_uuid=response_rec.legacy_uuid,
            payload={'survey_id': survey.id, 'score': score, 'category': response_rec.category},
            ip_address=self._client_ip(),
            user_agent=request.httprequest.headers.get('User-Agent'),
        )

        return self._json_response({
            'status': 'recorded',
            'response_id': response_rec.id,
            'survey_id': survey.id,
            'score': response_rec.score,
            'category': response_rec.category,
        })
