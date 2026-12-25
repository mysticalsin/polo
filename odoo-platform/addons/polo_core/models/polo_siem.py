# -*- coding: utf-8 -*-
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
from urllib.parse import urlparse
import urllib.request

from odoo import api, fields, models
from odoo.exceptions import ValidationError

from .mixins import (
    NoRedirectHandler,
    is_airgapped_mode,
    is_url_allowed_by_egress_policy,
    set_rls_company,
)

MAX_SIEM_CONSECUTIVE_FAILURES = 10
SIEM_HTTP_TIMEOUT_SECONDS = 10
# CRITICAL-1: Strictly restrict SIEM auth env vars to the dedicated POLO_SIEM_* namespace
# so no tenant admin can ever exfiltrate PII_ENCRYPTION_MASTER_KEY, POLO_S2S_SECRET, or VAULT_TOKEN.
_ENV_VAR_NAME_RE = re.compile(r'^POLO_SIEM_[A-Z0-9_]{1,96}$')

SEVERITY_RANK = {
    'info': 0,
    'low': 1,
    'medium': 2,
    'high': 3,
    'critical': 4,
}

CEF_SEVERITY_MAP = {
    'info': 2,
    'low': 4,
    'medium': 6,
    'high': 8,
    'critical': 10,
}


def classify_audit_severity(action):
    """Deterministically map a Polo audit action string to a SIEM severity level."""
    act = str(action or '').strip().lower()
    if any(
        tok in act
        for tok in (
            'crypto_shred',
            'gdpr.erasure',
            'erasure',
            'tamper',
            'scim.user.deprovision',
            'security_violation',
            'audit_chain.broken',
        )
    ):
        return 'critical'
    if any(
        tok in act
        for tok in (
            'api_key.mint',
            'api_key.revoke',
            'tenant_key.',
            'approval.',
            'serum.publish',
            'rbac',
            'scim.',
            'audit_bundle.exported',
            'delete',
            'shred',
        )
    ):
        return 'high'
    if any(
        tok in act
        for tok in (
            'override',
            'export',
            'settings',
            'siem.',
            'webhook.',
            'login',
            'auth',
        )
    ):
        return 'medium'
    if any(tok in act for tok in ('create', 'update', 'write')):
        return 'low'
    return 'info'


def _cef_escape_header(val):
    return str(val or '').replace('\\', '\\\\').replace('|', '\\|').replace('\r', ' ').replace('\n', ' ')


def _cef_escape_ext(val):
    return str(val or '').replace('\\', '\\\\').replace('=', '\\=').replace('\r', ' ').replace('\n', ' ')


def _to_utc_epoch(dt_val):
    if isinstance(dt_val, datetime):
        if dt_val.tzinfo is None:
            dt_val = dt_val.replace(tzinfo=timezone.utc)
        else:
            dt_val = dt_val.astimezone(timezone.utc)
        return dt_val.timestamp()
    if isinstance(dt_val, str) and dt_val.strip():
        cleaned = dt_val.strip()
        if cleaned.endswith('Z'):
            cleaned = cleaned[:-1] + '+00:00'
        try:
            parsed = datetime.fromisoformat(cleaned)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            else:
                parsed = parsed.astimezone(timezone.utc)
            return parsed.timestamp()
        except ValueError:
            pass
    return time.time()


def _extract_audit_dict(audit_record):
    """Normalize either a polo.audit.log record or a plain dict into a canonical event dict."""
    if isinstance(audit_record, dict):
        action = str(audit_record.get('action') or 'polo.audit.event')
        occurred_raw = audit_record.get('occurred_at') or datetime.now(timezone.utc).isoformat()
        payload_val = audit_record.get('payload')
        if payload_val is None and audit_record.get('payload_json'):
            try:
                payload_val = json.loads(audit_record['payload_json'])
            except Exception:
                payload_val = audit_record['payload_json']
        sev = str(audit_record.get('severity') or classify_audit_severity(action)).lower()
        if sev not in SEVERITY_RANK:
            sev = classify_audit_severity(action)
        return {
            'id': int(audit_record.get('id') or 0),
            'company_id': int(audit_record.get('company_id') or 0),
            'entry_uuid': str(audit_record.get('entry_uuid') or ''),
            'chain_seq': int(audit_record.get('chain_seq') or 0),
            'prev_hash': str(audit_record.get('prev_hash') or ''),
            'entry_hash': str(audit_record.get('entry_hash') or ''),
            'action': action,
            'severity': sev,
            'model_name': str(audit_record.get('model_name') or 'polo.audit.log'),
            'res_id': int(audit_record.get('res_id') or 0),
            'legacy_uuid': str(audit_record.get('legacy_uuid') or ''),
            'actor_user_id': int(audit_record.get('actor_user_id') or 0) or None,
            'actor_ref': str(audit_record.get('actor_ref') or 'system'),
            'ip_address': str(audit_record.get('ip_address') or ''),
            'user_agent': str(audit_record.get('user_agent') or ''),
            'occurred_at': occurred_raw.isoformat() if isinstance(occurred_raw, datetime) else str(occurred_raw),
            'occurred_epoch': _to_utc_epoch(occurred_raw),
            'payload': payload_val if payload_val is not None else {},
        }

    # Odoo record (polo.audit.log)
    audit_record.ensure_one()
    action = str(audit_record.action or 'polo.audit.event')
    try:
        payload_val = json.loads(audit_record.payload_json or '{}')
    except Exception:
        payload_val = audit_record.payload_json or ''
    occ = audit_record.occurred_at
    return {
        'id': audit_record.id,
        'company_id': audit_record.company_id.id if audit_record.company_id else 0,
        'entry_uuid': audit_record.entry_uuid or '',
        'chain_seq': int(audit_record.chain_seq or 0),
        'prev_hash': (audit_record.prev_hash or '').strip(),
        'entry_hash': (audit_record.entry_hash or '').strip(),
        'action': action,
        'severity': classify_audit_severity(action),
        'model_name': audit_record.model_name or 'polo.audit.log',
        'res_id': int(audit_record.res_id or 0),
        'legacy_uuid': audit_record.legacy_uuid or '',
        'actor_user_id': audit_record.actor_user_id.id if audit_record.actor_user_id else None,
        'actor_ref': audit_record.actor_ref or 'system',
        'ip_address': audit_record.ip_address or '',
        'user_agent': audit_record.user_agent or '',
        'occurred_at': occ.isoformat() if occ else datetime.now(timezone.utc).isoformat(),
        'occurred_epoch': _to_utc_epoch(occ),
        'payload': payload_val,
    }


class PoloSiemSink(models.Model):
    _name = 'polo.siem.sink'
    _description = 'Polo Outbound SIEM Sink (Splunk HEC, Syslog CEF HTTP, Signed HMAC Webhook)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name asc, id asc'

    name = fields.Char(string='Sink Name', required=True, index=True)
    sink_type = fields.Selection(
        selection=[
            ('splunk_hec', 'Splunk HEC'),
            ('syslog_cef_http', 'Syslog CEF over HTTP'),
            ('webhook_hmac', 'Signed HMAC-SHA256 Webhook'),
        ],
        string='Sink Type',
        required=True,
        default='splunk_hec',
        index=True,
    )
    endpoint_url = fields.Char(string='Endpoint URL', required=True)
    auth_token_env_var = fields.Char(
        string='Auth Token Env Var',
        help='Environment variable name holding the SIEM auth token or HMAC signing secret '
             '(preferred so raw secrets are never persisted in the database).',
    )
    secret_ref = fields.Char(
        string='Secret Reference / Masked Token',
        groups='polo_core.group_polo_admin',
        help='Optional external secret reference or fallback token when auth_token_env_var is not set.',
    )
    min_severity = fields.Selection(
        selection=[
            ('info', 'Info'),
            ('low', 'Low'),
            ('medium', 'Medium'),
            ('high', 'High'),
            ('critical', 'Critical'),
        ],
        string='Minimum Severity',
        required=True,
        default='info',
    )
    enabled = fields.Boolean(string='Enabled', default=True, index=True)
    last_success_at = fields.Datetime(string='Last Success At (UTC)', readonly=True)
    last_error = fields.Text(string='Last Error', readonly=True)
    consecutive_failures = fields.Integer(string='Consecutive Failures', default=0, readonly=True)
    auto_disabled_at = fields.Datetime(string='Auto-Disabled At (UTC)', readonly=True)
    last_dispatched_audit_id = fields.Integer(
        string='Last Dispatched Audit ID',
        default=0,
        readonly=True,
        help='Monotonic cursor of the highest polo.audit.log ID forwarded by cron_dispatch_pending_audit_logs.',
    )

    @api.constrains('endpoint_url')
    def _check_endpoint_url(self):
        for rec in self:
            raw = (rec.endpoint_url or '').strip()
            if not raw:
                raise ValidationError('SIEM endpoint_url is required.')
            parsed = urlparse(raw)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                raise ValidationError('SIEM endpoint_url must be a valid HTTP or HTTPS URL.')
            host = parsed.hostname.lower().strip()
            if host in ('metadata.google.internal', 'metadata', 'instance-data', '169.254.169.254'):
                raise ValidationError(f'Cloud metadata host "{host}" is strictly blocked for SIEM sinks.')

    @api.constrains('auth_token_env_var')
    def _check_auth_token_env_var(self):
        for rec in self:
            var = (rec.auth_token_env_var or '').strip()
            if var and not _ENV_VAR_NAME_RE.match(var):
                raise ValidationError(
                    f"Invalid SIEM auth_token_env_var '{var}': MUST start with 'POLO_SIEM_' "
                    f"(^[A-Z0-9_]+$) to prevent platform secret exfiltration."
                )

    def _resolve_auth_token(self):
        """Resolve auth token / HMAC secret preferring dedicated POLO_SIEM_* env var over DB field."""
        self.ensure_one()
        env_var = (self.auth_token_env_var or '').strip()
        if env_var:
            if not _ENV_VAR_NAME_RE.match(env_var):
                raise ValidationError(
                    f"Refusing to read non-SIEM environment variable '{env_var}' (must start with 'POLO_SIEM_')."
                )
            val = (os.environ.get(env_var) or '').strip()
            if val:
                return val
            return ''
        ref = (self.sudo().secret_ref or '').strip()
        if not ref or ref.startswith(('vault://', 'masked:')):
            return ''
        return ref

    def serialize_metadata(self):
        """Return safe sink metadata for API responses (NEVER exposes raw auth tokens)."""
        self.ensure_one()
        return {
            'id': self.id,
            'legacy_uuid': self.legacy_uuid,
            'company_id': self.company_id.id,
            'name': self.name,
            'sink_type': self.sink_type,
            'endpoint_url': self.endpoint_url,
            'auth_token_env_var': self.auth_token_env_var or None,
            'has_secret_ref': bool(self.sudo().secret_ref),
            'min_severity': self.min_severity,
            'enabled': bool(self.enabled),
            'last_success_at': self.last_success_at.isoformat() if self.last_success_at else None,
            'last_error': self.last_error or None,
            'consecutive_failures': int(self.consecutive_failures or 0),
            'auto_disabled_at': self.auto_disabled_at.isoformat() if self.auto_disabled_at else None,
            'last_dispatched_audit_id': int(self.last_dispatched_audit_id or 0),
        }

    @api.model
    def format_cef(self, audit_row):
        """Format an audit log entry (record or dict) as a valid ArcSight CEF 0 line."""
        ev = _extract_audit_dict(audit_row)
        action = _cef_escape_header(ev['action'])
        name = _cef_escape_header(f"{ev['action']} on {ev['model_name']}")
        cef_sev = CEF_SEVERITY_MAP.get(ev['severity'], 2)
        rt_ms = int(ev['occurred_epoch'] * 1000)
        ext_parts = [
            f"rt={rt_ms}",
            f"src={_cef_escape_ext(ev['ip_address'] or '0.0.0.0')}",
            f"suser={_cef_escape_ext(ev['actor_ref'] or 'system')}",
            "cs1Label=CompanyId",
            f"cs1={_cef_escape_ext(ev['company_id'])}",
            "cs2Label=Model",
            f"cs2={_cef_escape_ext(ev['model_name'])}",
            "cs3Label=EntryHash",
            f"cs3={_cef_escape_ext(ev['entry_hash'])}",
            "cn1Label=ChainSeq",
            f"cn1={int(ev['chain_seq'] or 0)}",
            f"externalId={_cef_escape_ext(ev['entry_uuid'])}",
        ]
        return f"CEF:0|Polo360|CRM|18.0|{action}|{name}|{cef_sev}|{' '.join(ext_parts)}"

    def _record_dispatch_failure(self, err_message):
        self.ensure_one()
        set_rls_company(self.env, self.company_id.id)
        sanitized = str(err_message or 'Unknown SIEM dispatch failure')[:500]
        new_count = int(self.consecutive_failures or 0) + 1
        vals = {
            'last_error': sanitized,
            'consecutive_failures': new_count,
        }
        auto_disabled = False
        if new_count >= MAX_SIEM_CONSECUTIVE_FAILURES and self.enabled:
            vals['enabled'] = False
            vals['auto_disabled_at'] = fields.Datetime.now()
            auto_disabled = True
        self.sudo().write(vals)
        if auto_disabled:
            self.env['polo.audit.log'].sudo().record(
                company_id=self.company_id.id,
                actor_user_id=self.env.user.id if self.env.uid else None,
                action='siem.sink.auto_disabled',
                model_name=self._name,
                res_id=self.id,
                legacy_uuid=self.legacy_uuid,
                payload={
                    'sink_name': self.name,
                    'sink_type': self.sink_type,
                    'consecutive_failures': new_count,
                },
            )
        return new_count, auto_disabled

    def dispatch_event(self, audit_record, raise_on_error=False):
        """Dispatch a single audit event to this SIEM sink with mandatory SSRF, egress & no-redirect enforcement."""
        self.ensure_one()
        set_rls_company(self.env, self.company_id.id)

        if not self.enabled:
            return {
                'dispatched': False,
                'skipped': True,
                'sink_id': self.id,
                'reason': 'SIEM sink is disabled.',
            }

        ev = _extract_audit_dict(audit_record)
        ev_rank = SEVERITY_RANK.get(ev['severity'], 0)
        min_rank = SEVERITY_RANK.get(self.min_severity or 'info', 0)
        if ev_rank < min_rank:
            return {
                'dispatched': False,
                'skipped': True,
                'sink_id': self.id,
                'reason': f"Event severity '{ev['severity']}' below sink threshold '{self.min_severity}'.",
            }

        # Mandatory egress & SSRF enforcement BEFORE opening any socket!
        allowed, reason = is_url_allowed_by_egress_policy(
            self.endpoint_url,
            env=self.env,
            allow_internal_services=is_airgapped_mode(self.env),
            extra_allowed_hosts_env='POLO_SIEM_ALLOWED_HOSTS',
        )
        if not allowed:
            new_count, auto_disabled = self._record_dispatch_failure(f'Egress policy blocked: {reason}')
            if raise_on_error:
                raise ValidationError(f'SIEM egress policy blocked URL: {reason}')
            return {
                'dispatched': False,
                'blocked_by_egress': True,
                'sink_id': self.id,
                'error': reason,
                'consecutive_failures': new_count,
                'auto_disabled': auto_disabled,
            }

        token = self._resolve_auth_token()
        headers = {'User-Agent': 'PoloPreSales-SIEM/18.0'}

        if self.sink_type == 'splunk_hec':
            hec_payload = {
                'time': ev['occurred_epoch'],
                'host': 'polo-odoo18',
                'source': 'polo.audit.log',
                'sourcetype': 'polo:audit',
                'event': {
                    'id': ev['id'],
                    'company_id': ev['company_id'],
                    'entry_uuid': ev['entry_uuid'],
                    'chain_seq': ev['chain_seq'],
                    'prev_hash': ev['prev_hash'],
                    'entry_hash': ev['entry_hash'],
                    'action': ev['action'],
                    'severity': ev['severity'],
                    'model_name': ev['model_name'],
                    'res_id': ev['res_id'],
                    'legacy_uuid': ev['legacy_uuid'],
                    'actor_ref': ev['actor_ref'],
                    'ip_address': ev['ip_address'],
                    'occurred_at': ev['occurred_at'],
                    'payload': ev['payload'],
                },
            }
            body_bytes = json.dumps(hec_payload, sort_keys=True, separators=(',', ':'), default=str).encode('utf-8')
            headers['Content-Type'] = 'application/json'
            if token:
                headers['Authorization'] = f'Splunk {token}'
        elif self.sink_type == 'syslog_cef_http':
            cef_line = self.format_cef(ev)
            body_bytes = cef_line.encode('utf-8')
            headers['Content-Type'] = 'text/plain; charset=utf-8'
            if token:
                headers['Authorization'] = f'Bearer {token}'
        elif self.sink_type == 'webhook_hmac':
            if not token:
                msg = 'HMAC signing secret is required for webhook_hmac SIEM sink.'
                new_count, auto_disabled = self._record_dispatch_failure(msg)
                if raise_on_error:
                    raise ValidationError(msg)
                return {
                    'dispatched': False,
                    'sink_id': self.id,
                    'error': msg,
                    'consecutive_failures': new_count,
                    'auto_disabled': auto_disabled,
                }
            webhook_payload = {
                'source': 'polo:audit',
                'event': {k: v for k, v in ev.items() if k != 'occurred_epoch'},
            }
            body_bytes = json.dumps(webhook_payload, sort_keys=True, separators=(',', ':'), default=str).encode('utf-8')
            ts = str(int(time.time()))
            sig = hmac.new(token.encode('utf-8'), body_bytes, hashlib.sha256).hexdigest()
            headers['Content-Type'] = 'application/json'
            headers['X-Polo-SIEM-Timestamp'] = ts
            headers['X-Polo-SIEM-Signature'] = f'sha256={sig}'
        else:
            raise ValidationError(f"Unsupported SIEM sink_type: '{self.sink_type}'.")

        req = urllib.request.Request(
            self.endpoint_url.strip(),
            data=body_bytes,
            headers=headers,
            method='POST',
        )
        opener = urllib.request.build_opener(NoRedirectHandler())
        try:
            with opener.open(req, timeout=SIEM_HTTP_TIMEOUT_SECONDS) as resp:
                status_code = getattr(resp, 'status', None) or resp.getcode()
                resp.read(256)
            if 200 <= status_code < 300:
                self.sudo().write({
                    'last_success_at': fields.Datetime.now(),
                    'last_error': False,
                    'consecutive_failures': 0,
                })
                return {
                    'dispatched': True,
                    'sink_id': self.id,
                    'sink_type': self.sink_type,
                    'status_code': status_code,
                }
            err_msg = f'SIEM endpoint returned HTTP {status_code}.'
            new_count, auto_disabled = self._record_dispatch_failure(err_msg)
            if raise_on_error:
                raise ValidationError(err_msg)
            return {
                'dispatched': False,
                'sink_id': self.id,
                'status_code': status_code,
                'error': err_msg,
                'consecutive_failures': new_count,
                'auto_disabled': auto_disabled,
            }
        except ValidationError as exc:
            err_msg = str(exc)
            new_count, auto_disabled = self._record_dispatch_failure(err_msg)
            if raise_on_error:
                raise
            return {
                'dispatched': False,
                'blocked_by_egress': True,
                'sink_id': self.id,
                'status_code': 0,
                'error': err_msg,
                'consecutive_failures': new_count,
                'auto_disabled': auto_disabled,
            }
        except urllib.error.HTTPError as exc:
            err_msg = f'SIEM HTTP {exc.code}: {exc.reason}'
            new_count, auto_disabled = self._record_dispatch_failure(err_msg)
            if raise_on_error:
                raise ValidationError(err_msg) from exc
            return {
                'dispatched': False,
                'sink_id': self.id,
                'status_code': exc.code,
                'error': err_msg,
                'consecutive_failures': new_count,
                'auto_disabled': auto_disabled,
            }
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            err_msg = f'SIEM network error: {exc}'
            new_count, auto_disabled = self._record_dispatch_failure(err_msg)
            if raise_on_error:
                raise ValidationError(err_msg) from exc
            return {
                'dispatched': False,
                'sink_id': self.id,
                'status_code': 0,
                'error': err_msg,
                'consecutive_failures': new_count,
                'auto_disabled': auto_disabled,
            }

    @api.model
    def cron_dispatch_pending_audit_logs(self, batch_size=200):
        """Scheduled forwarder streaming newly written WORM audit entries to enabled SIEM sinks."""
        Audit = self.env['polo.audit.log'].sudo()
        total_dispatched = 0
        for company in self.env['res.company'].sudo().search([]):
            set_rls_company(self.env, company.id)
            sinks = self.sudo().search([
                ('company_id', '=', company.id),
                ('enabled', '=', True),
                ('active', '=', True),
            ])
            for sink in sinks:
                cursor_id = int(sink.last_dispatched_audit_id or 0)
                entries = Audit.search(
                    [('company_id', '=', company.id), ('id', '>', cursor_id)],
                    order='id asc',
                    limit=int(batch_size),
                )
                highest_id = cursor_id
                for entry in entries:
                    if not sink.enabled:
                        break
                    res = sink.dispatch_event(entry, raise_on_error=False)
                    if res.get('dispatched') or res.get('skipped'):
                        highest_id = max(highest_id, entry.id)
                        if res.get('dispatched'):
                            total_dispatched += 1
                    else:
                        break
                if highest_id > cursor_id:
                    sink.sudo().write({'last_dispatched_audit_id': highest_id})
        return total_dispatched

    def action_test_sink(self):
        """Send a synthetic high-priority test audit event and update sink health status."""
        self.ensure_one()
        set_rls_company(self.env, self.company_id.id)
        synthetic = {
            'id': 0,
            'company_id': self.company_id.id,
            'entry_uuid': f'siem-test-{self.legacy_uuid}',
            'chain_seq': 0,
            'prev_hash': '0' * 64,
            'entry_hash': hashlib.sha256(f'siem-test|{self.company_id.id}|{self.id}'.encode('utf-8')).hexdigest(),
            'action': 'siem.sink.test',
            'severity': 'critical',
            'model_name': self._name,
            'res_id': self.id,
            'legacy_uuid': self.legacy_uuid,
            'actor_ref': f'user:{self.env.user.id}' if self.env.uid else 'system',
            'ip_address': '127.0.0.1',
            'occurred_at': datetime.now(timezone.utc).isoformat(),
            'payload': {'test': True, 'sink_name': self.name, 'sink_type': self.sink_type},
        }
        return self.dispatch_event(synthetic, raise_on_error=False)
