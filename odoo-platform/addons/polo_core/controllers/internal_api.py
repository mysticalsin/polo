# -*- coding: utf-8 -*-
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
import time

from odoo import SUPERUSER_ID, fields, http
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.http import Response, request

from ..models.mixins import get_deployment_mode, set_rls_company

MAX_CLOCK_SKEW_SECONDS = 300
MIN_S2S_SECRET_LENGTH = 32
FORBIDDEN_WEAK_SECRETS = frozenset({
    'change-me-in-production',
    'changeme',
    'secret',
    'default',
    'development',
    'polo-dev-secret',
})

# BANK-07: Strict ETL model allowlist — HARD BLOCKS ir.*, res.groups, res.users!
ETL_BLOCKED_PREFIXES = ('ir.',)
ETL_BLOCKED_EXACT = frozenset({
    'res.users',
    'res.groups',
    'polo.tenant.key',
    'polo.approval.request',
})
ETL_ALLOWED_NON_POLO = frozenset({
    'res.company',
    'res.partner',
    'crm.lead',
    'crm.stage',
    'project.project',
    'project.task',
    'calendar.event',
    'mail.message',
    'mail.activity',
})


def is_etl_model_allowed(model_name):
    """Fail-closed ETL model guard blocking ir.*, res.groups, res.users, and privileged tables."""
    if not model_name or not isinstance(model_name, str):
        return False
    cleaned = model_name.strip()
    if cleaned in ETL_BLOCKED_EXACT:
        return False
    if cleaned.startswith(ETL_BLOCKED_PREFIXES):
        return False
    if cleaned.startswith('polo.'):
        return True
    return cleaned in ETL_ALLOWED_NON_POLO


def is_valid_s2s_secret(secret):
    """Fail-closed validation rejecting empty, short, all-zero, or weak placeholder secrets."""
    if not secret or not isinstance(secret, str):
        return False
    cleaned = secret.strip()
    if len(cleaned) < MIN_S2S_SECRET_LENGTH:
        return False
    if cleaned.lower() in FORBIDDEN_WEAK_SECRETS:
        return False
    if set(cleaned) == {'0'}:
        return False
    return True


def build_s2s_signing_payload(timestamp, method, path, raw_body):
    """Canonical S2S HMAC signing bytes: '<ts>.<METHOD>.<path>.<raw_body>'."""
    body_bytes = raw_body if isinstance(raw_body, bytes) else (raw_body or '').encode('utf-8')
    prefix = f'{int(timestamp)}.{method.upper()}.{path}.'.encode('utf-8')
    return prefix + body_bytes


def sign_s2s_request(secret, timestamp, method, path, raw_body=b''):
    """Compute canonical 'sha256=<hex>' S2S signature."""
    payload = build_s2s_signing_payload(timestamp, method, path, raw_body)
    digest = hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest()
    return f'sha256={digest}'


def verify_s2s_signature(secret, timestamp_header, signature_header, method, path, raw_body=b'', now_ts=None):
    """Verify HMAC-SHA256 S2S request headers with replay protection and constant-time comparison.

    Returns (ok: bool, status_code: int, error_msg: str | None).
    """
    if not is_valid_s2s_secret(secret):
        return False, 503, 'POLO_S2S_SECRET is not configured or fails minimum entropy requirements.'

    if not timestamp_header or not signature_header:
        return False, 401, 'Missing X-Polo-S2S-Timestamp or X-Polo-S2S-Signature header.'

    try:
        ts = int(str(timestamp_header).strip())
    except ValueError:
        return False, 401, 'Invalid X-Polo-S2S-Timestamp header.'

    current = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current - ts) > MAX_CLOCK_SKEW_SECONDS:
        return False, 401, 'S2S request timestamp outside allowed +/-300s window.'

    provided = str(signature_header).strip()
    if provided.startswith('sha256='):
        provided_hex = provided[7:]
    else:
        provided_hex = provided

    expected_full = sign_s2s_request(secret.strip(), ts, method, path, raw_body)
    expected_hex = expected_full[7:]

    if not hmac.compare_digest(expected_hex, provided_hex):
        return False, 401, 'Invalid X-Polo-S2S-Signature.'

    return True, 200, None


class PoloInternalApiController(http.Controller):
    """Authenticated Service-to-Service (S2S) HTTP JSON controller for Go polo-gateway,
    Python polo-ai, and the ETL migration CLI.

    All endpoints require HMAC-SHA256 verification via X-Polo-S2S-Timestamp and
    X-Polo-S2S-Signature using POLO_S2S_SECRET (fail-closed on missing/weak secret).
    """

    def _json_response(self, payload, status=200):
        return Response(
            json.dumps(payload, default=str),
            status=status,
            content_type='application/json; charset=utf-8',
        )

    def _get_s2s_secret(self):
        env_secret = os.environ.get('POLO_S2S_SECRET')
        if env_secret:
            return env_secret
        return request.env['ir.config_parameter'].sudo().get_param('polo.s2s_secret', default='')

    def _authenticate_s2s(self):
        secret = self._get_s2s_secret()
        raw_body = request.httprequest.get_data(cache=True) or b''
        ts_header = request.httprequest.headers.get('X-Polo-S2S-Timestamp')
        sig_header = request.httprequest.headers.get('X-Polo-S2S-Signature')
        ok, status, err = verify_s2s_signature(
            secret=secret,
            timestamp_header=ts_header,
            signature_header=sig_header,
            method=request.httprequest.method,
            path=request.httprequest.path,
            raw_body=raw_body,
        )
        if not ok:
            return None, self._json_response({'error': err}, status=status)
        if not raw_body:
            return {}, None
        try:
            body = json.loads(raw_body.decode('utf-8'))
            if not isinstance(body, dict):
                return None, self._json_response({'error': 'JSON body must be an object.'}, status=400)
            return body, None
        except ValueError:
            return None, self._json_response({'error': 'Malformed JSON request body.'}, status=400)

    def _resolve_company(self, body):
        Company = request.env['res.company'].sudo()
        header_cid = (request.httprequest.headers.get('X-Polo-Company-Id') or '').strip()
        company = Company.browse()
        if body.get('company_uuid'):
            company = Company.search([('legacy_uuid', '=', body['company_uuid'])], limit=1)
        if not company and body.get('company_id'):
            company = Company.browse(int(body['company_id'])).exists()
        if not company and request.httprequest.args.get('company_id'):
            company = Company.browse(int(request.httprequest.args.get('company_id'))).exists()
        if not company and header_cid.isdigit():
            company = Company.browse(int(header_cid)).exists()
        if not company and header_cid:
            company = Company.search([('legacy_uuid', '=', header_cid)], limit=1)
        if not company:
            company = request.env.company
        if company:
            set_rls_company(request.env, company.id)
        return company

    def _resolve_actor_user(self, body):
        Users = request.env['res.users'].sudo()
        actor = Users.browse()
        if body.get('actor_user_uuid'):
            actor = Users.search([('legacy_uuid', '=', body['actor_user_uuid'])], limit=1)
        if not actor and body.get('actor_clerk_user_id'):
            actor = Users.search([('clerk_user_id', '=', body['actor_clerk_user_id'])], limit=1)
        if not actor and body.get('actor_user_id'):
            actor = Users.browse(int(body['actor_user_id'])).exists()
        return actor

    def _serialize_approval_request(self, rec):
        return {
            'id': rec.id,
            'legacy_uuid': rec.legacy_uuid,
            'company_id': rec.company_id.id,
            'company_uuid': rec.company_id.legacy_uuid,
            'action_type': rec.action_type,
            'target_model': rec.target_model,
            'target_res_id': rec.target_res_id,
            'payload_json': rec.payload_json,
            'payload_sha256': rec.payload_sha256,
            'maker_user_id': rec.maker_user_id.id if rec.maker_user_id else None,
            'maker_name': rec.maker_user_id.name if rec.maker_user_id else '',
            'checker_user_id': rec.checker_user_id.id if rec.checker_user_id else None,
            'checker_name': rec.checker_user_id.name if rec.checker_user_id else '',
            'status': rec.status,
            'reason': rec.reason or '',
            'decision_note': rec.decision_note or '',
            'expires_at': rec.expires_at.isoformat() if rec.expires_at else None,
            'decided_at': rec.decided_at.isoformat() if rec.decided_at else None,
            'executed_at': rec.executed_at.isoformat() if rec.executed_at else None,
            'created_at': rec.create_date.isoformat() if rec.create_date else None,
        }

    @http.route('/polo/internal/v1/health', type='http', auth='none', methods=['GET'], csrf=False)
    def health(self, **kwargs):
        _, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        request.env.cr.execute('SELECT 1')
        return self._json_response({
            'status': 'ok',
            'service': 'odoo18-polo-core',
            'database': request.env.cr.dbname,
            'deployment_mode': get_deployment_mode(request.env),
        })

    @http.route('/polo/internal/v1/system/posture', type='http', auth='none', methods=['GET'], csrf=False)
    def system_posture(self, **kwargs):
        """Return live deployment posture, RLS status, BYOK key status, and audit chain head."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)

        settings = request.env['polo.org.settings'].sudo().search(
            [('company_id', '=', company.id)], limit=1
        )
        active_key = request.env['polo.tenant.key'].sudo().search(
            [('company_id', '=', company.id), ('state', '=', 'active')], limit=1
        )
        pending_approvals = request.env['polo.approval.request'].sudo().search_count([
            ('company_id', '=', company.id),
            ('status', '=', 'pending'),
        ])
        request.env.cr.execute(
            'SELECT last_seq, last_hash FROM polo_audit_chain_head WHERE company_id = %s',
            (company.id,),
        )
        head = request.env.cr.fetchone()
        request.env.cr.execute(
            "SELECT current_user::text, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )
        role_row = request.env.cr.fetchone() or ('', False, False)
        request.env.cr.execute(
            "SELECT COALESCE(current_setting('app.current_company_id', true), '')"
        )
        rls_guc = request.env.cr.fetchone()[0]
        dep_mode = get_deployment_mode(request.env)
        env_dual = (os.environ.get('POLO_REQUIRE_DUAL_CONTROL') or '').strip().lower() in ('1', 'true', 'yes', 'on')
        effective_dual = bool(env_dual or (settings and settings.require_dual_control))

        return self._json_response({
            'company_id': company.id,
            'company_uuid': company.legacy_uuid,
            'deployment_mode': dep_mode,
            'airgap_egress_locked': dep_mode == 'onprem_airgapped',
            'require_dual_control': effective_dual,
            'dual_control_threshold_micros': int(settings.dual_control_threshold_micros) if settings else 500_000_000_000,
            'ai_cost_cap_daily_micros': int(settings.ai_cost_cap_daily_micros) if settings else 50_000_000,
            'pending_approvals': pending_approvals,
            'active_tenant_key_kid': active_key.kid if active_key else None,
            'active_tenant_key_provider': active_key.kek_provider if active_key else None,
            'audit_chain_head_seq': int(head[0]) if head else 0,
            'audit_chain_head_hash': (head[1] or '').strip() if head else '0' * 64,
            'rls_guc_company_id': rls_guc,
            'rls_enforced': bool(not role_row[1] and not role_row[2]),
            'pg_current_user': role_row[0],
            'pg_user_is_superuser': bool(role_row[1]),
            'pg_user_bypass_rls': bool(role_row[2]),
        })

    @http.route('/polo/internal/v1/whoami', type='http', auth='none', methods=['POST'], csrf=False)
    def whoami(self, **kwargs):
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        user = self._resolve_actor_user(body)
        if not user and body.get('login'):
            user = request.env['res.users'].sudo().search([('login', '=ilike', body['login'])], limit=1)
        if not user:
            return self._json_response({'error': 'User not found.'}, status=404)

        company = self._resolve_company(body) or user.company_id
        if company not in user.company_ids and company != user.company_id:
            return self._json_response({'error': 'User does not belong to target company.'}, status=403)
        set_rls_company(request.env, company.id)

        perms = sorted(user.get_polo_permissions(company=company))
        allowed_country_ids = user.get_allowed_country_ids(company=company)
        allowed_countries = None
        if allowed_country_ids is not None:
            allowed_countries = (
                request.env['res.country']
                .sudo()
                .browse(allowed_country_ids)
                .mapped('code')
            )
        return self._json_response({
            'user_id': user.id,
            'legacy_uuid': user.legacy_uuid,
            'clerk_user_id': user.clerk_user_id,
            'login': user.login,
            'name': user.name,
            'company_id': company.id,
            'company_uuid': company.legacy_uuid,
            'polo_role_code': user.polo_role_code,
            'roles': user.polo_rbac_role_ids.mapped('name'),
            'permissions': perms,
            'is_admin': user.has_group('polo_core.group_polo_admin'),
            'allowed_countries': allowed_countries,
        })

    @http.route('/polo/internal/v1/audit', type='http', auth='none', methods=['POST'], csrf=False)
    def write_audit(self, **kwargs):
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        # Serialize concurrent per-tenant hash-chain appends via pg_advisory_xact_lock without
        # triggering Odoo's REPEATABLE READ MVCC 40001 retry storm on polo_audit_chain_head.
        try:
            request.env.cr.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
        except Exception:
            request.env.cr.rollback()
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)
        action = body.get('action')
        model_name = body.get('model_name')
        if not action or not model_name:
            return self._json_response({'error': 'action and model_name are required.'}, status=400)

        actor = self._resolve_actor_user(body)
        entry = request.env['polo.audit.log'].sudo().record(
            company_id=company.id,
            actor_user_id=actor.id if actor else None,
            action=action,
            model_name=model_name,
            res_id=body.get('res_id') or 0,
            legacy_uuid=body.get('legacy_uuid'),
            payload=body.get('payload'),
            actor_ref=body.get('actor_ref'),
            ip_address=body.get('ip_address'),
            user_agent=body.get('user_agent'),
        )
        return self._json_response({
            'id': entry.id,
            'entry_uuid': entry.entry_uuid,
            'chain_seq': entry.chain_seq,
            'entry_hash': entry.entry_hash,
            'occurred_at': entry.occurred_at.isoformat() if entry.occurred_at else None,
        }, status=201)

    @http.route('/polo/internal/v1/audit/verify-chain', type='http', auth='none', methods=['POST'], csrf=False)
    def verify_audit_chain(self, **kwargs):
        """Cryptographically verify the per-company hash-chained WORM audit log."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)
        result = request.env['polo.audit.log'].sudo().verify_audit_chain(company_id=company.id)
        return self._json_response(result, status=200)

    @http.route('/polo/internal/v1/approvals', type='http', auth='none', methods=['GET', 'POST'], csrf=False)
    def approvals_collection(self, **kwargs):
        """GET: list company-scoped 4-eyes approval requests. POST: submit a new 4-eyes request."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)

        if request.httprequest.method == 'GET':
            domain = [('company_id', '=', company.id)]
            status_filter = (request.httprequest.args.get('status') or '').strip()
            if status_filter:
                domain.append(('status', '=', status_filter))
            limit = max(1, min(int(request.httprequest.args.get('limit', 50)), 200))
            recs = request.env['polo.approval.request'].sudo().search(
                domain, order='create_date desc, id desc', limit=limit
            )
            return self._json_response({
                'data': [self._serialize_approval_request(r) for r in recs],
                'count': len(recs),
            })

        actor = self._resolve_actor_user(body)
        if not actor:
            return self._json_response({'error': 'Authenticated human actor is required.'}, status=403)
        if company not in actor.company_ids and company != actor.company_id:
            return self._json_response({'error': 'Actor does not belong to target company.'}, status=403)
        actor_ctx = {
            'polo_actor_type': body.get('actor_type', 'human'),
            'polo_api_key_id': body.get('actor_api_key_id'),
        }
        try:
            rec = (
                request.env['polo.approval.request']
                .with_user(actor)
                .with_company(company)
                .with_context(**actor_ctx)
                .submit_request(
                    action_type=body.get('action_type'),
                    target_model=body.get('target_model') or 'polo.approval.request',
                    target_res_id=body.get('target_res_id') or 0,
                    payload=body.get('payload') or {},
                    reason=body.get('reason') or '',
                    expires_hours=body.get('expires_hours') or 24,
                    company_id=company.id,
                )
            )
        except AccessError as exc:
            return self._json_response({'error': str(exc)}, status=403)
        except (ValidationError, UserError) as exc:
            return self._json_response({'error': str(exc)}, status=400)

        return self._json_response(self._serialize_approval_request(rec), status=201)

    @http.route('/polo/internal/v1/approvals/<int:req_id>/<string:decision>', type='http', auth='none', methods=['POST'], csrf=False)
    def approvals_decide(self, req_id, decision, **kwargs):
        """Approve or reject a 4-eyes approval request strictly enforcing maker != checker."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        decision_norm = (decision or '').strip().lower()
        if decision_norm not in ('approve', 'reject', 'cancel'):
            return self._json_response({'error': 'Decision must be approve, reject, or cancel.'}, status=400)

        actor = self._resolve_actor_user(body)
        if not actor:
            return self._json_response({'error': 'Authenticated human checker actor is required.'}, status=403)
        company = self._resolve_company(body) or actor.company_id
        if company not in actor.company_ids and company != actor.company_id:
            return self._json_response({'error': 'Actor does not belong to target company.'}, status=403)

        actor_ctx = {
            'polo_actor_type': body.get('actor_type', 'human'),
            'polo_api_key_id': body.get('actor_api_key_id'),
        }
        rec = (
            request.env['polo.approval.request']
            .with_user(actor)
            .with_company(company)
            .with_context(**actor_ctx)
            .search([('id', '=', req_id), ('company_id', '=', company.id)], limit=1)
        )
        if not rec:
            return self._json_response({'error': 'Approval request not found in company scope.'}, status=404)

        try:
            note = body.get('decision_note') or body.get('note') or body.get('reason') or ''
            expected_sha = body.get('expected_payload_sha256') or body.get('expected_payload_hash') or None
            if decision_norm == 'approve':
                rec.action_approve(decision_note=note, expected_payload_sha256=expected_sha)
            elif decision_norm == 'reject':
                rec.action_reject(decision_note=note)
            else:
                rec.action_cancel()
        except AccessError as exc:
            return self._json_response({'error': str(exc)}, status=403)
        except (ValidationError, UserError) as exc:
            return self._json_response({'error': str(exc)}, status=400)

        return self._json_response(self._serialize_approval_request(rec), status=200)

    @http.route('/polo/internal/v1/api-keys/verify', type='http', auth='none', methods=['POST'], csrf=False)
    def verify_api_key(self, **kwargs):
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        raw_key = body.get('api_key')
        if not raw_key:
            return self._json_response({'valid': False, 'error': 'api_key is required.'}, status=400)
        info = request.env['polo.api.key'].sudo().verify_key(raw_key)
        if not info:
            return self._json_response({'valid': False}, status=401)
        return self._json_response({'valid': True, **info})

    @http.route('/polo/internal/v1/api-keys/mint', type='http', auth='none', methods=['POST'], csrf=False)
    def mint_api_key(self, **kwargs):
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        actor = self._resolve_actor_user(body)
        if not actor:
            return self._json_response({'error': 'Authenticated human actor_user_id/uuid is required.'}, status=403)
        company = self._resolve_company(body) or actor.company_id
        if company not in actor.company_ids and company != actor.company_id:
            return self._json_response({'error': 'Actor does not belong to target company.'}, status=403)
        actor_ctx = {
            'polo_actor_type': body.get('actor_type', 'human'),
            'polo_api_key_id': body.get('actor_api_key_id'),
        }
        try:
            minted = (
                request.env['polo.api.key']
                .with_user(actor)
                .with_company(company)
                .with_context(**actor_ctx)
                .mint_key(
                    name=body.get('name'),
                    scopes=body.get('scopes'),
                    expires_at=body.get('expires_at'),
                    company_id=company.id,
                    approval_request_id=body.get('approval_request_id'),
                )
            )
        except AccessError as exc:
            return self._json_response({'error': str(exc)}, status=403)
        except (ValidationError, UserError) as exc:
            return self._json_response({'error': str(exc)}, status=400)

        return self._json_response({
            'id': minted['id'],
            'legacy_uuid': minted['legacy_uuid'],
            'raw_key': minted['raw_key'],
            'key_prefix': minted['key_prefix'],
            'scopes': minted['scopes'],
            'company_id': minted['company_id'],
            'company_uuid': minted['company_uuid'],
        }, status=201)

    @http.route('/polo/internal/v1/gdpr/erase', type='http', auth='none', methods=['POST'], csrf=False)
    def gdpr_erase(self, **kwargs):
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        actor = self._resolve_actor_user(body)
        if not actor:
            return self._json_response({'error': 'Authenticated human admin actor is required.'}, status=403)
        company = self._resolve_company(body) or actor.company_id
        if company not in actor.company_ids and company != actor.company_id:
            return self._json_response({'error': 'Actor does not belong to target company.'}, status=403)
        actor_ctx = {
            'polo_actor_type': body.get('actor_type', 'human'),
            'polo_api_key_id': body.get('actor_api_key_id'),
        }
        try:
            log_rec = (
                request.env['polo.gdpr.erasure.log']
                .with_user(actor)
                .with_company(company)
                .with_context(**actor_ctx)
                .action_execute_erasure(
                    email=body.get('email'),
                    reason=body.get('reason'),
                    company_id=company.id,
                    extra_email_hashes=body.get('extra_email_hashes'),
                    approval_request_id=body.get('approval_request_id'),
                )
            )
        except AccessError as exc:
            return self._json_response({'error': str(exc)}, status=403)
        except (ValidationError, UserError) as exc:
            return self._json_response({'error': str(exc)}, status=400)

        return self._json_response({
            'erasure_log_id': log_rec.id,
            'legacy_uuid': log_rec.legacy_uuid,
            'subject_email_sha256': log_rec.subject_email_sha256,
            'total_records_erased': log_rec.total_records_erased,
            'affected_counts': json.loads(log_rec.affected_counts_json or '{}'),
            'executed_at': log_rec.executed_at.isoformat() if log_rec.executed_at else None,
        })

    @http.route('/polo/internal/v1/etl/batch-upsert', type='http', auth='none', methods=['POST'], csrf=False)
    def etl_batch_upsert(self, **kwargs):
        """Idempotent batched ORM upsert for polo-migrate ETL waves (HARD BLOCKS ir.*, res.groups, res.users)."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        model_name = body.get('model')
        records = body.get('records')
        if not model_name or not isinstance(records, list):
            return self._json_response({'error': 'model and records[] are required.'}, status=400)
        if not is_etl_model_allowed(model_name) or model_name not in request.env:
            return self._json_response(
                {'error': f'Forbidden or unsupported ETL model (BANK-07 allowlist): {model_name}'},
                status=403,
            )

        from odoo import SUPERUSER_ID
        s2s_env = request.env(user=SUPERUSER_ID)
        company = self._resolve_company(body)
        etl_ctx = {
            'tracking_disable': True,
            'mail_notrack': True,
            'mail_create_nolog': True,
            'mail_create_nosubscribe': True,
            'no_reset_password': True,
            'polo_etl_mode': True,
            'active_test': False,
        }
        Model = s2s_env[model_name].with_context(**etl_ctx)
        if company:
            Model = Model.with_company(company)

        Company = s2s_env['res.company'].with_context(active_test=False)
        Partner = s2s_env['res.partner'].with_context(active_test=False)
        Lead = s2s_env['crm.lead'].with_context(active_test=False) if 'crm.lead' in s2s_env else None
        Stage = s2s_env['crm.stage'].with_context(active_test=False) if 'crm.stage' in s2s_env else None
        Currency = s2s_env['res.currency'].with_context(active_test=False)

        # Batch-prefetch ALL referenced FKs, currencies, stages, and existing UUIDs before looping!
        dict_items = [item for item in records if isinstance(item, dict)]
        comp_uuids = set()
        partner_uuids = set()
        lead_uuids = set()
        stage_keys = set()
        currency_codes = set()
        legacy_uuids = set()
        entry_uuids = set()

        for item in dict_items:
            if item.get('legacy_uuid'):
                legacy_uuids.add(str(item['legacy_uuid']))
            if item.get('entry_uuid'):
                entry_uuids.add(str(item['entry_uuid']))
            for k in ('company_uuid', 'org_id'):
                if item.get(k):
                    comp_uuids.add(str(item[k]))
            for k in ('partner_uuid', 'parent_uuid', 'company_partner_uuid', 'company_legacy_uuid'):
                if item.get(k):
                    partner_uuids.add(str(item[k]))
            if item.get('lead_uuid'):
                lead_uuids.add(str(item['lead_uuid']))
            if item.get('stage_key'):
                stage_keys.add(str(item['stage_key']))
            for k in ('currency_code', 'currency'):
                if item.get(k):
                    currency_codes.add(str(item[k]).upper())

        company_by_uuid = (
            {c.legacy_uuid: c for c in Company.search([('legacy_uuid', 'in', list(comp_uuids))])}
            if comp_uuids and model_name != 'res.company'
            else {}
        )
        partner_by_uuid = (
            {(p.company_id.id or 0, p.legacy_uuid): p.id for p in Partner.search([('legacy_uuid', 'in', list(partner_uuids))])}
            if partner_uuids
            else {}
        )
        partner_by_uuid_any = {}
        for (cid, pu), pid in partner_by_uuid.items():
            partner_by_uuid_any.setdefault(pu, pid)

        lead_by_uuid = (
            {(l.company_id.id or 0, l.legacy_uuid): l.id for l in Lead.search([('legacy_uuid', 'in', list(lead_uuids))])}
            if lead_uuids and Lead is not None
            else {}
        )
        stage_by_key = (
            {st.stage_key: st.id for st in Stage.search([('stage_key', 'in', list(stage_keys))])}
            if stage_keys and Stage is not None and 'stage_key' in Stage._fields
            else {}
        )
        currency_codes_all = set(currency_codes) | ({'EUR', 'USD'} if model_name == 'res.company' else set())
        currency_by_code = (
            {c.name.upper(): c.id for c in Currency.search([('name', 'in', list(currency_codes_all))])}
            if currency_codes_all
            else {}
        )
        default_company_curr_id = currency_by_code.get('EUR') or currency_by_code.get('USD')
        if model_name == 'res.company' and not default_company_curr_id:
            fallback_curr = Currency.search([], limit=1)
            default_company_curr_id = fallback_curr.id if fallback_curr else False

        existing_by_co_uuid = {}
        existing_by_uuid_any = {}
        if legacy_uuids and 'legacy_uuid' in Model._fields:
            for rec in Model.search([('legacy_uuid', 'in', list(legacy_uuids))]):
                rcid = rec.company_id.id if 'company_id' in Model._fields and rec.company_id else 0
                existing_by_co_uuid[(rcid, rec.legacy_uuid)] = rec
                existing_by_uuid_any.setdefault(rec.legacy_uuid, rec)
        existing_by_entry_uuid = {}
        if model_name == 'polo.audit.log' and (entry_uuids or legacy_uuids):
            all_eu = list(entry_uuids | legacy_uuids)
            for rec in Model.search([('entry_uuid', 'in', all_eu)]):
                existing_by_entry_uuid[rec.entry_uuid] = rec

        created_count = 0
        updated_count = 0
        id_map = {}
        pending_creates = []  # list of (legacy_uuid_str_or_none, vals)

        for item in dict_items:
            vals = dict(item)
            legacy_uuid = vals.get('legacy_uuid')

            row_company = company
            comp_uuid = vals.pop('company_uuid', None) or vals.pop('org_id', None)
            if comp_uuid and model_name != 'res.company':
                found_co = company_by_uuid.get(str(comp_uuid))
                if found_co:
                    row_company = found_co
            raw_cid = vals.get('company_id')
            if raw_cid is not None and not (isinstance(raw_cid, int) and not isinstance(raw_cid, bool) and raw_cid > 0):
                vals.pop('company_id', None)
            if row_company and 'company_id' in Model._fields and not vals.get('company_id'):
                vals['company_id'] = row_company.id
            row_cid = row_company.id if row_company else 0

            cust_legacy_uuid = vals.pop('company_legacy_uuid', None)
            if cust_legacy_uuid:
                if model_name == 'res.partner' and not vals.get('parent_uuid'):
                    vals['parent_uuid'] = cust_legacy_uuid
                elif 'partner_id' in Model._fields and not vals.get('partner_uuid'):
                    vals['partner_uuid'] = cust_legacy_uuid

            for fk_uuid_key, fk_col in (
                ('partner_uuid', 'partner_id'),
                ('parent_uuid', 'parent_id'),
                ('company_partner_uuid', 'parent_id'),
            ):
                uval = vals.pop(fk_uuid_key, None)
                if uval and fk_col in Model._fields and not vals.get(fk_col):
                    pid = (
                        partner_by_uuid.get((row_cid, str(uval)))
                        or partner_by_uuid.get((0, str(uval)))
                        or (partner_by_uuid_any.get(str(uval)) if not row_cid else None)
                    )
                    if pid:
                        vals[fk_col] = pid

            luval = vals.pop('lead_uuid', None)
            if luval and 'lead_id' in Model._fields and not vals.get('lead_id'):
                lid = lead_by_uuid.get((row_cid, str(luval))) or lead_by_uuid.get((0, str(luval)))
                if lid:
                    vals['lead_id'] = lid

            if model_name == 'crm.lead' and vals.get('stage_key') and not vals.get('stage_id'):
                st_id = stage_by_key.get(str(vals['stage_key']))
                if st_id:
                    vals['stage_id'] = st_id

            if model_name == 'polo.audit.log':
                if not vals.get('model_name'):
                    vals['model_name'] = vals.get('entity_type') or 'legacy.audit'
                if not vals.get('entry_uuid') and legacy_uuid:
                    vals['entry_uuid'] = str(legacy_uuid)
                if 'payload' in vals and not vals.get('payload_json'):
                    p = vals.pop('payload')
                    vals['payload_json'] = (
                        json.dumps(p, default=str, sort_keys=True)
                        if isinstance(p, (dict, list))
                        else str(p)
                    )

            curr_code = vals.pop('currency_code', None) or vals.pop('currency', None)
            if curr_code and 'currency_id' in Model._fields and not vals.get('currency_id'):
                cid_curr = currency_by_code.get(str(curr_code).upper())
                if cid_curr:
                    vals['currency_id'] = cid_curr
            if model_name == 'res.company' and not vals.get('currency_id') and default_company_curr_id:
                vals['currency_id'] = default_company_curr_id

            vals = {k: v for k, v in vals.items() if k in Model._fields and v is not None}
            if legacy_uuid and 'legacy_uuid' in Model._fields:
                vals['legacy_uuid'] = str(legacy_uuid)

            existing = None
            if legacy_uuid and 'legacy_uuid' in Model._fields:
                lu_str = str(legacy_uuid)
                existing = (
                    existing_by_co_uuid.get((row_cid, lu_str))
                    or existing_by_co_uuid.get((0, lu_str))
                    or (existing_by_uuid_any.get(lu_str) if not row_cid else None)
                )
            if not existing and model_name == 'polo.audit.log' and vals.get('entry_uuid'):
                existing = existing_by_entry_uuid.get(str(vals['entry_uuid']))

            if existing:
                if model_name != 'polo.audit.log':
                    existing.write(vals)
                    updated_count += 1
                if legacy_uuid:
                    id_map[str(legacy_uuid)] = existing.id
            else:
                pending_creates.append((str(legacy_uuid) if legacy_uuid else None, vals))

        if pending_creates:
            created_recs = Model.create([v for _, v in pending_creates])
            created_count = len(created_recs)
            for (lu, _), rec in zip(pending_creates, created_recs):
                if lu:
                    id_map[lu] = rec.id

        return self._json_response({
            'model': model_name,
            'created': created_count,
            'updated': updated_count,
            'id_map': id_map,
        })

    # ------------------------------------------------------------------
    # Enterprise IAM, Security Policy, SIEM, SCIM, Yjs, Enrichment & KMS
    # ------------------------------------------------------------------

    _SCIM_ROLE_TO_GROUP = {
        'admin': 'polo_core.group_polo_admin',
        'manager': 'polo_core.group_polo_manager',
        'sales_manager': 'polo_core.group_polo_manager',
        'executive': 'polo_core.group_polo_manager',
        'gam': 'polo_core.group_polo_gam',
        'kam': 'polo_core.group_polo_kam',
        'presales': 'polo_core.group_polo_bid_manager',
        'customer_success': 'polo_core.group_polo_cs',
        'service_desk': 'polo_core.group_polo_cs',
        'account_executive': 'polo_core.group_polo_user',
        'sales': 'polo_core.group_polo_user',
        'sdr': 'polo_core.group_polo_user',
        'finance': 'polo_core.group_polo_user',
        'read_only': 'polo_core.group_polo_viewer',
        'external_partner': 'polo_core.group_polo_viewer',
    }

    _ENRICHMENT_SAFE_PARTNER_FIELDS = frozenset({
        'website',
        'phone',
        'street',
        'city',
        'zip',
        'comment',
        'industry_id',
        'country_id',
    })

    def _serialize_scim_user(self, user):
        email_val = user.email or user.login or ''
        return {
            'id': str(user.id),
            'user_id': user.id,
            'legacy_uuid': user.legacy_uuid,
            'company_id': user.company_id.id if user.company_id else None,
            'userName': user.login,
            'externalId': user.clerk_user_id or None,
            'displayName': user.name,
            'name': {'formatted': user.name},
            'emails': [{'value': email_val, 'primary': True}] if email_val else [],
            'active': bool(user.active),
            'polo_role_code': user.polo_role_code or 'read_only',
            'roles': user.polo_rbac_role_ids.mapped('code'),
            'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'],
        }

    def _resolve_scim_role_code(self, body, company):
        role_code = (body.get('polo_role_code') or body.get('role') or '').strip().lower()
        candidates = []
        for key in ('roles', 'groups'):
            raw_list = body.get(key)
            if isinstance(raw_list, list):
                candidates.extend(raw_list)
        if not role_code and candidates:
            settings = request.env['polo.org.settings'].sudo().search(
                [('company_id', '=', company.id)], limit=1
            )
            grp_map = settings.get_oidc_group_role_map() if settings else {}
            for item in candidates:
                name = item.get('value') or item.get('display') if isinstance(item, dict) else str(item)
                cleaned = str(name or '').strip()
                if not cleaned:
                    continue
                if cleaned.lower() in self._SCIM_ROLE_TO_GROUP:
                    role_code = cleaned.lower()
                    break
                mapped = grp_map.get(cleaned)
                if mapped and mapped.lower() in self._SCIM_ROLE_TO_GROUP:
                    role_code = mapped.lower()
                    break
        if role_code and role_code not in self._SCIM_ROLE_TO_GROUP:
            raise ValidationError(f"Unsupported or disallowed SCIM polo_role_code: '{role_code}'.")
        return role_code or 'read_only'

    def _scim_group_ids_for_role(self, role_code):
        base_user_grp = request.env.ref('base.group_user')
        polo_grp_xmlid = self._SCIM_ROLE_TO_GROUP.get(role_code, 'polo_core.group_polo_viewer')
        polo_grp = request.env.ref(polo_grp_xmlid)
        return [base_user_grp.id, polo_grp.id]

    def _deprovision_scim_user(self, company, user, reason='SCIM instant deprovisioning'):
        """Deactivate tenant user, immediately revoke all their API keys, and log WORM audit event."""
        s2s_env = request.env(user=SUPERUSER_ID)
        set_rls_company(s2s_env, company.id)
        now = fields.Datetime.now()
        user.with_env(s2s_env).write({'active': False})

        keys = s2s_env['polo.api.key'].with_context(active_test=False).search([
            ('company_id', '=', company.id),
            ('created_by_id', '=', user.id),
            ('revoked_at', '=', False),
        ])
        revoked_prefixes = keys.mapped('key_prefix')
        if keys:
            keys.write({'revoked_at': now})

        s2s_env['polo.audit.log'].record(
            company_id=company.id,
            actor_user_id=None,
            actor_ref='system:scim',
            action='scim.user.deprovisioned',
            model_name='res.users',
            res_id=user.id,
            legacy_uuid=user.legacy_uuid,
            payload={
                'user_id': user.id,
                'login': user.login,
                'revoked_api_keys': len(keys),
                'revoked_key_prefixes': revoked_prefixes,
                'reason': reason,
            },
        )
        return len(keys)

    @http.route('/polo/internal/v1/security/policy', type='http', auth='none', methods=['GET'], csrf=False)
    def security_policy(self, **kwargs):
        """Return tenant IAM, IP allowlist, session timeout, MFA, SCIM, and OIDC mapping policy."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)

        settings = request.env['polo.org.settings'].sudo().search(
            [('company_id', '=', company.id)], limit=1
        )
        if settings:
            return self._json_response(settings.get_security_policy_dict(), status=200)
        return self._json_response({
            'company_id': company.id,
            'company_uuid': company.legacy_uuid,
            'ip_allowlist_cidrs': [],
            'session_idle_timeout_minutes': 30,
            'session_absolute_timeout_hours': 12,
            'require_mfa_for_approvals': False,
            'scim_enabled': False,
            'oidc_group_role_map': {},
            'require_dual_control': False,
            'deployment_mode': get_deployment_mode(request.env),
        }, status=200)

    @http.route('/polo/internal/v1/audit/export-bundle', type='http', auth='none', methods=['POST'], csrf=False, readonly=False)
    def audit_export_bundle(self, **kwargs):
        """Export cryptographically signed canonical JSONL audit evidence bundle for target company."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)

        actor_type = str(body.get('actor_type') or 'human').strip().lower()
        actor = self._resolve_actor_user(body)
        if not actor or actor_type in ('api', 'api_key', 'bot', 'agent', 'system', 'mcp'):
            return self._json_response(
                {'error': 'Signed audit evidence bundle export strictly requires an authenticated human actor.'},
                status=403,
            )
        if company not in actor.company_ids and company != actor.company_id:
            return self._json_response({'error': 'Actor does not belong to target company.'}, status=403)
        audit_model = (
            request.env['polo.audit.log']
            .with_user(actor)
            .with_company(company)
            .with_context(polo_actor_type='human')
        )

        try:
            bundle = audit_model.export_evidence_bundle(
                company_id=company.id,
                since=body.get('since') or body.get('from'),
                until=body.get('until') or body.get('to'),
                limit=body.get('limit', 5000),
            )
        except AccessError as exc:
            return self._json_response({'error': str(exc)}, status=403)
        except (ValidationError, UserError) as exc:
            return self._json_response({'error': str(exc)}, status=400)
        return self._json_response(bundle, status=200)

    @http.route('/polo/internal/v1/siem/sinks', type='http', auth='none', methods=['GET'], csrf=False)
    def siem_list_sinks(self, **kwargs):
        """List company-scoped outbound SIEM sink metadata (never exposing raw auth tokens)."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)

        domain = [('company_id', '=', company.id)]
        enabled_only = (request.httprequest.args.get('enabled_only') or '').strip().lower()
        if enabled_only in ('1', 'true', 'yes'):
            domain.append(('enabled', '=', True))
        sinks = request.env['polo.siem.sink'].sudo().search(domain, order='name asc, id asc')
        return self._json_response({
            'company_id': company.id,
            'data': [s.serialize_metadata() for s in sinks],
            'count': len(sinks),
        }, status=200)

    @http.route('/polo/internal/v1/siem/dispatch', type='http', auth='none', methods=['POST'], csrf=False, readonly=False)
    def siem_dispatch(self, **kwargs):
        """Dispatch an audit log record or synthetic event to active company SIEM sinks."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)

        audit_target = None
        if body.get('audit_log_id'):
            audit_target = request.env['polo.audit.log'].sudo().search([
                ('id', '=', int(body['audit_log_id'])),
                ('company_id', '=', company.id),
            ], limit=1)
            if not audit_target:
                return self._json_response({'error': 'Audit log entry not found in company scope.'}, status=404)
        elif body.get('entry_uuid'):
            audit_target = request.env['polo.audit.log'].sudo().search([
                ('entry_uuid', '=', str(body['entry_uuid'])),
                ('company_id', '=', company.id),
            ], limit=1)
            if not audit_target:
                return self._json_response({'error': 'Audit log entry_uuid not found in company scope.'}, status=404)
        elif isinstance(body.get('event'), dict):
            ev = dict(body['event'])
            ev['company_id'] = company.id
            audit_target = ev
        else:
            return self._json_response({'error': 'audit_log_id, entry_uuid, or event object is required.'}, status=400)

        sink_domain = [('company_id', '=', company.id), ('enabled', '=', True)]
        if body.get('sink_id'):
            sink_domain = [('company_id', '=', company.id), ('id', '=', int(body['sink_id']))]
        sinks = request.env['polo.siem.sink'].sudo().search(sink_domain, order='id asc')
        if body.get('sink_id') and not sinks:
            return self._json_response({'error': 'SIEM sink not found in company scope.'}, status=404)

        results = []
        dispatched_count = 0
        failed_count = 0
        for sink in sinks:
            res = sink.dispatch_event(audit_target, raise_on_error=False)
            results.append(res)
            if res.get('dispatched'):
                dispatched_count += 1
            elif not res.get('skipped'):
                failed_count += 1

        return self._json_response({
            'company_id': company.id,
            'dispatched_count': dispatched_count,
            'failed_count': failed_count,
            'results': results,
        }, status=200)

    def _assert_scim_enabled(self, company):
        settings = request.env['polo.org.settings'].sudo().search(
            [('company_id', '=', company.id)], limit=1
        )
        if not settings or not settings.scim_enabled:
            return self._json_response(
                {'error': 'SCIM 2.0 provisioning is disabled for this tenant. Enable scim_enabled in Polo Org Settings.'},
                status=403,
            )
        return None

    @http.route('/polo/internal/v1/scim/users', type='http', auth='none', methods=['GET', 'POST'], csrf=False, readonly=False)
    def scim_users_collection(self, **kwargs):
        """Tenant-scoped SCIM 2.0 user list and provisioning endpoint."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)
        scim_err = self._assert_scim_enabled(company)
        if scim_err:
            return scim_err

        s2s_env = request.env(user=SUPERUSER_ID)
        Users = s2s_env['res.users'].with_context(active_test=False)

        if request.httprequest.method == 'GET':
            domain = [
                ('company_id', '=', company.id),
                ('login', 'not in', ('__system__', 'public', 'default', 'portaltemplate')),
            ]
            scim_filter = (request.httprequest.args.get('filter') or '').strip()
            if scim_filter:
                m_user = re.match(r'^userName\s+eq\s+"([^"]+)"$', scim_filter, re.I)
                m_ext = re.match(r'^externalId\s+eq\s+"([^"]+)"$', scim_filter, re.I)
                m_act = re.match(r'^active\s+eq\s+(true|false)$', scim_filter, re.I)
                if m_user:
                    domain.append(('login', '=ilike', m_user.group(1)))
                elif m_ext:
                    domain.append(('clerk_user_id', '=', m_ext.group(1)))
                elif m_act:
                    domain.append(('active', '=', m_act.group(1).lower() == 'true'))
            if request.httprequest.args.get('userName'):
                domain.append(('login', '=ilike', request.httprequest.args.get('userName').strip()))
            if request.httprequest.args.get('externalId'):
                domain.append(('clerk_user_id', '=', request.httprequest.args.get('externalId').strip()))

            start_index = max(1, int(request.httprequest.args.get('startIndex', 1)))
            count = max(1, min(int(request.httprequest.args.get('count', 100)), 200))
            total = Users.search_count(domain)
            recs = Users.search(domain, offset=start_index - 1, limit=count, order='id asc')
            resources = [self._serialize_scim_user(u) for u in recs]
            return self._json_response({
                'schemas': ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
                'totalResults': total,
                'itemsPerPage': len(resources),
                'startIndex': start_index,
                'Resources': resources,
                'data': resources,
            }, status=200)

        # POST: Create tenant-scoped user
        login = (body.get('userName') or body.get('login') or '').strip()
        if not login:
            emails = body.get('emails') or []
            if isinstance(emails, list) and emails and isinstance(emails[0], dict):
                login = str(emails[0].get('value') or '').strip()
        if not login:
            return self._json_response({'error': 'userName (or login/email) is required.'}, status=400)

        if Users.search([('login', '=ilike', login)], limit=1):
            return self._json_response({'error': f"User '{login}' already exists."}, status=409)

        display_name = (body.get('displayName') or body.get('name') or '').strip()
        if isinstance(body.get('name'), dict):
            name_obj = body['name']
            display_name = (
                name_obj.get('formatted')
                or ' '.join(p for p in (name_obj.get('givenName'), name_obj.get('familyName')) if p)
                or display_name
            ).strip()
        if not display_name:
            display_name = login

        try:
            role_code = self._resolve_scim_role_code(body, company)
        except ValidationError as exc:
            return self._json_response({'error': str(exc)}, status=400)

        email_val = (body.get('email') or '').strip()
        if not email_val and isinstance(body.get('emails'), list) and body['emails']:
            first_em = body['emails'][0]
            email_val = (first_em.get('value') if isinstance(first_em, dict) else str(first_em) or '').strip()
        if not email_val and '@' in login:
            email_val = login

        external_id = (body.get('externalId') or body.get('clerk_user_id') or '').strip() or False
        is_active = bool(body.get('active', True))
        group_ids = self._scim_group_ids_for_role(role_code)
        rbac_role = request.env['polo.rbac.role'].sudo().search([
            ('code', '=', role_code),
            '|', ('company_id', '=', False), ('company_id', '=', company.id),
        ], limit=1)

        create_vals = {
            'name': display_name,
            'login': login,
            'email': email_val or False,
            'clerk_user_id': external_id,
            'active': is_active,
            'company_id': company.id,
            'company_ids': [(6, 0, [company.id])],
            'groups_id': [(6, 0, group_ids)],
            'polo_role_code': role_code,
        }
        if rbac_role:
            create_vals['polo_rbac_role_ids'] = [(6, 0, [rbac_role.id])]

        try:
            user = Users.with_context(no_reset_password=True).with_company(company).create(create_vals)
        except Exception as exc:
            return self._json_response({'error': str(exc)}, status=400)

        request.env['polo.audit.log'].sudo().record(
            company_id=company.id,
            actor_user_id=None,
            actor_ref='system:scim',
            action='scim.user.created',
            model_name='res.users',
            res_id=user.id,
            legacy_uuid=user.legacy_uuid,
            payload={
                'user_id': user.id,
                'login': user.login,
                'polo_role_code': role_code,
                'active': is_active,
            },
        )
        return self._json_response(self._serialize_scim_user(user), status=201)

    @http.route(
        '/polo/internal/v1/scim/users/<int:user_id>',
        type='http',
        auth='none',
        methods=['GET', 'PUT', 'PATCH', 'DELETE'],
        csrf=False,
        readonly=False,
    )
    def scim_user_item(self, user_id, **kwargs):
        """Tenant-scoped SCIM 2.0 single-user GET, PUT/PATCH update, and instant DELETE deprovisioning."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)
        scim_err = self._assert_scim_enabled(company)
        if scim_err:
            return scim_err

        s2s_env = request.env(user=SUPERUSER_ID)
        Users = s2s_env['res.users'].with_context(active_test=False)
        user = Users.browse(int(user_id)).exists()
        if not user or user.company_id.id != company.id:
            return self._json_response({'error': 'User not found in target company scope.'}, status=404)

        method = request.httprequest.method
        if method == 'GET':
            return self._json_response(self._serialize_scim_user(user), status=200)

        if user.id in (1, 2) or (user.login or '').strip().lower() in ('__system__', 'public', 'default', 'portaltemplate'):
            return self._json_response({'error': 'System identity accounts cannot be mutated via SCIM.'}, status=403)

        if method == 'DELETE':
            revoked_count = self._deprovision_scim_user(company, user, reason='SCIM DELETE deprovisioning')
            return self._json_response({
                'deprovisioned': True,
                'user_id': user.id,
                'active': False,
                'revoked_api_keys': revoked_count,
            }, status=200)

        # PUT / PATCH: parse flat fields and optional RFC 7644 Operations[]
        updates = {}
        effective_body = dict(body)
        if isinstance(body.get('Operations'), list):
            for op in body['Operations']:
                if not isinstance(op, dict):
                    continue
                op_name = str(op.get('op') or 'replace').strip().lower()
                path = str(op.get('path') or '').strip().lower()
                val = op.get('value')
                if op_name in ('replace', 'add'):
                    if not path and isinstance(val, dict):
                        effective_body.update(val)
                    elif path == 'active':
                        effective_body['active'] = bool(val)
                    elif path in ('displayname', 'name.formatted'):
                        effective_body['displayName'] = str(val or '').strip()
                    elif path == 'username':
                        effective_body['userName'] = str(val or '').strip()
                    elif path == 'externalid':
                        effective_body['externalId'] = str(val or '').strip()
                    elif path in ('polo_role_code', 'role'):
                        effective_body['polo_role_code'] = str(val or '').strip()

        if effective_body.get('displayName'):
            updates['name'] = str(effective_body['displayName']).strip()
        elif isinstance(effective_body.get('name'), str) and effective_body['name'].strip():
            updates['name'] = effective_body['name'].strip()
        elif isinstance(effective_body.get('name'), dict) and effective_body['name'].get('formatted'):
            updates['name'] = str(effective_body['name']['formatted']).strip()

        if effective_body.get('userName'):
            updates['login'] = str(effective_body['userName']).strip()
        if effective_body.get('email'):
            updates['email'] = str(effective_body['email']).strip()
        elif isinstance(effective_body.get('emails'), list) and effective_body['emails']:
            first_em = effective_body['emails'][0]
            em = first_em.get('value') if isinstance(first_em, dict) else str(first_em)
            if em:
                updates['email'] = str(em).strip()
        if 'externalId' in effective_body:
            updates['clerk_user_id'] = str(effective_body['externalId'] or '').strip() or False

        if any(k in effective_body for k in ('polo_role_code', 'role', 'roles', 'groups')):
            try:
                role_code = self._resolve_scim_role_code(effective_body, company)
            except ValidationError as exc:
                return self._json_response({'error': str(exc)}, status=400)
            updates['polo_role_code'] = role_code
            updates['groups_id'] = [(6, 0, self._scim_group_ids_for_role(role_code))]
            rbac_role = request.env['polo.rbac.role'].sudo().search([
                ('code', '=', role_code),
                '|', ('company_id', '=', False), ('company_id', '=', company.id),
            ], limit=1)
            if rbac_role:
                updates['polo_rbac_role_ids'] = [(6, 0, [rbac_role.id])]

        deprovisioning = False
        if 'active' in effective_body:
            target_active = bool(effective_body['active'])
            updates['active'] = target_active
            if not target_active:
                deprovisioning = True

        if updates:
            try:
                user.write(updates)
            except Exception as exc:
                return self._json_response({'error': str(exc)}, status=400)

        revoked_count = 0
        if deprovisioning:
            revoked_count = self._deprovision_scim_user(company, user, reason=f'SCIM {method} active=false')
        else:
            request.env['polo.audit.log'].sudo().record(
                company_id=company.id,
                actor_user_id=None,
                actor_ref='system:scim',
                action='scim.user.updated',
                model_name='res.users',
                res_id=user.id,
                legacy_uuid=user.legacy_uuid,
                payload={
                    'user_id': user.id,
                    'login': user.login,
                    'updated_fields': sorted(updates.keys()),
                },
            )

        payload = self._serialize_scim_user(user)
        if deprovisioning:
            payload['revoked_api_keys'] = revoked_count
        return self._json_response(payload, status=200)

    @http.route('/polo/internal/v1/yjs/snapshot', type='http', auth='none', methods=['GET', 'POST'], csrf=False, readonly=False)
    def yjs_snapshot(self, **kwargs):
        """Read or durably upsert a tenant-scoped compacted Yjs CRDT snapshot in polo_yjs_documents."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)

        YjsDoc = request.env['polo.yjs.document'].sudo().with_company(company)

        if request.httprequest.method == 'GET':
            doc_id = (
                request.httprequest.args.get('doc_id')
                or request.httprequest.args.get('docId')
                or ''
            ).strip()
            if not doc_id:
                return self._json_response({'error': 'doc_id query parameter is required.'}, status=400)
            rec = YjsDoc.get_snapshot(company.id, doc_id)
            if not rec:
                return self._json_response({'error': 'Yjs snapshot not found.'}, status=404)
            return self._json_response(rec.serialize_snapshot(), status=200)

        doc_id = (body.get('doc_id') or body.get('docId') or '').strip()
        state_b64 = body.get('state_b64')
        if state_b64 is None:
            state_b64 = body.get('compacted_update')
        if state_b64 is None:
            state_b64 = body.get('snapshot_b64')
        state_vector_b64 = body.get('state_vector_b64')
        if state_vector_b64 is None:
            state_vector_b64 = body.get('state_vector')
        if not doc_id or state_b64 is None:
            return self._json_response({'error': 'doc_id and state_b64 are required.'}, status=400)

        actor = self._resolve_actor_user(body)
        updated_by_id = actor.id if actor else (body.get('updated_by_id') or None)
        try:
            rec = YjsDoc.upsert_snapshot(
                company_id=company.id,
                doc_id=doc_id,
                state_b64=state_b64,
                updated_by_id=updated_by_id,
                state_vector_b64=state_vector_b64,
            )
        except ValidationError as exc:
            return self._json_response({'error': str(exc)}, status=400)
        return self._json_response(rec.serialize_snapshot(), status=200)

    @http.route('/polo/internal/v1/enrichment/claim-next', type='http', auth='none', methods=['POST'], csrf=False, readonly=False)
    def enrichment_claim_next(self, **kwargs):
        """Atomically claim the next queued polo.account.enrichment job using FOR UPDATE SKIP LOCKED."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)
        if 'polo.account.enrichment' not in request.env:
            return self._json_response({'error': 'polo_account_intel addon is not installed.'}, status=501)

        request.env.cr.execute(
            """
            SELECT id
              FROM polo_account_enrichment
             WHERE company_id = %s
               AND active = TRUE
               AND payload_json IS NOT NULL
               AND payload_json LIKE %s
               AND (payload_json::jsonb ->> 'status') = 'queued'
             ORDER BY fetched_at ASC, id ASC
             LIMIT 1
             FOR UPDATE SKIP LOCKED
            """,
            (company.id, '{%'),
        )
        row = request.env.cr.fetchone()
        if not row:
            return self._json_response({'claimed': False, 'job': None}, status=200)

        rec = request.env['polo.account.enrichment'].sudo().with_company(company).browse(row[0])
        try:
            payload = json.loads(rec.payload_json or '{}')
            if not isinstance(payload, dict):
                payload = {}
        except ValueError:
            payload = {}

        claimed_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        payload['status'] = 'running'
        payload['claimed_at'] = claimed_at
        if body.get('worker_id'):
            payload['worker_id'] = str(body['worker_id']).strip()

        rec.write({'payload_json': json.dumps(payload, sort_keys=True)})
        partner = rec.partner_id
        return self._json_response({
            'claimed': True,
            'job': {
                'id': rec.id,
                'legacy_uuid': rec.legacy_uuid,
                'company_id': rec.company_id.id,
                'partner_id': partner.id,
                'partner_name': partner.name,
                'company_name': partner.name,
                'partner_website': partner.website or '',
                'website': payload.get('website') or partner.website or '',
                'domain': payload.get('domain') or partner.website or '',
                'country_code': payload.get('country_code') or (partner.country_id.code if partner.country_id else ''),
                'industry': payload.get('industry') or (partner.industry_id.name if partner.industry_id else ''),
                'target_url': payload.get('target_url') or '',
                'provider': rec.provider,
                'source_trust': rec.source_trust,
                'status': 'running',
                'claimed_at': claimed_at,
                'payload': payload,
            },
        }, status=200)

    @http.route(
        '/polo/internal/v1/enrichment/<int:job_id>/complete',
        type='http',
        auth='none',
        methods=['POST'],
        csrf=False,
        readonly=False,
    )
    def enrichment_complete(self, job_id, **kwargs):
        """Record completion or failure of a claimed polo.account.enrichment job strictly in company scope."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)
        if 'polo.account.enrichment' not in request.env:
            return self._json_response({'error': 'polo_account_intel addon is not installed.'}, status=501)

        rec = request.env['polo.account.enrichment'].sudo().with_company(company).search([
            ('id', '=', int(job_id)),
            ('company_id', '=', company.id),
        ], limit=1)
        if not rec:
            return self._json_response({'error': 'Enrichment job not found in company scope.'}, status=404)

        status_val = str(body.get('status') or 'completed').strip().lower()
        if status_val not in ('completed', 'failed'):
            return self._json_response({'error': "status must be 'completed' or 'failed'."}, status=400)

        try:
            payload = json.loads(rec.payload_json or '{}')
            if not isinstance(payload, dict):
                payload = {}
        except ValueError:
            payload = {}

        if isinstance(body.get('payload'), dict):
            payload.update(body['payload'])
        completed_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        payload['status'] = status_val
        payload['completed_at'] = completed_at
        if body.get('error'):
            payload['error'] = str(body['error'])[:1000]

        write_vals = {
            'payload_json': json.dumps(payload, sort_keys=True),
            'fetched_at': fields.Datetime.now(),
        }
        if 'confidence_bps' in body and body['confidence_bps'] is not None:
            write_vals['confidence_bps'] = int(body['confidence_bps'])
        if 'annual_revenue_micros' in body and body['annual_revenue_micros'] is not None:
            write_vals['annual_revenue_micros'] = int(body['annual_revenue_micros'])
        if body.get('provider'):
            write_vals['provider'] = str(body['provider']).strip()
        if body.get('source_trust') in ('internal', 'external'):
            write_vals['source_trust'] = body['source_trust']

        try:
            rec.write(write_vals)
        except ValidationError as exc:
            return self._json_response({'error': str(exc)}, status=400)

        if status_val == 'completed' and isinstance(body.get('partner_updates'), dict) and rec.partner_id:
            safe_partner_vals = {
                k: v
                for k, v in body['partner_updates'].items()
                if k in self._ENRICHMENT_SAFE_PARTNER_FIELDS and v is not None
            }
            if safe_partner_vals:
                rec.partner_id.sudo().write(safe_partner_vals)

        request.env['polo.audit.log'].sudo().record(
            company_id=company.id,
            actor_user_id=None,
            actor_ref='system:enrichment_worker',
            action=f'enrichment.job.{status_val}',
            model_name='polo.account.enrichment',
            res_id=rec.id,
            legacy_uuid=rec.legacy_uuid,
            payload={
                'job_id': rec.id,
                'partner_id': rec.partner_id.id,
                'provider': rec.provider,
                'status': status_val,
                'confidence_bps': rec.confidence_bps,
            },
        )
        return self._json_response({
            'id': rec.id,
            'legacy_uuid': rec.legacy_uuid,
            'company_id': company.id,
            'partner_id': rec.partner_id.id,
            'status': status_val,
            'confidence_bps': rec.confidence_bps,
            'completed_at': completed_at,
        }, status=200)

    @http.route('/polo/internal/v1/tenant-keys', type='http', auth='none', methods=['GET'], csrf=False)
    def tenant_keys_list(self, **kwargs):
        """List non-sensitive tenant BYOK key metadata (NEVER returns wrapped or raw DEK!)."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        company = self._resolve_company(body)
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)

        keys = request.env['polo.tenant.key'].sudo().search(
            [('company_id', '=', company.id)],
            order='key_version desc, id desc',
        )
        return self._json_response({
            'company_id': company.id,
            'data': [k.serialize_metadata() for k in keys],
            'count': len(keys),
        }, status=200)

    @http.route('/polo/internal/v1/tenant-keys/rotate', type='http', auth='none', methods=['POST'], csrf=False, readonly=False)
    def tenant_keys_rotate(self, **kwargs):
        """Rotate active tenant BYOK key (strictly requires authenticated human Polo Admin actor)."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        actor = self._resolve_actor_user(body)
        if not actor:
            return self._json_response({'error': 'Authenticated human Polo Administrator is required.'}, status=403)
        company = self._resolve_company(body) or actor.company_id
        if not company:
            return self._json_response({'error': 'Company not found.'}, status=404)
        if company not in actor.company_ids and company != actor.company_id:
            return self._json_response({'error': 'Actor does not belong to target company.'}, status=403)

        actor_ctx = {
            'polo_actor_type': body.get('actor_type', 'human'),
            'polo_api_key_id': body.get('actor_api_key_id'),
        }
        try:
            new_key = (
                request.env['polo.tenant.key']
                .with_user(actor)
                .with_company(company)
                .with_context(**actor_ctx)
                .action_rotate_key(
                    company_id=company.id,
                    kek_provider=body.get('kek_provider') or 'local_kek',
                    kek_uri=body.get('kek_uri'),
                )
            )
        except AccessError as exc:
            return self._json_response({'error': str(exc)}, status=403)
        except (ValidationError, UserError) as exc:
            return self._json_response({'error': str(exc)}, status=400)

        return self._json_response(new_key.serialize_metadata(), status=201)
