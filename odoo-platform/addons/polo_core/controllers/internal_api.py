# -*- coding: utf-8 -*-
import hashlib
import hmac
import json
import os
import time

from odoo import http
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
        if body.get('company_uuid'):
            company = Company.search([('legacy_uuid', '=', body['company_uuid'])], limit=1)
        elif body.get('company_id'):
            company = Company.browse(int(body['company_id'])).exists()
        elif request.httprequest.args.get('company_id'):
            company = Company.browse(int(request.httprequest.args.get('company_id'))).exists()
        elif header_cid.isdigit():
            company = Company.browse(int(header_cid)).exists()
        elif header_cid:
            company = Company.search([('legacy_uuid', '=', header_cid)], limit=1)
        else:
            company = request.env.company
        if company:
            set_rls_company(request.env, company.id)
        return company

    def _resolve_actor_user(self, body):
        Users = request.env['res.users'].sudo()
        if body.get('actor_user_uuid'):
            return Users.search([('legacy_uuid', '=', body['actor_user_uuid'])], limit=1)
        if body.get('actor_clerk_user_id'):
            return Users.search([('clerk_user_id', '=', body['actor_clerk_user_id'])], limit=1)
        if body.get('actor_user_id'):
            return Users.browse(int(body['actor_user_id'])).exists()
        return Users.browse()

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
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        )
        role_row = request.env.cr.fetchone() or (False, False)
        request.env.cr.execute(
            "SELECT COALESCE(current_setting('app.current_company_id', true), '')"
        )
        rls_guc = request.env.cr.fetchone()[0]

        return self._json_response({
            'company_id': company.id,
            'company_uuid': company.legacy_uuid,
            'deployment_mode': get_deployment_mode(request.env),
            'require_dual_control': bool(settings.require_dual_control) if settings else False,
            'dual_control_threshold_micros': int(settings.dual_control_threshold_micros) if settings else 500_000_000_000,
            'ai_cost_cap_daily_micros': int(settings.ai_cost_cap_daily_micros) if settings else 50_000_000,
            'pending_approvals': pending_approvals,
            'active_tenant_key_kid': active_key.kid if active_key else None,
            'active_tenant_key_provider': active_key.kek_provider if active_key else None,
            'audit_chain_head_seq': int(head[0]) if head else 0,
            'audit_chain_head_hash': (head[1] or '').strip() if head else '0' * 64,
            'rls_guc_company_id': rls_guc,
            'rls_enforced': bool(not role_row[0] and not role_row[1]),
            'pg_user_is_superuser': bool(role_row[0]),
            'pg_user_bypass_rls': bool(role_row[1]),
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
