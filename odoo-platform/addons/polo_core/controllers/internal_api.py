# -*- coding: utf-8 -*-
import hashlib
import hmac
import json
import os
import time

from odoo import http
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.http import Response, request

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
        if body.get('company_uuid'):
            company = Company.search([('legacy_uuid', '=', body['company_uuid'])], limit=1)
        elif body.get('company_id'):
            company = Company.browse(int(body['company_id'])).exists()
        else:
            company = request.env.company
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
            'occurred_at': entry.occurred_at.isoformat() if entry.occurred_at else None,
        }, status=201)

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
        """Idempotent ORM batch upsert for polo-migrate ETL waves (tracking disabled)."""
        body, err_resp = self._authenticate_s2s()
        if err_resp:
            return err_resp
        model_name = body.get('model')
        records = body.get('records')
        if not model_name or not isinstance(records, list):
            return self._json_response({'error': 'model and records[] are required.'}, status=400)
        if model_name not in request.env or not model_name.startswith(('polo.', 'res.', 'crm.', 'project.', 'calendar.', 'ir.', 'mail.')):
            return self._json_response({'error': f'Unsupported ETL model: {model_name}'}, status=400)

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

        created_count = 0
        updated_count = 0
        id_map = {}

        Company = s2s_env['res.company'].with_context(active_test=False)
        Partner = s2s_env['res.partner'].with_context(active_test=False)
        Lead = s2s_env['crm.lead'].with_context(active_test=False) if 'crm.lead' in s2s_env else None
        Stage = s2s_env['crm.stage'].with_context(active_test=False) if 'crm.stage' in s2s_env else None
        Currency = s2s_env['res.currency'].with_context(active_test=False)

        for item in records:
            if not isinstance(item, dict):
                continue
            vals = dict(item)
            legacy_uuid = vals.get('legacy_uuid')

            # Resolve relational legacy UUID helpers into integer Odoo FKs
            row_company = company
            comp_uuid = vals.pop('company_uuid', None) or vals.pop('org_id', None)
            if comp_uuid and model_name != 'res.company':
                found_co = Company.search([('legacy_uuid', '=', str(comp_uuid))], limit=1)
                if found_co:
                    row_company = found_co
            # Guard against legacy customer-company UUID strings colliding with Odoo's integer company_id
            raw_cid = vals.get('company_id')
            if raw_cid is not None and not (isinstance(raw_cid, int) and not isinstance(raw_cid, bool) and raw_cid > 0):
                vals.pop('company_id', None)
            if row_company and 'company_id' in Model._fields and not vals.get('company_id'):
                vals['company_id'] = row_company.id

            # Resolve customer account UUID (company_legacy_uuid) -> parent_id (Contact) or partner_id (Lead/Opportunity/etc.)
            cust_legacy_uuid = vals.pop('company_legacy_uuid', None)
            if cust_legacy_uuid:
                if model_name == 'res.partner' and not vals.get('parent_uuid'):
                    vals['parent_uuid'] = cust_legacy_uuid
                elif 'partner_id' in Model._fields and not vals.get('partner_uuid'):
                    vals['partner_uuid'] = cust_legacy_uuid

            for fk_uuid_key, fk_col, target_model in (
                ('partner_uuid', 'partner_id', Partner),
                ('parent_uuid', 'parent_id', Partner),
                ('company_partner_uuid', 'parent_id', Partner),
                ('lead_uuid', 'lead_id', Lead),
            ):
                uval = vals.pop(fk_uuid_key, None)
                if uval and target_model is not None and fk_col in Model._fields and not vals.get(fk_col):
                    dom = [('legacy_uuid', '=', str(uval))]
                    if row_company and 'company_id' in target_model._fields:
                        dom.append(('company_id', 'in', [row_company.id, False]))
                    rec_fk = target_model.search(dom, limit=1)
                    if rec_fk:
                        vals[fk_col] = rec_fk.id

            if model_name == 'crm.lead' and Stage is not None and vals.get('stage_key') and not vals.get('stage_id'):
                st = Stage.search([('stage_key', '=', vals['stage_key'])], limit=1)
                if st:
                    vals['stage_id'] = st.id

            if model_name == 'polo.audit.log':
                if not vals.get('model_name'):
                    vals['model_name'] = vals.get('entity_type') or 'legacy.audit'
                if not vals.get('entry_uuid') and legacy_uuid:
                    vals['entry_uuid'] = str(legacy_uuid)
                if 'payload' in vals and not vals.get('payload_json'):
                    p = vals.pop('payload')
                    vals['payload_json'] = json.dumps(p, default=str, sort_keys=True) if isinstance(p, (dict, list)) else str(p)

            curr_code = vals.pop('currency_code', None) or vals.pop('currency', None)
            if curr_code and 'currency_id' in Model._fields and not vals.get('currency_id'):
                curr = Currency.search([('name', '=', str(curr_code).upper())], limit=1)
                if curr:
                    vals['currency_id'] = curr.id
            if model_name == 'res.company' and not vals.get('currency_id'):
                default_curr = (
                    Currency.search([('name', '=', 'EUR')], limit=1)
                    or Currency.search([('name', '=', 'USD')], limit=1)
                    or Currency.search([], limit=1)
                )
                if default_curr:
                    vals['currency_id'] = default_curr.id

            # Strip any ETL-only metadata keys not defined on the Odoo model
            vals = {k: v for k, v in vals.items() if k in Model._fields and v is not None}
            if legacy_uuid and 'legacy_uuid' in Model._fields:
                vals['legacy_uuid'] = str(legacy_uuid)

            existing = Model.browse()
            if legacy_uuid and 'legacy_uuid' in Model._fields:
                domain = [('legacy_uuid', '=', str(legacy_uuid))]
                if row_company and 'company_id' in Model._fields:
                    domain.append(('company_id', 'in', [row_company.id, False]))
                existing = Model.search(domain, limit=1)
            if not existing and model_name == 'polo.audit.log' and vals.get('entry_uuid'):
                existing = Model.search([('entry_uuid', '=', str(vals['entry_uuid']))], limit=1)

            if existing:
                # polo.audit.log is strictly append-only (DB trigger rejects UPDATE)
                if model_name != 'polo.audit.log':
                    existing.write(vals)
                    updated_count += 1
                if legacy_uuid:
                    id_map[str(legacy_uuid)] = existing.id
            else:
                rec = Model.create(vals)
                created_count += 1
                if legacy_uuid:
                    id_map[str(legacy_uuid)] = rec.id

        return self._json_response({
            'model': model_name,
            'created': created_count,
            'updated': updated_count,
            'id_map': id_map,
        })
