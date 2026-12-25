# -*- coding: utf-8 -*-
import hashlib
import json
import secrets

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from .mixins import assert_human_actor, set_rls_company
from .polo_rbac import CANONICAL_PERMISSION_SET

# Unforgeable in-process sentinel replacing the attacker-controllable
# 'polo_api_key_mint_verified' RPC context key (closes BANK-12 bypass!).
_API_KEY_MINT_TOKEN = object()

# Valid non-permission MCP & functional scopes — explicitly includes 'kam' (SEC-01) and 'scim' (RFC 7643/7644 IdP sync).
MCP_BASE_SCOPES = frozenset({'mcp', 'read', 'write', 'kam', 'scim'})
ALL_VALID_API_SCOPES = MCP_BASE_SCOPES | CANONICAL_PERMISSION_SET

# Required user permissions to mint each base functional scope (subset privilege check).
MCP_SCOPE_REQUIRED_PERMISSIONS = {
    'mcp': 'mcp:read',
    'read': 'mcp:read',
    'write': 'mcp:write',
    'kam': 'kam:write',
    'scim': 'users:write',
}


def hash_api_key(raw_key):
    return hashlib.sha256(raw_key.encode('utf-8')).hexdigest()


class PoloApiKey(models.Model):
    _name = 'polo.api.key'
    _description = 'Polo API Key (SEC-01 Hardened Admin + Human-Only + 4-Eyes + Scope Subset)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    name = fields.Char(string='Key Name', required=True, index=True)
    key_prefix = fields.Char(
        string='Key Prefix',
        size=24,
        required=True,
        readonly=True,
        index=True,
    )
    hashed_key = fields.Char(
        string='SHA-256 Key Hash',
        size=64,
        required=True,
        readonly=True,
        index=True,
        copy=False,
    )
    scopes_json = fields.Text(
        string='Granted Scopes (JSON)',
        required=True,
        default='[]',
    )
    expires_at = fields.Datetime(string='Expires At', index=True)
    revoked_at = fields.Datetime(string='Revoked At', readonly=True, index=True)
    last_used_at = fields.Datetime(string='Last Used At', readonly=True)
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        readonly=True,
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_api_key_hashed_key_uniq',
            'UNIQUE (hashed_key)',
            'API key hash must be globally unique.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_api_key_verify_active
                ON polo_api_key (hashed_key)
                INCLUDE (id, company_id, legacy_uuid, name, key_prefix, scopes_json, expires_at)
                WHERE active = TRUE AND revoked_at IS NULL;
            """
        )

    def get_scopes(self):
        self.ensure_one()
        try:
            parsed = json.loads(self.scopes_json or '[]')
            return parsed if isinstance(parsed, list) else []
        except (ValueError, TypeError):
            return []

    @api.model
    def _assert_human_admin_actor(self):
        """SEC-01: Strictly enforce Polo Admin group + human actor (forbid API-key self-minting)."""
        user = assert_human_actor(
            self.env,
            'API keys can only be minted or revoked by an authenticated human administrator.',
        )
        if not user.has_group('polo_core.group_polo_admin'):
            raise AccessError(
                'Only Polo Administrators (polo_core.group_polo_admin) may mint or revoke API keys.'
            )

    @api.model
    def _validate_and_check_scope_subset(self, scopes, company=None):
        """Validate all requested scopes exist and are a subset of caller permissions."""
        if not isinstance(scopes, (list, tuple, set)) or not scopes:
            raise ValidationError('At least one valid scope must be requested when minting an API key.')

        normalized = []
        seen = set()
        for scope in scopes:
            if not isinstance(scope, str) or scope not in ALL_VALID_API_SCOPES:
                raise ValidationError(f"Unknown or forbidden API key scope: '{scope}'.")
            if scope not in seen:
                seen.add(scope)
                normalized.append(scope)

        # Subset check: caller must hold every requested permission (and the backing permission
        # for base MCP scopes such as 'kam' -> 'kam:write', 'write' -> 'mcp:write', etc.).
        caller_perms = self.env.user.get_polo_permissions(company=company or self.env.company)
        for scope in normalized:
            required_perm = MCP_SCOPE_REQUIRED_PERMISSIONS.get(scope, scope)
            if required_perm not in caller_perms:
                raise AccessError(
                    f"Privilege escalation blocked (SEC-01): caller lacks '{required_perm}' "
                    f"required to mint scope '{scope}'."
                )

        return normalized

    @api.model_create_multi
    def create(self, vals_list):
        # Strictly verify in-process sentinel token (blocks RPC context flag forgery!).
        is_verified_mint = self.env.context.get('_polo_api_key_token') is _API_KEY_MINT_TOKEN
        is_etl_su = self.env.su and bool(self.env.context.get('polo_etl_mode'))
        if not is_verified_mint and not is_etl_su:
            self._assert_human_admin_actor()
            for vals in vals_list:
                raw_scopes = vals.get('scopes_json', '[]')
                parsed = json.loads(raw_scopes) if isinstance(raw_scopes, str) else raw_scopes
                self._validate_and_check_scope_subset(parsed)
                cid = vals.get('company_id') or self.env.company.id
                settings = self.env['polo.org.settings'].sudo().search(
                    [('company_id', '=', cid)], limit=1
                )
                if settings and settings.require_dual_control:
                    raise AccessError(
                        '4-Eyes dual control is enabled for this company: '
                        'use mint_key() with an approved polo.approval.request.'
                    )
        return super().create(vals_list)

    @api.model
    def mint_key(self, name, scopes, expires_at=None, company_id=None, approval_request_id=None):
        """Mint a new API key enforcing SEC-01 (Admin + human actor + scope subset + optional 4-eyes)."""
        if not name or not str(name).strip():
            raise ValidationError('API key name is required.')

        self._assert_human_admin_actor()

        target_company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not target_company:
            raise ValidationError('Target company not found for API key minting.')
        if (
            not self.env.su
            and target_company not in self.env.user.company_ids
            and target_company != self.env.user.company_id
        ):
            raise AccessError('Cross-tenant API key minting is prohibited.')

        set_rls_company(self.env, target_company.id)
        normalized_scopes = self._validate_and_check_scope_subset(scopes, company=target_company)

        settings = self.env['polo.org.settings'].sudo().search(
            [('company_id', '=', target_company.id)], limit=1
        )
        if settings and settings.require_dual_control and not self.env.su:
            if not approval_request_id:
                raise AccessError(
                    '4-Eyes Maker-Checker dual control is enabled: an approved polo.approval.request '
                    "(action_type='api_key.mint') is required to mint API keys."
                )
            req = self.env['polo.approval.request'].browse(int(approval_request_id)).exists()
            if not req:
                raise ValidationError('Specified 4-Eyes approval request was not found.')
            req.consume_for_execution(
                expected_action_type='api_key.mint',
                expected_company_id=target_company.id,
                expected_payload={
                    'name': str(name).strip(),
                    'scopes': sorted(normalized_scopes),
                },
            )

        raw_key = f'polo_live_{secrets.token_hex(32)}'
        key_prefix = raw_key[:18]
        hashed = hash_api_key(raw_key)

        record = self.with_context(_polo_api_key_token=_API_KEY_MINT_TOKEN).create({
            'company_id': target_company.id,
            'name': str(name).strip(),
            'key_prefix': key_prefix,
            'hashed_key': hashed,
            'scopes_json': json.dumps(normalized_scopes),
            'expires_at': expires_at or False,
            'created_by_id': self.env.user.id,
        })

        self.env['polo.audit.log'].record(
            company_id=target_company.id,
            actor_user_id=self.env.user.id,
            action='api_key.mint',
            model_name='polo.api.key',
            res_id=record.id,
            legacy_uuid=record.legacy_uuid,
            payload={
                'name': record.name,
                'key_prefix': key_prefix,
                'scopes': normalized_scopes,
                'expires_at': str(expires_at) if expires_at else None,
                'approval_request_id': int(approval_request_id) if approval_request_id else None,
            },
        )

        return {
            'id': record.id,
            'record': record,
            'legacy_uuid': record.legacy_uuid,
            'raw_key': raw_key,
            'key_prefix': key_prefix,
            'scopes': normalized_scopes,
            'company_id': target_company.id,
            'company_uuid': target_company.legacy_uuid,
        }

    def action_revoke(self):
        """1-Eye emergency containment brake: immediately revokes API key with audit entry."""
        self._assert_human_admin_actor()
        now = fields.Datetime.now()
        for rec in self:
            rec.write({'revoked_at': now})
            self.env['polo.audit.log'].record(
                company_id=rec.company_id.id,
                actor_user_id=self.env.user.id,
                action='api_key.revoke',
                model_name='polo.api.key',
                res_id=rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={'name': rec.name, 'key_prefix': rec.key_prefix},
            )
        return True

    @api.model
    def verify_key(self, raw_key):
        """Verify raw API key by SHA-256 digest with >=5m debounced SQL last_used_at update.

        When PostgreSQL FORCE RLS is active under non-superuser `polo_app_user`,
        `app.current_company_id` is unset prior to API-key authentication. We first
        resolve `(api_key_id, tenant_company_id)` through the narrow SECURITY DEFINER
        function `public.polo_lookup_api_key_company(text)` (when installed by
        `rls-hardening.sql`) and bind `SET LOCAL app.current_company_id` before
        reading or updating `polo_api_key`. Vanilla 1-click Odoo CE installs without
        `rls-hardening.sql` transparently skip the helper and run the ORM search directly.
        """
        if not raw_key or not isinstance(raw_key, str):
            return None
        digest = hash_api_key(raw_key.strip())
        # Pre-auth narrow SECURITY DEFINER lookup for FORCE RLS environments
        self.env.cr.execute(
            "SELECT to_regprocedure('public.polo_lookup_api_key_company(text)') IS NOT NULL"
        )
        has_rls_lookup = bool((self.env.cr.fetchone() or [False])[0])
        if has_rls_lookup:
            self.env.cr.execute(
                "SELECT api_key_id, tenant_company_id FROM public.polo_lookup_api_key_company(%s)",
                (digest,),
            )
            row = self.env.cr.fetchone()
            if not row:
                return None
            set_rls_company(self.env, int(row[1]))

        key_rec = self.sudo().search([
            ('hashed_key', '=', digest),
            ('active', '=', True),
            ('revoked_at', '=', False),
        ], limit=1)
        if not key_rec:
            return None
        now = fields.Datetime.now()
        if key_rec.expires_at and key_rec.expires_at <= now:
            return None

        # Atomic conditional SQL debounce (eliminates per-request row-lock contention & WAL bloat!)
        self.env.cr.execute(
            """
            UPDATE polo_api_key
               SET last_used_at = NOW() AT TIME ZONE 'UTC'
             WHERE id = %s
               AND (
                   last_used_at IS NULL
                   OR last_used_at < (NOW() AT TIME ZONE 'UTC') - INTERVAL '5 minutes'
               )
            """,
            (key_rec.id,),
        )
        return {
            'id': key_rec.id,
            'legacy_uuid': key_rec.legacy_uuid,
            'name': key_rec.name,
            'key_prefix': key_rec.key_prefix,
            'company_id': key_rec.company_id.id,
            'company_uuid': key_rec.company_id.legacy_uuid,
            'scopes': key_rec.get_scopes(),
            'expires_at': key_rec.expires_at.isoformat() if key_rec.expires_at else None,
        }
