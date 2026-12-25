# -*- coding: utf-8 -*-
import base64
import hashlib
import os
import secrets

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from .mixins import assert_human_actor, set_rls_company

_TENANT_KEY_INTERNAL_TOKEN = object()


def _is_strict_kek_environment():
    """Return True whenever running in production, staging, air-gapped, silo, or RLS-enforced mode."""
    env_name = (os.environ.get('POLO_ENV') or os.environ.get('ODOO_ENV') or '').strip().lower()
    if env_name in ('production', 'prod', 'staging'):
        return True
    dep_mode = (os.environ.get('POLO_DEPLOYMENT_MODE') or '').strip().lower()
    if dep_mode in ('onprem_airgapped', 'saas_silo'):
        return True
    rls_flag = (os.environ.get('POLO_RLS_ENABLED') or '').strip().lower()
    return rls_flag in ('1', 'true', 'yes', 'on')


def _local_kek_bytes():
    """Derive a 32-byte wrapping KEK from PII_ENCRYPTION_MASTER_KEY (fail-closed in prod/strict)."""
    raw_hex = (os.environ.get('PII_ENCRYPTION_MASTER_KEY') or '').strip()
    if raw_hex:
        if len(raw_hex) != 64:
            raise ValidationError(
                'PII_ENCRYPTION_MASTER_KEY must be exactly 64 hexadecimal characters (256-bit key).'
            )
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise ValidationError('PII_ENCRYPTION_MASTER_KEY contains invalid hexadecimal characters.') from exc
        if not any(b != 0 for b in raw):
            raise ValidationError('PII_ENCRYPTION_MASTER_KEY must not be all-zero.')
        return hashlib.sha256(b'polo-local-kek-wrap-v2:' + raw).digest()

    if _is_strict_kek_environment():
        raise ValidationError(
            'Fail-closed KEK violation: PII_ENCRYPTION_MASTER_KEY must be explicitly configured '
            'in production, staging, air-gapped, silo, or RLS-enforced deployments.'
        )
    # Isolated non-production standalone dev/demo fallback (NEVER mixes POLO_S2S_SECRET).
    return hashlib.sha256(b'polo-local-kek-dev-only-v2:standalone-nonprod').digest()


def _wrap_dek_local(raw_dek, aad_bytes):
    """Wrap 32-byte DEK using AES-256-GCM (cryptography lib, bundled in Odoo 18)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    kek = _local_kek_bytes()
    nonce = secrets.token_bytes(12)
    ct_tag = AESGCM(kek).encrypt(nonce, raw_dek, aad_bytes)
    return base64.urlsafe_b64encode(nonce + ct_tag).decode('ascii').rstrip('=')


def _unwrap_dek_local(wrapped_b64, aad_bytes):
    """Unwrap 32-byte DEK using AES-256-GCM."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not wrapped_b64:
        raise ValidationError('Tenant DEK has been shredded or is unavailable.')
    pad = '=' * ((4 - len(wrapped_b64) % 4) % 4)
    blob = base64.urlsafe_b64decode(wrapped_b64 + pad)
    if len(blob) < 28:
        raise ValidationError('Malformed wrapped tenant DEK envelope.')
    kek = _local_kek_bytes()
    return AESGCM(kek).decrypt(blob[:12], blob[12:], aad_bytes)


class PoloTenantKey(models.Model):
    _name = 'polo.tenant.key'
    _description = 'Polo Per-Tenant BYOK DEK Envelope Metadata (Rotation & Crypto-Shredding)'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'company_id asc, key_version desc, id desc'

    kid = fields.Char(
        string='Key ID (kid)',
        size=64,
        required=True,
        readonly=True,
        index=True,
        copy=False,
    )
    key_version = fields.Integer(
        string='Key Version',
        required=True,
        readonly=True,
        default=1,
    )
    kek_provider = fields.Selection(
        selection=[
            ('local_kek', 'Local KEK (AES-256-GCM)'),
            ('vault_transit', 'HashiCorp Vault Transit'),
            ('aws_kms', 'AWS KMS BYOK'),
            ('azure_kv', 'Azure Key Vault BYOK'),
            ('pkcs11_hsm', 'On-Prem PKCS#11 HSM'),
        ],
        string='KEK Provider',
        required=True,
        default='local_kek',
    )
    kek_uri = fields.Char(string='External KEK URI / ARN')
    wrapped_dek_b64 = fields.Text(
        string='Wrapped Tenant DEK (Base64URL)',
        groups='polo_core.group_polo_admin',
    )
    dek_fingerprint = fields.Char(
        string='DEK SHA-256 Fingerprint',
        size=16,
        readonly=True,
        help='Truncated non-sensitive SHA-256 digest of wrapped envelope for verification.',
    )
    state = fields.Selection(
        selection=[
            ('active', 'Active'),
            ('rotated', 'Rotated (Decrypt-Only)'),
            ('shredded', 'Crypto-Shredded (Irreversible)'),
        ],
        string='Key State',
        required=True,
        default='active',
        index=True,
    )
    rotated_at = fields.Datetime(string='Rotated At (UTC)', readonly=True)
    shredded_at = fields.Datetime(string='Crypto-Shredded At (UTC)', readonly=True)

    _sql_constraints = [
        (
            'polo_tenant_key_co_ver_uniq',
            'UNIQUE (company_id, key_version)',
            'Tenant key version must be unique per company.',
        ),
        (
            'polo_tenant_key_kid_uniq',
            'UNIQUE (kid)',
            'Tenant Key ID (kid) must be globally unique.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_tenant_key_one_active
                ON polo_tenant_key (company_id)
                WHERE state = 'active';
            """
        )

    def write(self, vals):
        is_internal = self.env.context.get('_polo_tkey_token') is _TENANT_KEY_INTERNAL_TOKEN
        for rec in self:
            if rec.state == 'shredded':
                raise AccessError(
                    f"Crypto-shredded tenant key '{rec.kid}' is permanently destroyed and immutable."
                )
        if not is_internal and any(k in vals for k in ('state', 'wrapped_dek_b64', 'kid', 'key_version')):
            raise AccessError(
                'Tenant key lifecycle transitions must use action_rotate_key() or action_crypto_shred().'
            )
        return super().write(vals)

    def unlink(self):
        raise AccessError(
            'Tenant key metadata records cannot be deleted; use action_crypto_shred() to destroy key material.'
        )

    @api.model
    def _build_aad(self, company, kid):
        tenant_uuid = (company.sudo().legacy_uuid or str(company.id)).strip()
        return f'{tenant_uuid}|polo.tenant.key|{kid}'.encode('utf-8')

    @api.model
    def _assert_tenant_admin(self, company):
        if not self.env.su:
            user = assert_human_actor(
                self.env,
                'Tenant encryption key operations require an authenticated human Polo Administrator.',
            )
            if not user.has_group('polo_core.group_polo_admin'):
                raise AccessError('Only Polo Administrators may manage tenant encryption keys.')
            if company not in user.company_ids and company != user.company_id:
                raise AccessError('Cross-tenant encryption key management is strictly prohibited.')

    @api.model
    def ensure_active_key(self, company_id=None, kek_provider='local_kek', kek_uri=None):
        """Return active tenant DEK record for company, provisioning v1 if absent."""
        company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not company:
            raise ValidationError('Company not found for tenant key provisioning.')
        set_rls_company(self.env, company.id)
        existing = self.sudo().search([
            ('company_id', '=', company.id),
            ('state', '=', 'active'),
        ], limit=1)
        if existing:
            return existing
        return self.action_rotate_key(company_id=company.id, kek_provider=kek_provider, kek_uri=kek_uri)

    @api.model
    def action_rotate_key(self, company_id=None, kek_provider='local_kek', kek_uri=None):
        """Generate a new active 256-bit tenant DEK and transition prior active key to 'rotated'."""
        company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not company:
            raise ValidationError('Target company not found for key rotation.')
        self._assert_tenant_admin(company)
        set_rls_company(self.env, company.id)

        self.env.cr.execute(
            'SELECT COALESCE(MAX(key_version), 0) FROM polo_tenant_key WHERE company_id = %s',
            (company.id,),
        )
        # Lock existing keys for this company before rotating
        self.env.cr.execute(
            'SELECT id, key_version FROM polo_tenant_key WHERE company_id = %s ORDER BY key_version DESC FOR UPDATE',
            (company.id,),
        )
        rows = self.env.cr.fetchall()
        next_ver = (rows[0][1] if rows else 0) + 1
        now = fields.Datetime.now()

        prior_active = self.sudo().search([
            ('company_id', '=', company.id),
            ('state', '=', 'active'),
        ])
        if prior_active:
            prior_active.with_context(_polo_tkey_token=_TENANT_KEY_INTERNAL_TOKEN).write({
                'state': 'rotated',
                'rotated_at': now,
            })
            prior_active.flush_recordset(['state', 'rotated_at'])

        kid = f't{company.id}-v{next_ver}'
        raw_dek = secrets.token_bytes(32)
        aad = self._build_aad(company, kid)
        wrapped = _wrap_dek_local(raw_dek, aad)
        fp = hashlib.sha256(wrapped.encode('ascii')).hexdigest()[:16]

        new_key = self.sudo().create({
            'company_id': company.id,
            'kid': kid,
            'key_version': next_ver,
            'kek_provider': kek_provider or 'local_kek',
            'kek_uri': (kek_uri or '').strip() or False,
            'wrapped_dek_b64': wrapped,
            'dek_fingerprint': fp,
            'state': 'active',
        })
        self.env['polo.audit.log'].sudo().record(
            company_id=company.id,
            actor_user_id=self.env.user.id,
            action='tenant_key.rotated',
            model_name=self._name,
            res_id=new_key.id,
            legacy_uuid=new_key.legacy_uuid,
            payload={
                'kid': kid,
                'key_version': next_ver,
                'kek_provider': new_key.kek_provider,
                'dek_fingerprint': fp,
            },
        )
        return new_key

    def action_crypto_shred(self, reason='GDPR / Tenant Offboarding Crypto-Shred', approval_request_id=None):
        """Irreversibly wipe wrapped DEK material for the target tenant key(s)."""
        now = fields.Datetime.now()
        for rec in self:
            self._assert_tenant_admin(rec.company_id)
            set_rls_company(self.env, rec.company_id.id)

            settings = self.env['polo.org.settings'].sudo().search(
                [('company_id', '=', rec.company_id.id)], limit=1
            )
            if settings and settings.require_dual_control and not self.env.su:
                if not approval_request_id:
                    raise AccessError(
                        '4-Eyes dual control is enabled: an approved polo.approval.request '
                        '(action_type=tenant_key.shred) is required to crypto-shred a tenant key.'
                    )
                req = self.env['polo.approval.request'].browse(int(approval_request_id)).exists()
                if not req:
                    raise ValidationError('Specified 4-Eyes approval request not found.')
                req.consume_for_execution(
                    'tenant_key.shred',
                    rec.company_id.id,
                    expected_payload={'kid': rec.kid},
                )

            self.env.cr.execute(
                'SELECT state FROM polo_tenant_key WHERE id = %s FOR UPDATE',
                (rec.id,),
            )
            row = self.env.cr.fetchone()
            if not row or row[0] == 'shredded':
                continue
            rec.with_context(_polo_tkey_token=_TENANT_KEY_INTERNAL_TOKEN).write({
                'wrapped_dek_b64': False,
                'state': 'shredded',
                'shredded_at': now,
            })
            self.env['polo.audit.log'].sudo().record(
                company_id=rec.company_id.id,
                actor_user_id=self.env.user.id,
                action='tenant_key.crypto_shredded',
                model_name=rec._name,
                res_id=rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'kid': rec.kid,
                    'key_version': rec.key_version,
                    'reason': (reason or '').strip(),
                },
            )
        return True

    def unwrap_dek_for_runtime(self):
        """Unwrap the 32-byte DEK in memory for encryption/decryption (fails closed if shredded)."""
        self.ensure_one()
        if self.state == 'shredded' or not self.wrapped_dek_b64:
            raise AccessError(f"Tenant key '{self.kid}' has been crypto-shredded.")
        aad = self._build_aad(self.company_id, self.kid)
        return _unwrap_dek_local(self.wrapped_dek_b64, aad)
