# -*- coding: utf-8 -*-
import re
import uuid

from odoo import api, fields, models


class ResCompany(models.Model):
    _inherit = 'res.company'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
    )
    clerk_org_id = fields.Char(
        string='Clerk Organization ID',
        index=True,
        copy=False,
    )
    slug = fields.Char(
        string='Organization Slug',
        index=True,
        copy=False,
    )
    serum_environment = fields.Selection(
        selection=[
            ('dev', 'Development'),
            ('staging', 'Staging'),
            ('production', 'Production'),
        ],
        string='SERUM Environment',
        default='production',
        required=True,
    )
    q2c_enabled = fields.Boolean(
        string='Quote-to-Cash Enabled',
        default=False,
        help='Opt-in per company to surface Sales Orders and Invoicing.',
    )
    pii_encryption_enabled = fields.Boolean(
        string='PII Field Encryption Enabled',
        default=True,
    )
    revenue_block_enabled = fields.Boolean(
        string='Revenue Block Enabled',
        default=False,
    )
    ms_tenant_id = fields.Char(string='Microsoft Entra Tenant ID')
    ms_sso_method = fields.Selection(
        selection=[('oauth', 'OAuth 2.0 / OIDC'), ('saml', 'SAML 2.0')],
        string='Microsoft SSO Method',
        default='oauth',
    )
    deleted_at = fields.Datetime(string='Deleted At', readonly=True, copy=False)

    _sql_constraints = [
        (
            'polo_company_legacy_uuid_uniq',
            'UNIQUE (legacy_uuid)',
            'Company Legacy UUID must be globally unique.',
        ),
        (
            'polo_company_clerk_org_uniq',
            'UNIQUE (clerk_org_id)',
            'Clerk Organization ID must be unique.',
        ),
        (
            'polo_company_slug_uniq',
            'UNIQUE (slug)',
            'Organization slug must be unique.',
        ),
    ]

    def init(self):
        super().init()
        # Backfill legacy_uuid for any pre-existing Odoo companies on module install.
        self.env.cr.execute(
            "SELECT id FROM res_company WHERE legacy_uuid IS NULL OR legacy_uuid = ''"
        )
        for (company_id,) in self.env.cr.fetchall():
            self.env.cr.execute(
                "UPDATE res_company SET legacy_uuid = %s WHERE id = %s",
                (str(uuid.uuid4()), company_id),
            )

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
            if not vals.get('slug') and vals.get('name'):
                base_slug = re.sub(r'[^a-z0-9]+', '-', vals['name'].lower()).strip('-') or 'org'
                candidate = base_slug
                suffix = 1
                while self.sudo().search_count([('slug', '=', candidate)]) > 0:
                    suffix += 1
                    candidate = f'{base_slug}-{suffix}'
                vals['slug'] = candidate
        return super().create(vals_list)
