# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models


class ResUsers(models.Model):
    _inherit = 'res.users'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
    )
    clerk_user_id = fields.Char(
        string='Clerk User ID',
        index=True,
        copy=False,
    )
    polo_role_code = fields.Selection(
        selection=[
            ('admin', 'Admin'),
            ('sales_manager', 'Sales Manager'),
            ('manager', 'Manager'),
            ('account_executive', 'Account Executive'),
            ('sales', 'Sales'),
            ('presales', 'Presales'),
            ('gam', 'Global Account Manager'),
            ('kam', 'Key Account Manager'),
            ('sdr', 'SDR'),
            ('customer_success', 'Customer Success'),
            ('service_desk', 'Service Desk'),
            ('finance', 'Finance'),
            ('executive', 'Executive'),
            ('external_partner', 'External Partner'),
            ('read_only', 'Read-Only'),
        ],
        string='Polo Role Code',
        default='read_only',
        index=True,
    )
    polo_rbac_role_ids = fields.Many2many(
        'polo.rbac.role',
        'polo_rbac_role_user_rel',
        'user_id',
        'role_id',
        string='Polo RBAC Roles',
    )
    ms_email = fields.Char(string='Microsoft Email')
    ms_connected_at = fields.Datetime(string='Microsoft Connected At')
    ms_account_json = fields.Text(string='Microsoft Account Metadata (JSON)')

    _sql_constraints = [
        (
            'polo_user_legacy_uuid_uniq',
            'UNIQUE (legacy_uuid)',
            'User Legacy UUID must be globally unique.',
        ),
        (
            'polo_user_clerk_user_uniq',
            'UNIQUE (clerk_user_id)',
            'Clerk User ID must be unique.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            "SELECT id FROM res_users WHERE legacy_uuid IS NULL OR legacy_uuid = ''"
        )
        for (user_id,) in self.env.cr.fetchall():
            self.env.cr.execute(
                "UPDATE res_users SET legacy_uuid = %s WHERE id = %s",
                (str(uuid.uuid4()), user_id),
            )

    @api.model_create_multi
    def create(self, vals_list):
        from odoo.exceptions import AccessError
        from .mixins import set_rls_company
        Partner = self.env['res.partner'].sudo()
        allowed_cids = set(self.env.user.company_ids.ids)
        if self.env.user.company_id:
            allowed_cids.add(self.env.user.company_id.id)
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
            cid = vals.get('company_id') or (self.env.company.id if self.env.company else None)
            if cid:
                if not self.env.su and int(cid) not in allowed_cids:
                    raise AccessError('Cross-tenant user creation is strictly prohibited.')
                set_rls_company(self.env, cid)
                if not vals.get('partner_id'):
                    # Odoo's _inherits creates res.partner with company_id=NULL because
                    # res.users shadows company_id. Explicitly scope the user's partner
                    # to the tenant company_id for multi-tenant isolation & FORCE RLS.
                    partner = Partner.with_company(cid).create({
                        'name': vals.get('name') or vals.get('login') or 'User',
                        'email': vals.get('email') or False,
                        'company_id': cid,
                    })
                    vals['partner_id'] = partner.id
        return super().create(vals_list)

    def _check_credentials(self, credential, env):
        from .mixins import set_rls_company
        if self and self.company_id:
            set_rls_company(self.env, self.company_id.id)
        return super()._check_credentials(credential, env)

    def get_polo_permissions(self, company=None):
        """Return the set of canonical permission keys granted to this user in DB.

        Strictly follows ADR-0001: derives permissions solely from DB RBAC roles
        and Odoo security groups (never from JWT claims).
        """
        self.ensure_one()
        target_company = company or self.env.company
        perms = set()
        roles = self.sudo().polo_rbac_role_ids.filtered(
            lambda r: r.active and (not r.company_id or r.company_id == target_company)
        )
        for role in roles:
            perms.update(role.permission_ids.mapped('key'))

        # If user is in polo_core.group_polo_admin (DB res.groups), grant the full
        # canonical 53-permission set directly from the constant set (0 extra SQL!).
        if self.has_group('polo_core.group_polo_admin'):
            from .polo_rbac import CANONICAL_PERMISSION_SET
            perms.update(CANONICAL_PERMISSION_SET)
        return perms

    def has_polo_permission(self, permission_key, company=None):
        self.ensure_one()
        return permission_key in self.get_polo_permissions(company=company)

    def get_allowed_country_ids(self, company=None):
        """Return None if user is unrestricted by country, else list of res.country IDs."""
        self.ensure_one()
        return self.env['polo.access.group'].get_user_allowed_country_ids(
            self, company=company or self.env.company
        )
