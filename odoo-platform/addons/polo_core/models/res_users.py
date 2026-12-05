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
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
        return super().create(vals_list)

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

        # If user is in polo_core.group_polo_admin (DB res.groups) and no custom
        # restriction overrides it, ensure full canonical permission set.
        if self.has_group('polo_core.group_polo_admin'):
            all_perms = self.env['polo.rbac.permission'].sudo().search([]).mapped('key')
            perms.update(all_perms)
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
