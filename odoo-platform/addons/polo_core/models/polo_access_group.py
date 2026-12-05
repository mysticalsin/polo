# -*- coding: utf-8 -*-
from odoo import api, fields, models


class PoloAccessGroup(models.Model):
    _name = 'polo.access.group'
    _description = 'Polo Country-Scoped Access Group (UserGroup)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name, id'

    name = fields.Char(string='Group Name', required=True, index=True)
    description = fields.Text(string='Description')
    scope_all = fields.Boolean(
        string='Unrestricted (All Countries)',
        default=False,
        help='If checked, members of this group have visibility across all countries in the company.',
    )
    scope_countries = fields.Many2many(
        'res.country',
        'polo_access_group_country_rel',
        'access_group_id',
        'country_id',
        string='Scoped Countries',
    )
    member_ids = fields.Many2many(
        'res.users',
        'polo_access_group_user_rel',
        'access_group_id',
        'user_id',
        string='Members',
    )

    _sql_constraints = [
        (
            'polo_access_group_name_company_uniq',
            'UNIQUE (company_id, name)',
            'Access group name must be unique per company.',
        ),
    ]

    @api.model
    def get_user_allowed_country_ids(self, user, company=None):
        """Return None if unrestricted, otherwise list of allowed res.country IDs.

        Rule:
          - 0 active access groups assigned to user in company -> Unrestricted (None)
          - Any assigned group with scope_all=True -> Unrestricted (None)
          - Otherwise union of scope_countries across all assigned groups.
        """
        target_company = company or self.env.company
        groups = self.sudo().search([
            ('company_id', '=', target_company.id),
            ('member_ids', 'in', [user.id]),
            ('active', '=', True),
        ])
        if not groups or any(g.scope_all for g in groups):
            return None
        return list(set(groups.mapped('scope_countries').ids))
