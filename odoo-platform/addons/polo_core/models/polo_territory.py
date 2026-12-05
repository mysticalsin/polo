# -*- coding: utf-8 -*-
import json

from odoo import api, fields, models


class PoloTerritory(models.Model):
    _name = 'polo.territory'
    _description = 'Polo Sales Territory'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name, id'

    name = fields.Char(string='Territory Name', required=True, index=True)
    country_ids = fields.Many2many(
        'res.country',
        'polo_territory_country_rel',
        'territory_id',
        'country_id',
        string='Countries',
    )
    region = fields.Char(string='Region')
    postal_codes_json = fields.Text(string='Postal Code Prefixes (JSON)', default='[]')
    owner_id = fields.Many2one(
        'res.users',
        string='Territory Owner',
        required=True,
        default=lambda self: self.env.user,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_territory_name_company_uniq',
            'UNIQUE (company_id, name)',
            'Territory name must be unique per company.',
        ),
    ]


class PoloLeadRouting(models.Model):
    _name = 'polo.lead.routing'
    _description = 'Polo Lead Routing Rule'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'priority asc, id asc'

    name = fields.Char(string='Rule Name', required=True)
    priority = fields.Integer(string='Priority (Lower Runs First)', default=10, index=True)
    criteria_json = fields.Text(string='Matching Criteria (JSON)', default='{}')
    assign_user_id = fields.Many2one('res.users', string='Assign to User')
    assign_territory_id = fields.Many2one('polo.territory', string='Assign to Territory')
    round_robin_user_ids = fields.Many2many(
        'res.users',
        'polo_lead_routing_rr_user_rel',
        'routing_id',
        'user_id',
        string='Round-Robin Pool',
    )
    round_robin_index = fields.Integer(string='Round-Robin Cursor', default=0)

    def pick_assignee_atomic(self):
        """Return next assignee user using SELECT ... FOR UPDATE for race-free round-robin."""
        self.ensure_one()
        if self.assign_user_id:
            return self.assign_user_id
        pool = self.round_robin_user_ids.sorted('id')
        if not pool:
            if self.assign_territory_id and self.assign_territory_id.owner_id:
                return self.assign_territory_id.owner_id
            return self.env['res.users']
        self.env.cr.execute(
            'SELECT round_robin_index FROM polo_lead_routing WHERE id = %s FOR UPDATE',
            (self.id,),
        )
        row = self.env.cr.fetchone()
        idx = (row[0] or 0) if row else 0
        chosen = pool[idx % len(pool)]
        next_idx = (idx + 1) % len(pool)
        self.sudo().write({'round_robin_index': next_idx})
        return chosen

    def matches_payload(self, lead_payload):
        self.ensure_one()
        try:
            criteria = json.loads(self.criteria_json or '{}')
        except (ValueError, TypeError):
            return False
        if not isinstance(criteria, dict):
            return False
        for key, expected in criteria.items():
            actual = lead_payload.get(key)
            if isinstance(expected, list):
                if actual not in expected:
                    return False
            elif actual != expected:
                return False
        return True
