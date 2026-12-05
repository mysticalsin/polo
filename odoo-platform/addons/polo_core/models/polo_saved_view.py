# -*- coding: utf-8 -*-
from odoo import fields, models


class PoloSavedView(models.Model):
    _name = 'polo.saved.view'
    _description = 'Polo Saved List View'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'sequence, name, id'

    user_id = fields.Many2one(
        'res.users',
        string='Owner',
        required=True,
        default=lambda self: self.env.user,
        index=True,
    )
    entity = fields.Selection(
        selection=[
            ('OPPORTUNITY', 'Opportunity'),
            ('CONTACT', 'Contact'),
            ('LEAD', 'Lead'),
            ('COMPANY', 'Company'),
            ('TASK', 'Task'),
        ],
        string='Entity',
        required=True,
        default='OPPORTUNITY',
        index=True,
    )
    name = fields.Char(string='View Name', required=True)
    filters_json = fields.Text(string='Filters (JSON)', default='{}')
    sort_json = fields.Text(string='Sort Config (JSON)')
    columns_json = fields.Text(string='Visible Columns (JSON)')
    is_shared = fields.Boolean(string='Shared with Organization', default=False, index=True)
    sequence = fields.Integer(string='Sequence', default=10)
    ir_filter_id = fields.Many2one(
        'ir.filters',
        string='Linked Odoo Filter',
        ondelete='set null',
    )
