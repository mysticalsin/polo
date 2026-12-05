# -*- coding: utf-8 -*-
from odoo import api, fields, models

from odoo.addons.polo_core.models.fields_ext import (
    BigIntField,
    micros_to_monetary,
    monetary_to_micros,
)


class PoloForecast(models.Model):
    _name = 'polo.forecast'
    _description = 'Polo Sales Forecast Commitment'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'period desc, user_id, category, id'

    user_id = fields.Many2one(
        'res.users',
        string='Owner',
        required=True,
        default=lambda self: self.env.user,
        index=True,
    )
    period = fields.Char(
        string='Forecast Period',
        required=True,
        index=True,
        help='ISO quarter or month key, e.g. 2026-Q4 or 2026-12.',
    )
    category = fields.Selection(
        selection=[
            ('pipeline', 'Pipeline'),
            ('best_case', 'Best Case'),
            ('commit', 'Commit'),
            ('closed', 'Closed'),
        ],
        string='Forecast Category',
        required=True,
        default='commit',
        index=True,
    )
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        required=True,
        default=lambda self: self.env.company.currency_id,
    )
    amount_micros = BigIntField(string='Amount (Micros, 64-bit)', default=0)
    amount = fields.Monetary(
        string='Amount',
        currency_field='currency_id',
        compute='_compute_amount',
        inverse='_inverse_amount',
        store=True,
    )
    note = fields.Text(string='Forecast Note')

    _sql_constraints = [
        (
            'polo_forecast_owner_period_cat_uniq',
            'UNIQUE (company_id, user_id, period, category)',
            'Forecast entry must be unique per company, owner, period, and category.',
        ),
    ]

    @api.depends('amount_micros')
    def _compute_amount(self):
        for rec in self:
            rec.amount = micros_to_monetary(rec.amount_micros)

    def _inverse_amount(self):
        for rec in self:
            rec.amount_micros = monetary_to_micros(rec.amount)


class PoloBidOpportunity(models.Model):
    _name = 'polo.bid.opportunity'
    _description = 'Polo External Tender / Bid Radar Opportunity'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'due_date asc, id desc'

    source = fields.Char(string='Tender Source', required=True, index=True)
    external_id = fields.Char(string='External Tender ID', required=True, index=True)
    title = fields.Char(string='Tender Title', required=True, index=True)
    buyer_name = fields.Char(string='Contracting Authority / Buyer')
    country_id = fields.Many2one('res.country', string='Country', index=True)
    region = fields.Char(string='Region')
    status = fields.Selection(
        selection=[
            ('new', 'New'),
            ('reviewing', 'Reviewing'),
            ('promoted', 'Promoted to CRM'),
            ('dismissed', 'Dismissed'),
        ],
        string='Status',
        default='new',
        required=True,
        index=True,
    )
    due_date = fields.Date(string='Submission Deadline', index=True)
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    estimated_value_micros = BigIntField(string='Estimated Value (Micros, 64-bit)', default=0)
    estimated_value = fields.Monetary(
        string='Estimated Value',
        currency_field='currency_id',
        compute='_compute_estimated_value',
        inverse='_inverse_estimated_value',
        store=True,
    )
    source_url = fields.Char(string='Tender URL')
    recommendation = fields.Char(string='Screening Recommendation')
    readiness_score = fields.Integer(string='Readiness Score (0-100)')
    source_attribution_json = fields.Text(string='Source Attribution (JSON)', default='{}')
    provider_metadata_json = fields.Text(string='Provider Metadata (JSON)', default='{}')
    imported_at = fields.Datetime(string='Imported At', default=fields.Datetime.now)
    promoted_lead_id = fields.Many2one(
        'crm.lead',
        string='Promoted Opportunity',
        ondelete='set null',
        index=True,
    )

    _sql_constraints = [
        (
            'polo_bid_opp_source_ext_uniq',
            'UNIQUE (company_id, source, external_id)',
            'External tender already imported for this company and source.',
        ),
    ]

    @api.depends('estimated_value_micros')
    def _compute_estimated_value(self):
        for rec in self:
            rec.estimated_value = micros_to_monetary(rec.estimated_value_micros)

    def _inverse_estimated_value(self):
        for rec in self:
            rec.estimated_value_micros = monetary_to_micros(rec.estimated_value)


class PoloLeadRotConfig(models.Model):
    _name = 'polo.lead.rot.config'
    _description = 'Polo Lead Stage Rot Threshold Configuration'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'rotten_days asc, id'

    lead_status = fields.Selection(
        selection=[
            ('new', 'New'),
            ('contacted', 'Contacted'),
            ('qualified', 'Qualified'),
            ('nurture', 'Nurture'),
            ('disqualified', 'Disqualified'),
            ('converted', 'Converted'),
        ],
        string='Lead Status',
        required=True,
        index=True,
    )
    rotten_days = fields.Integer(string='Rotten After (Days)', required=True, default=14)

    _sql_constraints = [
        (
            'polo_lead_rot_status_company_uniq',
            'UNIQUE (company_id, lead_status)',
            'Only one lead rot threshold is allowed per lead status and company.',
        ),
    ]
