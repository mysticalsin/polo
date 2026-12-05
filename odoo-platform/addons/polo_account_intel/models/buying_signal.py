from decimal import Decimal, ROUND_HALF_UP

from odoo import api, fields, models
from odoo.exceptions import ValidationError
from odoo.addons.polo_core.models.fields_ext import BigIntField

MICROS_DIVISOR = Decimal('1000000')


class PoloBuyingSignal(models.Model):
    _name = 'polo.buying.signal'
    _description = 'Account & Opportunity Buying Signal'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'signal_date desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        ondelete='set null',
        index=True,
    )
    source = fields.Selection(
        [
            ('sillage', 'Sillage'),
            ('gdelt', 'GDELT'),
            ('google_news', 'Google News'),
            ('wikidata', 'Wikidata'),
            ('sec', 'SEC'),
            ('manual', 'Manual'),
        ],
        string='Signal Source',
        required=True,
        default='manual',
        index=True,
    )
    theme = fields.Char(string='Theme', index=True)
    title = fields.Char(string='Title', required=True)
    summary = fields.Text(string='Summary')
    source_url = fields.Char(string='Source URL')
    trust_badge = fields.Selection(
        [
            ('internal', 'Internal'),
            ('verified_external', 'Verified External'),
            ('external', 'External'),
        ],
        string='Trust Badge',
        required=True,
        default='external',
    )
    signal_date = fields.Datetime(
        string='Signal Date',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )
    recommended_action = fields.Text(string='Recommended Action')

    _sql_constraints = [
        (
            'polo_buying_signal_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('source_url')
    def _check_source_url(self):
        for rec in self:
            if rec.source_url:
                url = rec.source_url.strip().lower()
                if not (url.startswith('https://') or url.startswith('http://')):
                    raise ValidationError(
                        'source_url must use http:// or https:// scheme.'
                    )


class PoloSectorMetric(models.Model):
    _name = 'polo.sector.metric'
    _description = 'Sector & Vertical FTE / Revenue Metric'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'sector asc, revenue_micros desc'

    sector = fields.Char(string='Sector / Vertical', required=True, index=True)
    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    fte_count = fields.Integer(string='FTE Count', default=0)
    revenue_micros = BigIntField(string='Revenue (Micros)', default=0)
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    revenue_display = fields.Monetary(
        string='Revenue',
        currency_field='currency_id',
        compute='_compute_revenue_display',
        inverse='_inverse_revenue_display',
        store=True,
    )
    period = fields.Char(string='Reporting Period')

    _sql_constraints = [
        (
            'polo_sector_metric_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('revenue_micros')
    def _compute_revenue_display(self):
        for rec in self:
            rec.revenue_display = float(
                Decimal(rec.revenue_micros or 0) / MICROS_DIVISOR
            )

    def _inverse_revenue_display(self):
        for rec in self:
            amount = Decimal(str(rec.revenue_display or 0))
            rec.revenue_micros = int(
                (amount * MICROS_DIVISOR).to_integral_value(rounding=ROUND_HALF_UP)
            )

    @api.constrains('fte_count')
    def _check_fte_count(self):
        for rec in self:
            if rec.fte_count < 0:
                raise ValidationError('fte_count cannot be negative.')


class PoloSalesToolkit(models.Model):
    _name = 'polo.sales.toolkit'
    _description = 'Sales Enablement Toolkit Resource'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'title asc'

    title = fields.Char(string='Title', required=True, index=True)
    sector = fields.Char(string='Sector', index=True)
    category = fields.Char(string='Category', required=True, default='playbook', index=True)
    source = fields.Selection(
        [
            ('internal', 'Internal'),
            ('360learning', '360Learning'),
            ('sharepoint', 'SharePoint'),
        ],
        string='Source',
        required=True,
        default='internal',
        index=True,
    )
    external_url = fields.Char(string='External URL')
    external_id = fields.Char(string='External ID', index=True)
    description = fields.Text(string='Description')
    added_by_id = fields.Many2one(
        'res.users',
        string='Added By',
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_sales_toolkit_source_ext_uniq',
            'unique(company_id, source, external_id)',
            'External toolkit ID must be unique per company and source.',
        ),
        (
            'polo_sales_toolkit_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]
