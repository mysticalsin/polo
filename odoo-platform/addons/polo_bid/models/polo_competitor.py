# -*- coding: utf-8 -*-
import re

from odoo import api, fields, models
from odoo.exceptions import ValidationError


class PoloCompetitor(models.Model):
    _name = 'polo.competitor'
    _description = 'Polo Competitor Profile & Battlecard'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name, id'

    name = fields.Char(string='Competitor Name', required=True, index=True)
    normalized_name = fields.Char(
        string='Normalized Name',
        compute='_compute_normalized_name',
        store=True,
        index=True,
    )
    aliases_json = fields.Text(string='Aliases (JSON)', default='[]')
    domain = fields.Char(string='Website Domain', index=True)
    battlecard_notes = fields.Text(string='Battlecard Notes')
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )
    insight_ids = fields.One2many(
        'polo.competitor.insight',
        'competitor_id',
        string='Insights',
    )

    _sql_constraints = [
        (
            'polo_competitor_norm_name_company_uniq',
            'UNIQUE (company_id, normalized_name)',
            'Competitor profile already exists for this company.',
        ),
    ]

    @api.depends('name')
    def _compute_normalized_name(self):
        for rec in self:
            raw = (rec.name or '').strip().lower()
            rec.normalized_name = re.sub(r'[^a-z0-9]+', ' ', raw).strip() or 'unknown'


class PoloCompetitorInsight(models.Model):
    _name = 'polo.competitor.insight'
    _description = 'Polo Cited Competitor Insight (Cite-or-Omit)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'retrieved_at desc, id desc'

    competitor_id = fields.Many2one(
        'polo.competitor',
        string='Competitor',
        required=True,
        ondelete='cascade',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        ondelete='set null',
        index=True,
    )
    category = fields.Selection(
        selection=[
            ('pricing', 'Pricing'),
            ('win_loss', 'Win/Loss'),
            ('capability', 'Capability'),
            ('positioning', 'Positioning'),
            ('rfp_response', 'RFP Response'),
            ('news', 'News'),
            ('other', 'Other'),
        ],
        string='Category',
        default='other',
        required=True,
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('active', 'Active'),
            ('archived', 'Archived'),
            ('superseded', 'Superseded'),
        ],
        string='Status',
        default='active',
        required=True,
        index=True,
    )
    title = fields.Char(string='Title', required=True)
    summary = fields.Text(string='Summary', required=True)
    source_url = fields.Char(string='Source URL (Mandatory Cite-or-Omit)', required=True)
    source_title = fields.Char(string='Source Title')
    source_snippet = fields.Text(string='Source Snippet')
    provider = fields.Char(string='Provider', default='manual')
    confidence_bps = fields.Integer(string='Confidence (bps 0-10000)', default=5000)
    published_at = fields.Datetime(string='Published At')
    retrieved_at = fields.Datetime(string='Retrieved At', default=fields.Datetime.now)
    metadata_json = fields.Text(string='Metadata (JSON)', default='{}')

    @api.constrains('source_url')
    def _check_source_url_cite_or_omit(self):
        for rec in self:
            url = (rec.source_url or '').strip()
            if not (url.startswith('https://') or url.startswith('http://')):
                raise ValidationError(
                    'Competitor insights enforce cite-or-omit: source_url must be a valid http(s) URL.'
                )
