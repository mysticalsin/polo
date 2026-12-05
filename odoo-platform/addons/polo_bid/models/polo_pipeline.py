# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models

CANONICAL_STAGE_KEYS = [
    ('s1_lead', 'S1 - Lead'),
    ('s1_ongoing', 'S1 - Ongoing'),
    ('s2_sent', 'S2 - Proposal Sent'),
    ('s3_technical_iteration', 'S3 - Technical Iteration'),
    ('s4_negotiation', 'S4 - Negotiation'),
    ('closed_won', 'Closed Won'),
    ('closed_lost', 'Closed Lost'),
]

FORECAST_CATEGORIES = [
    ('pipeline', 'Pipeline'),
    ('best_case', 'Best Case'),
    ('commit', 'Commit'),
    ('closed', 'Closed'),
    ('omitted', 'Omitted'),
]


class PoloPipeline(models.Model):
    _name = 'polo.pipeline'
    _description = 'Polo Configurable Sales Pipeline'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'is_default desc, name, id'

    name = fields.Char(string='Pipeline Name', required=True, index=True)
    is_default = fields.Boolean(string='Default Pipeline', default=False)
    team_id = fields.Many2one('crm.team', string='Linked Sales Team', ondelete='set null')
    stage_ids = fields.One2many('crm.stage', 'pipeline_id', string='Stages')

    _sql_constraints = [
        (
            'polo_pipeline_name_company_uniq',
            'UNIQUE (company_id, name)',
            'Pipeline name must be unique per company.',
        ),
    ]


class CrmStage(models.Model):
    _inherit = 'crm.stage'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    company_id = fields.Many2one(
        'res.company',
        string='Company',
        index=True,
        help='Optional company scope; empty stages are shared across companies.',
    )
    pipeline_id = fields.Many2one(
        'polo.pipeline',
        string='Polo Pipeline',
        ondelete='set null',
        index=True,
    )
    stage_key = fields.Selection(
        selection=CANONICAL_STAGE_KEYS,
        string='Canonical Stage Key',
        index=True,
    )
    default_probability = fields.Float(string='Default Win Probability (%)', default=10.0)
    forecast_category = fields.Selection(
        selection=FORECAST_CATEGORIES,
        string='Forecast Category',
        default='pipeline',
    )
    is_lost = fields.Boolean(string='Is Lost Stage', default=False, index=True)
    color_hex = fields.Char(string='Color Hex', default='#006b4f')

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
        return super().create(vals_list)
