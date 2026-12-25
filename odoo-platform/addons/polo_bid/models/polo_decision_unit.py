# -*- coding: utf-8 -*-
from odoo import api, fields, models
from odoo.exceptions import ValidationError


class PoloDecisionUnit(models.Model):
    _name = 'polo.decision.unit'
    _description = 'Polo Opportunity Decision Unit (Buying Center)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'is_primary desc, influence desc, id'

    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        required=True,
        ondelete='cascade',
        index=True,
    )
    partner_id = fields.Many2one(
        'res.partner',
        string='Contact',
        required=True,
        ondelete='cascade',
        index=True,
    )
    role = fields.Char(string='Buying Role', required=True, default='Stakeholder')
    influence = fields.Integer(
        string='Influence (1-5)',
        required=True,
        default=3,
    )
    sentiment = fields.Selection(
        selection=[
            ('hot', 'Hot / Advocate'),
            ('warm', 'Warm / Supportive'),
            ('neutral', 'Neutral'),
            ('cold', 'Cold / Resistant'),
        ],
        string='Sentiment',
        default='neutral',
        required=True,
    )
    is_champion = fields.Boolean(string='Champion', default=False, index=True)
    is_blocker = fields.Boolean(string='Blocker', default=False, index=True)
    is_primary = fields.Boolean(string='Primary Contact', default=False)
    notes = fields.Text(string='Notes')

    _sql_constraints = [
        (
            'polo_decision_unit_lead_partner_uniq',
            'UNIQUE (company_id, lead_id, partner_id)',
            'A contact can only appear once in an opportunity decision unit.',
        ),
    ]

    @api.constrains('influence')
    def _check_influence_bounds(self):
        for rec in self:
            if rec.influence < 1 or rec.influence > 5:
                raise ValidationError('Decision unit influence must be between 1 and 5.')

    @api.constrains('is_champion', 'is_blocker')
    def _check_champion_not_blocker(self):
        for rec in self:
            if rec.is_champion and rec.is_blocker:
                raise ValidationError('A decision-unit stakeholder cannot be both a Champion and a Blocker.')
