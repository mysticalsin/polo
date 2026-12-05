from odoo import api, fields, models


class ResPartnerCs(models.Model):
    _inherit = 'res.partner'

    polo_cs_subscription_ids = fields.One2many(
        'polo.cs.subscription',
        'partner_id',
        string='CS Subscriptions',
    )
    polo_cs_health_score_ids = fields.One2many(
        'polo.cs.health.score',
        'partner_id',
        string='Health Scores',
    )
    polo_service_case_ids = fields.One2many(
        'polo.service.case',
        'partner_id',
        string='Service Cases',
    )
    polo_cs_latest_health = fields.Integer(
        string='Latest Health Score',
        compute='_compute_cs_summary',
    )
    polo_cs_open_case_count = fields.Integer(
        string='Open Service Cases',
        compute='_compute_cs_summary',
    )

    @api.depends('polo_cs_health_score_ids.score', 'polo_service_case_ids.status')
    def _compute_cs_summary(self):
        for partner in self:
            latest = partner.polo_cs_health_score_ids[:1]
            partner.polo_cs_latest_health = latest.score if latest else 0
            partner.polo_cs_open_case_count = len(
                partner.polo_service_case_ids.filtered(
                    lambda c: c.status not in ('resolved', 'closed')
                )
            )
