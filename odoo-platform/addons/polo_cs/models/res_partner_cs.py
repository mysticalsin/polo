# -*- coding: utf-8 -*-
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
        real_ids = [p.id for p in self if p.id and not isinstance(p.id, models.NewId)]
        latest_health_map = {}
        open_cases_map = {}
        if real_ids:
            # 1 SQL DISTINCT ON for latest health score per partner
            self.env.cr.execute(
                """
                SELECT DISTINCT ON (partner_id) partner_id, score
                FROM polo_cs_health_score
                WHERE partner_id = ANY(%s)
                ORDER BY partner_id, computed_at DESC, id DESC
                """,
                (real_ids,),
            )
            latest_health_map = {r[0]: int(r[1] or 0) for r in self.env.cr.fetchall()}

            # 1 batched _read_group for open service cases
            for partner, cnt in self.env['polo.service.case']._read_group(
                [
                    ('partner_id', 'in', real_ids),
                    ('status', 'not in', ('resolved', 'closed')),
                ],
                groupby=['partner_id'],
                aggregates=['__count'],
            ):
                if partner:
                    open_cases_map[partner.id] = int(cnt or 0)

        for partner in self:
            partner.polo_cs_latest_health = latest_health_map.get(partner.id, 0)
            partner.polo_cs_open_case_count = open_cases_map.get(partner.id, 0)
