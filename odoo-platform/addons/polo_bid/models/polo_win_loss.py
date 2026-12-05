# -*- coding: utf-8 -*-
from odoo import api, fields, models

WIN_LOSS_OUTCOMES = [
    ('won', 'Won'),
    ('lost', 'Lost'),
]

WIN_LOSS_REASON_CODES = [
    ('price', 'Price / Commercial Terms'),
    ('product_fit', 'Product / Technical Fit'),
    ('timing', 'Timing / Budget Freeze'),
    ('competitor', 'Lost to Competitor'),
    ('relationship', 'Executive Relationship'),
    ('scope', 'Scope Mismatch'),
    ('no_decision', 'No Decision / Cancelled'),
    ('other', 'Other'),
]


class PoloWinLoss(models.Model):
    _name = 'polo.win.loss'
    _description = 'Polo Win/Loss Review & Org-Wide Loss Pattern Analytics'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        required=True,
        ondelete='cascade',
        index=True,
    )
    outcome = fields.Selection(
        selection=WIN_LOSS_OUTCOMES,
        string='Outcome',
        required=True,
        index=True,
    )
    reason_code = fields.Selection(
        selection=WIN_LOSS_REASON_CODES,
        string='Primary Reason Code',
        required=True,
        index=True,
    )
    lost_reason_id = fields.Many2one(
        'crm.lost.reason',
        string='Odoo Lost Reason',
        ondelete='set null',
    )
    competitor_id = fields.Many2one(
        'polo.competitor',
        string='Primary Competitor',
        ondelete='set null',
        index=True,
    )
    competitor_name = fields.Char(string='Competitor Name (Free Text)')
    note = fields.Text(string='Debrief / Lessons Learned')
    recorded_by_id = fields.Many2one(
        'res.users',
        string='Recorded By',
        required=True,
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_win_loss_lead_uniq',
            'UNIQUE (company_id, lead_id)',
            'Only one Win/Loss review record is allowed per opportunity.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        # Sync native crm.lead.lost_reason_id when outcome is lost and lost_reason_id is set.
        for rec in records:
            if rec.outcome == 'lost' and rec.lost_reason_id and rec.lead_id:
                rec.lead_id.sudo().write({'lost_reason_id': rec.lost_reason_id.id})
        return records

    @api.model
    def get_org_loss_patterns(self, company_id=None, min_count=2, dominant_threshold_pct=35.0):
        """Aggregate org-wide loss reasons and flag dominant recurring loss patterns."""
        target_company_id = company_id.id if hasattr(company_id, 'id') else (company_id or self.env.company.id)
        rows = self.search([
            ('company_id', '=', target_company_id),
            ('outcome', '=', 'lost'),
            ('active', '=', True),
        ])
        total_losses = len(rows)
        counts = {}
        competitors_by_reason = {}
        for rec in rows:
            code = rec.reason_code
            counts[code] = counts.get(code, 0) + 1
            comp_label = rec.competitor_id.name or rec.competitor_name
            if comp_label:
                competitors_by_reason.setdefault(code, set()).add(comp_label)

        breakdown = []
        for code, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            pct = round((count / total_losses) * 100.0, 2) if total_losses else 0.0
            is_dominant = count >= min_count and pct >= dominant_threshold_pct
            breakdown.append({
                'reason_code': code,
                'count': count,
                'percentage': pct,
                'is_dominant': is_dominant,
                'competitors': sorted(competitors_by_reason.get(code, set())),
            })

        dominant_reasons = [item for item in breakdown if item['is_dominant']]
        top_reason = breakdown[0] if breakdown else None
        return {
            'company_id': target_company_id,
            'total_losses': total_losses,
            'breakdown': breakdown,
            'dominant_reason': dominant_reasons[0] if dominant_reasons else top_reason,
            'dominant_reasons': dominant_reasons,
            'alert_flagged': bool(dominant_reasons),
        }
