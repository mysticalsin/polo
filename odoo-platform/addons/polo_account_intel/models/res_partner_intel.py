import json

from odoo import api, fields, models


class ResPartnerAccountIntel(models.Model):
    _inherit = 'res.partner'

    ai_opt_out = fields.Boolean(
        string='AI Processing Opt-Out',
        default=False,
        index=True,
        help='When enabled, blocks external LLM transmission and enforces redaction for this partner.',
    )
    polo_enrichment_ids = fields.One2many(
        'polo.account.enrichment',
        'partner_id',
        string='Enrichments',
    )
    polo_override_ids = fields.One2many(
        'polo.company.field.override',
        'partner_id',
        string='Human Field Overrides',
    )
    polo_tech_stack_ids = fields.One2many(
        'polo.tech.stack',
        'partner_id',
        string='Technology Stack',
    )
    polo_solution_ids = fields.One2many(
        'polo.account.solution',
        'partner_id',
        string='Account Solutions',
    )
    polo_product_ids = fields.One2many(
        'polo.account.product',
        'partner_id',
        string='Account Products',
    )
    polo_buying_signal_ids = fields.One2many(
        'polo.buying.signal',
        'partner_id',
        string='Buying Signals',
    )
    polo_contract_ids = fields.One2many(
        'polo.contract.agreement',
        'partner_id',
        string='Contract Agreements',
    )
    polo_governance_meeting_ids = fields.One2many(
        'polo.governance.meeting',
        'partner_id',
        string='Governance Meetings',
    )
    polo_cross_sell_ids = fields.One2many(
        'polo.cross.sell',
        'partner_id',
        string='Cross-Sell Opportunities',
    )
    polo_ai_insight_ids = fields.One2many(
        'polo.ai.insight',
        'partner_id',
        string='AI Insights',
    )
    polo_signal_count = fields.Integer(
        string='Buying Signals Count',
        compute='_compute_intel_counts',
    )
    polo_contract_count = fields.Integer(
        string='Contracts Count',
        compute='_compute_intel_counts',
    )
    polo_pending_insight_count = fields.Integer(
        string='Pending AI Insights',
        compute='_compute_intel_counts',
    )

    @api.depends(
        'polo_buying_signal_ids',
        'polo_contract_ids',
        'polo_ai_insight_ids.status',
    )
    def _compute_intel_counts(self):
        for partner in self:
            partner.polo_signal_count = len(partner.polo_buying_signal_ids)
            partner.polo_contract_count = len(partner.polo_contract_ids)
            partner.polo_pending_insight_count = len(
                partner.polo_ai_insight_ids.filtered(lambda i: i.status == 'pending')
            )

    def get_effective_account_profile(self):
        """Merge latest enrichment payload with human field overrides taking strict precedence."""
        self.ensure_one()
        merged = {}
        latest = self.polo_enrichment_ids[:1]
        if latest and latest.payload_json:
            try:
                raw = json.loads(latest.payload_json)
                if isinstance(raw, dict):
                    for key, value in raw.items():
                        merged[key] = {
                            'value': value,
                            'source_trust': latest.source_trust,
                            'provider': latest.provider,
                            'overridden': False,
                        }
            except ValueError:
                pass
        for override in self.polo_override_ids:
            merged[override.field_name] = {
                'value': override.override_value,
                'source_trust': 'internal',
                'provider': 'human_override',
                'overridden': True,
                'overridden_by_id': override.overridden_by_id.id,
            }
        return merged
