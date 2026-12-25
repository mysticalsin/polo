# -*- coding: utf-8 -*-
from decimal import Decimal, ROUND_HALF_UP
import json

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from odoo.addons.polo_core.models.mixins import assert_human_actor

# Canonical 10-criteria Bid/No-Bid Registry (matches packages/shared/src/schemas/bid-criteria.ts 100%).
# Total weight sums strictly to 100.
BID_CRITERIA = (
    ('strategic_fit', 'Strategic Fit', 'strategic', 14),
    ('relationship', 'Client Relationship', 'strategic', 8),
    ('competitive', 'Competitive Landscape', 'strategic', 12),
    ('tech_capability', 'Technical Capability', 'technical', 12),
    ('resource_avail', 'Resources Available', 'technical', 10),
    ('solution_ready', 'Solution Readiness', 'technical', 8),
    ('deal_size', 'Deal Size', 'commercial', 12),
    ('payment_terms', 'Payment Terms', 'commercial', 8),
    ('financial_risk', 'Financial Risk', 'risk', 10),
    ('timeline_risk', 'Timeline Risk', 'risk', 6),
)

BID_TOTAL_WEIGHT = 100.0
BID_THRESHOLD_GO = 75
BID_THRESHOLD_CAUTION = 50
MIN_OVERRIDE_REASON_CHARS = 30

assert sum(c[3] for c in BID_CRITERIA) == 100


def _round_half_up_int(val):
    return int(Decimal(str(val)).quantize(Decimal('1'), rounding=ROUND_HALF_UP))


def compute_bid_composite(ratings):
    """Deterministic 10-criteria weighted Bid/No-Bid calculation using exact ROUND_HALF_UP.

    Ratings are 0..5 keyed by canonical criterion id; unrated criteria contribute 0.
    Divisor is always BID_TOTAL_WEIGHT (100).
    Verdict thresholds: bid >= 75, caution >= 50, no_bid < 50.
    """
    ratings = ratings or {}
    cat_map = {}
    weighted_sum = Decimal('0')

    for cid, _label, category, weight in BID_CRITERIA:
        raw = ratings.get(cid, 0)
        try:
            numeric = Decimal(str(raw if raw is not None else 0))
        except Exception:
            numeric = Decimal('0')
        rating = min(Decimal('5'), max(Decimal('0'), numeric))
        w_dec = Decimal(str(weight))
        normalized = (rating / Decimal('5')) * w_dec
        weighted_sum += normalized

        entry = cat_map.setdefault(category, {'sum': Decimal('0'), 'weight': Decimal('0')})
        entry['sum'] += normalized
        entry['weight'] += w_dec

    total_score = _round_half_up_int((weighted_sum / Decimal('100')) * Decimal('100'))
    category_scores = {
        cat: _round_half_up_int((data['sum'] / data['weight']) * Decimal('100'))
        if data['weight'] > 0
        else 0
        for cat, data in cat_map.items()
    }

    if total_score >= BID_THRESHOLD_GO:
        verdict = 'bid'
        recommendation = 'bid'
    elif total_score >= BID_THRESHOLD_CAUTION:
        verdict = 'caution'
        recommendation = 'proceed_with_caution'
    else:
        verdict = 'no_bid'
        recommendation = 'no_bid'

    return {
        'total_score': total_score,
        'category_scores': category_scores,
        'weighted_sum': float(weighted_sum.quantize(Decimal('0.0001'), rounding=ROUND_HALF_UP)),
        'total_weight': BID_TOTAL_WEIGHT,
        'verdict': verdict,
        'recommendation': recommendation,
    }


class PoloBidScore(models.Model):
    _name = 'polo.bid.score'
    _description = 'Polo 10-Criteria Bid/No-Bid Qualification Matrix'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'lead_id, version desc, id desc'

    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        required=True,
        ondelete='cascade',
        index=True,
    )
    scored_by_id = fields.Many2one(
        'res.users',
        string='Scored By',
        required=True,
        default=lambda self: self.env.user,
    )
    version = fields.Integer(string='Version', required=True, default=1, readonly=True)

    # Structured 0-5 criterion ratings (weights sum to 100)
    score_strategic_fit = fields.Float(string='Strategic Fit (14%)', default=0.0)
    score_relationship = fields.Float(string='Client Relationship (8%)', default=0.0)
    score_competitive = fields.Float(string='Competitive Landscape (12%)', default=0.0)
    score_tech_capability = fields.Float(string='Technical Capability (12%)', default=0.0)
    score_resource_avail = fields.Float(string='Resources Available (10%)', default=0.0)
    score_solution_ready = fields.Float(string='Solution Readiness (8%)', default=0.0)
    score_deal_size = fields.Float(string='Deal Size (12%)', default=0.0)
    score_payment_terms = fields.Float(string='Payment Terms (8%)', default=0.0)
    score_financial_risk = fields.Float(string='Financial Risk (10%)', default=0.0)
    score_timeline_risk = fields.Float(string='Timeline Risk (6%)', default=0.0)

    criteria_json = fields.Text(
        string='Criteria Ratings (JSON)',
        compute='_compute_composite',
        inverse='_inverse_criteria_json',
        store=True,
    )
    total_score = fields.Integer(
        string='Total Score (0-100)',
        compute='_compute_composite',
        store=True,
        index=True,
    )
    weighted_sum = fields.Float(
        string='Weighted Sum',
        compute='_compute_composite',
        store=True,
    )
    total_weight = fields.Float(string='Total Weight', default=100.0, readonly=True)
    category_scores_json = fields.Text(
        string='Category Scores (JSON)',
        compute='_compute_composite',
        store=True,
    )
    verdict = fields.Selection(
        selection=[
            ('bid', 'Bid (>= 75)'),
            ('caution', 'Proceed with Caution (50-74)'),
            ('no_bid', 'No-Bid (< 50)'),
        ],
        string='Computed Verdict',
        compute='_compute_composite',
        store=True,
        index=True,
    )
    recommendation = fields.Selection(
        selection=[
            ('bid', 'Bid'),
            ('proceed_with_caution', 'Proceed with Caution'),
            ('no_bid', 'No-Bid'),
            ('override', 'Manual Override'),
        ],
        string='Effective Recommendation',
        compute='_compute_composite',
        store=True,
        index=True,
    )
    override_verdict = fields.Selection(
        selection=[
            ('bid', 'Override: Bid'),
            ('caution', 'Override: Proceed with Caution'),
            ('no_bid', 'Override: No-Bid'),
        ],
        string='Override Verdict',
    )
    override_reason = fields.Text(
        string='Override Justification (min 30 chars)',
    )
    overridden_by_id = fields.Many2one('res.users', string='Overridden By')
    ai_suggested = fields.Boolean(string='AI Calibrated', default=False)
    memos_policy_ids = fields.Many2many(
        'polo.memos.policy',
        'polo_bid_score_memos_policy_rel',
        'bid_score_id',
        'policy_id',
        string='Referenced MemOS Policies',
    )
    notes = fields.Text(string='Scoring Notes')

    _sql_constraints = [
        (
            'polo_bid_score_lead_version_uniq',
            'UNIQUE (company_id, lead_id, version)',
            'Bid score version must be unique per opportunity and company.',
        ),
    ]

    def _collect_ratings_dict(self):
        self.ensure_one()
        return {
            cid: getattr(self, f'score_{cid}', 0.0) or 0.0
            for cid, _label, _cat, _weight in BID_CRITERIA
        }

    @api.depends(
        'score_strategic_fit',
        'score_relationship',
        'score_competitive',
        'score_tech_capability',
        'score_resource_avail',
        'score_solution_ready',
        'score_deal_size',
        'score_payment_terms',
        'score_financial_risk',
        'score_timeline_risk',
        'override_verdict',
    )
    def _compute_composite(self):
        for rec in self:
            ratings = rec._collect_ratings_dict()
            res = compute_bid_composite(ratings)
            rec.criteria_json = json.dumps(ratings, sort_keys=True)
            rec.weighted_sum = res['weighted_sum']
            rec.total_score = res['total_score']
            rec.category_scores_json = json.dumps(res['category_scores'], sort_keys=True)
            rec.verdict = res['verdict']
            rec.recommendation = 'override' if rec.override_verdict else res['recommendation']

    def _inverse_criteria_json(self):
        for rec in self:
            if not rec.criteria_json:
                continue
            try:
                parsed = json.loads(rec.criteria_json)
            except (ValueError, TypeError):
                continue
            if not isinstance(parsed, dict):
                continue
            for cid, _label, _cat, _weight in BID_CRITERIA:
                if cid in parsed:
                    setattr(rec, f'score_{cid}', float(parsed[cid] or 0.0))

    @api.constrains(
        'score_strategic_fit',
        'score_relationship',
        'score_competitive',
        'score_tech_capability',
        'score_resource_avail',
        'score_solution_ready',
        'score_deal_size',
        'score_payment_terms',
        'score_financial_risk',
        'score_timeline_risk',
    )
    def _check_score_bounds(self):
        for rec in self:
            for cid, label, _cat, _weight in BID_CRITERIA:
                val = getattr(rec, f'score_{cid}', 0.0)
                if val < 0.0 or val > 5.0:
                    raise ValidationError(f"Criterion '{label}' must be rated between 0 and 5.")

    @api.constrains('override_verdict', 'override_reason')
    def _check_override_justification(self):
        for rec in self:
            if rec.override_verdict:
                reason = (rec.override_reason or '').strip()
                if len(reason) < MIN_OVERRIDE_REASON_CHARS:
                    raise ValidationError(
                        f'Manual Bid/No-Bid override requires a justification of at least '
                        f'{MIN_OVERRIDE_REASON_CHARS} characters (got {len(reason)}).'
                    )

    @api.model_create_multi
    def create(self, vals_list):
        prepared = []
        for raw_vals in vals_list:
            vals = dict(raw_vals)
            approval_req_id = vals.pop('approval_request_id', None) or self.env.context.get(
                'polo_approval_request_id'
            )
            # Allow callers to supply criteria_json directly on create()
            if vals.get('criteria_json'):
                try:
                    parsed = json.loads(vals['criteria_json']) if isinstance(vals['criteria_json'], str) else vals['criteria_json']
                    if isinstance(parsed, dict):
                        for cid, _label, _cat, _weight in BID_CRITERIA:
                            field_name = f'score_{cid}'
                            if cid in parsed and field_name not in vals:
                                vals[field_name] = float(parsed[cid] or 0.0)
                except (ValueError, TypeError):
                    pass

            lead_id = vals.get('lead_id')
            company_id = vals.get('company_id') or self.env.company.id
            if lead_id and not vals.get('version'):
                # Lock parent crm_lead row FOR UPDATE to serialize concurrent version increments!
                self.env.cr.execute(
                    'SELECT id FROM crm_lead WHERE id = %s FOR UPDATE',
                    (lead_id,),
                )
                self.env.cr.execute(
                    """
                    SELECT COALESCE(MAX(version), 0)
                    FROM polo_bid_score
                    WHERE company_id = %s AND lead_id = %s
                    """,
                    (company_id, lead_id),
                )
                row = self.env.cr.fetchone()
                vals['version'] = (row[0] if row else 0) + 1

            if vals.get('override_verdict'):
                if not self.env.su:
                    assert_human_actor(
                        self.env,
                        'Manual Bid/No-Bid overrides strictly require an authenticated human actor.',
                    )
                    vals['overridden_by_id'] = self.env.user.id
                elif not vals.get('overridden_by_id'):
                    vals['overridden_by_id'] = self.env.user.id

                settings = self.env['polo.org.settings'].sudo().search(
                    [('company_id', '=', company_id)], limit=1
                )
                if settings and settings.require_dual_control and not self.env.su:
                    lead_rec = self.env['crm.lead'].sudo().browse(int(lead_id)) if lead_id else None
                    deal_micros = int(lead_rec.value_micros or 0) if lead_rec else 0
                    threshold = int(settings.dual_control_threshold_micros or 0)
                    if threshold == 0 or deal_micros >= threshold:
                        if not approval_req_id:
                            raise AccessError(
                                '4-Eyes dual control required: manual Bid/No-Bid override above '
                                'threshold requires an approved polo.approval.request '
                                "(action_type='bid_score.override')."
                            )
                        req = self.env['polo.approval.request'].browse(int(approval_req_id)).exists()
                        if not req:
                            raise ValidationError('Specified 4-Eyes approval request not found.')
                        req.consume_for_execution('bid_score.override', company_id)

            prepared.append(vals)

        records = super().create(prepared)

        # Batch-record L1 MemOS traces on every new Bid/No-Bid score!
        MemosTrace = self.env['polo.memos.trace'].sudo()
        trace_vals_list = []
        for rec in records:
            action = 'bid_score.overridden' if rec.override_verdict else 'bid_score.created'
            trace_vals_list.append({
                'company_id': rec.company_id.id,
                'tier': 'l1',
                'module': 'bid_score',
                'entity_model': 'crm.lead',
                'entity_res_id': rec.lead_id.id,
                'entity_legacy_uuid': rec.lead_id.legacy_uuid,
                'action': action,
                'user_id': rec.scored_by_id.id,
                'payload_json': json.dumps({
                    'bid_score_id': rec.id,
                    'bid_score_uuid': rec.legacy_uuid,
                    'version': rec.version,
                    'total_score': rec.total_score,
                    'verdict': rec.verdict,
                    'override_verdict': rec.override_verdict or None,
                    'override_reason': rec.override_reason or None,
                    'criteria': rec._collect_ratings_dict(),
                }, sort_keys=True),
                'metadata_json': json.dumps({
                    'ai_suggested': rec.ai_suggested,
                    'opp_code': rec.lead_id.opp_code,
                }, sort_keys=True),
            })
        if trace_vals_list:
            MemosTrace.create(trace_vals_list)

        return records
