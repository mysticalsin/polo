import hashlib
import hmac
import json
import os

from odoo import api, fields, models
from odoo.exceptions import ValidationError

FORBIDDEN_WEAK_SECRETS = frozenset({
    'change-me-in-production',
    'changeme',
    'secret',
    'default',
    '0' * 32,
    '0' * 64,
})


class PoloCsHealthScore(models.Model):
    _name = 'polo.cs.health.score'
    _description = 'Account Customer Success Health Score Time-Series'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'computed_at desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    score = fields.Integer(string='Health Score (0-100)', required=True)
    band = fields.Selection(
        [
            ('healthy', 'Healthy'),
            ('neutral', 'Neutral'),
            ('at_risk', 'At Risk'),
            ('critical', 'Critical'),
        ],
        string='Health Band',
        compute='_compute_band',
        store=True,
        index=True,
    )
    factors_json = fields.Text(string='Scoring Factors JSON', default='{}')
    computed_at = fields.Datetime(
        string='Computed At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_cs_health_score_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('score')
    def _check_score_range(self):
        for rec in self:
            if rec.score < 0 or rec.score > 100:
                raise ValidationError('Health score must be between 0 and 100.')

    @api.depends('score')
    def _compute_band(self):
        for rec in self:
            val = rec.score or 0
            if val >= 75:
                rec.band = 'healthy'
            elif val >= 50:
                rec.band = 'neutral'
            elif val >= 25:
                rec.band = 'at_risk'
            else:
                rec.band = 'critical'

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_cs_health_co_partner_comp
                ON polo_cs_health_score (company_id, partner_id, computed_at DESC, id DESC);
            """
        )

    @api.model
    def cron_compute_health_scores(self):
        """Per-company RLS-safe batched nightly health score computation (<= 5 SQL per company)."""
        from odoo.addons.polo_core.models.mixins import set_rls_company

        severity_penalties = {'low': 5, 'medium': 12, 'high': 25, 'critical': 40}
        now = fields.Datetime.now()
        companies = self.env['res.company'].sudo().search([])
        created = 0

        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                subs = self.env['polo.cs.subscription'].sudo().search([
                    ('company_id', '=', company.id),
                    ('status', 'in', ['trial', 'active', 'at_risk']),
                ])
                if not subs:
                    continue
                unique_subs = {}
                for sub in subs:
                    if sub.partner_id and sub.partner_id.id not in unique_subs:
                        unique_subs[sub.partner_id.id] = sub
                partner_ids = list(unique_subs.keys())
                if not partner_ids:
                    continue

                # 1. Bulk open churn signals
                open_signals = self.env['polo.cs.churn.signal'].sudo().search([
                    ('company_id', '=', company.id),
                    ('partner_id', 'in', partner_ids),
                    ('resolved', '=', False),
                ])
                churn_pen_map = {}
                for sig in open_signals:
                    pid = sig.partner_id.id
                    churn_pen_map[pid] = churn_pen_map.get(pid, 0) + severity_penalties.get(sig.severity, 10)

                # 2. Bulk urgent service cases count
                urgent_map = {}
                for partner, cnt in self.env['polo.service.case'].sudo()._read_group(
                    [
                        ('company_id', '=', company.id),
                        ('partner_id', 'in', partner_ids),
                        ('priority', 'in', ['high', 'critical']),
                        ('status', 'in', ['new', 'in_progress', 'waiting']),
                    ],
                    groupby=['partner_id'],
                    aggregates=['__count'],
                ):
                    if partner:
                        urgent_map[partner.id] = int(cnt or 0)

                # 3. Bulk latest NPS category per partner
                self.env.cr.execute(
                    """
                    SELECT DISTINCT ON (partner_id) partner_id, category
                    FROM polo_cs_nps_response
                    WHERE company_id = %s AND partner_id = ANY(%s)
                    ORDER BY partner_id, responded_at DESC, id DESC
                    """,
                    (company.id, partner_ids),
                )
                nps_cat_map = {r[0]: r[1] for r in self.env.cr.fetchall()}

                to_create = []
                for pid, sub in unique_subs.items():
                    score = 85
                    factors = {'base': 85}
                    if sub.status == 'at_risk':
                        score -= 20
                        factors['subscription_at_risk'] = -20
                    churn_penalty = churn_pen_map.get(pid, 0)
                    if churn_penalty:
                        score -= churn_penalty
                        factors['open_churn_signals'] = -churn_penalty
                    urgent_cases = urgent_map.get(pid, 0)
                    if urgent_cases:
                        case_penalty = min(30, urgent_cases * 8)
                        score -= case_penalty
                        factors['urgent_cases'] = -case_penalty
                    nps_cat = nps_cat_map.get(pid)
                    if nps_cat == 'promoter':
                        score += 10
                        factors['nps_promoter'] = 10
                    elif nps_cat == 'detractor':
                        score -= 15
                        factors['nps_detractor'] = -15

                    clamped = max(0, min(100, int(score)))
                    to_create.append({
                        'company_id': company.id,
                        'partner_id': pid,
                        'score': clamped,
                        'factors_json': json.dumps(factors, sort_keys=True),
                        'computed_at': now,
                    })
                if to_create:
                    self.sudo().create(to_create)
                    created += len(to_create)
        return created


class PoloCsChurnSignal(models.Model):
    _name = 'polo.cs.churn.signal'
    _description = 'Customer Success Churn Risk Signal'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'resolved asc, detected_at desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    severity = fields.Selection(
        [
            ('low', 'Low'),
            ('medium', 'Medium'),
            ('high', 'High'),
            ('critical', 'Critical'),
        ],
        string='Severity',
        required=True,
        default='medium',
        index=True,
    )
    signal_type = fields.Selection(
        [
            ('low_usage', 'Low Usage'),
            ('support_volume_spike', 'Support Volume Spike'),
            ('champion_departed', 'Champion Departed'),
            ('competitor_mention', 'Competitor Mention'),
            ('feature_request_unresolved', 'Unresolved Feature Request'),
            ('exec_sponsor_lost', 'Exec Sponsor Lost'),
        ],
        string='Signal Type',
        required=True,
        index=True,
    )
    description = fields.Text(string='Description', required=True)
    resolved = fields.Boolean(string='Resolved', default=False, index=True)
    resolved_at = fields.Datetime(string='Resolved At', readonly=True)
    detected_at = fields.Datetime(
        string='Detected At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_cs_churn_signal_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    def action_resolve(self):
        now = fields.Datetime.now()
        for rec in self:
            rec.write({'resolved': True, 'resolved_at': now})
        return True

    @api.model
    def cron_detect_churn_signals(self):
        """Per-company RLS-safe batched churn detection: support spikes & NPS detractors."""
        from odoo.addons.polo_core.models.mixins import set_rls_company

        companies = self.env['res.company'].sudo().search([])
        detected = 0

        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                subs = self.env['polo.cs.subscription'].sudo().search([
                    ('company_id', '=', company.id),
                    ('status', 'in', ['active', 'at_risk']),
                ])
                partner_ids = list({s.partner_id.id for s in subs if s.partner_id})
                if not partner_ids:
                    continue

                urgent_map = {}
                for partner, cnt in self.env['polo.service.case'].sudo()._read_group(
                    [
                        ('company_id', '=', company.id),
                        ('partner_id', 'in', partner_ids),
                        ('priority', 'in', ['high', 'critical']),
                        ('status', 'in', ['new', 'in_progress', 'waiting']),
                    ],
                    groupby=['partner_id'],
                    aggregates=['__count'],
                ):
                    if partner:
                        urgent_map[partner.id] = int(cnt or 0)

                self.env.cr.execute(
                    """
                    SELECT DISTINCT ON (partner_id) partner_id, score
                    FROM polo_cs_nps_response
                    WHERE company_id = %s AND partner_id = ANY(%s) AND category = 'detractor'
                    ORDER BY partner_id, responded_at DESC, id DESC
                    """,
                    (company.id, partner_ids),
                )
                detractor_map = {r[0]: int(r[1] or 0) for r in self.env.cr.fetchall()}

                existing_open = self.sudo().search([
                    ('company_id', '=', company.id),
                    ('partner_id', 'in', partner_ids),
                    ('signal_type', 'in', ['support_volume_spike', 'low_usage']),
                    ('resolved', '=', False),
                ])
                open_pairs = {(sig.partner_id.id, sig.signal_type) for sig in existing_open}

                to_create = []
                for pid in partner_ids:
                    urgent_cases = urgent_map.get(pid, 0)
                    if urgent_cases >= 3 and (pid, 'support_volume_spike') not in open_pairs:
                        open_pairs.add((pid, 'support_volume_spike'))
                        to_create.append({
                            'company_id': company.id,
                            'partner_id': pid,
                            'severity': 'high' if urgent_cases < 5 else 'critical',
                            'signal_type': 'support_volume_spike',
                            'description': f'Account has {urgent_cases} open high/critical service cases.',
                        })
                    if pid in detractor_map and (pid, 'low_usage') not in open_pairs:
                        open_pairs.add((pid, 'low_usage'))
                        d_score = detractor_map[pid]
                        to_create.append({
                            'company_id': company.id,
                            'partner_id': pid,
                            'severity': 'high' if d_score <= 4 else 'medium',
                            'signal_type': 'low_usage',
                            'description': f'Recent NPS detractor response (score={d_score}/10).',
                        })
                if to_create:
                    self.sudo().create(to_create)
                    detected += len(to_create)
        return detected


class PoloCsNpsSurvey(models.Model):
    _name = 'polo.cs.nps.survey'
    _description = 'Customer Success NPS Survey Dispatch'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'sent_at desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    contact_email = fields.Char(string='Contact Email', required=True)
    token_hash = fields.Char(
        string='HMAC Token Hash',
        size=64,
        required=True,
        copy=False,
        index=True,
    )
    sent_at = fields.Datetime(string='Sent At', default=fields.Datetime.now, index=True)
    status = fields.Selection(
        [
            ('draft', 'Draft'),
            ('sent', 'Sent'),
            ('responded', 'Responded'),
            ('expired', 'Expired'),
        ],
        string='Status',
        required=True,
        default='sent',
        index=True,
    )
    response_ids = fields.One2many('polo.cs.nps.response', 'survey_id', string='Responses')

    _sql_constraints = [
        (
            'polo_cs_nps_survey_token_hash_uniq',
            'unique(token_hash)',
            'NPS survey token_hash must be unique.',
        ),
        (
            'polo_cs_nps_survey_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model
    def _get_nps_token_secret(self):
        """Fail-closed retrieval of NPS_TOKEN_SECRET (remediates SEC-02 weak default)."""
        secret = (
            self.env['ir.config_parameter']
            .sudo()
            .get_param('polo_cs.nps_token_secret', default='')
            or os.environ.get('NPS_TOKEN_SECRET', '')
        ).strip()
        if (
            not secret
            or len(secret) < 32
            or secret.lower() in FORBIDDEN_WEAK_SECRETS
            or set(secret) == {'0'}
        ):
            raise ValidationError(
                'NPS_TOKEN_SECRET must be explicitly configured (>= 32 high-entropy chars) '
                'via ir.config_parameter "polo_cs.nps_token_secret" or NPS_TOKEN_SECRET env var.'
            )
        return secret

    @api.model
    def compute_nps_token_hash(self, raw_token):
        if not raw_token:
            raise ValidationError('raw_token is required.')
        secret = self._get_nps_token_secret()
        return hmac.new(
            secret.encode('utf-8'),
            str(raw_token).encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()


class PoloCsNpsResponse(models.Model):
    _name = 'polo.cs.nps.response'
    _description = 'Customer Success NPS Survey Response'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'responded_at desc, id desc'

    survey_id = fields.Many2one(
        'polo.cs.nps.survey',
        string='NPS Survey',
        required=True,
        ondelete='cascade',
        index=True,
    )
    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        index=True,
    )
    score = fields.Integer(string='NPS Score (0-10)', required=True)
    category = fields.Selection(
        [
            ('detractor', 'Detractor'),
            ('passive', 'Passive'),
            ('promoter', 'Promoter'),
        ],
        string='NPS Category',
        compute='_compute_category',
        store=True,
        index=True,
    )
    comment = fields.Text(string='Customer Comment')
    responded_at = fields.Datetime(
        string='Responded At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_cs_nps_response_survey_uniq',
            'unique(survey_id)',
            'Only one NPS response is allowed per survey.',
        ),
        (
            'polo_cs_nps_response_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('score')
    def _check_score(self):
        for rec in self:
            if rec.score < 0 or rec.score > 10:
                raise ValidationError('NPS score must be between 0 and 10.')

    @api.depends('score')
    def _compute_category(self):
        for rec in self:
            if rec.score >= 9:
                rec.category = 'promoter'
            elif rec.score >= 7:
                rec.category = 'passive'
            else:
                rec.category = 'detractor'

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        for rec in records:
            rec.survey_id.sudo().write({'status': 'responded'})
        return records
