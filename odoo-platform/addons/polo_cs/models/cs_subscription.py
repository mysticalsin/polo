from datetime import timedelta
from decimal import Decimal, ROUND_HALF_UP

from odoo import api, fields, models
from odoo.exceptions import ValidationError
from odoo.addons.polo_core.models.fields_ext import BigIntField

MICROS_DIVISOR = Decimal('1000000')
RENEWAL_TRIGGER_WINDOWS = (90, 60, 30)


class PoloCsSubscription(models.Model):
    _name = 'polo.cs.subscription'
    _description = 'Customer Success Subscription & ARR'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'renewal_date asc, arr_micros desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    plan_name = fields.Char(string='Plan / Tier Name', required=True, index=True)
    arr_micros = BigIntField(string='ARR (Micros)', required=True, default=0)
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        required=True,
        default=lambda self: self.env.company.currency_id,
    )
    arr_amount = fields.Monetary(
        string='ARR',
        currency_field='currency_id',
        compute='_compute_arr_amount',
        inverse='_inverse_arr_amount',
        store=True,
    )
    start_date = fields.Date(string='Start Date', required=True, default=fields.Date.context_today)
    renewal_date = fields.Date(string='Renewal Date', required=True, index=True)
    seats = fields.Integer(string='Seats / Licenses', required=True, default=1)
    status = fields.Selection(
        [
            ('trial', 'Trial'),
            ('active', 'Active'),
            ('at_risk', 'At Risk'),
            ('churned', 'Churned'),
            ('cancelled', 'Cancelled'),
        ],
        string='Status',
        required=True,
        default='active',
        index=True,
    )
    owner_id = fields.Many2one(
        'res.users',
        string='CSM Owner',
        default=lambda self: self.env.user,
    )
    auto_renew = fields.Boolean(string='Auto-Renew', default=True)
    renewal_ids = fields.One2many(
        'polo.cs.renewal',
        'subscription_id',
        string='Renewals',
    )

    _sql_constraints = [
        (
            'polo_cs_subscription_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('arr_micros')
    def _compute_arr_amount(self):
        for rec in self:
            rec.arr_amount = float(Decimal(rec.arr_micros or 0) / MICROS_DIVISOR)

    def _inverse_arr_amount(self):
        for rec in self:
            amount = Decimal(str(rec.arr_amount or 0))
            rec.arr_micros = int(
                (amount * MICROS_DIVISOR).to_integral_value(rounding=ROUND_HALF_UP)
            )

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_cs_sub_co_status_renewal
                ON polo_cs_subscription (company_id, status, renewal_date)
                WHERE active = TRUE;
            """
        )

    @api.constrains('partner_id')
    def _check_partner_is_company(self):
        for rec in self:
            if rec.partner_id and not rec.partner_id.is_company:
                raise ValidationError(
                    'CS Subscriptions must reference a company account (is_company=True), not an individual contact.'
                )

    @api.constrains('seats', 'start_date', 'renewal_date')
    def _check_subscription_values(self):
        for rec in self:
            if rec.seats < 0:
                raise ValidationError('seats cannot be negative.')
            if rec.start_date and rec.renewal_date and rec.renewal_date < rec.start_date:
                raise ValidationError('renewal_date cannot be before start_date.')


class PoloCsRenewal(models.Model):
    _name = 'polo.cs.renewal'
    _description = 'Customer Success Renewal Opportunity'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'renewal_date asc, arr_micros desc'

    subscription_id = fields.Many2one(
        'polo.cs.subscription',
        string='Subscription',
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
    lead_id = fields.Many2one(
        'crm.lead',
        string='Linked CRM Opportunity',
        ondelete='set null',
        index=True,
    )
    renewal_date = fields.Date(string='Renewal Date', required=True, index=True)
    arr_micros = BigIntField(string='Renewal ARR (Micros)', default=0)
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    arr_amount = fields.Monetary(
        string='Renewal ARR',
        currency_field='currency_id',
        compute='_compute_arr_amount',
        inverse='_inverse_arr_amount',
        store=True,
    )
    days_out_trigger = fields.Integer(string='Days-Out Trigger Window', default=90)
    status = fields.Selection(
        [
            ('upcoming', 'Upcoming'),
            ('engaged', 'Engaged'),
            ('at_risk', 'At Risk'),
            ('won', 'Won'),
            ('lost', 'Lost'),
        ],
        string='Status',
        required=True,
        default='upcoming',
        index=True,
    )
    owner_id = fields.Many2one('res.users', string='Renewal Owner')
    notes = fields.Text(string='Notes')

    _sql_constraints = [
        (
            'polo_cs_renewal_sub_date_uniq',
            'unique(company_id, subscription_id, renewal_date)',
            'A renewal record already exists for this subscription and renewal date.',
        ),
        (
            'polo_cs_renewal_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('arr_micros')
    def _compute_arr_amount(self):
        for rec in self:
            rec.arr_amount = float(Decimal(rec.arr_micros or 0) / MICROS_DIVISOR)

    def _inverse_arr_amount(self):
        for rec in self:
            amount = Decimal(str(rec.arr_amount or 0))
            rec.arr_micros = int(
                (amount * MICROS_DIVISOR).to_integral_value(rounding=ROUND_HALF_UP)
            )

    @api.model
    def cron_create_renewal_opportunities(self):
        """Per-company RLS-safe batched renewal opportunity generation at 90/60/30 days pre-renewal."""
        from odoo.addons.polo_core.models.mixins import set_rls_company

        today = fields.Date.context_today(self)
        horizon = today + timedelta(days=max(RENEWAL_TRIGGER_WINDOWS))
        Lead = self.env['crm.lead'].sudo()
        has_value_micros = 'value_micros' in Lead._fields
        has_currency_id = 'currency_id' in Lead._fields
        companies = self.env['res.company'].sudo().search([])
        created_count = 0

        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                subscriptions = self.env['polo.cs.subscription'].sudo().search([
                    ('company_id', '=', company.id),
                    ('status', 'in', ['active', 'at_risk']),
                    ('renewal_date', '>=', today),
                    ('renewal_date', '<=', horizon),
                ])
                if not subscriptions:
                    continue

                existing_renewals = self.sudo().search([
                    ('company_id', '=', company.id),
                    ('subscription_id', 'in', subscriptions.ids),
                ])
                existing_map = {
                    (r.subscription_id.id, r.renewal_date): r for r in existing_renewals
                }

                pending_subs = []
                lead_vals_list = []
                for sub in subscriptions:
                    days_until = (sub.renewal_date - today).days
                    trigger_window = 90
                    for window in sorted(RENEWAL_TRIGGER_WINDOWS):
                        if days_until <= window:
                            trigger_window = window
                            break

                    existing = existing_map.get((sub.id, sub.renewal_date))
                    if existing:
                        if trigger_window < (existing.days_out_trigger or 90):
                            existing.write({'days_out_trigger': trigger_window})
                        continue

                    lead_vals = {
                        'name': f'Renewal: {sub.partner_id.name} — {sub.plan_name} ({sub.renewal_date})',
                        'type': 'opportunity',
                        'partner_id': sub.partner_id.id,
                        'company_id': company.id,
                        'user_id': sub.owner_id.id if sub.owner_id else False,
                        'date_deadline': sub.renewal_date,
                        'expected_revenue': float(Decimal(sub.arr_micros or 0) / MICROS_DIVISOR),
                    }
                    if has_value_micros:
                        lead_vals['value_micros'] = sub.arr_micros
                    if has_currency_id and sub.currency_id:
                        lead_vals['currency_id'] = sub.currency_id.id
                    pending_subs.append((sub, trigger_window))
                    lead_vals_list.append(lead_vals)

                if lead_vals_list:
                    leads = Lead.with_company(company).create(lead_vals_list)
                    renewal_vals_list = []
                    for (sub, trigger_window), lead in zip(pending_subs, leads):
                        renewal_vals_list.append({
                            'company_id': company.id,
                            'subscription_id': sub.id,
                            'partner_id': sub.partner_id.id,
                            'lead_id': lead.id,
                            'renewal_date': sub.renewal_date,
                            'arr_micros': sub.arr_micros,
                            'currency_id': sub.currency_id.id,
                            'days_out_trigger': trigger_window,
                            'status': 'at_risk' if sub.status == 'at_risk' else 'upcoming',
                            'owner_id': sub.owner_id.id if sub.owner_id else False,
                        })
                    self.sudo().create(renewal_vals_list)
                    created_count += len(renewal_vals_list)
        return created_count


class PoloCsExpansion(models.Model):
    _name = 'polo.cs.expansion'
    _description = 'Customer Success Expansion Opportunity'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'estimated_arr_micros desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    signal_type = fields.Selection(
        [
            ('upsell', 'Upsell'),
            ('cross_sell', 'Cross-Sell'),
            ('seat_expansion', 'Seat Expansion'),
            ('feature_upsell', 'Feature Upsell'),
            ('renewal_uplift', 'Renewal Uplift'),
        ],
        string='Expansion Signal Type',
        required=True,
        default='seat_expansion',
        index=True,
    )
    estimated_arr_micros = BigIntField(string='Estimated Expansion ARR (Micros)', default=0)
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    estimated_arr = fields.Monetary(
        string='Estimated Expansion ARR',
        currency_field='currency_id',
        compute='_compute_estimated_arr',
        inverse='_inverse_estimated_arr',
        store=True,
    )
    status = fields.Selection(
        [
            ('identified', 'Identified'),
            ('engaged', 'Engaged'),
            ('proposed', 'Proposed'),
            ('won', 'Won'),
            ('lost', 'Lost'),
        ],
        string='Status',
        required=True,
        default='identified',
        index=True,
    )
    lead_id = fields.Many2one('crm.lead', string='Linked Opportunity', ondelete='set null')
    notes = fields.Text(string='Notes')

    _sql_constraints = [
        (
            'polo_cs_expansion_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('estimated_arr_micros')
    def _compute_estimated_arr(self):
        for rec in self:
            rec.estimated_arr = float(
                Decimal(rec.estimated_arr_micros or 0) / MICROS_DIVISOR
            )

    def _inverse_estimated_arr(self):
        for rec in self:
            amount = Decimal(str(rec.estimated_arr or 0))
            rec.estimated_arr_micros = int(
                (amount * MICROS_DIVISOR).to_integral_value(rounding=ROUND_HALF_UP)
            )

    @api.model
    def cron_weekly_expansion_scan(self):
        """Per-company RLS-safe batched expansion scan for healthy accounts."""
        from odoo.addons.polo_core.models.mixins import set_rls_company

        companies = self.env['res.company'].sudo().search([])
        created = 0
        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                active_subs = self.env['polo.cs.subscription'].sudo().search([
                    ('company_id', '=', company.id),
                    ('status', '=', 'active'),
                ])
                if not active_subs:
                    continue
                partner_ids = list({s.partner_id.id for s in active_subs if s.partner_id})
                if not partner_ids:
                    continue

                # Bulk prefetch latest health score per partner
                self.env.cr.execute(
                    """
                    SELECT DISTINCT ON (partner_id) partner_id, score
                    FROM polo_cs_health_score
                    WHERE company_id = %s AND partner_id = ANY(%s)
                    ORDER BY partner_id, computed_at DESC, id DESC
                    """,
                    (company.id, partner_ids),
                )
                health_map = {r[0]: int(r[1] or 0) for r in self.env.cr.fetchall()}

                # Bulk prefetch promoter NPS partners
                self.env.cr.execute(
                    """
                    SELECT DISTINCT partner_id
                    FROM polo_cs_nps_response
                    WHERE company_id = %s AND partner_id = ANY(%s) AND category = 'promoter'
                    """,
                    (company.id, partner_ids),
                )
                promoter_partners = {r[0] for r in self.env.cr.fetchall()}

                # Bulk prefetch existing open expansions
                open_exp = self.sudo().search([
                    ('company_id', '=', company.id),
                    ('partner_id', 'in', partner_ids),
                    ('status', 'in', ['identified', 'engaged', 'proposed']),
                ])
                existing_open = {(e.partner_id.id, e.signal_type) for e in open_exp}

                to_create = []
                for sub in active_subs:
                    pid = sub.partner_id.id
                    health_score = health_map.get(pid)
                    if health_score is None or health_score < 80:
                        continue
                    promoter_exists = pid in promoter_partners
                    if not promoter_exists and sub.seats < 10:
                        continue
                    signal_type = 'feature_upsell' if promoter_exists else 'seat_expansion'
                    if (pid, signal_type) in existing_open:
                        continue
                    existing_open.add((pid, signal_type))
                    est_micros = int(Decimal(sub.arr_micros or 0) * Decimal('0.20'))
                    to_create.append({
                        'company_id': company.id,
                        'partner_id': pid,
                        'signal_type': signal_type,
                        'estimated_arr_micros': est_micros,
                        'currency_id': sub.currency_id.id,
                        'status': 'identified',
                        'notes': f'Auto-identified by weekly expansion scan (health={health_score}, seats={sub.seats}).',
                    })
                if to_create:
                    self.sudo().create(to_create)
                    created += len(to_create)
        return created
