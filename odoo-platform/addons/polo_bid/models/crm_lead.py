# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models
from odoo.exceptions import UserError

from odoo.addons.polo_core.models.fields_ext import (
    BigIntField,
    micros_to_monetary,
    monetary_to_micros,
)


class CrmLead(models.Model):
    _inherit = 'crm.lead'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    opp_code = fields.Char(
        string='Opportunity Code',
        index=True,
        copy=False,
        readonly=True,
    )
    value_micros = BigIntField(
        string='Expected Value (Micros, 64-bit)',
        default=0,
        help='Exact signed 64-bit integer monetary amount (currency units x 1,000,000).',
    )
    currency_id = fields.Many2one(
        'res.currency',
        string='Deal Currency',
        default=lambda self: self.env.company.currency_id,
    )
    stage_key = fields.Selection(
        related='stage_id.stage_key',
        string='Canonical Stage Key',
        store=True,
        readonly=True,
        index=True,
    )

    # BANT Qualification & Lead Management
    bant_budget = fields.Char(string='BANT - Budget')
    bant_authority = fields.Char(string='BANT - Authority')
    bant_need = fields.Text(string='BANT - Need')
    bant_timeline = fields.Char(string='BANT - Timeline')
    lead_score = fields.Integer(string='Lead Score (0-100)', default=0, index=True)
    lead_priority = fields.Selection(
        selection=[
            ('low', 'Low'),
            ('medium', 'Medium'),
            ('high', 'High'),
            ('critical', 'Critical'),
        ],
        string='Polo Priority',
        default='medium',
        index=True,
    )
    polo_lead_status = fields.Selection(
        selection=[
            ('new', 'New'),
            ('contacted', 'Contacted'),
            ('qualified', 'Qualified'),
            ('nurture', 'Nurture'),
            ('disqualified', 'Disqualified'),
            ('converted', 'Converted'),
        ],
        string='Lead Status',
        default='new',
        index=True,
    )
    last_stage_change_at = fields.Datetime(
        string='Last Stage Change At',
        default=fields.Datetime.now,
        index=True,
    )
    bid_deadline = fields.Date(string='Bid Submission Deadline', index=True)
    intel_json = fields.Text(string='Intelligence Cache (JSON)')
    win_probability_ml = fields.Float(
        string='ML Win Probability (%)',
        digits=(5, 2),
        readonly=True,
    )
    territory_id = fields.Many2one(
        'polo.territory',
        string='Territory',
        ondelete='set null',
        index=True,
    )
    converted_opp_id = fields.Many2one(
        'crm.lead',
        string='Converted Opportunity',
        readonly=True,
        copy=False,
        index=True,
    )
    converted_at = fields.Datetime(string='Converted At', readonly=True, copy=False)
    email_enc = fields.Char(string='Encrypted Email')
    phone_enc = fields.Char(string='Encrypted Phone')
    email_hash = fields.Char(string='Email HMAC Hash', size=64, index=True)
    deleted_at = fields.Datetime(string='Deleted At', index=True, readonly=True, copy=False)

    decision_unit_ids = fields.One2many(
        'polo.decision.unit',
        'lead_id',
        string='Decision Unit',
    )
    bid_score_ids = fields.One2many(
        'polo.bid.score',
        'lead_id',
        string='Bid/No-Bid Scores',
    )
    win_loss_ids = fields.One2many(
        'polo.win.loss',
        'lead_id',
        string='Win/Loss Records',
    )

    _sql_constraints = [
        (
            'polo_crm_lead_opp_code_company_uniq',
            'UNIQUE (company_id, opp_code)',
            'Opportunity code (OPP-xxxx) must be unique per company.',
        ),
    ]

    @api.onchange('value_micros')
    def _onchange_value_micros(self):
        for rec in self:
            rec.expected_revenue = micros_to_monetary(rec.value_micros)

    @api.onchange('expected_revenue')
    def _onchange_expected_revenue(self):
        for rec in self:
            rec.value_micros = monetary_to_micros(rec.expected_revenue)

    @api.model
    def _next_opp_code(self, company_id):
        seq = self.env['ir.sequence'].with_company(company_id).sudo()
        return seq.next_by_code('polo.opp.code') or f'OPP-{uuid.uuid4().hex[:6].upper()}'

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_crm_lead_co_opp_stage_wd
                ON crm_lead (company_id, stage_key, write_date DESC, id DESC)
                INCLUDE (name, opp_code, partner_id, user_id, value_micros, expected_revenue, probability, bid_deadline)
                WHERE active = TRUE AND type = 'opportunity';
            CREATE INDEX IF NOT EXISTS idx_crm_lead_co_lead_status_rot
                ON crm_lead (company_id, polo_lead_status, last_stage_change_at)
                WHERE active = TRUE AND type = 'lead';
            CREATE INDEX IF NOT EXISTS idx_crm_lead_open_bid_deadline
                ON crm_lead (company_id, bid_deadline)
                WHERE active = TRUE AND type = 'opportunity'
                  AND bid_deadline IS NOT NULL
                  AND stage_key NOT IN ('closed_won', 'closed_lost');
            CREATE INDEX IF NOT EXISTS idx_crm_lead_partner_open_opp
                ON crm_lead (partner_id, company_id)
                INCLUDE (value_micros, expected_revenue, stage_id, stage_key)
                WHERE active = TRUE AND type = 'opportunity';
            """
        )

    @api.model
    def _sync_monetary_vals(self, vals):
        """Make 64-bit value_micros authoritative over IEEE-754 expected_revenue (fixes ONT-09)."""
        vals = dict(vals)
        has_micros = 'value_micros' in vals and vals['value_micros'] is not None
        has_rev = 'expected_revenue' in vals and vals['expected_revenue'] is not None
        if has_micros:
            vals['expected_revenue'] = micros_to_monetary(vals['value_micros'])
        elif has_rev:
            vals['value_micros'] = monetary_to_micros(vals['expected_revenue'])
        return vals

    @api.model_create_multi
    def create(self, vals_list):
        prepared = []
        for raw_vals in vals_list:
            vals = self._sync_monetary_vals(raw_vals)
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
            rec_type = vals.get('type') or self.env.context.get('default_type') or 'lead'
            if rec_type == 'opportunity' and not vals.get('opp_code'):
                comp_id = vals.get('company_id') or self.env.company.id
                vals['opp_code'] = self._next_opp_code(comp_id)
            if 'last_stage_change_at' not in vals:
                vals['last_stage_change_at'] = fields.Datetime.now()
            prepared.append(vals)
        return super().create(prepared)

    def write(self, vals):
        vals = self._sync_monetary_vals(vals)
        if 'stage_id' in vals or 'polo_lead_status' in vals:
            vals.setdefault('last_stage_change_at', fields.Datetime.now())
        if 'active' in vals:
            if not vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = fields.Datetime.now()
            elif vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = False

        res = super().write(vals)
        # Ensure promoted opportunities receive an OPP-xxxx code if missing.
        if vals.get('type') == 'opportunity':
            for rec in self:
                if not rec.opp_code:
                    super(CrmLead, rec).write({'opp_code': self._next_opp_code(rec.company_id.id)})
        return res

    def action_soft_delete(self):
        return self.write({'active': False, 'deleted_at': fields.Datetime.now()})

    def convert_lead_atomic(self, stage_id=None, user_id=None, value_micros=None):
        """Atomically convert a lead into a new opportunity, preventing double-mint (409 Conflict).

        Uses SELECT ... FOR UPDATE on crm_lead inside the active DB transaction so concurrent
        conversion attempts cannot mint duplicate opportunities.
        """
        self.ensure_one()
        self.env.cr.execute(
            """
            SELECT id, type, polo_lead_status, converted_opp_id
            FROM crm_lead
            WHERE id = %s
            FOR UPDATE
            """,
            (self.id,),
        )
        row = self.env.cr.fetchone()
        if not row:
            raise UserError('Lead record not found.')

        _, lead_type, status, existing_opp_id = row
        if lead_type != 'lead':
            raise UserError('Only lead records can be converted into an opportunity.')
        if status == 'converted' or existing_opp_id:
            raise UserError(
                'Conflict (409): Lead has already been converted to an opportunity; double conversion is forbidden.'
            )

        target_company = self.company_id or self.env.company
        if stage_id:
            target_stage_id = stage_id.id if hasattr(stage_id, 'id') else int(stage_id)
        else:
            s1_stage = self.env['crm.stage'].search(
                [
                    ('stage_key', '=', 's1_lead'),
                    '|',
                    ('company_id', '=', target_company.id),
                    ('company_id', '=', False),
                ],
                order='company_id asc, sequence asc',
                limit=1,
            )
            target_stage_id = s1_stage.id if s1_stage else False

        opp_micros = self.value_micros if value_micros is None else int(value_micros)
        opp_vals = {
            'name': self.name,
            'type': 'opportunity',
            'company_id': target_company.id,
            'partner_id': self.partner_id.id or False,
            'contact_name': self.contact_name,
            'email_from': self.email_from,
            'phone': self.phone,
            'user_id': (user_id.id if hasattr(user_id, 'id') else user_id) or self.user_id.id or self.env.user.id,
            'stage_id': target_stage_id,
            'value_micros': opp_micros,
            'bant_budget': self.bant_budget,
            'bant_authority': self.bant_authority,
            'bant_need': self.bant_need,
            'bant_timeline': self.bant_timeline,
            'lead_priority': self.lead_priority,
            'territory_id': self.territory_id.id or False,
            'bid_deadline': self.bid_deadline,
            'description': self.description,
        }
        opportunity = self.with_company(target_company).create(opp_vals)

        now = fields.Datetime.now()
        self.write({
            'polo_lead_status': 'converted',
            'converted_opp_id': opportunity.id,
            'converted_at': now,
        })

        self.env['polo.audit.log'].record(
            company_id=target_company.id,
            actor_user_id=self.env.user.id,
            action='lead.converted',
            model_name='crm.lead',
            res_id=opportunity.id,
            legacy_uuid=opportunity.legacy_uuid,
            payload={
                'source_lead_id': self.id,
                'source_lead_uuid': self.legacy_uuid,
                'opp_code': opportunity.opp_code,
                'value_micros': opportunity.value_micros,
            },
        )
        return opportunity
