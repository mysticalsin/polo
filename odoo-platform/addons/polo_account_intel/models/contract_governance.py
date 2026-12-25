from decimal import Decimal, ROUND_HALF_UP

from odoo import api, fields, models
from odoo.exceptions import ValidationError
from odoo.addons.polo_core.models.fields_ext import BigIntField

from .account_enrichment import _normalize_json_text

MICROS_DIVISOR = Decimal('1000000')


class PoloContractAgreement(models.Model):
    _name = 'polo.contract.agreement'
    _description = 'Account Contract Agreement & Rate Card'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'next_review_date asc, name asc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    name = fields.Char(string='Contract Name / Reference', required=True, index=True)
    contract_type = fields.Selection(
        [
            ('msa', 'MSA'),
            ('sow', 'SOW'),
            ('nda', 'NDA'),
            ('framework', 'Framework'),
        ],
        string='Contract Type',
        required=True,
        default='msa',
        index=True,
    )
    countries_json = fields.Text(string='Covered Countries (JSON)', default='[]')
    global_rebate_bps = fields.Integer(string='Global Rebate (bps)', default=0)
    rate_review_schedule = fields.Selection(
        [
            ('annual', 'Annual'),
            ('biannual', 'Biannual'),
            ('quarterly', 'Quarterly'),
            ('adhoc', 'Ad-Hoc'),
        ],
        string='Rate Review Schedule',
        required=True,
        default='annual',
    )
    next_review_date = fields.Date(string='Next Review Date', index=True)
    effective_date = fields.Date(string='Effective Date')
    expiry_date = fields.Date(string='Expiry Date')
    rate_card_json = fields.Text(string='Rate Card JSON', default='{}')
    attachment_id = fields.Many2one(
        'ir.attachment',
        string='Contract Document',
        ondelete='set null',
    )
    status = fields.Selection(
        [
            ('active', 'Active'),
            ('pending', 'Pending'),
            ('expired', 'Expired'),
            ('terminated', 'Terminated'),
        ],
        string='Status',
        required=True,
        default='active',
        index=True,
    )
    notes = fields.Text(string='Notes')

    _sql_constraints = [
        (
            'polo_contract_agreement_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_contract_co_partner_status
                ON polo_contract_agreement (company_id, partner_id, status)
                WHERE active = TRUE;
            """
        )

    @api.constrains('partner_id')
    def _check_partner_is_company(self):
        for rec in self:
            if rec.partner_id and not rec.partner_id.is_company:
                raise ValidationError(
                    'Contract agreements must reference a company account (is_company=True), not an individual contact.'
                )

    @api.constrains('global_rebate_bps')
    def _check_global_rebate_bps(self):
        for rec in self:
            if rec.global_rebate_bps < 0 or rec.global_rebate_bps > 10000:
                raise ValidationError('global_rebate_bps must be between 0 and 10000.')

    @api.constrains('effective_date', 'expiry_date')
    def _check_dates(self):
        for rec in self:
            if rec.effective_date and rec.expiry_date and rec.expiry_date < rec.effective_date:
                raise ValidationError('expiry_date cannot be earlier than effective_date.')

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'countries_json' in vals:
                vals['countries_json'] = _normalize_json_text(vals['countries_json'], '[]')
            if 'rate_card_json' in vals:
                vals['rate_card_json'] = _normalize_json_text(vals['rate_card_json'], '{}')
        return super().create(vals_list)

    def write(self, vals):
        if 'countries_json' in vals:
            vals['countries_json'] = _normalize_json_text(vals['countries_json'], '[]')
        if 'rate_card_json' in vals:
            vals['rate_card_json'] = _normalize_json_text(vals['rate_card_json'], '{}')
        return super().write(vals)


class PoloGovernanceMeeting(models.Model):
    _name = 'polo.governance.meeting'
    _description = 'Account Governance / Comitology Meeting'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'held_at desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    title = fields.Char(string='Meeting Title', required=True)
    meeting_type = fields.Selection(
        [
            ('monthly_committee', 'Monthly Committee'),
            ('quarterly_c_level', 'Quarterly C-Level'),
            ('brm', 'BRM'),
            ('sar_review', 'SAR Review'),
            ('other', 'Other'),
        ],
        string='Meeting Type',
        required=True,
        default='monthly_committee',
        index=True,
    )
    held_at = fields.Datetime(
        string='Held At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )
    attendees_json = fields.Text(string='Attendees JSON', default='[]')
    summary = fields.Text(string='Summary & Outcomes')
    action_ids = fields.One2many(
        'polo.governance.action',
        'meeting_id',
        string='Governance Actions',
    )
    created_by_id = fields.Many2one(
        'res.users',
        string='Recorded By',
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_governance_meeting_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'attendees_json' in vals:
                vals['attendees_json'] = _normalize_json_text(vals['attendees_json'], '[]')
        return super().create(vals_list)

    def write(self, vals):
        if 'attendees_json' in vals:
            vals['attendees_json'] = _normalize_json_text(vals['attendees_json'], '[]')
        return super().write(vals)


class PoloGovernanceAction(models.Model):
    _name = 'polo.governance.action'
    _description = 'Governance Meeting Action Item'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'due_date asc, id desc'

    meeting_id = fields.Many2one(
        'polo.governance.meeting',
        string='Governance Meeting',
        required=True,
        ondelete='cascade',
        index=True,
    )
    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        related='meeting_id.partner_id',
        store=True,
        readonly=True,
    )
    description = fields.Text(string='Action Description', required=True)
    owner_id = fields.Many2one('res.users', string='Owner')
    due_date = fields.Date(string='Due Date', index=True)
    status = fields.Selection(
        [
            ('open', 'Open'),
            ('in_progress', 'In Progress'),
            ('done', 'Done'),
        ],
        string='Status',
        required=True,
        default='open',
        index=True,
    )

    _sql_constraints = [
        (
            'polo_governance_action_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloCrossSell(models.Model):
    _name = 'polo.cross.sell'
    _description = 'Account Cross-Sell Whitespace Action'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'estimated_value_micros desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    offer_name = fields.Char(string='Offer Name', required=True, index=True)
    competency = fields.Char(string='Competency / Practice', required=True, index=True)
    status = fields.Selection(
        [
            ('open', 'Open'),
            ('in_progress', 'In Progress'),
            ('done', 'Done'),
        ],
        string='Status',
        required=True,
        default='open',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Linked Opportunity',
        ondelete='set null',
        index=True,
    )
    estimated_value_micros = BigIntField(
        string='Estimated Value (Micros)',
        default=0,
    )
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    estimated_value = fields.Monetary(
        string='Estimated Value',
        currency_field='currency_id',
        compute='_compute_estimated_value',
        inverse='_inverse_estimated_value',
        store=True,
    )
    assignee_id = fields.Many2one('res.users', string='Assignee')
    due_date = fields.Date(string='Target Date')
    notes = fields.Text(string='Notes')

    _sql_constraints = [
        (
            'polo_cross_sell_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('estimated_value_micros')
    def _compute_estimated_value(self):
        for rec in self:
            rec.estimated_value = float(
                Decimal(rec.estimated_value_micros or 0) / MICROS_DIVISOR
            )

    def _inverse_estimated_value(self):
        for rec in self:
            amount = Decimal(str(rec.estimated_value or 0))
            rec.estimated_value_micros = int(
                (amount * MICROS_DIVISOR).to_integral_value(rounding=ROUND_HALF_UP)
            )
