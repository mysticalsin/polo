from decimal import Decimal, ROUND_HALF_UP
import json

from odoo import api, fields, models
from odoo.exceptions import ValidationError
from odoo.addons.polo_core.models.fields_ext import BigIntField

MICROS_DIVISOR = Decimal('1000000')


def _normalize_json_text(val, default='{}'):
    if val is None or val is False:
        return default
    if isinstance(val, (dict, list)):
        return json.dumps(val, sort_keys=True)
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return default
        try:
            parsed = json.loads(stripped)
        except ValueError as exc:
            raise ValidationError(f'Invalid JSON payload: {exc}') from exc
        return json.dumps(parsed, sort_keys=True)
    raise ValidationError('JSON field must be a JSON string, dict, or list.')


class PoloAccountEnrichment(models.Model):
    _name = 'polo.account.enrichment'
    _description = 'Account 360 Enrichment Provenance'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'fetched_at desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    provider = fields.Char(string='Provider', required=True, index=True)
    source_trust = fields.Selection(
        [
            ('internal', 'Internal'),
            ('external', 'External'),
        ],
        string='Source Trust',
        required=True,
        default='external',
        index=True,
    )
    confidence_bps = fields.Integer(string='Confidence (bps)', default=0)
    payload_json = fields.Text(string='Payload JSON', required=True, default='{}')
    fetched_at = fields.Datetime(
        string='Fetched At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )
    expires_at = fields.Datetime(string='Expires At', index=True)
    annual_revenue_micros = BigIntField(string='Annual Revenue (Micros)', default=0)
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    annual_revenue = fields.Monetary(
        string='Annual Revenue',
        currency_field='currency_id',
        compute='_compute_annual_revenue',
        inverse='_inverse_annual_revenue',
        store=True,
    )

    _sql_constraints = [
        (
            'polo_account_enrichment_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('annual_revenue_micros')
    def _compute_annual_revenue(self):
        for rec in self:
            rec.annual_revenue = float(
                Decimal(rec.annual_revenue_micros or 0) / MICROS_DIVISOR
            )

    def _inverse_annual_revenue(self):
        for rec in self:
            amount = Decimal(str(rec.annual_revenue or 0))
            rec.annual_revenue_micros = int(
                (amount * MICROS_DIVISOR).to_integral_value(rounding=ROUND_HALF_UP)
            )

    @api.constrains('partner_id')
    def _check_partner_is_company(self):
        for rec in self:
            if rec.partner_id and not rec.partner_id.is_company:
                raise ValidationError(
                    'Account enrichments must reference a company account (is_company=True), not an individual contact.'
                )

    @api.constrains('confidence_bps')
    def _check_confidence_bps(self):
        for rec in self:
            if rec.confidence_bps < 0 or rec.confidence_bps > 10000:
                raise ValidationError('confidence_bps must be between 0 and 10000.')

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'payload_json' in vals:
                vals['payload_json'] = _normalize_json_text(vals['payload_json'], '{}')
        return super().create(vals_list)

    def write(self, vals):
        if 'payload_json' in vals:
            vals['payload_json'] = _normalize_json_text(vals['payload_json'], '{}')
        return super().write(vals)


class PoloCompanyFieldOverride(models.Model):
    _name = 'polo.company.field.override'
    _description = 'Human-Verified Account Field Override'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'write_date desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    field_name = fields.Char(string='Field Name', required=True, index=True)
    override_value = fields.Text(string='Override Value', required=True)
    reason = fields.Text(string='Reason')
    overridden_by_id = fields.Many2one(
        'res.users',
        string='Overridden By',
        required=True,
        default=lambda self: self.env.user,
    )
    overridden_at = fields.Datetime(
        string='Overridden At',
        default=fields.Datetime.now,
        readonly=True,
    )

    _sql_constraints = [
        (
            'polo_field_override_partner_field_uniq',
            'unique(company_id, partner_id, field_name)',
            'Only one override per account and field is allowed per company.',
        ),
        (
            'polo_field_override_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        for rec in records:
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'account.field_override.created',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'partner_id': rec.partner_id.id,
                    'field_name': rec.field_name,
                },
            )
        return records

    def write(self, vals):
        if 'override_value' in vals:
            vals.setdefault('overridden_by_id', self.env.user.id)
            vals['overridden_at'] = fields.Datetime.now()
        res = super().write(vals)
        for rec in self:
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'account.field_override.updated',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'partner_id': rec.partner_id.id,
                    'field_name': rec.field_name,
                },
            )
        return res


class PoloTechStack(models.Model):
    _name = 'polo.tech.stack'
    _description = 'Account Technology Stack Item'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'is_verified desc, confidence_bps desc, technology asc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    technology = fields.Char(string='Technology', required=True, index=True)
    category = fields.Char(string='Category', index=True)
    provider = fields.Char(string='Detection Provider')
    confidence_bps = fields.Integer(string='Confidence (bps)', default=0)
    is_verified = fields.Boolean(string='Human Verified', default=False, index=True)
    verified_by_id = fields.Many2one('res.users', string='Verified By', readonly=True)
    verified_at = fields.Datetime(string='Verified At', readonly=True)

    _sql_constraints = [
        (
            'polo_tech_stack_partner_tech_uniq',
            'unique(company_id, partner_id, technology)',
            'Technology entry must be unique per account and company.',
        ),
        (
            'polo_tech_stack_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('confidence_bps')
    def _check_confidence_bps(self):
        for rec in self:
            if rec.confidence_bps < 0 or rec.confidence_bps > 10000:
                raise ValidationError('confidence_bps must be between 0 and 10000.')

    def action_verify(self):
        for rec in self:
            rec.write({
                'is_verified': True,
                'verified_by_id': self.env.user.id,
                'verified_at': fields.Datetime.now(),
            })
        return True


class PoloAccountSolution(models.Model):
    _name = 'polo.account.solution'
    _description = 'Account Deployed or Target Solution'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name asc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    name = fields.Char(string='Solution Name', required=True, index=True)
    description = fields.Text(string='Description')
    category = fields.Char(string='Category', index=True)
    status = fields.Selection(
        [
            ('active', 'Active'),
            ('planned', 'Planned'),
            ('evaluating', 'Evaluating'),
            ('deprecated', 'Deprecated'),
        ],
        string='Status',
        required=True,
        default='active',
    )
    confidence_bps = fields.Integer(string='Confidence (bps)', default=0)
    metadata_json = fields.Text(string='Metadata JSON', default='{}')

    _sql_constraints = [
        (
            'polo_account_solution_partner_name_uniq',
            'unique(company_id, partner_id, name)',
            'Solution name must be unique per account and company.',
        ),
        (
            'polo_account_solution_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('confidence_bps')
    def _check_confidence_bps(self):
        for rec in self:
            if rec.confidence_bps < 0 or rec.confidence_bps > 10000:
                raise ValidationError('confidence_bps must be between 0 and 10000.')

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'metadata_json' in vals:
                vals['metadata_json'] = _normalize_json_text(vals['metadata_json'], '{}')
        return super().create(vals_list)

    def write(self, vals):
        if 'metadata_json' in vals:
            vals['metadata_json'] = _normalize_json_text(vals['metadata_json'], '{}')
        return super().write(vals)


class PoloAccountProduct(models.Model):
    _name = 'polo.account.product'
    _description = 'Account Product Footprint'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name asc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    name = fields.Char(string='Product Name', required=True, index=True)
    description = fields.Text(string='Description')
    category = fields.Char(string='Category', index=True)
    price_range_micros = BigIntField(string='Price Range (Micros)', default=0)
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    price_range = fields.Monetary(
        string='Price Range',
        currency_field='currency_id',
        compute='_compute_price_range',
        inverse='_inverse_price_range',
        store=True,
    )
    status = fields.Selection(
        [
            ('active', 'Active'),
            ('planned', 'Planned'),
            ('evaluating', 'Evaluating'),
            ('deprecated', 'Deprecated'),
        ],
        string='Status',
        required=True,
        default='active',
    )
    confidence_bps = fields.Integer(string='Confidence (bps)', default=0)
    metadata_json = fields.Text(string='Metadata JSON', default='{}')

    _sql_constraints = [
        (
            'polo_account_product_partner_name_uniq',
            'unique(company_id, partner_id, name)',
            'Product name must be unique per account and company.',
        ),
        (
            'polo_account_product_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('price_range_micros')
    def _compute_price_range(self):
        for rec in self:
            rec.price_range = float(
                Decimal(rec.price_range_micros or 0) / MICROS_DIVISOR
            )

    def _inverse_price_range(self):
        for rec in self:
            amount = Decimal(str(rec.price_range or 0))
            rec.price_range_micros = int(
                (amount * MICROS_DIVISOR).to_integral_value(rounding=ROUND_HALF_UP)
            )

    @api.constrains('confidence_bps')
    def _check_confidence_bps(self):
        for rec in self:
            if rec.confidence_bps < 0 or rec.confidence_bps > 10000:
                raise ValidationError('confidence_bps must be between 0 and 10000.')

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'metadata_json' in vals:
                vals['metadata_json'] = _normalize_json_text(vals['metadata_json'], '{}')
        return super().create(vals_list)

    def write(self, vals):
        if 'metadata_json' in vals:
            vals['metadata_json'] = _normalize_json_text(vals['metadata_json'], '{}')
        return super().write(vals)
