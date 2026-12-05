# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models

from odoo.addons.polo_core.models.fields_ext import (
    BigIntField,
    micros_to_monetary,
    monetary_to_micros,
)


class ResPartnerKam(models.Model):
    _inherit = 'res.partner'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
    )
    account_tier = fields.Selection(
        selection=[
            ('standard', 'Standard Account'),
            ('key', 'Key Account'),
            ('top', 'Top Strategic Account'),
        ],
        string='Account Tier',
        default='standard',
        required=True,
        index=True,
    )
    top_account_rank = fields.Integer(string='Top Account Rank', index=True)
    key_account_since = fields.Date(string='Key Account Since')
    key_account_owner_id = fields.Many2one(
        'res.users',
        string='Key Account Owner (KAM)',
        index=True,
    )
    key_account_notes = fields.Text(string='Key Account Strategy Notes')
    kam_status = fields.Selection(
        selection=[
            ('identified', 'Identified'),
            ('kickoff', 'Kickoff'),
            ('mapped', 'Mapped'),
            ('active', 'Active'),
            ('paused', 'Paused'),
            ('closed', 'Closed'),
        ],
        string='KAM Program Status',
        default='identified',
        required=True,
        index=True,
    )
    kam_owner_model = fields.Selection(
        selection=[
            ('presales_driven', 'Pre-Sales Driven'),
            ('manager_driven', 'Manager Driven'),
        ],
        string='KAM Owner Model',
    )
    director_sponsor_id = fields.Many2one(
        'res.users',
        string='Executive Director Sponsor',
        index=True,
    )

    # First-class Global Account Management (GAM) fields (all optional/safe defaults for vanilla Odoo)
    is_global_account = fields.Boolean(
        string='Global Account (GAM)',
        default=False,
        index=True,
    )
    global_account_owner_id = fields.Many2one(
        'res.users',
        string='Global Account Manager (GAM)',
        index=True,
    )
    gam_region_scope = fields.Selection(
        selection=[
            ('global', 'Global (Multi-Region)'),
            ('emea', 'EMEA'),
            ('americas', 'Americas'),
            ('apac', 'APAC'),
        ],
        string='GAM Region Scope',
        default='global',
    )
    gam_executive_summary = fields.Text(
        string='Global Account Strategy & Executive Plan',
    )

    # Computed Global Account Hierarchy Rollups (parent + commercial subsidiaries)
    global_subsidiary_count = fields.Integer(
        string='Subsidiaries / Entities',
        compute='_compute_gam_rollups',
    )
    global_open_pipeline_micros = BigIntField(
        string='Global Rolled-Up Pipeline (Micros)',
        compute='_compute_gam_rollups',
    )
    global_open_pipeline_display = fields.Monetary(
        string='Global Rolled-Up Pipeline',
        currency_field='currency_id',
        compute='_compute_gam_rollups',
    )
    global_open_initiatives_count = fields.Integer(
        string='Global Open Initiatives',
        compute='_compute_gam_rollups',
    )
    global_active_contracts_count = fields.Integer(
        string='Global Active Contracts',
        compute='_compute_gam_rollups',
    )
    global_whitespace_arr_micros = BigIntField(
        string='Global Cross-Sell Whitespace (Micros)',
        compute='_compute_gam_rollups',
    )
    global_countries_summary = fields.Char(
        string='Countries Footprint',
        compute='_compute_gam_rollups',
    )

    email_enc = fields.Char(string='Encrypted Email')
    phone_enc = fields.Char(string='Encrypted Phone')
    email_hash = fields.Char(string='Email HMAC Hash', size=64, index=True)
    deleted_at = fields.Datetime(string='Deleted At', index=True, readonly=True, copy=False)

    kam_consultant_ids = fields.One2many('polo.kam.consultant', 'partner_id', string='KAM Consultants')
    kam_session_ids = fields.One2many('polo.kam.session', 'partner_id', string='KAM Sessions')
    kam_initiative_ids = fields.One2many('polo.kam.initiative', 'partner_id', string='KAM Initiatives')
    kam_handoff_ids = fields.One2many('polo.kam.handoff', 'partner_id', string='ABC/OM Handoffs')
    kam_prospection_ids = fields.One2many('polo.kam.prospection', 'partner_id', string='Prospections')

    def _compute_gam_rollups(self):
        """Roll up subsidiaries, countries, open pipeline, initiatives, contracts & whitespace across hierarchy."""
        Partner = self.env['res.partner']
        Lead = self.env['crm.lead'] if 'crm.lead' in self.env else None
        can_read_lead = bool(Lead is not None and Lead.has_access('read'))

        KamInit = self.env['polo.kam.initiative'] if 'polo.kam.initiative' in self.env else None
        can_read_init = bool(KamInit is not None and KamInit.has_access('read'))

        Contract = self.env['polo.contract.agreement'] if 'polo.contract.agreement' in self.env else None
        can_read_contract = bool(Contract is not None and Contract.has_access('read'))

        CrossSell = self.env['polo.cross.sell'] if 'polo.cross.sell' in self.env else None
        can_read_cross_sell = bool(CrossSell is not None and CrossSell.has_access('read'))

        for partner in self:
            if not partner.id or isinstance(partner.id, models.NewId):
                partner.global_subsidiary_count = 0
                partner.global_open_pipeline_micros = 0
                partner.global_open_pipeline_display = 0.0
                partner.global_open_initiatives_count = 0
                partner.global_active_contracts_count = 0
                partner.global_whitespace_arr_micros = 0
                partner.global_countries_summary = ''
                continue

            descendants = Partner.search([
                ('id', 'child_of', partner.id),
                ('is_company', '=', True),
                ('active', '=', True),
            ])
            subsidiaries = descendants - partner
            entities = partner | subsidiaries
            entity_ids = entities.ids

            partner.global_subsidiary_count = len(subsidiaries)
            country_codes = sorted({
                p.country_id.code
                for p in entities
                if p.country_id and p.country_id.code
            })
            partner.global_countries_summary = ', '.join(country_codes)

            pipeline_micros = 0
            if can_read_lead and entity_ids:
                opps = Lead.search([
                    ('type', '=', 'opportunity'),
                    ('active', '=', True),
                    '|',
                    ('partner_id', 'in', entity_ids),
                    ('partner_id.commercial_partner_id', 'in', entity_ids),
                ])
                for opp in opps:
                    is_closed = bool(
                        (opp.stage_id and (opp.stage_id.is_won or getattr(opp.stage_id, 'is_lost', False)))
                        or getattr(opp, 'stage_key', False) in ('closed_won', 'closed_lost')
                    )
                    if is_closed:
                        continue
                    val_micros = int(getattr(opp, 'value_micros', 0) or 0)
                    pipeline_micros += val_micros if val_micros else monetary_to_micros(opp.expected_revenue or 0.0)

            partner.global_open_pipeline_micros = pipeline_micros
            partner.global_open_pipeline_display = micros_to_monetary(pipeline_micros)

            if can_read_init and entity_ids:
                partner.global_open_initiatives_count = KamInit.search_count([
                    ('partner_id', 'in', entity_ids),
                    ('active', '=', True),
                    ('stage', 'in', ('initiative', 'lead')),
                ])
            else:
                partner.global_open_initiatives_count = 0

            if can_read_contract and entity_ids:
                partner.global_active_contracts_count = Contract.search_count([
                    ('partner_id', 'in', entity_ids),
                    ('active', '=', True),
                    ('status', '=', 'active'),
                ])
            else:
                partner.global_active_contracts_count = 0

            if can_read_cross_sell and entity_ids:
                cross_sells = CrossSell.search([
                    ('partner_id', 'in', entity_ids),
                    ('active', '=', True),
                    ('status', 'in', ('open', 'in_progress')),
                ])
                partner.global_whitespace_arr_micros = sum(
                    int(cs.estimated_value_micros or 0) for cs in cross_sells
                )
            else:
                partner.global_whitespace_arr_micros = 0

    @api.model_create_multi
    def create(self, vals_list):
        subsidiary_addr_overrides = []
        address_keys = ('country_id', 'state_id', 'city', 'street', 'street2', 'zip')
        for idx, vals in enumerate(vals_list):
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
            if vals.get('is_company') and vals.get('parent_id'):
                explicit_addr = {k: vals[k] for k in address_keys if k in vals and vals[k]}
                if explicit_addr:
                    subsidiary_addr_overrides.append((idx, explicit_addr))
        records = super().create(vals_list)
        # Odoo's _fields_sync copies parent address onto child type='contact' records;
        # restore explicitly specified legal-entity jurisdiction on subsidiary companies.
        for idx, explicit_addr in subsidiary_addr_overrides:
            rec = records[idx]
            diff = {
                k: v for k, v in explicit_addr.items()
                if (rec[k].id if hasattr(rec[k], 'id') else rec[k]) != v
            }
            if diff:
                rec.write(diff)
        return records

    def write(self, vals):
        vals = dict(vals)
        if 'active' in vals:
            if not vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = fields.Datetime.now()
            elif vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = False
        return super().write(vals)
