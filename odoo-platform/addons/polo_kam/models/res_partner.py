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
    deleted_at = fields.Datetime(string='Deleted At', readonly=True, copy=False)

    kam_consultant_ids = fields.One2many('polo.kam.consultant', 'partner_id', string='KAM Consultants')
    kam_session_ids = fields.One2many('polo.kam.session', 'partner_id', string='KAM Sessions')
    kam_initiative_ids = fields.One2many('polo.kam.initiative', 'partner_id', string='KAM Initiatives')
    kam_handoff_ids = fields.One2many('polo.kam.handoff', 'partner_id', string='ABC/OM Handoffs')
    kam_prospection_ids = fields.One2many('polo.kam.prospection', 'partner_id', string='Prospections')

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_res_partner_co_gam_kam_active
                ON res_partner (company_id, is_global_account, account_tier, top_account_rank)
                WHERE active = TRUE AND is_company = TRUE;
            CREATE INDEX IF NOT EXISTS idx_res_partner_parent_id_co
                ON res_partner (parent_id, company_id)
                WHERE active = TRUE AND is_company = TRUE;
            """
        )

    def _fields_sync(self, values):
        """Prevent Odoo from copying holding-company HQ address/country onto is_company=True subsidiaries
        on BOTH create() and write() (fixes ONT-01 jurisdiction corruption)."""
        for partner in self:
            if partner.is_company:
                if values.get('parent_id'):
                    partner.sudo()._commercial_sync_from_company()
                partner._children_sync(values)
            else:
                super(ResPartnerKam, partner)._fields_sync(values)

    def _children_sync(self, values):
        """Propagate parent HQ address changes ONLY to individual contacts (is_company=False),
        never overwriting regional subsidiary legal-entity jurisdictions."""
        address_fields = self._address_fields()
        has_addr = any(field in values for field in address_fields)
        for partner in self:
            if not partner.child_ids:
                continue
            if partner.commercial_partner_id == partner:
                fields_to_sync = values.keys() & partner._commercial_fields()
                if fields_to_sync:
                    partner.sudo()._commercial_sync_to_children(fields_to_sync)
            if has_addr:
                contacts = partner.child_ids.filtered(
                    lambda c: c.type == 'contact' and not c.is_company
                )
                if contacts:
                    contacts.update_address(values)

    def _compute_gam_rollups(self):
        """Batched GAM hierarchy rollups in <= 6 constant SQL queries regardless of recordset size N
        (eliminates the 5N+1 query storm across 1 parent_path lookup + 4 batched _read_group calls)."""
        real_partners = self.filtered(lambda p: p.id and not isinstance(p.id, models.NewId))
        for partner in self - real_partners:
            partner.global_subsidiary_count = 0
            partner.global_open_pipeline_micros = 0
            partner.global_open_pipeline_display = 0.0
            partner.global_open_initiatives_count = 0
            partner.global_active_contracts_count = 0
            partner.global_whitespace_arr_micros = 0
            partner.global_countries_summary = ''

        if not real_partners:
            return

        cr = self.env.cr
        root_ids = real_partners.ids
        allowed_cids = list(
            set(self.env.companies.ids)
            | ({self.env.company.id} if self.env.company else set())
        )
        restrict_co = not self.env.su and bool(allowed_cids)

        # 1. Single PostgreSQL recursive CTE over parent_id + res_country (1 SQL!)
        if restrict_co:
            cr.execute(
                """
                WITH RECURSIVE tree AS (
                    SELECT p.id AS root_id, p.id AS entity_id, p.is_company, p.country_id,
                           ARRAY[p.id] AS visited
                    FROM res_partner p
                    WHERE p.id = ANY(%s)
                      AND (p.company_id IS NULL OR p.company_id = ANY(%s))
                    UNION ALL
                    SELECT t.root_id, c.id AS entity_id, c.is_company, c.country_id,
                           t.visited || c.id
                    FROM res_partner c
                    JOIN tree t ON c.parent_id = t.entity_id
                    WHERE c.is_company = TRUE
                      AND c.active = TRUE
                      AND (c.company_id IS NULL OR c.company_id = ANY(%s))
                      AND NOT (c.id = ANY(t.visited))
                )
                SELECT DISTINCT t.root_id, t.entity_id, t.is_company, co.code
                FROM tree t
                LEFT JOIN res_country co ON co.id = t.country_id
                """,
                (root_ids, allowed_cids, allowed_cids),
            )
        else:
            cr.execute(
                """
                WITH RECURSIVE tree AS (
                    SELECT p.id AS root_id, p.id AS entity_id, p.is_company, p.country_id,
                           ARRAY[p.id] AS visited
                    FROM res_partner p
                    WHERE p.id = ANY(%s)
                    UNION ALL
                    SELECT t.root_id, c.id AS entity_id, c.is_company, c.country_id,
                           t.visited || c.id
                    FROM res_partner c
                    JOIN tree t ON c.parent_id = t.entity_id
                    WHERE c.is_company = TRUE
                      AND c.active = TRUE
                      AND NOT (c.id = ANY(t.visited))
                )
                SELECT DISTINCT t.root_id, t.entity_id, t.is_company, co.code
                FROM tree t
                LEFT JOIN res_country co ON co.id = t.country_id
                """,
                (root_ids,),
            )

        entity_info = {}
        root_to_entities = {rid: {rid} for rid in root_ids}
        root_to_subsidiaries = {rid: set() for rid in root_ids}

        for rid, eid, is_co, ccode in cr.fetchall():
            entity_info[eid] = (bool(is_co), ccode or '')
            if rid in root_to_entities:
                root_to_entities[rid].add(eid)
                if eid != rid and is_co:
                    root_to_subsidiaries[rid].add(eid)

        union_entity_ids = sorted({eid for eids in root_to_entities.values() for eid in eids})

        # 2. Single indexed SQL for open CRM pipeline across all entities & their contacts (1 SQL!)
        pipeline_by_entity = {}
        Lead = self.env['crm.lead'] if 'crm.lead' in self.env else None
        if Lead is not None and Lead.has_access('read') and union_entity_ids:
            cr.execute(
                """
                SELECT
                    CASE WHEN l.partner_id = ANY(%s) THEN l.partner_id
                         ELSE p.commercial_partner_id
                    END AS target_eid,
                    SUM(
                        CASE WHEN COALESCE(l.value_micros, 0) <> 0
                             THEN l.value_micros
                             ELSE ROUND(COALESCE(l.expected_revenue, 0)::numeric * 1000000)::bigint
                        END
                    ) AS total_micros
                FROM crm_lead l
                LEFT JOIN res_partner p ON p.id = l.partner_id
                LEFT JOIN crm_stage s ON s.id = l.stage_id
                WHERE l.type = 'opportunity'
                  AND l.active = TRUE
                  AND COALESCE(l.stage_key, '') NOT IN ('closed_won', 'closed_lost')
                  AND (l.stage_id IS NULL OR (COALESCE(s.is_won, FALSE) = FALSE AND COALESCE(s.is_lost, FALSE) = FALSE))
                  AND (l.partner_id = ANY(%s) OR p.commercial_partner_id = ANY(%s))
                  AND (NOT %s OR l.company_id IS NULL OR l.company_id = ANY(%s))
                GROUP BY 1
                """,
                (union_entity_ids, union_entity_ids, union_entity_ids, bool(restrict_co), allowed_cids or [0]),
            )
            for eid, val_sum in cr.fetchall():
                if eid:
                    pipeline_by_entity[eid] = int(val_sum or 0)

        # 3. Single SQL for Open KAM Initiatives (1 SQL!)
        inits_by_entity = {}
        KamInit = self.env['polo.kam.initiative'] if 'polo.kam.initiative' in self.env else None
        if KamInit is not None and KamInit.has_access('read') and union_entity_ids:
            cr.execute(
                """
                SELECT partner_id, COUNT(*)
                FROM polo_kam_initiative
                WHERE partner_id = ANY(%s)
                  AND active = TRUE
                  AND stage IN ('initiative', 'lead')
                  AND (NOT %s OR company_id = ANY(%s))
                GROUP BY partner_id
                """,
                (union_entity_ids, bool(restrict_co), allowed_cids or [0]),
            )
            inits_by_entity = {r[0]: int(r[1] or 0) for r in cr.fetchall() if r[0]}

        # 4. Single SQL for Active Contracts (1 SQL!)
        contracts_by_entity = {}
        Contract = self.env['polo.contract.agreement'] if 'polo.contract.agreement' in self.env else None
        if Contract is not None and Contract.has_access('read') and union_entity_ids:
            cr.execute(
                """
                SELECT partner_id, COUNT(*)
                FROM polo_contract_agreement
                WHERE partner_id = ANY(%s)
                  AND active = TRUE
                  AND status = 'active'
                  AND (NOT %s OR company_id = ANY(%s))
                GROUP BY partner_id
                """,
                (union_entity_ids, bool(restrict_co), allowed_cids or [0]),
            )
            contracts_by_entity = {r[0]: int(r[1] or 0) for r in cr.fetchall() if r[0]}

        # 5. Single SQL for Cross-Sell Whitespace ARR (1 SQL!)
        whitespace_by_entity = {}
        CrossSell = self.env['polo.cross.sell'] if 'polo.cross.sell' in self.env else None
        if CrossSell is not None and CrossSell.has_access('read') and union_entity_ids:
            cr.execute(
                """
                SELECT partner_id, COALESCE(SUM(estimated_value_micros), 0)
                FROM polo_cross_sell
                WHERE partner_id = ANY(%s)
                  AND active = TRUE
                  AND status IN ('open', 'in_progress')
                  AND (NOT %s OR company_id = ANY(%s))
                GROUP BY partner_id
                """,
                (union_entity_ids, bool(restrict_co), allowed_cids or [0]),
            )
            whitespace_by_entity = {r[0]: int(r[1] or 0) for r in cr.fetchall() if r[0]}

        for partner in real_partners:
            entities = root_to_entities.get(partner.id, {partner.id})
            subs = root_to_subsidiaries.get(partner.id, set())
            partner.global_subsidiary_count = len(subs)
            country_codes = sorted({
                entity_info[eid][1]
                for eid in entities
                if eid in entity_info and entity_info[eid][1]
            })
            partner.global_countries_summary = ', '.join(country_codes)
            pipeline_micros = sum(pipeline_by_entity.get(eid, 0) for eid in entities)
            partner.global_open_pipeline_micros = pipeline_micros
            partner.global_open_pipeline_display = micros_to_monetary(pipeline_micros)
            partner.global_open_initiatives_count = sum(inits_by_entity.get(eid, 0) for eid in entities)
            partner.global_active_contracts_count = sum(contracts_by_entity.get(eid, 0) for eid in entities)
            partner.global_whitespace_arr_micros = sum(whitespace_by_entity.get(eid, 0) for eid in entities)

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
        return super().create(vals_list)

    def write(self, vals):
        vals = dict(vals)
        if 'active' in vals:
            if not vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = fields.Datetime.now()
            elif vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = False
        return super().write(vals)
