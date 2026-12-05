# -*- coding: utf-8 -*-
from odoo import api, fields, models


class PoloMemosTrace(models.Model):
    _name = 'polo.memos.trace'
    _description = 'Polo MemOS L1 Episodic Trace'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'create_date desc, id desc'

    tier = fields.Selection(
        selection=[
            ('l1', 'L1 - Episodic Trace'),
            ('l2', 'L2 - Policy Distillation'),
            ('l3', 'L3 - World Model Belief'),
        ],
        string='MemOS Tier',
        required=True,
        default='l1',
        index=True,
    )
    module = fields.Char(string='Module', required=True, index=True)
    entity_model = fields.Char(string='Entity Model', required=True, index=True)
    entity_res_id = fields.Integer(string='Entity Record ID', index=True)
    entity_legacy_uuid = fields.Char(string='Entity Legacy UUID', size=36, index=True)
    action = fields.Char(string='Action', required=True, index=True)
    user_id = fields.Many2one('res.users', string='Actor User', ondelete='set null')
    payload_json = fields.Text(string='Payload (JSON)', required=True, default='{}')
    metadata_json = fields.Text(string='Metadata (JSON)', default='{}')
    hindsight_bank_id = fields.Char(
        string='Hindsight Bank ID',
        index=True,
        compute='_compute_hindsight_bank_id',
        store=True,
    )
    hindsight_document_id = fields.Char(
        string='Hindsight Document ID',
        index=True,
    )
    hindsight_sync_state = fields.Selection(
        selection=[
            ('pending', 'Pending'),
            ('retained', 'Retained'),
            ('skipped_tier_d', 'Skipped (NDA Tier-D / Opt-Out)'),
            ('erased_gdpr', 'Erased (GDPR Art. 17)'),
            ('error', 'Sync Error'),
        ],
        string='Hindsight Sync State',
        default='pending',
        index=True,
    )

    @api.model
    def get_hindsight_bank_id(self, company=None):
        """Return canonical per-company Hindsight memory bank ID."""
        if isinstance(company, int):
            target = self.env['res.company'].sudo().browse(company)
        else:
            target = (company or self.env.company).sudo()
        return f"polo-org-{target.legacy_uuid or target.id}"

    @api.depends('company_id', 'company_id.legacy_uuid')
    def _compute_hindsight_bank_id(self):
        for rec in self:
            if rec.company_id:
                rec.hindsight_bank_id = self.get_hindsight_bank_id(rec.company_id)
            else:
                rec.hindsight_bank_id = False


class PoloMemosPolicy(models.Model):
    _name = 'polo.memos.policy'
    _description = 'Polo MemOS L2 Distilled Policy'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'confidence_bps desc, key, id'

    key = fields.Char(string='Policy Key', required=True, index=True)
    category = fields.Char(string='Category', required=True, index=True)
    scope_type = fields.Char(string='Scope Type', default='org', index=True)
    scope_res_id = fields.Integer(string='Scope Record ID')
    scope_legacy_uuid = fields.Char(string='Scope Legacy UUID', size=36)
    insight = fields.Text(string='Distilled Policy Insight', required=True)
    confidence_bps = fields.Integer(string='Confidence (bps 0-10000)', default=5000)
    evidence_json = fields.Text(string='Supporting Evidence (JSON)', default='{}')
    source_trace_ids = fields.Many2many(
        'polo.memos.trace',
        'polo_memos_policy_trace_rel',
        'policy_id',
        'trace_id',
        string='Source L1 Traces',
    )
    hindsight_directive_id = fields.Char(
        string='Hindsight Directive ID',
        index=True,
    )

    _sql_constraints = [
        (
            'polo_memos_policy_key_company_uniq',
            'UNIQUE (company_id, key)',
            'MemOS policy key must be unique per company.',
        ),
    ]


class PoloMemosWorldModel(models.Model):
    _name = 'polo.memos.world.model'
    _description = 'Polo MemOS L3 Expiring World Model Belief'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'relevance_bps desc, domain, key, id'

    domain = fields.Char(string='Belief Domain', required=True, index=True)
    key = fields.Char(string='Belief Key', required=True, index=True)
    value_json = fields.Text(string='Belief Value (JSON)', required=True, default='{}')
    trend = fields.Selection(
        selection=[
            ('rising', 'Rising'),
            ('stable', 'Stable'),
            ('declining', 'Declining'),
        ],
        string='Trend',
        default='stable',
    )
    relevance_bps = fields.Integer(string='Relevance (bps 0-10000)', default=5000)
    expires_at = fields.Datetime(string='Expires At (UTC)', required=True, index=True)
    hindsight_mental_model_id = fields.Char(
        string='Hindsight Mental Model ID',
        index=True,
    )

    _sql_constraints = [
        (
            'polo_memos_world_domain_key_uniq',
            'UNIQUE (company_id, domain, key)',
            'World model key must be unique per company and domain.',
        ),
    ]

    @api.model
    def get_active_beliefs(self, domain_name=None, company_id=None):
        """Return unexpired active L3 world model beliefs."""
        target_company_id = company_id or self.env.company.id
        search_domain = [
            ('company_id', '=', target_company_id),
            ('active', '=', True),
            ('expires_at', '>', fields.Datetime.now()),
        ]
        if domain_name:
            search_domain.append(('domain', '=', domain_name))
        return self.search(search_domain)
