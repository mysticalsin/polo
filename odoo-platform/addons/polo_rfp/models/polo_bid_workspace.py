# -*- coding: utf-8 -*-
from odoo import api, fields, models


class PoloBidWorkspace(models.Model):
    _name = 'polo.bid.workspace'
    _description = 'Polo Bid & RFP Collaboration Workspace'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin', 'mail.thread', 'mail.activity.mixin']
    _order = 'create_date desc, id desc'

    name = fields.Char(string='Workspace Name', required=True, tracking=True)
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        required=True,
        ondelete='cascade',
        index=True,
    )
    owner_id = fields.Many2one(
        'res.users',
        string='Bid Manager',
        default=lambda self: self.env.user,
        tracking=True,
    )
    status = fields.Selection(
        selection=[
            ('intake', 'Intake'),
            ('extracting', 'Extracting'),
            ('drafting', 'Drafting'),
            ('in_review', 'In Review'),
            ('approved', 'Approved'),
            ('submitted', 'Submitted'),
            ('archived', 'Archived'),
        ],
        string='Workspace Status',
        default='intake',
        required=True,
        tracking=True,
        index=True,
    )
    summary = fields.Text(string='Executive Summary')
    document_ids = fields.One2many('polo.bid.document', 'workspace_id', string='Bid Documents')
    orchestration_ids = fields.One2many('polo.rfp.orchestration', 'workspace_id', string='RFP Orchestrations')
    proposal_ids = fields.One2many('polo.proposal', 'workspace_id', string='Proposals')
    bid_fact_ids = fields.One2many('polo.bid.fact', 'workspace_id', string='Bid Facts')

    has_tier_d_document = fields.Boolean(
        string='Contains Tier-D (No AI) Document',
        compute='_compute_has_tier_d_document',
        store=True,
    )

    @api.depends('document_ids.nda_tier', 'document_ids.active')
    def _compute_has_tier_d_document(self):
        for rec in self:
            rec.has_tier_d_document = any(
                doc.active and (not doc.nda_tier or doc.nda_tier == 'tier_d_no_ai')
                for doc in rec.document_ids
            )

    def assert_ai_allowed(self):
        """Fail-closed workspace check: block AI if ANY active document is Tier-D or unclassified."""
        for rec in self:
            for doc in rec.document_ids.filtered('active'):
                doc.assert_ai_allowed()
        return True


class CrmLeadRfpExt(models.Model):
    _inherit = 'crm.lead'

    workspace_ids = fields.One2many('polo.bid.workspace', 'lead_id', string='RFP Workspaces')
    workspace_count = fields.Integer(
        string='RFP Workspace Count',
        compute='_compute_workspace_count',
    )

    @api.depends('workspace_ids')
    def _compute_workspace_count(self):
        counts = {}
        real_ids = [r.id for r in self if r.id and not isinstance(r.id, models.NewId)]
        if real_ids:
            for lead, cnt in self.env['polo.bid.workspace']._read_group(
                [('lead_id', 'in', real_ids)],
                groupby=['lead_id'],
                aggregates=['__count'],
            ):
                if lead:
                    counts[lead.id] = int(cnt or 0)
        for rec in self:
            rec.workspace_count = counts.get(rec.id, 0)
