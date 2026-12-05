# -*- coding: utf-8 -*-
from odoo import api, fields, models
from odoo.exceptions import UserError

from .polo_rfp_requirement import ASSESSMENT_STATUSES


class PoloProposal(models.Model):
    _name = 'polo.proposal'
    _description = 'Polo RFP Proposal Document'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin', 'mail.thread', 'mail.activity.mixin']
    _order = 'create_date desc, id desc'

    workspace_id = fields.Many2one(
        'polo.bid.workspace',
        string='Bid Workspace',
        ondelete='cascade',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        ondelete='set null',
        index=True,
    )
    name = fields.Char(string='Proposal Title', required=True, tracking=True)
    status = fields.Selection(
        selection=[
            ('draft', 'Draft'),
            ('review', 'In Review'),
            ('approved', 'Approved'),
            ('submitted', 'Submitted'),
            ('won', 'Won'),
            ('lost', 'Lost'),
        ],
        string='Status',
        required=True,
        default='draft',
        tracking=True,
        index=True,
    )
    version = fields.Char(string='Version', default='1.0')
    owner_id = fields.Many2one(
        'res.users',
        string='Owner',
        default=lambda self: self.env.user,
        tracking=True,
    )
    compliance_score = fields.Float(string='Compliance Score (%)')
    due_date = fields.Date(string='Submission Due Date', index=True)
    approved_at = fields.Datetime(string='Approved At', readonly=True)
    approved_by_id = fields.Many2one('res.users', string='Approved By', readonly=True)
    human_review_required = fields.Boolean(string='Human Review Required', default=True)
    compiled_content = fields.Text(string='Compiled Proposal Content')
    compiled_at = fields.Datetime(string='Compiled At', readonly=True)
    qa_score_bps = fields.Integer(string='QA Score (bps 0-10000)')
    qa_reviewed_at = fields.Datetime(string='QA Reviewed At')
    qa_issues_json = fields.Text(string='QA Issues (JSON)', default='[]')
    qa_assessment_status = fields.Selection(
        selection=ASSESSMENT_STATUSES,
        string='QA Assessment Status',
        required=True,
        default='PENDING',
    )
    section_ids = fields.One2many('polo.proposal.section', 'proposal_id', string='Sections')
    review_issue_ids = fields.One2many('polo.review.issue', 'proposal_id', string='Review Issues')

    def action_compile_sections(self):
        for prop in self:
            ordered = prop.section_ids.filtered('active').sorted('sequence')
            compiled = '\n\n'.join(
                f'## {sec.title}\n\n{sec.content or ""}' for sec in ordered
            )
            prop.write({
                'compiled_content': compiled,
                'compiled_at': fields.Datetime.now(),
            })
        return True


class PoloProposalSection(models.Model):
    _name = 'polo.proposal.section'
    _description = 'Polo Collaborative Proposal Section'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'proposal_id, sequence asc, id asc'

    proposal_id = fields.Many2one(
        'polo.proposal',
        string='Proposal',
        required=True,
        ondelete='cascade',
        index=True,
    )
    section_key = fields.Char(string='Section Key', required=True, index=True)
    title = fields.Char(string='Section Title', required=True)
    content = fields.Text(string='Section Content (Markdown / HTML)')
    word_count = fields.Integer(
        string='Word Count',
        compute='_compute_word_count',
        store=True,
    )
    ai_drafted = fields.Boolean(string='AI Drafted', default=False)
    human_reviewed = fields.Boolean(string='Human Reviewed', default=False)
    sequence = fields.Integer(string='Order', default=10)
    is_required = fields.Boolean(string='Required Section', default=True)

    _sql_constraints = [
        (
            'polo_proposal_section_key_uniq',
            'UNIQUE (proposal_id, section_key)',
            'Section key must be unique per proposal.',
        ),
    ]

    @api.depends('content')
    def _compute_word_count(self):
        for rec in self:
            rec.word_count = len((rec.content or '').split())


class PoloSubmissionPackage(models.Model):
    _name = 'polo.submission.package'
    _description = 'Polo Lockable RFP Submission Package'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    workspace_id = fields.Many2one(
        'polo.bid.workspace',
        string='Bid Workspace',
        ondelete='cascade',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        ondelete='set null',
        index=True,
    )
    name = fields.Char(string='Package Name', required=True)
    status = fields.Selection(
        selection=[
            ('draft', 'Draft'),
            ('locked', 'Locked'),
            ('submitted', 'Submitted'),
            ('accepted', 'Accepted'),
            ('rejected', 'Rejected'),
            ('archived', 'Archived'),
        ],
        string='Status',
        required=True,
        default='draft',
        index=True,
    )
    contents_json = fields.Text(string='Manifest Contents (JSON)', default='[]')
    receipt_json = fields.Text(string='Submission Receipt (JSON)')
    metadata_json = fields.Text(string='Metadata (JSON)', default='{}')
    locked_at = fields.Datetime(string='Locked At', readonly=True)
    submitted_at = fields.Datetime(string='Submitted At', readonly=True)

    def write(self, vals):
        for rec in self:
            if rec.status == 'locked' and 'contents_json' in vals:
                raise UserError('Cannot modify contents_json once submission package is locked.')
        return super().write(vals)

    def action_lock(self):
        return self.write({'status': 'locked', 'locked_at': fields.Datetime.now()})

    def action_mark_submitted(self):
        return self.write({'status': 'submitted', 'submitted_at': fields.Datetime.now()})
