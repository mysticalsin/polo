# -*- coding: utf-8 -*-
from odoo import api, fields, models

ASSESSMENT_STATUSES = [
    ('ASSESSED', 'Assessed'),
    ('UNAVAILABLE', 'Unavailable (Unknown != Bad)'),
    ('PENDING', 'Pending'),
]

RFP_RISK_LEVELS = [
    ('low', 'Low'),
    ('medium', 'Medium'),
    ('high', 'High'),
    ('critical', 'Critical'),
]


class PoloRfpRequirement(models.Model):
    _name = 'polo.rfp.requirement'
    _description = 'Polo Extracted RFP Requirement'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'is_mandatory desc, priority desc, id asc'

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
    bid_document_id = fields.Many2one(
        'polo.bid.document',
        string='Bid Document',
        ondelete='set null',
        index=True,
    )
    document_version_id = fields.Many2one(
        'polo.document.version',
        string='Document Version',
        ondelete='set null',
        index=True,
    )
    source_chunk_id = fields.Many2one(
        'polo.source.chunk',
        string='Source Chunk',
        ondelete='set null',
        index=True,
    )
    external_ref = fields.Char(string='RFP Clause / Section Ref', index=True)
    text = fields.Text(string='Requirement Text', required=True)
    requirement_type = fields.Char(string='Requirement Type', default='functional', index=True)
    is_mandatory = fields.Boolean(string='Mandatory', default=True, index=True)
    priority = fields.Selection(
        selection=RFP_RISK_LEVELS,
        string='Priority',
        default='medium',
        required=True,
    )
    status = fields.Selection(
        selection=[
            ('suggested', 'Suggested'),
            ('accepted', 'Accepted'),
            ('in_progress', 'In Progress'),
            ('answered', 'Answered'),
            ('waived', 'Waived'),
            ('rejected', 'Rejected'),
            ('blocked', 'Blocked'),
        ],
        string='Status',
        default='suggested',
        required=True,
        index=True,
    )
    confidence_bps = fields.Integer(string='Confidence (bps 0-10000)')
    assessment_status = fields.Selection(
        selection=ASSESSMENT_STATUSES,
        string='Assessment Status',
        default='PENDING',
        required=True,
    )
    owner_id = fields.Many2one('res.users', string='Owner')
    due_date = fields.Date(string='Due Date')
    metadata_json = fields.Text(string='Metadata (JSON)', default='{}')
    compliance_row_ids = fields.One2many(
        'polo.compliance.row',
        'requirement_id',
        string='Compliance Row',
    )


class PoloComplianceRow(models.Model):
    _name = 'polo.compliance.row'
    _description = 'Polo RFP Compliance Matrix Row (Human / Accepted BidFact Controlled)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'id asc'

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
    requirement_id = fields.Many2one(
        'polo.rfp.requirement',
        string='Requirement',
        required=True,
        ondelete='cascade',
        index=True,
    )
    owner_id = fields.Many2one('res.users', string='Owner')
    status = fields.Selection(
        selection=[
            ('open', 'Open'),
            ('in_progress', 'In Progress'),
            ('ready_for_review', 'Ready for Review'),
            ('approved', 'Approved'),
            ('blocked', 'Blocked'),
            ('waived', 'Waived'),
        ],
        string='Row Status',
        default='open',
        required=True,
        index=True,
    )
    risk_level = fields.Selection(
        selection=RFP_RISK_LEVELS,
        string='Risk Level',
        default='medium',
        required=True,
    )
    response_status = fields.Selection(
        selection=[
            ('COMPLIANT', 'Compliant'),
            ('PARTIAL', 'Partially Compliant'),
            ('NON_COMPLIANT', 'Non-Compliant'),
            ('NOT_APPLICABLE', 'Not Applicable'),
            ('PENDING', 'Pending'),
        ],
        string='Compliance Verdict',
        default='PENDING',
    )
    answer_draft = fields.Text(string='Answer Draft')
    confidence_bps = fields.Integer(string='Confidence (bps 0-10000)')
    assessment_status = fields.Selection(
        selection=ASSESSMENT_STATUSES,
        string='Assessment Status',
        default='PENDING',
        required=True,
    )
    evidence_json = fields.Text(string='Evidence Summary (JSON)', default='[]')
    citations_json = fields.Text(string='Citations (JSON)', default='[]')
    due_date = fields.Date(string='Due Date')
    approved_at = fields.Datetime(string='Approved At')
    approver_id = fields.Many2one('res.users', string='Approver')
    last_human_edit_at = fields.Datetime(
        string='Last Human Edit At',
        readonly=True,
        index=True,
        help='Tracks direct human edits for optimistic concurrency checks when accepting a BidFact.',
    )

    _sql_constraints = [
        (
            'polo_compliance_row_req_uniq',
            'UNIQUE (company_id, requirement_id)',
            'Only one compliance matrix row is allowed per requirement.',
        ),
    ]

    def write(self, vals):
        vals = dict(vals)
        # Stamp last_human_edit_at whenever a human edits answer_draft or response_status directly
        # (not when BidFact.accept_fact() promotes an accepted proposal).
        if (
            not self.env.context.get('polo_bidfact_apply')
            and ('answer_draft' in vals or 'response_status' in vals)
            and 'last_human_edit_at' not in vals
        ):
            vals['last_human_edit_at'] = fields.Datetime.now()
        return super().write(vals)


class PoloReviewIssue(models.Model):
    _name = 'polo.review.issue'
    _description = 'Polo RFP Review Issue & Risk Register Item'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'severity desc, create_date desc, id desc'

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
    proposal_id = fields.Many2one(
        'polo.proposal',
        string='Proposal',
        ondelete='set null',
        index=True,
    )
    requirement_id = fields.Many2one(
        'polo.rfp.requirement',
        string='Requirement',
        ondelete='set null',
        index=True,
    )
    source_chunk_id = fields.Many2one(
        'polo.source.chunk',
        string='Source Chunk',
        ondelete='set null',
        index=True,
    )
    category = fields.Char(string='Issue Category', required=True, default='compliance_gap', index=True)
    issue_origin = fields.Selection(
        selection=[
            ('rfp_review', 'RFP Review'),
            ('risk_register', 'Risk Register'),
        ],
        string='Origin',
        default='rfp_review',
        required=True,
    )
    severity = fields.Selection(
        selection=RFP_RISK_LEVELS,
        string='Severity',
        default='medium',
        required=True,
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('open', 'Open'),
            ('acknowledged', 'Acknowledged'),
            ('in_progress', 'In Progress'),
            ('resolved', 'Resolved'),
            ('waived', 'Waived'),
        ],
        string='Status',
        default='open',
        required=True,
        index=True,
    )
    title = fields.Char(string='Title', required=True)
    description = fields.Text(string='Description', required=True)
    recommendation = fields.Text(string='Mitigation / Recommendation')
    owner_id = fields.Many2one('res.users', string='Owner')
    resolved_at = fields.Datetime(string='Resolved At')

    def action_resolve(self):
        return self.write({'status': 'resolved', 'resolved_at': fields.Datetime.now()})

    def action_waive(self, reason=None, approval_request_id=None):
        """Waive a review issue: requires human Manager/Admin + >=30-char justification."""
        from odoo.exceptions import AccessError, ValidationError
        from odoo.addons.polo_core.models.mixins import assert_human_actor

        user = assert_human_actor(
            self.env,
            'Waiving RFP review issues strictly requires an authenticated human Manager or Admin.',
        )
        if not (
            self.env.su
            or user.has_group('polo_core.group_polo_manager')
            or user.has_group('polo_core.group_polo_admin')
        ):
            raise AccessError(
                'Only Polo Managers or Administrators may waive RFP review issues.'
            )
        for rec in self:
            justification = (reason or rec.recommendation or '').strip()
            if len(justification) < 30:
                raise ValidationError(
                    'Waiving an RFP review issue requires a written justification of at least 30 characters.'
                )
            if rec.severity == 'critical' and not self.env.su:
                settings = self.env['polo.org.settings'].sudo().search(
                    [('company_id', '=', rec.company_id.id)], limit=1
                )
                if settings and settings.require_dual_control:
                    if not approval_request_id:
                        raise AccessError(
                            '4-Eyes dual control required: waiving a critical review issue requires '
                            "an approved polo.approval.request (action_type='review_issue.waive_critical')."
                        )
                    req = self.env['polo.approval.request'].browse(int(approval_request_id)).exists()
                    if not req:
                        raise ValidationError('Specified 4-Eyes approval request not found.')
                    req.consume_for_execution('review_issue.waive_critical', rec.company_id.id)
            rec.write({
                'status': 'waived',
                'recommendation': justification,
                'resolved_at': fields.Datetime.now(),
            })
            self.env['polo.audit.log'].sudo().record(
                company_id=rec.company_id.id,
                actor_user_id=user.id,
                action='review_issue.waived',
                model_name=rec._name,
                res_id=rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={'severity': rec.severity, 'reason': justification},
            )
        return True
