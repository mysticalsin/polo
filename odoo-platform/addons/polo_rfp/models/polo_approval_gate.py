# -*- coding: utf-8 -*-
from odoo import fields, models
from odoo.exceptions import AccessError, UserError, ValidationError

from odoo.addons.polo_core.models.mixins import assert_human_actor

BLOCKING_SEVERITIES = ('high', 'critical')
UNRESOLVED_ISSUE_STATUSES = ('open', 'acknowledged', 'in_progress')

_APPROVAL_GATE_TOKEN = object()


class PoloApprovalGate(models.Model):
    _name = 'polo.approval.gate'
    _description = 'Polo Human-in-the-Loop RFP Approval Gate (Gate 1 & Gate 2)'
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
    orchestration_id = fields.Many2one(
        'polo.rfp.orchestration',
        string='RFP Orchestration',
        ondelete='cascade',
        index=True,
    )
    proposal_id = fields.Many2one(
        'polo.proposal',
        string='Proposal',
        ondelete='set null',
        index=True,
    )
    bid_document_id = fields.Many2one(
        'polo.bid.document',
        string='Bid Document',
        ondelete='set null',
        index=True,
    )
    locked_version_id = fields.Many2one(
        'polo.document.version',
        string='Locked Document Version',
        ondelete='set null',
    )
    gate_key = fields.Selection(
        selection=[
            ('approve_drafting', 'Gate 1 — Approve Drafting Plan'),
            ('rfp_approve', 'Gate 2 — Final RFP & Compliance Approval'),
        ],
        string='Approval Gate',
        required=True,
        default='approve_drafting',
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('pending', 'Pending'),
            ('approved', 'Approved'),
            ('rejected', 'Rejected'),
            ('waived', 'Waived'),
        ],
        string='Status',
        required=True,
        default='pending',
        index=True,
    )
    approver_id = fields.Many2one('res.users', string='Approver', readonly=True)
    decision_notes = fields.Text(string='Decision Notes')
    decided_at = fields.Datetime(string='Decided At', readonly=True)
    metadata_json = fields.Text(string='Metadata (JSON)', default='{}')

    def write(self, vals):
        is_internal = self.env.context.get('_polo_gate_token') is _APPROVAL_GATE_TOKEN
        is_etl = self.env.su and self.env.context.get('polo_etl_mode')
        if not is_internal and not is_etl and any(
            k in vals for k in ('status', 'approver_id', 'decided_at')
        ):
            raise AccessError(
                'polo.approval.gate status transitions must go through action_approve() or action_reject().'
            )
        return super().write(vals)

    def _assert_human_approver(self):
        assert_human_actor(
            self.env,
            'Approval gates strictly require a human reviewer (EU AI Act Art. 50).',
        )

    def _check_gate2_blocking_issues(self):
        """Gate 2 (rfp_approve) MUST verify 0 unresolved high/critical issues across ALL linked scopes."""
        self.ensure_one()
        scope_clauses = []
        if self.proposal_id:
            scope_clauses.append(('proposal_id', '=', self.proposal_id.id))
        if self.workspace_id:
            scope_clauses.append(('workspace_id', '=', self.workspace_id.id))
        if self.lead_id:
            scope_clauses.append(('lead_id', '=', self.lead_id.id))
        if not scope_clauses:
            return

        or_scope = ['|'] * (len(scope_clauses) - 1) + scope_clauses
        domain = [
            ('company_id', '=', self.company_id.id),
            ('active', '=', True),
            ('severity', 'in', list(BLOCKING_SEVERITIES)),
            ('status', 'in', list(UNRESOLVED_ISSUE_STATUSES)),
        ] + or_scope

        blocking = self.env['polo.review.issue'].sudo().search(domain)
        if blocking:
            titles = ', '.join(blocking.mapped('title')[:5])
            raise UserError(
                f'Gate 2 (rfp_approve) blocked: {len(blocking)} unresolved high/critical '
                f'review issue(s) remain open ({titles}). Resolve or waive them before approving.'
            )

    def action_approve(self, decision_notes=None, approval_request_id=None):
        """Approve Gate 1 or Gate 2; enforces 4-Eyes when require_dual_control is active on Gate 2."""
        self.ensure_one()
        self._assert_human_approver()

        # Lock gate row inside transaction to avoid TOCTOU races
        self.env.cr.execute(
            'SELECT status, create_uid FROM polo_approval_gate WHERE id = %s FOR UPDATE',
            (self.id,),
        )
        row = self.env.cr.fetchone()
        if not row or row[0] != 'pending':
            raise UserError('Only pending approval gates can be approved.')
        creator_uid = row[1]

        if self.gate_key == 'rfp_approve':
            self._check_gate2_blocking_issues()
            settings = self.env['polo.org.settings'].sudo().search(
                [('company_id', '=', self.company_id.id)], limit=1
            )
            if settings and settings.require_dual_control and not self.env.su:
                if approval_request_id:
                    req = self.env['polo.approval.request'].browse(int(approval_request_id)).exists()
                    if not req:
                        raise ValidationError('Specified 4-Eyes approval request not found.')
                    req.consume_for_execution('rfp.gate2_approve', self.company_id.id)
                elif creator_uid and self.env.user.id == creator_uid:
                    raise AccessError(
                        '4-Eyes Maker-Checker violation: Gate 2 (rfp_approve) cannot be self-approved '
                        'by the user who created the gate when dual control is enabled.'
                    )

        now = fields.Datetime.now()
        self.with_context(_polo_gate_token=_APPROVAL_GATE_TOKEN).write({
            'status': 'approved',
            'approver_id': self.env.user.id,
            'decision_notes': decision_notes or self.decision_notes,
            'decided_at': now,
        })

        if self.orchestration_id:
            orch_vals = {
                'state': 'approved',
                'heartbeat_at': now,
            }
            if self.gate_key == 'rfp_approve':
                # SEC-05 fix: explicitly forward approval_confirmed=True for compliance_fill!
                orch_vals['approval_confirmed'] = True
            self.orchestration_id.sudo().write(orch_vals)

        if self.gate_key == 'rfp_approve' and self.proposal_id:
            self.proposal_id.sudo().write({
                'status': 'approved',
                'approved_at': now,
                'approved_by_id': self.env.user.id,
            })

        self.env['polo.audit.log'].record(
            company_id=self.company_id.id,
            actor_user_id=self.env.user.id,
            action=f'approval_gate.{self.gate_key}.approved',
            model_name='polo.approval.gate',
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={
                'gate_key': self.gate_key,
                'orchestration_id': self.orchestration_id.id or None,
                'approval_confirmed': self.gate_key == 'rfp_approve',
            },
        )
        return True

    def action_reject(self, decision_notes=None):
        self.ensure_one()
        self._assert_human_approver()
        if self.status != 'pending':
            raise UserError('Only pending approval gates can be rejected.')
        now = fields.Datetime.now()
        self.with_context(_polo_gate_token=_APPROVAL_GATE_TOKEN).write({
            'status': 'rejected',
            'approver_id': self.env.user.id,
            'decision_notes': decision_notes or self.decision_notes,
            'decided_at': now,
        })
        if self.orchestration_id:
            self.orchestration_id.sudo().write({
                'state': 'rejected',
                'approval_confirmed': False,
                'heartbeat_at': now,
            })
        return True
