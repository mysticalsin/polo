# -*- coding: utf-8 -*-
import json
from datetime import timedelta

from odoo import api, fields, models
from odoo.exceptions import UserError, ValidationError

RFP_ORCHESTRATION_STATES = [
    ('queued', 'Queued'),
    ('running', 'Running'),
    ('paused', 'Paused'),
    ('awaiting_approval', 'Awaiting Human Approval'),
    ('approved', 'Approved'),
    ('rejected', 'Rejected'),
    ('completed', 'Completed'),
    ('failed', 'Failed'),
]

# 10-Stage RFP Automation Pipeline Phases
RFP_PIPELINE_PHASES = [
    ('orchestrate', '1. Orchestrate / Intake'),
    ('requirement_extract', '2. Requirement Extraction'),
    ('embed_requirement', '3. Embed Requirements (pgvector)'),
    ('story_match', '4. Hybrid Reference & Story Match'),
    ('section_planning', '5. Proposal Section Planning (Gate 1)'),
    ('section_draft', '6. Grounded Section Drafting'),
    ('legal_scan', '7. 5-Persona Legal/Finance/Risk Scan'),
    ('proposal_compile', '8. Proposal Compile'),
    ('qa_review', '9. QA Review (Gate 2)'),
    ('compliance_fill', '10. Propose-Only Compliance Fill'),
    ('awaiting_approval', 'Awaiting Human Gate'),
    ('completed', 'Completed'),
]

PHASE_ORDER = [
    'orchestrate',
    'requirement_extract',
    'embed_requirement',
    'story_match',
    'section_planning',
    'section_draft',
    'legal_scan',
    'proposal_compile',
    'qa_review',
    'compliance_fill',
    'completed',
]

STUCK_REAPER_STATES = ('queued', 'running')
REAPER_PROTECTED_STATES = frozenset({'awaiting_approval', 'paused'})


class PoloRfpOrchestration(models.Model):
    _name = 'polo.rfp.orchestration'
    _description = 'Polo 10-Stage RFP Automation Pipeline Orchestration'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    rfp_request_id = fields.Char(string='RFP Request ID', required=True, index=True)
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
    document_version_id = fields.Many2one(
        'polo.document.version',
        string='Source Document Version',
        required=True,
        ondelete='restrict',
        index=True,
    )
    state = fields.Selection(
        selection=RFP_ORCHESTRATION_STATES,
        string='State',
        required=True,
        default='queued',
        index=True,
    )
    current_phase = fields.Selection(
        selection=RFP_PIPELINE_PHASES,
        string='Current Pipeline Phase',
        default='orchestrate',
        index=True,
    )
    completed_phases_json = fields.Text(string='Completed Phases (JSON)', default='[]')
    failed_phase = fields.Selection(
        selection=RFP_PIPELINE_PHASES,
        string='Failed Phase',
    )
    failure_reason = fields.Text(string='Failure Reason')
    root_job_id = fields.Char(string='Root Async Job ID')
    config_json = fields.Text(string='Pipeline Config (JSON)', default='{}')
    approval_confirmed = fields.Boolean(
        string='Gate 2 Approval Confirmed',
        default=False,
        readonly=True,
        help='Forwarded explicitly from Gate 2 (rfp_approve) to authorize compliance_fill (SEC-05 fix).',
    )
    started_by_id = fields.Many2one(
        'res.users',
        string='Started By',
        default=lambda self: self.env.user,
    )
    started_at = fields.Datetime(string='Started At')
    heartbeat_at = fields.Datetime(string='Last Heartbeat At', index=True)
    completed_at = fields.Datetime(string='Completed At')

    _sql_constraints = [
        (
            'polo_rfp_orch_req_company_uniq',
            'UNIQUE (company_id, rfp_request_id)',
            'RFP orchestration request ID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        # Fail-closed Tier-D confidentiality check BEFORE creating an AI orchestration run!
        DocVersion = self.env['polo.document.version']
        Workspace = self.env['polo.bid.workspace']
        for vals in vals_list:
            if vals.get('document_version_id'):
                DocVersion.browse(vals['document_version_id']).assert_ai_allowed()
            if vals.get('workspace_id'):
                Workspace.browse(vals['workspace_id']).assert_ai_allowed()
        return super().create(vals_list)

    def action_start_phase(self, phase):
        """Advance orchestration into a pipeline phase enforcing Tier-D NDA and Gate 2 checks."""
        self.ensure_one()
        if phase not in dict(RFP_PIPELINE_PHASES):
            raise ValidationError(f"Unknown RFP phase: '{phase}'.")
        # Re-verify fail-closed Tier-D confidentiality against TOCTOU on every AI phase!
        self.document_version_id.assert_ai_allowed()
        if self.workspace_id:
            self.workspace_id.assert_ai_allowed()
        if phase == 'compliance_fill' and not self.approval_confirmed:
            raise UserError(
                'Gate 2 (rfp_approve) approval_confirmed=True is mandatory before executing compliance_fill.'
            )

        now = fields.Datetime.now()
        completed = []
        try:
            completed = json.loads(self.completed_phases_json or '[]')
        except (ValueError, TypeError):
            completed = []
        if self.current_phase and self.current_phase != phase and self.current_phase not in completed:
            completed.append(self.current_phase)

        vals = {
            'current_phase': phase,
            'completed_phases_json': json.dumps(completed),
            'heartbeat_at': now,
        }
        if not self.started_at:
            vals['started_at'] = now
        if phase == 'completed':
            vals['state'] = 'completed'
            vals['completed_at'] = now
        elif phase == 'awaiting_approval':
            vals['state'] = 'awaiting_approval'
        else:
            vals['state'] = 'running'
        self.write(vals)
        return True

    def action_pause_for_gate(self, gate_key):
        self.ensure_one()
        self.write({
            'state': 'awaiting_approval',
            'current_phase': 'awaiting_approval',
            'heartbeat_at': fields.Datetime.now(),
        })
        return self.env['polo.approval.gate'].create({
            'company_id': self.company_id.id,
            'lead_id': self.lead_id.id or False,
            'workspace_id': self.workspace_id.id or False,
            'orchestration_id': self.id,
            'proposal_id': self.proposal_id.id or False,
            'bid_document_id': self.document_version_id.bid_document_id.id,
            'locked_version_id': self.document_version_id.id,
            'gate_key': gate_key,
            'status': 'pending',
        })

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_rfp_orch_stuck
                ON polo_rfp_orchestration (company_id, state, heartbeat_at)
                WHERE active = TRUE AND state IN ('queued', 'running');
            """
        )

    @api.model
    def cron_reap_stuck_orchestrations(self, stale_minutes=30):
        """5-minute SQL-filtered reaper: fail queued/running runs stuck >30m; NEVER touch awaiting_approval or paused."""
        from odoo.addons.polo_core.models.mixins import set_rls_company

        cutoff = fields.Datetime.now() - timedelta(minutes=stale_minutes)
        now = fields.Datetime.now()
        companies = self.env['res.company'].sudo().search([])
        reaped = 0
        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                self.env.cr.execute(
                    """
                    SELECT id
                    FROM polo_rfp_orchestration
                    WHERE company_id = %s
                      AND active = TRUE
                      AND state IN %s
                      AND COALESCE(heartbeat_at, started_at, write_date, create_date) <= %s
                    """,
                    (company.id, tuple(STUCK_REAPER_STATES), cutoff),
                )
                stuck_ids = [r[0] for r in self.env.cr.fetchall()]
                if not stuck_ids:
                    continue
                for run in self.sudo().browse(stuck_ids):
                    if run.state in REAPER_PROTECTED_STATES:
                        continue
                    run.write({
                        'state': 'failed',
                        'failed_phase': run.current_phase,
                        'failure_reason': (
                            f'Reaped by stuck-run monitor: no progress for over {stale_minutes} minutes.'
                        ),
                        'completed_at': now,
                    })
                    self.env['polo.audit.log'].record(
                        company_id=run.company_id.id,
                        actor_user_id=None,
                        actor_ref='system:rfp-reaper',
                        action='rfp.orchestration_reaped',
                        model_name='polo.rfp.orchestration',
                        res_id=run.id,
                        legacy_uuid=run.legacy_uuid,
                        payload={'failed_phase': run.current_phase, 'stale_minutes': stale_minutes},
                    )
                    reaped += 1
        return reaped


class PoloRfpCrewLayout(models.Model):
    _name = 'polo.rfp.crew.layout'
    _description = 'Polo RFP Crew Canvas Layout'
    _inherit = ['polo.legacy.uuid.mixin']

    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        required=True,
        ondelete='cascade',
        index=True,
    )
    layout_json = fields.Text(string='Crew Layout (JSON)', required=True, default='{}')

    _sql_constraints = [
        (
            'polo_rfp_crew_layout_lead_uniq',
            'UNIQUE (company_id, lead_id)',
            'Only one crew layout is allowed per opportunity and company.',
        ),
    ]
