from datetime import timedelta

from odoo import api, fields, models
from odoo.addons.polo_core.models.fields_ext import BigIntField


class PoloAiAssistantSession(models.Model):
    _name = 'polo.ai.assistant.session'
    _description = 'AI Assistant Conversation Session'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    user_id = fields.Many2one(
        'res.users',
        string='User',
        required=True,
        default=lambda self: self.env.user,
        ondelete='cascade',
        index=True,
    )
    kind = fields.Selection(
        [
            ('EMAIL_DRAFT', 'Email Draft'),
            ('DEAL_INSIGHT', 'Deal Insight'),
            ('MEETING_PREP', 'Meeting Prep'),
            ('DATA_ENRICH', 'Data Enrich'),
            ('SENTIMENT', 'Sentiment'),
            ('BID_DEFENSE', 'Bid Defense'),
        ],
        string='Assistant Action',
        required=True,
        default='DEAL_INSIGHT',
        index=True,
    )
    entity_model = fields.Char(string='Entity Model')
    entity_res_id = fields.Integer(string='Entity Record ID')
    prompt = fields.Text(string='Prompt', required=True)
    response = fields.Text(string='Response')
    tokens_in = fields.Integer(string='Input Tokens', default=0)
    tokens_out = fields.Integer(string='Output Tokens', default=0)
    cost_micros = BigIntField(string='Cost (Micros)', default=0)
    model_name = fields.Char(string='Model Name')
    rating = fields.Integer(string='User Rating')
    feedback_comment = fields.Text(string='Feedback Comment')
    feedback_ids = fields.One2many(
        'polo.ai.assistant.feedback',
        'session_id',
        string='Feedback Entries',
    )

    _sql_constraints = [
        (
            'polo_ai_assistant_session_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloCrewAgent(models.Model):
    _name = 'polo.crew.agent'
    _description = 'Multi-Agent Crew Agent Definition'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'agent_key asc'

    agent_key = fields.Char(string='Agent Key', required=True, index=True)
    role = fields.Char(string='Role', required=True)
    goal = fields.Text(string='Goal', required=True)
    backstory = fields.Text(string='Backstory')
    tools_json = fields.Text(string='Allowed Tools JSON', default='[]')
    is_standard = fields.Boolean(string='Standard Agent', default=False)
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_crew_agent_key_company_uniq',
            'unique(company_id, agent_key)',
            'Agent key must be unique per company.',
        ),
        (
            'polo_crew_agent_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloCrew(models.Model):
    _name = 'polo.crew'
    _description = 'Multi-Agent Crew Definition'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name asc'

    name = fields.Char(string='Crew Name', required=True, index=True)
    description = fields.Text(string='Description')
    process = fields.Selection(
        [
            ('sequential', 'Sequential'),
            ('hierarchical', 'Hierarchical'),
        ],
        string='Execution Process',
        required=True,
        default='sequential',
    )
    manager_agent_id = fields.Many2one(
        'polo.crew.agent',
        string='Manager Agent',
        ondelete='set null',
    )
    standard_key = fields.Char(string='Standard Template Key', index=True)
    task_ids = fields.One2many('polo.crew.task', 'crew_id', string='Tasks')
    run_ids = fields.One2many('polo.crew.run', 'crew_id', string='Runs')
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_crew_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloCrewTask(models.Model):
    _name = 'polo.crew.task'
    _description = 'Multi-Agent Crew Task'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'crew_id asc, sequence asc, id asc'

    crew_id = fields.Many2one(
        'polo.crew',
        string='Crew',
        required=True,
        ondelete='cascade',
        index=True,
    )
    agent_id = fields.Many2one(
        'polo.crew.agent',
        string='Assigned Agent',
        required=True,
        ondelete='restrict',
        index=True,
    )
    task_key = fields.Char(string='Task Key', required=True)
    description = fields.Text(string='Description', required=True)
    expected_output = fields.Text(string='Expected Output', required=True)
    context_keys_json = fields.Text(string='Context Keys JSON', default='[]')
    sequence = fields.Integer(string='Sequence', default=10)

    _sql_constraints = [
        (
            'polo_crew_task_key_crew_uniq',
            'unique(crew_id, task_key)',
            'Task key must be unique within a crew.',
        ),
        (
            'polo_crew_task_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloCrewRun(models.Model):
    _name = 'polo.crew.run'
    _description = 'Multi-Agent Crew Execution Run'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'started_at desc, id desc'

    crew_id = fields.Many2one(
        'polo.crew',
        string='Crew',
        required=True,
        ondelete='cascade',
        index=True,
    )
    started_by_id = fields.Many2one(
        'res.users',
        string='Started By',
        default=lambda self: self.env.user,
        ondelete='set null',
    )
    status = fields.Selection(
        [
            ('queued', 'Queued'),
            ('running', 'Running'),
            ('awaiting_approval', 'Awaiting Human Approval'),
            ('paused', 'Paused'),
            ('completed', 'Completed'),
            ('failed', 'Failed'),
            ('cancelled', 'Cancelled'),
        ],
        string='Status',
        required=True,
        default='queued',
        index=True,
    )
    inputs_json = fields.Text(string='Inputs JSON', default='{}')
    final_output = fields.Text(string='Final Output')
    results_json = fields.Text(string='Task Results JSON', default='{}')
    error = fields.Text(string='Error')
    started_at = fields.Datetime(
        string='Started At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )
    heartbeat_at = fields.Datetime(
        string='Last Heartbeat',
        default=fields.Datetime.now,
        index=True,
    )
    completed_at = fields.Datetime(string='Completed At')

    _sql_constraints = [
        (
            'polo_crew_run_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model
    def cron_reap_stuck_runs(self, timeout_minutes=30):
        """Reap queued/running crew runs exceeding timeout without touching awaiting_approval/paused."""
        now = fields.Datetime.now()
        cutoff = now - timedelta(minutes=int(timeout_minutes))
        stuck = self.sudo().search([
            ('status', 'in', ['queued', 'running']),
            '|',
            ('heartbeat_at', '<', cutoff),
            '&',
            ('heartbeat_at', '=', False),
            ('started_at', '<', cutoff),
        ])
        for run in stuck:
            run.write({
                'status': 'failed',
                'error': f'Reaped by stuck-run monitor after {timeout_minutes}m without heartbeat.',
                'completed_at': now,
            })
        return len(stuck)
