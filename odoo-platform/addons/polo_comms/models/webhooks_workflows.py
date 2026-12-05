import ipaddress
import json
from urllib.parse import urlparse

from odoo import api, fields, models
from odoo.exceptions import ValidationError

from .integrations import _validate_json_text

PROTECTED_UPDATE_FIELDS = frozenset({
    'id',
    'company_id',
    'legacy_uuid',
    'create_uid',
    'create_date',
    'write_uid',
    'write_date',
    '__last_update',
})

MAX_WEBHOOK_CONSECUTIVE_FAILURES = 10


def _assert_safe_https_webhook_url(url):
    if not url:
        raise ValidationError('Webhook URL is required.')
    parsed = urlparse(url.strip())
    if parsed.scheme != 'https' or not parsed.hostname:
        raise ValidationError('Outbound webhook URL must use HTTPS with a valid hostname.')
    host = parsed.hostname.lower()
    if host in ('localhost', 'localhost.localdomain') or host.endswith('.local') or host.endswith('.internal'):
        raise ValidationError(f'SSRF guard: host "{host}" is not permitted for outbound webhooks.')
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise ValidationError(f'SSRF guard: private or non-routable IP "{host}" is blocked.')


class PoloWebhookSubscription(models.Model):
    _name = 'polo.webhook.subscription'
    _description = 'Outbound Webhook Subscription (Auto-Disables at 10 Failures)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    name = fields.Char(string='Name', required=True, default='Webhook Subscription')
    url = fields.Char(string='Target HTTPS URL', required=True)
    events_json = fields.Text(string='Subscribed Events JSON', required=True, default='[]')
    encrypted_secret = fields.Text(
        string='Encrypted Signing Secret',
        groups='polo_core.group_polo_admin',
    )
    secret_hash = fields.Char(string='Secret Lookup Hash', size=64, index=True)
    consecutive_failures = fields.Integer(string='Consecutive Failures', default=0)
    auto_disabled_at = fields.Datetime(string='Auto-Disabled At', readonly=True)
    enabled = fields.Boolean(string='Enabled', default=True, index=True)
    delivery_ids = fields.One2many(
        'polo.webhook.delivery',
        'subscription_id',
        string='Deliveries',
    )

    _sql_constraints = [
        (
            'polo_webhook_sub_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('url')
    def _check_url(self):
        for rec in self:
            _assert_safe_https_webhook_url(rec.url)

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'events_json' in vals:
                vals['events_json'] = _validate_json_text(vals['events_json'], '[]')
        return super().create(vals_list)

    def write(self, vals):
        if 'events_json' in vals:
            vals['events_json'] = _validate_json_text(vals['events_json'], '[]')
        return super().write(vals)

    def record_delivery_result(
        self,
        event,
        success,
        status_code=0,
        duration_ms=0,
        error_message=None,
        attempt=1,
    ):
        """Record delivery outcome and auto-disable subscription at 10 consecutive failures."""
        self.ensure_one()
        delivery = self.env['polo.webhook.delivery'].sudo().create({
            'company_id': self.company_id.id,
            'subscription_id': self.id,
            'event': event,
            'status_code': status_code,
            'success': bool(success),
            'duration_ms': duration_ms,
            'attempt': attempt,
            'error_message': error_message,
        })
        if success:
            self.write({'consecutive_failures': 0})
        else:
            new_count = (self.consecutive_failures or 0) + 1
            update_vals = {'consecutive_failures': new_count}
            if new_count >= MAX_WEBHOOK_CONSECUTIVE_FAILURES and self.enabled:
                update_vals['enabled'] = False
                update_vals['auto_disabled_at'] = fields.Datetime.now()
                self.env['polo.audit.log'].sudo().record(
                    self.company_id.id,
                    self.env.user.id,
                    'webhook.subscription.auto_disabled',
                    self._name,
                    self.id,
                    legacy_uuid=self.legacy_uuid,
                    payload={
                        'url': self.url,
                        'consecutive_failures': new_count,
                    },
                )
            self.write(update_vals)
        return delivery


class PoloWebhookDelivery(models.Model):
    _name = 'polo.webhook.delivery'
    _description = 'Outbound Webhook Delivery Audit Entry'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'delivered_at desc, id desc'

    subscription_id = fields.Many2one(
        'polo.webhook.subscription',
        string='Subscription',
        required=True,
        ondelete='cascade',
        index=True,
    )
    event = fields.Char(string='Event Name', required=True, index=True)
    status_code = fields.Integer(string='HTTP Status')
    success = fields.Boolean(string='Success', default=False, index=True)
    duration_ms = fields.Integer(string='Duration (ms)', default=0)
    attempt = fields.Integer(string='Attempt #', default=1)
    error_message = fields.Text(string='Error Message')
    delivered_at = fields.Datetime(
        string='Delivered At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_webhook_delivery_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloSyncEvent(models.Model):
    _name = 'polo.sync.event'
    _description = 'Inbound & Outbound Integration Sync Event Queue'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'received_at desc, id desc'

    source = fields.Char(string='Source / Channel', required=True, index=True)
    event_type = fields.Char(string='Event Type', required=True, index=True)
    payload_json = fields.Text(string='Payload JSON', required=True, default='{}')
    status = fields.Selection(
        [
            ('received', 'Received'),
            ('processed', 'Processed'),
            ('error', 'Error'),
        ],
        string='Status',
        required=True,
        default='received',
        index=True,
    )
    error = fields.Text(string='Error')
    received_at = fields.Datetime(
        string='Received At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )
    processed_at = fields.Datetime(string='Processed At')

    _sql_constraints = [
        (
            'polo_sync_event_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'payload_json' in vals:
                vals['payload_json'] = _validate_json_text(vals['payload_json'], '{}')
        return super().create(vals_list)


class PoloWorkflow(models.Model):
    _name = 'polo.workflow'
    _description = 'Polo Workflow Automation Definition'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name asc'

    name = fields.Char(string='Workflow Name', required=True)
    description = fields.Text(string='Description')
    enabled = fields.Boolean(string='Enabled', default=True, index=True)
    trigger_kind = fields.Selection(
        [
            ('record_created', 'Record Created'),
            ('record_updated', 'Record Updated'),
            ('stage_changed', 'Stage Changed'),
            ('schedule', 'Schedule'),
            ('webhook_received', 'Webhook Received'),
            ('manual', 'Manual'),
        ],
        string='Trigger Kind',
        required=True,
        default='manual',
        index=True,
    )
    trigger_config_json = fields.Text(string='Trigger Config JSON', default='{}')
    automation_id = fields.Many2one(
        'base.automation',
        string='Linked Odoo Automation',
        ondelete='set null',
    )
    action_ids = fields.One2many(
        'polo.workflow.action',
        'workflow_id',
        string='Actions',
    )
    run_ids = fields.One2many(
        'polo.workflow.run',
        'workflow_id',
        string='Execution Runs',
    )
    run_count = fields.Integer(string='Run Count', default=0, readonly=True)
    last_run_at = fields.Datetime(string='Last Run At', readonly=True)

    _sql_constraints = [
        (
            'polo_workflow_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    def execute(self, trigger_record=None, context_data=None):
        """Execute all configured workflow actions sequentially and record a polo.workflow.run."""
        self.ensure_one()
        if not self.enabled:
            raise ValidationError(f'Workflow "{self.name}" is disabled.')
        started = fields.Datetime.now()
        run = self.env['polo.workflow.run'].sudo().create({
            'company_id': self.company_id.id,
            'workflow_id': self.id,
            'status': 'running',
            'trigger_model': trigger_record._name if trigger_record else False,
            'trigger_res_id': trigger_record.id if trigger_record else 0,
            'input_json': json.dumps(context_data or {}, sort_keys=True),
            'started_at': started,
        })
        step_outputs = []
        try:
            for action in self.action_ids.sorted('sequence'):
                result = action.run_action(
                    trigger_record=trigger_record,
                    context_data=context_data or {},
                )
                step_outputs.append({
                    'action_id': action.id,
                    'action_type': action.action_type,
                    'result': result,
                })
            finished = fields.Datetime.now()
            run.sudo().write({
                'status': 'completed',
                'output_json': json.dumps({'steps': step_outputs}, sort_keys=True),
                'finished_at': finished,
            })
            self.write({
                'run_count': (self.run_count or 0) + 1,
                'last_run_at': finished,
            })
        except Exception as exc:
            run.sudo().write({
                'status': 'failed',
                'output_json': json.dumps({'steps': step_outputs}, sort_keys=True),
                'error': str(exc),
                'finished_at': fields.Datetime.now(),
            })
            raise
        return run


class PoloWorkflowAction(models.Model):
    _name = 'polo.workflow.action'
    _description = 'Polo Workflow Executable Action'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'workflow_id asc, sequence asc, id asc'

    workflow_id = fields.Many2one(
        'polo.workflow',
        string='Workflow',
        required=True,
        ondelete='cascade',
        index=True,
    )
    sequence = fields.Integer(string='Sequence', default=10)
    action_type = fields.Selection(
        [
            ('update_field', 'Update Field'),
            ('create_task', 'Create Task'),
            ('notify', 'Notify'),
            ('send_email', 'Send Email'),
            ('send_slack', 'Send Slack'),
            ('call_webhook', 'Call Webhook'),
            ('run_dust_agent', 'Run Dust Agent'),
        ],
        string='Action Type',
        required=True,
    )
    config_json = fields.Text(string='Action Config JSON', required=True, default='{}')

    _sql_constraints = [
        (
            'polo_workflow_action_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'config_json' in vals:
                vals['config_json'] = _validate_json_text(vals['config_json'], '{}')
        return super().create(vals_list)

    def write(self, vals):
        if 'config_json' in vals:
            vals['config_json'] = _validate_json_text(vals['config_json'], '{}')
        return super().write(vals)

    def run_action(self, trigger_record=None, context_data=None):
        """Execute real workflow action with zero pass-through stubs."""
        self.ensure_one()
        cfg = json.loads(self.config_json or '{}')
        company_id = self.company_id.id

        if self.action_type == 'update_field':
            if not trigger_record:
                raise ValidationError('update_field action requires a trigger_record.')
            field_name = cfg.get('field_name')
            if not field_name or field_name in PROTECTED_UPDATE_FIELDS:
                raise ValidationError(f'Field "{field_name}" cannot be modified by workflow.')
            if field_name not in trigger_record._fields:
                raise ValidationError(
                    f'Field "{field_name}" does not exist on model {trigger_record._name}.'
                )
            trigger_record.write({field_name: cfg.get('value')})
            return {'updated_model': trigger_record._name, 'res_id': trigger_record.id, 'field': field_name}

        if self.action_type == 'create_task':
            title = cfg.get('title') or f'Workflow task from {self.workflow_id.name}'
            if 'project.task' in self.env:
                task_vals = {
                    'name': title,
                    'description': cfg.get('description') or '',
                    'company_id': company_id,
                }
                if cfg.get('assignee_id'):
                    task_vals['user_ids'] = [(4, int(cfg['assignee_id']))]
                task = self.env['project.task'].create(task_vals)
                return {'created_model': 'project.task', 'task_id': task.id}
            if not trigger_record:
                raise ValidationError('create_task fallback to mail.activity requires a trigger_record.')
            model_rec = self.env['ir.model'].sudo()._get(trigger_record._name)
            activity = self.env['mail.activity'].create({
                'res_model_id': model_rec.id,
                'res_id': trigger_record.id,
                'summary': title,
                'note': cfg.get('description') or '',
                'user_id': int(cfg.get('assignee_id') or self.env.user.id),
            })
            return {'created_model': 'mail.activity', 'activity_id': activity.id}

        if self.action_type == 'notify':
            message = cfg.get('message') or f'Notification from workflow {self.workflow_id.name}'
            if trigger_record and hasattr(trigger_record, 'message_post'):
                msg = trigger_record.message_post(body=message, subtype_xmlid='mail.mt_note')
                return {'notified': 'chatter', 'message_id': msg.id}
            target_user = self.env['res.users'].browse(int(cfg.get('user_id') or self.env.user.id))
            self.env['bus.bus']._sendone(
                target_user.partner_id,
                'polo.workflow.notification',
                {'workflow_id': self.workflow_id.id, 'message': message},
            )
            return {'notified': 'bus', 'partner_id': target_user.partner_id.id}

        if self.action_type == 'send_email':
            email_to = cfg.get('email_to')
            if not email_to:
                raise ValidationError('send_email action requires config_json.email_to.')
            mail_vals = {
                'subject': cfg.get('subject') or self.workflow_id.name,
                'email_to': email_to,
                'body_html': cfg.get('body_html') or '<p>Automated Polo notification</p>',
                'email_from': cfg.get('email_from') or self.company_id.email or self.env.user.email or 'noreply@polo.local',
            }
            mail = self.env['mail.mail'].sudo().create(mail_vals)
            if cfg.get('auto_send'):
                mail.send()
            return {'queued_mail_id': mail.id, 'email_to': email_to}

        if self.action_type == 'send_slack':
            channel_id = cfg.get('channel_id')
            text = cfg.get('text')
            if not channel_id or not text:
                raise ValidationError('send_slack action requires channel_id and text.')
            event = self.env['polo.sync.event'].sudo().create({
                'company_id': company_id,
                'source': 'slack_outbound',
                'event_type': 'post_message',
                'payload_json': {
                    'channel_id': channel_id,
                    'text': text,
                    'workflow_id': self.workflow_id.id,
                },
            })
            return {'sync_event_id': event.id, 'channel_id': channel_id}

        if self.action_type == 'call_webhook':
            url = cfg.get('url')
            _assert_safe_https_webhook_url(url)
            event = self.env['polo.sync.event'].sudo().create({
                'company_id': company_id,
                'source': 'webhook_outbound',
                'event_type': 'workflow_call',
                'payload_json': {
                    'url': url,
                    'body': cfg.get('body') or context_data or {},
                    'workflow_id': self.workflow_id.id,
                },
            })
            return {'sync_event_id': event.id, 'url': url}

        if self.action_type == 'run_dust_agent':
            agent_id = cfg.get('agent_id')
            if not agent_id:
                raise ValidationError('run_dust_agent action requires agent_id.')
            event = self.env['polo.sync.event'].sudo().create({
                'company_id': company_id,
                'source': 'dust_outbound',
                'event_type': 'run_agent',
                'payload_json': {
                    'agent_id': agent_id,
                    'propose_only': True,
                    'input': cfg.get('input') or context_data or {},
                    'workflow_id': self.workflow_id.id,
                },
            })
            return {'sync_event_id': event.id, 'agent_id': agent_id, 'propose_only': True}

        raise ValidationError(f'Unsupported workflow action type: {self.action_type}')


class PoloWorkflowRun(models.Model):
    _name = 'polo.workflow.run'
    _description = 'Polo Workflow Execution Run Log'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'started_at desc, id desc'

    workflow_id = fields.Many2one(
        'polo.workflow',
        string='Workflow',
        required=True,
        ondelete='cascade',
        index=True,
    )
    status = fields.Selection(
        [
            ('running', 'Running'),
            ('completed', 'Completed'),
            ('failed', 'Failed'),
        ],
        string='Status',
        required=True,
        default='running',
        index=True,
    )
    trigger_model = fields.Char(string='Trigger Model')
    trigger_res_id = fields.Integer(string='Trigger Record ID')
    input_json = fields.Text(string='Input JSON', default='{}')
    output_json = fields.Text(string='Output JSON', default='{}')
    error = fields.Text(string='Error')
    started_at = fields.Datetime(
        string='Started At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )
    finished_at = fields.Datetime(string='Finished At')

    _sql_constraints = [
        (
            'polo_workflow_run_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloZapierSubscription(models.Model):
    _name = 'polo.zapier.subscription'
    _description = 'Zapier REST-Hook Subscription (HTTPS + SSRF Hardened)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    zapier_app_id = fields.Many2one(
        'polo.zapier.app',
        string='Zapier App',
        ondelete='set null',
        index=True,
    )
    event_type = fields.Char(string='Event Type', required=True, index=True)
    target_url = fields.Char(string='Target HTTPS URL', required=True)
    api_key_hash = fields.Char(string='API Key Hash', size=64, index=True)
    enabled = fields.Boolean(string='Enabled', default=True, index=True)
    last_triggered_at = fields.Datetime(string='Last Triggered At')

    _sql_constraints = [
        (
            'polo_zapier_sub_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('target_url')
    def _check_target_url(self):
        for rec in self:
            _assert_safe_https_webhook_url(rec.target_url)
