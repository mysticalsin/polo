import hashlib
import re

from odoo import api, fields, models
from odoo.exceptions import ValidationError
from odoo.addons.polo_core.models.fields_ext import BigIntField

E164_RE = re.compile(r'^\+[1-9]\d{6,14}$')


class PoloCallSession(models.Model):
    _name = 'polo.call.session'
    _description = 'Voice / Video Call Session & Transcript'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'scheduled_at desc, started_at desc, id desc'

    provider = fields.Selection(
        [
            ('zoom', 'Zoom'),
            ('teams', 'Microsoft Teams'),
            ('twilio_voice', 'Twilio Voice'),
            ('google_meet', 'Google Meet'),
        ],
        string='Call Provider',
        required=True,
        default='zoom',
        index=True,
    )
    external_call_id = fields.Char(string='External Call / Meeting ID', index=True)
    recording_url = fields.Char(string='Recording URL')
    recording_s3_key = fields.Char(string='Recording S3 Key')
    transcript_text = fields.Text(string='Transcript')
    status = fields.Selection(
        [
            ('scheduled', 'Scheduled'),
            ('in_progress', 'In Progress'),
            ('completed', 'Completed'),
            ('failed', 'Failed'),
            ('cancelled', 'Cancelled'),
        ],
        string='Status',
        required=True,
        default='scheduled',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity / Lead',
        ondelete='set null',
        index=True,
    )
    partner_id = fields.Many2one(
        'res.partner',
        string='Account / Contact',
        ondelete='set null',
        index=True,
    )
    user_id = fields.Many2one(
        'res.users',
        string='Host User',
        default=lambda self: self.env.user,
    )
    scheduled_at = fields.Datetime(string='Scheduled At', index=True)
    started_at = fields.Datetime(string='Started At')
    ended_at = fields.Datetime(string='Ended At')
    duration_sec = fields.Integer(string='Duration (Seconds)', default=0)
    summary_ids = fields.One2many(
        'polo.call.summary',
        'call_session_id',
        string='Call Summaries',
    )

    _sql_constraints = [
        (
            'polo_call_session_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloCallSummary(models.Model):
    _name = 'polo.call.summary'
    _description = 'Structured AI Call Analysis Finding'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'confidence desc, id asc'

    call_session_id = fields.Many2one(
        'polo.call.session',
        string='Call Session',
        required=True,
        ondelete='cascade',
        index=True,
    )
    key = fields.Char(string='Summary Key', required=True, index=True)
    value = fields.Text(string='Summary Value', required=True)
    confidence = fields.Float(string='Confidence', default=0.0)
    source_quote_ref = fields.Text(string='Source Quote Reference')

    _sql_constraints = [
        (
            'polo_call_summary_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloSmsMessage(models.Model):
    _name = 'polo.sms.message'
    _description = 'SMS Message Log (Idempotent by message_sid)'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    message_sid = fields.Char(string='Provider Message SID', index=True, copy=False)
    direction = fields.Selection(
        [
            ('inbound', 'Inbound'),
            ('outbound', 'Outbound'),
        ],
        string='Direction',
        required=True,
        default='outbound',
        index=True,
    )
    from_number = fields.Char(string='From Number', required=True)
    to_number = fields.Char(string='To Number', required=True, index=True)
    body = fields.Text(string='Message Body', required=True)
    status = fields.Selection(
        [
            ('queued', 'Queued'),
            ('sent', 'Sent'),
            ('delivered', 'Delivered'),
            ('failed', 'Failed'),
            ('undelivered', 'Undelivered'),
        ],
        string='Status',
        required=True,
        default='queued',
        index=True,
    )
    segments = fields.Integer(string='Segments', required=True, default=1)
    cost_micros = BigIntField(string='Cost (Micros)', default=0)
    partner_id = fields.Many2one('res.partner', string='Contact / Account', ondelete='set null')
    lead_id = fields.Many2one('crm.lead', string='Opportunity / Lead', ondelete='set null')

    _sql_constraints = [
        (
            'polo_sms_message_sid_company_uniq',
            'unique(company_id, message_sid)',
            'SMS message_sid must be unique per company for webhook idempotency.',
        ),
        (
            'polo_sms_message_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if vals.get('direction', 'outbound') == 'outbound' and vals.get('to_number'):
                company_id = vals.get('company_id') or self.env.company.id
                consent = self.env['polo.sms.consent'].sudo().search(
                    [
                        ('company_id', '=', company_id),
                        ('phone_e164', '=', vals['to_number']),
                    ],
                    limit=1,
                )
                if consent and not consent.opted_in:
                    raise ValidationError(
                        f'TCPA compliance block: recipient {vals["to_number"]} has opted out of SMS.'
                    )
        return super().create(vals_list)


class PoloSmsConsent(models.Model):
    _name = 'polo.sms.consent'
    _description = 'TCPA SMS Opt-In / Opt-Out Consent Ledger'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'write_date desc, id desc'

    phone_e164 = fields.Char(string='Phone (E.164)', required=True, index=True)
    phone_hash = fields.Char(string='Phone SHA-256 Hash', size=64, index=True, readonly=True)
    opted_in = fields.Boolean(string='Opted In', required=True, default=True, index=True)
    opt_out_at = fields.Datetime(string='Opt-Out Timestamp')
    source = fields.Selection(
        [
            ('user_request', 'User Request'),
            ('stop_keyword', 'STOP Keyword'),
            ('manual', 'Manual'),
        ],
        string='Consent Source',
        required=True,
        default='manual',
    )

    _sql_constraints = [
        (
            'polo_sms_consent_phone_company_uniq',
            'unique(company_id, phone_e164)',
            'SMS consent record must be unique per E.164 phone number and company.',
        ),
        (
            'polo_sms_consent_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('phone_e164')
    def _check_phone_e164(self):
        for rec in self:
            if rec.phone_e164 and not E164_RE.match(rec.phone_e164):
                raise ValidationError('phone_e164 must be a valid E.164 number (e.g. +33612345678).')

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if vals.get('phone_e164'):
                vals['phone_hash'] = hashlib.sha256(
                    vals['phone_e164'].strip().encode('utf-8')
                ).hexdigest()
            if vals.get('opted_in') is False and not vals.get('opt_out_at'):
                vals['opt_out_at'] = fields.Datetime.now()
        return super().create(vals_list)

    def action_opt_out(self, source='stop_keyword'):
        now = fields.Datetime.now()
        for rec in self:
            rec.write({
                'opted_in': False,
                'opt_out_at': now,
                'source': source,
            })
        return True


class PoloSlackWorkspace(models.Model):
    _name = 'polo.slack.workspace'
    _description = 'Connected Slack Workspace'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']

    slack_team_id = fields.Char(string='Slack Team ID', required=True, index=True)
    team_name = fields.Char(string='Workspace Name', required=True)
    bot_user_id = fields.Char(string='Bot User ID')
    bot_scopes_json = fields.Text(string='Bot Scopes JSON', default='[]')
    integration_token_id = fields.Many2one(
        'polo.integration.token',
        string='Integration Token',
        ondelete='set null',
    )
    channel_ids = fields.One2many('polo.slack.channel', 'workspace_id', string='Channels')

    _sql_constraints = [
        (
            'polo_slack_workspace_company_uniq',
            'unique(company_id, slack_team_id)',
            'Slack workspace must be unique per company.',
        ),
        (
            'polo_slack_workspace_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloSlackChannel(models.Model):
    _name = 'polo.slack.channel'
    _description = 'Slack Channel Directory Entry'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']

    workspace_id = fields.Many2one(
        'polo.slack.workspace',
        string='Slack Workspace',
        required=True,
        ondelete='cascade',
        index=True,
    )
    channel_id = fields.Char(string='Slack Channel ID', required=True, index=True)
    channel_name = fields.Char(string='Channel Name', required=True)
    is_shared = fields.Boolean(string='Shared', default=False)
    is_private = fields.Boolean(string='Private', default=False)
    is_member = fields.Boolean(string='Bot Is Member', default=False)
    is_archived = fields.Boolean(string='Archived', default=False)

    _sql_constraints = [
        (
            'polo_slack_channel_company_uniq',
            'unique(company_id, channel_id)',
            'Slack channel_id must be unique per company.',
        ),
        (
            'polo_slack_channel_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloSlackUserMapping(models.Model):
    _name = 'polo.slack.user.mapping'
    _description = 'Odoo User to Slack User Mapping'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']

    workspace_id = fields.Many2one(
        'polo.slack.workspace',
        string='Slack Workspace',
        ondelete='cascade',
        index=True,
    )
    user_id = fields.Many2one(
        'res.users',
        string='Odoo User',
        required=True,
        ondelete='cascade',
        index=True,
    )
    slack_user_id = fields.Char(string='Slack User ID', required=True, index=True)

    _sql_constraints = [
        (
            'polo_slack_user_mapping_uniq',
            'unique(company_id, user_id)',
            'Only one Slack user mapping per user and company is allowed.',
        ),
        (
            'polo_slack_user_mapping_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]
