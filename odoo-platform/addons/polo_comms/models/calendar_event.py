import uuid

from odoo import api, fields, models


class CalendarEventPolo(models.Model):
    _inherit = 'calendar.event'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
    )
    company_id = fields.Many2one(
        'res.company',
        string='Company',
        default=lambda self: self.env.company,
        index=True,
    )
    external_provider = fields.Selection(
        [
            ('internal', 'Internal'),
            ('microsoft_graph', 'Microsoft Graph'),
            ('google_workspace', 'Google Workspace'),
            ('gmail', 'Gmail'),
        ],
        string='External Calendar Provider',
        default='internal',
        index=True,
    )
    external_event_id = fields.Char(
        string='External Event ID',
        index=True,
        copy=False,
    )
    etag = fields.Char(string='External ETag', copy=False)
    sync_status = fields.Selection(
        [
            ('synced', 'Synced'),
            ('pending_push', 'Pending Push'),
            ('conflict', 'Conflict'),
        ],
        string='Sync Status',
        required=True,
        default='synced',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity / Lead',
        ondelete='set null',
        index=True,
    )
    is_bid_deadline = fields.Boolean(
        string='Is Bid Deadline',
        default=False,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_calendar_ext_event_company_uniq',
            'unique(company_id, external_provider, external_event_id)',
            'External calendar event ID must be unique per company and provider.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
        return super().create(vals_list)
