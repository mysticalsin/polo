import hashlib
import hmac
import re
import secrets
from urllib.parse import urlparse

from odoo import api, fields, models
from odoo.exceptions import ValidationError

from .integrations import _validate_json_text

SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$')


class PoloEmailMessage(models.Model):
    _name = 'polo.email.message'
    _description = 'Synced & Sent Email Message'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'sent_at desc, received_at desc, id desc'

    provider = fields.Selection(
        [
            ('gmail', 'Gmail'),
            ('outlook', 'Outlook / MS Graph'),
            ('smtp', 'SMTP'),
        ],
        string='Provider',
        required=True,
        default='outlook',
        index=True,
    )
    external_message_id = fields.Char(string='External Message ID', index=True, copy=False)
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
    from_email = fields.Char(string='From')
    to_emails_json = fields.Text(string='To Recipients JSON', default='[]')
    subject = fields.Char(string='Subject', required=True)
    body_text = fields.Text(string='Plain Text Body')
    body_html = fields.Html(string='HTML Body')
    partner_id = fields.Many2one(
        'res.partner',
        string='Account / Contact',
        ondelete='set null',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity / Lead',
        ondelete='set null',
        index=True,
    )
    opened_count = fields.Integer(string='Open Count', default=0)
    clicked_count = fields.Integer(string='Click Count', default=0)
    sent_at = fields.Datetime(string='Sent At', index=True)
    received_at = fields.Datetime(string='Received At', index=True)
    tracking_ids = fields.One2many(
        'polo.email.tracking',
        'email_message_id',
        string='Tracking Events',
    )

    _sql_constraints = [
        (
            'polo_email_message_ext_company_uniq',
            'unique(company_id, external_message_id)',
            'External email message ID must be unique per company.',
        ),
        (
            'polo_email_message_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloEmailTracking(models.Model):
    _name = 'polo.email.tracking'
    _description = 'HMAC-Signed Email Open & Click Tracking Event'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'occurred_at desc, id desc'

    token_hmac = fields.Char(string='HMAC Token', required=True, index=True)
    email_message_id = fields.Many2one(
        'polo.email.message',
        string='Email Message',
        required=True,
        ondelete='cascade',
        index=True,
    )
    target_url = fields.Char(string='Validated Target URL')
    event_type = fields.Selection(
        [
            ('open', 'Open'),
            ('click', 'Click'),
        ],
        string='Event Type',
        required=True,
        default='open',
        index=True,
    )
    occurred_at = fields.Datetime(
        string='Occurred At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )
    ip_address = fields.Char(string='IP Address')

    _sql_constraints = [
        (
            'polo_email_tracking_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('event_type', 'target_url')
    def _check_target_url(self):
        for rec in self:
            if rec.event_type == 'click':
                if not rec.target_url:
                    raise ValidationError('Click tracking event requires a target_url.')
                parsed = urlparse(rec.target_url.strip())
                if parsed.scheme not in ('http', 'https') or not parsed.netloc:
                    raise ValidationError(
                        'Click target_url must be a valid http(s) URL (blocks open redirect/XSS).'
                    )

    @api.model
    def compute_tracking_hmac(self, email_message_id, target_url, secret):
        if not secret:
            raise ValidationError('HMAC secret is required for email tracking signatures.')
        payload = f'{email_message_id}:{target_url or ""}'.encode('utf-8')
        return hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest()

    @api.model
    def verify_tracking_hmac(self, token_hmac, email_message_id, target_url, secret):
        expected = self.compute_tracking_hmac(email_message_id, target_url, secret)
        return hmac.compare_digest(str(token_hmac or ''), expected)

    @api.model_create_multi
    def create(self, vals_list):
        records = super().create(vals_list)
        open_deltas = {}
        click_deltas = {}
        for rec in records:
            if not rec.email_message_id:
                continue
            mid = rec.email_message_id.id
            if rec.event_type == 'open':
                open_deltas[mid] = open_deltas.get(mid, 0) + 1
            elif rec.event_type == 'click':
                click_deltas[mid] = click_deltas.get(mid, 0) + 1
        for mid, delta in open_deltas.items():
            self.env.cr.execute(
                'UPDATE polo_email_message SET opened_count = COALESCE(opened_count, 0) + %s WHERE id = %s',
                (delta, mid),
            )
        for mid, delta in click_deltas.items():
            self.env.cr.execute(
                'UPDATE polo_email_message SET clicked_count = COALESCE(clicked_count, 0) + %s WHERE id = %s',
                (delta, mid),
            )
        if open_deltas or click_deltas:
            self.env['polo.email.message'].invalidate_model(['opened_count', 'clicked_count'])
        return records


class PoloBookingPage(models.Model):
    _name = 'polo.booking.page'
    _description = 'Public Meeting Booking Page'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name asc'

    name = fields.Char(string='Booking Page Name', required=True)
    slug = fields.Char(string='Public Slug', required=True, index=True, copy=False)
    owner_id = fields.Many2one(
        'res.users',
        string='Host / Owner',
        required=True,
        default=lambda self: self.env.user,
        ondelete='cascade',
        index=True,
    )
    duration_minutes = fields.Integer(string='Duration (Minutes)', required=True, default=30)
    timezone = fields.Char(string='Timezone', required=True, default='UTC')
    availability_json = fields.Text(string='Availability Rules JSON', required=True, default='{}')
    description = fields.Text(string='Description')
    is_active = fields.Boolean(string='Accepting Bookings', default=True)
    booking_ids = fields.One2many('polo.booking', 'booking_page_id', string='Bookings')

    # GLOBAL UNIQUE constraint on slug prevents cross-company public /book/:slug collisions (SEC-06)
    _sql_constraints = [
        (
            'polo_booking_page_slug_global_uniq',
            'unique(slug)',
            'Booking page slug must be globally unique across all companies.',
        ),
        (
            'polo_booking_page_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('slug', 'duration_minutes')
    def _check_booking_page_fields(self):
        for rec in self:
            if not rec.slug or not SLUG_RE.match(rec.slug):
                raise ValidationError(
                    'Booking page slug must be 3-64 lowercase alphanumeric/hyphen characters.'
                )
            if rec.duration_minutes <= 0 or rec.duration_minutes > 480:
                raise ValidationError('duration_minutes must be between 1 and 480.')

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'availability_json' in vals:
                vals['availability_json'] = _validate_json_text(vals['availability_json'], '{}')
        return super().create(vals_list)

    def write(self, vals):
        if 'availability_json' in vals:
            vals['availability_json'] = _validate_json_text(vals['availability_json'], '{}')
        return super().write(vals)


class PoloBooking(models.Model):
    _name = 'polo.booking'
    _description = 'Scheduled Public Meeting Booking'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'start_at desc, id desc'

    booking_page_id = fields.Many2one(
        'polo.booking.page',
        string='Booking Page',
        required=True,
        ondelete='cascade',
        index=True,
    )
    attendee_name = fields.Char(string='Attendee Name', required=True)
    attendee_email_enc = fields.Text(string='Attendee Email (Encrypted)')
    attendee_phone_enc = fields.Text(string='Attendee Phone (Encrypted)')
    email_hash = fields.Char(string='Email Blind Index Hash', size=64, index=True)
    gdpr_erased = fields.Boolean(string='GDPR Erased', default=False)
    start_at = fields.Datetime(string='Start At', required=True, index=True)
    end_at = fields.Datetime(string='End At', required=True)
    status = fields.Selection(
        [
            ('confirmed', 'Confirmed'),
            ('cancelled', 'Cancelled'),
            ('no_show', 'No-Show'),
        ],
        string='Status',
        required=True,
        default='confirmed',
        index=True,
    )
    cancel_token = fields.Char(
        string='Cancel Token',
        required=True,
        copy=False,
        default=lambda self: secrets.token_urlsafe(24),
        index=True,
    )
    calendar_event_id = fields.Many2one(
        'calendar.event',
        string='Calendar Event',
        ondelete='set null',
    )
    answers_json = fields.Text(string='Custom Answers JSON', default='{}')

    _sql_constraints = [
        (
            'polo_booking_cancel_token_uniq',
            'unique(cancel_token)',
            'Booking cancel token must be unique.',
        ),
        (
            'polo_booking_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('start_at', 'end_at')
    def _check_interval(self):
        for rec in self:
            if rec.start_at and rec.end_at and rec.end_at <= rec.start_at:
                raise ValidationError('Booking end_at must be strictly after start_at.')
