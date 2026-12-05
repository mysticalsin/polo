# -*- coding: utf-8 -*-
from odoo import fields, models


class PoloActivityAttendee(models.Model):
    _name = 'polo.activity.attendee'
    _description = 'Polo Activity & Calendar Attendee'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    activity_id = fields.Many2one(
        'mail.activity',
        string='Activity',
        ondelete='set null',
        index=True,
    )
    calendar_event_id = fields.Many2one(
        'calendar.event',
        string='Calendar Event',
        ondelete='cascade',
        index=True,
    )
    partner_id = fields.Many2one(
        'res.partner',
        string='Contact / Partner',
        ondelete='set null',
        index=True,
    )
    user_id = fields.Many2one(
        'res.users',
        string='Internal User',
        ondelete='set null',
        index=True,
    )
    email = fields.Char(string='Attendee Email', index=True)
    email_enc = fields.Text(
        string='Encrypted Attendee Email',
        groups='polo_core.group_polo_admin',
    )
    email_hash = fields.Char(string='Email Blind Index Hash', size=64, index=True)
    gdpr_erased = fields.Boolean(string='GDPR Erased', default=False, index=True)
    response_status = fields.Selection(
        [
            ('needs_action', 'Needs Action'),
            ('pending', 'Pending'),
            ('accepted', 'Accepted'),
            ('declined', 'Declined'),
            ('tentative', 'Tentative'),
        ],
        string='Response Status',
        required=True,
        default='needs_action',
        index=True,
    )

    _sql_constraints = [
        (
            'polo_activity_attendee_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]
