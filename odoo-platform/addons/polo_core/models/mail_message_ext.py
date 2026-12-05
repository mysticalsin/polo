# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models


class MailMessage(models.Model):
    _inherit = 'mail.message'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    polo_note_title = fields.Char(string='Note Title')
    is_pinned = fields.Boolean(string='Pinned Note', default=False, index=True)
    body_md = fields.Text(string='Markdown Source')
    dust_doc_id = fields.Char(string='Dust Document ID', index=True)
    deleted_at = fields.Datetime(string='Deleted At', readonly=True, copy=False)

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
        return super().create(vals_list)
