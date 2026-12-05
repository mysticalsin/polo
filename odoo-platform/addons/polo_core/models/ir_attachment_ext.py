# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models

from .fields_ext import BigIntField


class IrAttachment(models.Model):
    _inherit = 'ir.attachment'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    file_size_int8 = BigIntField(
        string='File Size (Bytes, 64-bit)',
        default=0,
    )
    s3_storage_key = fields.Char(
        string='S3 Storage Key',
        index=True,
    )
    polo_document_kind = fields.Selection(
        selection=[
            ('rfp', 'RFP'),
            ('sow', 'SOW'),
            ('proposal', 'Proposal'),
            ('qa', 'Q&A'),
            ('reference', 'Reference'),
        ],
        string='Polo Document Kind',
    )
    dust_doc_id = fields.Char(string='Dust Document ID', index=True)
    uploaded_by_id = fields.Many2one(
        'res.users',
        string='Uploaded By',
        default=lambda self: self.env.user,
    )
    deleted_at = fields.Datetime(string='Deleted At', readonly=True, copy=False)

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
        return super().create(vals_list)
