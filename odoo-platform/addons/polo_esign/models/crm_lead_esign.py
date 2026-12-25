# -*- coding: utf-8 -*-
from odoo import api, fields, models


class CrmLeadEsign(models.Model):
    _inherit = 'crm.lead'

    polo_signature_request_ids = fields.One2many(
        'polo.signature.request',
        'lead_id',
        string='Signature Requests',
    )
    polo_signature_request_count = fields.Integer(
        string='Envelopes Count',
        compute='_compute_polo_signature_request_count',
    )

    @api.depends('polo_signature_request_ids')
    def _compute_polo_signature_request_count(self):
        counts = {}
        real_ids = [r.id for r in self if r.id and not isinstance(r.id, models.NewId)]
        if real_ids:
            for lead, cnt in self.env['polo.signature.request']._read_group(
                [('lead_id', 'in', real_ids)],
                groupby=['lead_id'],
                aggregates=['__count'],
            ):
                if lead:
                    counts[lead.id] = int(cnt or 0)
        for lead in self:
            lead.polo_signature_request_count = counts.get(lead.id, 0)
