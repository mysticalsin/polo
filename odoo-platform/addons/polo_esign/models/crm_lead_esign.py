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
        for lead in self:
            lead.polo_signature_request_count = len(lead.polo_signature_request_ids)
