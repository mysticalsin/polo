# -*- coding: utf-8 -*-
import hashlib

from odoo import api, fields, models


class PoloKamConsultant(models.Model):
    _name = 'polo.kam.consultant'
    _description = 'Polo KAM Deployed Consultant / On-Site Intelligence Contact'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'switched_on desc, name, id'

    partner_id = fields.Many2one(
        'res.partner',
        string='Key Account',
        required=True,
        ondelete='cascade',
        index=True,
    )
    name = fields.Char(string='Consultant Name', required=True, index=True)
    department = fields.Char(string='Client Department / Unit')
    switched_on = fields.Boolean(
        string='Switched On (Active Intelligence Contributor)',
        default=True,
        index=True,
    )
    engagement_notes = fields.Text(string='Engagement Notes')
    email = fields.Char(string='Email')
    email_enc = fields.Char(string='Encrypted Email')
    email_hash = fields.Char(string='Email HMAC/SHA-256 Hash', size=64, index=True)
    ai_opt_out = fields.Boolean(string='AI Processing Opt-Out', default=False, index=True)
    contact_id = fields.Many2one(
        'res.partner',
        string='Linked CRM Contact',
        ondelete='set null',
        index=True,
    )
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if vals.get('email') and not vals.get('email_hash'):
                norm = vals['email'].strip().lower()
                vals['email_hash'] = hashlib.sha256(norm.encode('utf-8')).hexdigest()
        return super().create(vals_list)

    def write(self, vals):
        vals = dict(vals)
        if 'email' in vals and 'email_hash' not in vals:
            if vals['email']:
                norm = vals['email'].strip().lower()
                vals['email_hash'] = hashlib.sha256(norm.encode('utf-8')).hexdigest()
            else:
                vals['email_hash'] = False
        return super().write(vals)
