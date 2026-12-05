# -*- coding: utf-8 -*-
from odoo import api, fields, models

from .integrations import _validate_json_text
from .webhooks_workflows import _assert_safe_https_webhook_url


class PoloZapierApp(models.Model):
    _name = 'polo.zapier.app'
    _description = 'Zapier Connected App Registration'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name asc, id desc'

    name = fields.Char(
        string='App Name',
        required=True,
        default='Polo Zapier App',
        index=True,
    )
    client_id = fields.Char(string='Client ID', index=True)
    api_key_hash = fields.Char(string='API Key SHA-256 Hash', size=64, index=True)
    scopes_json = fields.Text(
        string='Allowed Scopes (JSON)',
        default='["read","write"]',
    )
    status = fields.Selection(
        [
            ('active', 'Active'),
            ('paused', 'Paused'),
            ('revoked', 'Revoked'),
        ],
        string='Status',
        required=True,
        default='active',
        index=True,
    )
    webhook_url = fields.Char(string='Webhook HTTPS URL')
    last_used_at = fields.Datetime(string='Last Used At')
    subscription_ids = fields.One2many(
        'polo.zapier.subscription',
        'zapier_app_id',
        string='REST-Hook Subscriptions',
    )

    _sql_constraints = [
        (
            'polo_zapier_app_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('webhook_url')
    def _check_webhook_url(self):
        for rec in self:
            if rec.webhook_url:
                _assert_safe_https_webhook_url(rec.webhook_url)

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'scopes_json' in vals:
                vals['scopes_json'] = _validate_json_text(
                    vals['scopes_json'], '["read","write"]'
                )
        return super().create(vals_list)

    def write(self, vals):
        if 'scopes_json' in vals:
            vals['scopes_json'] = _validate_json_text(
                vals['scopes_json'], '["read","write"]'
            )
        return super().write(vals)
