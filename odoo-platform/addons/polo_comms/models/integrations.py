import json

from odoo import api, fields, models
from odoo.exceptions import ValidationError


def _validate_json_text(val, default='{}'):
    if val is None or val is False:
        return default
    if isinstance(val, (dict, list)):
        return json.dumps(val, sort_keys=True)
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return default
        try:
            parsed = json.loads(stripped)
        except ValueError as exc:
            raise ValidationError(f'Invalid JSON value: {exc}') from exc
        return json.dumps(parsed, sort_keys=True)
    raise ValidationError('JSON field requires a JSON string, dict, or list.')


class PoloIntegrationConfig(models.Model):
    _name = 'polo.integration.config'
    _description = 'Organization Integration Configuration'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'provider asc, id desc'

    provider = fields.Char(string='Provider', required=True, index=True)
    enabled = fields.Boolean(string='Enabled', default=False, index=True)
    config_json = fields.Text(string='Config JSON', required=True, default='{}')
    encrypted_secret = fields.Text(
        string='Encrypted Secret',
        groups='polo_core.group_polo_admin',
    )
    oauth_host = fields.Char(string='OAuth Host')
    last_sync_at = fields.Datetime(string='Last Synced At', readonly=True)
    last_error = fields.Text(string='Last Error', readonly=True)

    _sql_constraints = [
        (
            'polo_integration_config_provider_company_uniq',
            'unique(company_id, provider)',
            'Integration config must be unique per provider and company.',
        ),
        (
            'polo_integration_config_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'config_json' in vals:
                vals['config_json'] = _validate_json_text(vals['config_json'], '{}')
        return super().create(vals_list)

    def write(self, vals):
        if 'config_json' in vals:
            vals['config_json'] = _validate_json_text(vals['config_json'], '{}')
        return super().write(vals)


class PoloIntegrationToken(models.Model):
    _name = 'polo.integration.token'
    _description = 'Per-User Encrypted OAuth Integration Token'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'user_id asc, provider asc'

    user_id = fields.Many2one(
        'res.users',
        string='User',
        required=True,
        ondelete='cascade',
        index=True,
    )
    provider = fields.Selection(
        [
            ('microsoft_graph', 'Microsoft Graph'),
            ('google_workspace', 'Google Workspace'),
            ('gmail', 'Gmail'),
            ('slack', 'Slack'),
            ('twilio', 'Twilio'),
        ],
        string='Provider',
        required=True,
        index=True,
    )
    encrypted_access_token = fields.Text(
        string='Encrypted Access Token',
        groups='polo_core.group_polo_admin',
    )
    encrypted_refresh_token = fields.Text(
        string='Encrypted Refresh Token',
        groups='polo_core.group_polo_admin',
    )
    scopes = fields.Text(string='Granted Scopes (JSON)', default='[]')
    expires_at = fields.Datetime(string='Token Expires At', index=True)
    # Separate columns eliminate legacy deltaState overwrite races between mail & calendar sync workers
    mail_delta_link = fields.Text(string='Mail Delta Link')
    calendar_delta_link = fields.Text(string='Calendar Delta Link')
    status = fields.Selection(
        [
            ('active', 'Active'),
            ('expired', 'Expired'),
            ('revoked', 'Revoked'),
            ('error', 'Error'),
        ],
        string='Status',
        required=True,
        default='active',
        index=True,
    )
    external_account_email = fields.Char(string='External Account Email')
    last_synced_at = fields.Datetime(string='Last Synced At')

    _sql_constraints = [
        (
            'polo_integration_token_user_provider_uniq',
            'unique(company_id, user_id, provider)',
            'Only one OAuth token per user, provider, and company is allowed.',
        ),
        (
            'polo_integration_token_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    def update_mail_delta_link(self, delta_link):
        """Update only mail_delta_link without touching calendar_delta_link."""
        self.ensure_one()
        self.write({
            'mail_delta_link': delta_link,
            'last_synced_at': fields.Datetime.now(),
        })
        return True

    def update_calendar_delta_link(self, delta_link):
        """Update only calendar_delta_link without touching mail_delta_link."""
        self.ensure_one()
        self.write({
            'calendar_delta_link': delta_link,
            'last_synced_at': fields.Datetime.now(),
        })
        return True


class PoloGraphSubscription(models.Model):
    _name = 'polo.graph.subscription'
    _description = 'Microsoft Graph Webhook Change Subscription'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'expires_at asc, id desc'

    integration_token_id = fields.Many2one(
        'polo.integration.token',
        string='Integration Token',
        required=True,
        ondelete='cascade',
        index=True,
    )
    subscription_id = fields.Char(string='Graph Subscription ID', required=True, index=True)
    resource = fields.Char(string='Subscribed Resource', required=True)
    change_type = fields.Char(string='Change Types', required=True, default='created,updated')
    encrypted_client_state = fields.Text(
        string='Encrypted Client State',
        groups='polo_core.group_polo_admin',
    )
    expires_at = fields.Datetime(string='Expires At', required=True, index=True)
    renewal_count = fields.Integer(string='Renewal Count', default=0)

    _sql_constraints = [
        (
            'polo_graph_subscription_id_uniq',
            'unique(subscription_id)',
            'Microsoft Graph subscription_id must be unique.',
        ),
        (
            'polo_graph_subscription_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]
