from odoo import fields, models


class PoloSerumConnectorTest(models.Model):
    _name = 'polo.serum.connector.test'
    _description = 'SERUM Connector Connection Test Evidence'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'tested_at desc, id desc'

    connector_key = fields.Char(string='Connector Key', required=True, index=True)
    environment = fields.Selection(
        [
            ('dev', 'Development'),
            ('staging', 'Staging'),
            ('production', 'Production'),
        ],
        string='Environment',
        required=True,
        default='dev',
        index=True,
    )
    passed = fields.Boolean(string='Passed', required=True, default=False, index=True)
    tested_at = fields.Datetime(
        string='Tested At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )
    latency_ms = fields.Integer(string='Latency (ms)', default=0)
    summary = fields.Text(string='Summary')
    tested_by_id = fields.Many2one(
        'res.users',
        string='Tested By',
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_serum_connector_test_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]
