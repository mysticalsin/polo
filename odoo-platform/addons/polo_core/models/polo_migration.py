# -*- coding: utf-8 -*-
from odoo import fields, models


class PoloMigrationJob(models.Model):
    _name = 'polo.migration.job'
    _description = 'Polo Bulk Data Migration Job'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'create_date desc, id desc'

    user_id = fields.Many2one(
        'res.users',
        string='Initiated By',
        required=True,
        default=lambda self: self.env.user,
        index=True,
    )
    source = fields.Selection(
        selection=[
            ('SALESFORCE_CSV', 'Salesforce CSV'),
            ('HUBSPOT_OAUTH', 'HubSpot OAuth'),
            ('CSV', 'Generic CSV'),
        ],
        string='Migration Source',
        required=True,
        default='CSV',
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('PENDING', 'Pending'),
            ('RUNNING', 'Running'),
            ('COMPLETE', 'Complete'),
            ('FAILED', 'Failed'),
            ('CANCELLED', 'Cancelled'),
        ],
        string='Status',
        required=True,
        default='PENDING',
        index=True,
    )
    total_rows = fields.Integer(string='Total Rows', default=0)
    processed_rows = fields.Integer(string='Processed Rows', default=0)
    error_rows = fields.Integer(string='Error Rows', default=0)
    started_at = fields.Datetime(string='Started At')
    completed_at = fields.Datetime(string='Completed At')
    error_summary_json = fields.Text(string='Error Summary (JSON)', default='[]')
    meta_json = fields.Text(string='Metadata (JSON)', default='{}')
    undoable_until = fields.Datetime(string='Undoable Until')


class PoloMigrationMapping(models.Model):
    _name = 'polo.migration.mapping'
    _description = 'Polo Migration Field Mapping'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'source, source_entity, id'

    source = fields.Selection(
        selection=[
            ('SALESFORCE_CSV', 'Salesforce CSV'),
            ('HUBSPOT_OAUTH', 'HubSpot OAuth'),
            ('CSV', 'Generic CSV'),
        ],
        string='Migration Source',
        required=True,
        default='CSV',
        index=True,
    )
    source_entity = fields.Char(string='Source Entity', required=True, index=True)
    mappings_json = fields.Text(string='Field Mappings (JSON)', required=True, default='{}')

    _sql_constraints = [
        (
            'polo_migration_mapping_uniq',
            'UNIQUE (company_id, source, source_entity)',
            'Migration mapping must be unique per company, source, and entity.',
        ),
    ]
