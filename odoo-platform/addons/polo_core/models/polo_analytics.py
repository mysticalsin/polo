# -*- coding: utf-8 -*-
import json

from odoo import api, fields, models


class PoloDashboardWidget(models.Model):
    _name = 'polo.dashboard.widget'
    _description = 'Polo Home Dashboard Grid Widget'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'pos_y, pos_x, id'

    kind = fields.Char(string='Widget Kind', required=True, index=True)
    title = fields.Char(string='Title', required=True)
    pos_x = fields.Integer(string='X', default=0)
    pos_y = fields.Integer(string='Y', default=0)
    width = fields.Integer(string='Width', default=4)
    height = fields.Integer(string='Height', default=3)
    config_json = fields.Text(string='Config (JSON)', default='{}')

    _sql_constraints = [
        (
            'polo_dashboard_widget_kind_company_uniq',
            'UNIQUE (company_id, kind)',
            'Widget kind must be unique per company.',
        ),
    ]


class PoloAnalyticsReport(models.Model):
    _name = 'polo.analytics.report'
    _description = 'Polo Custom BI Analytics Report'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name, id'

    name = fields.Char(string='Report Name', required=True, index=True)
    description = fields.Text(string='Description')
    owner_id = fields.Many2one(
        'res.users',
        string='Owner',
        required=True,
        default=lambda self: self.env.user,
        index=True,
    )
    query_json = fields.Text(string='Query DSL (JSON)', required=True, default='{}')
    chart_type = fields.Selection(
        selection=[
            ('table', 'Table'),
            ('bar', 'Bar Chart'),
            ('stacked_bar', 'Stacked Bar'),
            ('line', 'Line Chart'),
            ('area', 'Area Chart'),
            ('pie', 'Pie Chart'),
            ('donut', 'Donut Chart'),
            ('funnel', 'Funnel'),
            ('kpi', 'KPI Tile'),
            ('scatter', 'Scatter Plot'),
        ],
        string='Chart Type',
        default='bar',
        required=True,
    )
    schedule_cron = fields.Char(string='Schedule Cron Expression')
    last_run_at = fields.Datetime(string='Last Run At', readonly=True)
    run_ids = fields.One2many(
        'polo.analytics.report.run',
        'report_id',
        string='Execution Runs',
    )

    def action_run_report(self):
        """Execute a parameterized report snapshot safely and persist polo.analytics.report.run."""
        Run = self.env['polo.analytics.report.run']
        created_runs = Run
        for report in self:
            started_at = fields.Datetime.now()
            try:
                query = json.loads(report.query_json or '{}')
                model_name = query.get('model')
                domain = query.get('domain') or []
                if model_name and model_name in self.env and model_name.startswith(('polo.', 'crm.', 'res.', 'project.')):
                    target_model = self.env[model_name]
                    if 'company_id' in target_model._fields:
                        domain = list(domain) + [('company_id', '=', report.company_id.id)]
                    limit = min(int(query.get('limit', 200)), 1000)
                    fields_list = query.get('fields') or ['id', 'display_name']
                    valid_fields = [f for f in fields_list if f in target_model._fields]
                    rows = target_model.search_read(domain, valid_fields, limit=limit)
                else:
                    rows = []
                run = Run.create({
                    'company_id': report.company_id.id,
                    'report_id': report.id,
                    'status': 'succeeded',
                    'started_at': started_at,
                    'finished_at': fields.Datetime.now(),
                    'row_count': len(rows),
                    'result_json': json.dumps(rows, default=str),
                })
                report.write({'last_run_at': run.finished_at})
                created_runs |= run
            except Exception as exc:
                run = Run.create({
                    'company_id': report.company_id.id,
                    'report_id': report.id,
                    'status': 'failed',
                    'started_at': started_at,
                    'finished_at': fields.Datetime.now(),
                    'row_count': 0,
                    'error': str(exc),
                })
                created_runs |= run
        return created_runs

    @api.model
    def cron_run_scheduled_reports(self):
        reports = self.sudo().search([
            ('active', '=', True),
            ('schedule_cron', '!=', False),
            ('schedule_cron', '!=', ''),
        ])
        for report in reports:
            report.with_company(report.company_id).action_run_report()
        return len(reports)


class PoloAnalyticsReportRun(models.Model):
    _name = 'polo.analytics.report.run'
    _description = 'Polo Analytics Report Execution Snapshot'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'started_at desc, id desc'

    report_id = fields.Many2one(
        'polo.analytics.report',
        string='Report',
        required=True,
        ondelete='cascade',
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('queued', 'Queued'),
            ('running', 'Running'),
            ('succeeded', 'Succeeded'),
            ('failed', 'Failed'),
        ],
        string='Status',
        default='queued',
        required=True,
    )
    started_at = fields.Datetime(string='Started At')
    finished_at = fields.Datetime(string='Finished At')
    row_count = fields.Integer(string='Row Count', default=0)
    result_json = fields.Text(string='Result Snapshot (JSON)')
    error = fields.Text(string='Error')


class PoloAnalyticsDashboard(models.Model):
    _name = 'polo.analytics.dashboard'
    _description = 'Polo Analytics Dashboard'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name, id'

    name = fields.Char(string='Dashboard Name', required=True, index=True)
    description = fields.Text(string='Description')
    owner_id = fields.Many2one(
        'res.users',
        string='Owner',
        required=True,
        default=lambda self: self.env.user,
        index=True,
    )
    is_shared = fields.Boolean(string='Shared', default=False, index=True)
    widget_ids = fields.One2many(
        'polo.analytics.dashboard.widget',
        'dashboard_id',
        string='Widgets',
    )


class PoloAnalyticsDashboardWidget(models.Model):
    _name = 'polo.analytics.dashboard.widget'
    _description = 'Polo Analytics Dashboard Widget'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'id'

    dashboard_id = fields.Many2one(
        'polo.analytics.dashboard',
        string='Dashboard',
        required=True,
        ondelete='cascade',
        index=True,
    )
    report_id = fields.Many2one(
        'polo.analytics.report',
        string='Linked Report',
        ondelete='set null',
        index=True,
    )
    title = fields.Char(string='Title', required=True)
    widget_type = fields.Char(string='Widget Type', default='chart')
    config_json = fields.Text(string='Config (JSON)', default='{}')
    position_json = fields.Text(string='Position (JSON)', default='{"x":0,"y":0,"w":6,"h":4}')
