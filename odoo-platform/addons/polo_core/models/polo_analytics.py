# -*- coding: utf-8 -*-
import json

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError
from odoo.osv import expression

from .mixins import set_rls_company

# Strictly forbidden models in BI Analytics query DSL (closes ONT-21 domain exfiltration).
BLOCKED_ANALYTICS_MODELS = frozenset({
    'res.users',
    'res.groups',
    'res.company',
    'polo.api.key',
    'polo.integration.token',
    'polo.integration.config',
    'polo.tenant.key',
    'polo.audit.log',
    'polo.gdpr.erasure.log',
    'polo.gdpr.export',
    'polo.approval.request',
    'ir.config_parameter',
    'ir.rule',
    'ir.cron',
    'ir.actions.server',
    'ir.model.access',
})

SENSITIVE_FIELD_MARKERS = (
    'password',
    'secret',
    'token',
    'hashed_key',
    'wrapped_dek',
    '_enc',
    'api_key',
)


def validate_and_sanitize_analytics_domain(raw_domain):
    """Validate that an Odoo prefix-notation domain is structurally balanced and safe.

    Rejects unbalanced prefix operators such as `['|', ('id', '>', 0)]` which would
    otherwise turn a subsequently appended `company_id` filter into an OR bypass!
    """
    if raw_domain is None or raw_domain == []:
        return []
    if not isinstance(raw_domain, list):
        raise ValidationError('Analytics report domain must be a JSON array.')

    # Walk prefix-notation stack: each leaf consumes 0 and produces 1;
    # '!' consumes 1 and produces 1 (net 0); '&'/'|' consumes 2 and produces 1.
    # Evaluate right-to-left to verify exact arity balance!
    needed = 0
    sanitized = []
    for item in raw_domain:
        if isinstance(item, str):
            if item not in ('&', '|', '!'):
                raise ValidationError(f"Invalid logical operator '{item}' in analytics domain.")
            sanitized.append(item)
        elif isinstance(item, (list, tuple)) and len(item) == 3:
            field_name, op, val = item
            if not isinstance(field_name, str) or not field_name.strip():
                raise ValidationError('Domain leaf field name must be a non-empty string.')
            lower_field = field_name.strip().lower()
            if any(marker in lower_field for marker in SENSITIVE_FIELD_MARKERS):
                raise AccessError(f"Filtering on sensitive field '{field_name}' is prohibited.")
            if lower_field == 'company_id' or lower_field.startswith('company_id.'):
                raise AccessError('Analytics report domains may not override company_id tenant scope.')
            sanitized.append((field_name.strip(), str(op), val))
        else:
            raise ValidationError('Invalid domain clause in analytics query_json.')

    # Verify balanced prefix arity right-to-left
    stack = 0
    for token in reversed(sanitized):
        if isinstance(token, str):
            if token == '!':
                if stack < 1:
                    raise ValidationError("Unbalanced '!' operator in analytics report domain.")
            else:
                if stack < 2:
                    raise ValidationError(
                        f"Unbalanced prefix operator '{token}' in analytics report domain."
                    )
                stack -= 1
        else:
            stack += 1
    if stack < 1:
        raise ValidationError('Malformed analytics report domain expression.')
    return sanitized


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

    @api.constrains('query_json')
    def _check_query_json_safe(self):
        for rec in self:
            if not rec.query_json:
                continue
            try:
                query = json.loads(rec.query_json)
            except ValueError as exc:
                raise ValidationError(f'query_json must be valid JSON: {exc}') from exc
            if not isinstance(query, dict):
                raise ValidationError('query_json root must be a JSON object.')
            model_name = (query.get('model') or '').strip()
            if model_name:
                if model_name in BLOCKED_ANALYTICS_MODELS or not model_name.startswith(
                    ('polo.', 'crm.', 'project.', 'res.partner')
                ):
                    raise AccessError(f"Model '{model_name}' is not permitted in BI analytics reports.")
            validate_and_sanitize_analytics_domain(query.get('domain') or [])

    def action_run_report(self):
        """Execute a parameterized report snapshot safely with balanced AND company scoping."""
        Run = self.env['polo.analytics.report.run']
        created_runs = Run
        for report in self:
            set_rls_company(self.env, report.company_id.id)
            started_at = fields.Datetime.now()
            try:
                query = json.loads(report.query_json or '{}')
                if not isinstance(query, dict):
                    raise ValidationError('query_json must be a JSON object.')
                model_name = (query.get('model') or '').strip()
                raw_domain = query.get('domain') or []
                if model_name:
                    if (
                        model_name in BLOCKED_ANALYTICS_MODELS
                        or model_name not in self.env
                        or not (
                            model_name == 'res.partner'
                            or model_name.startswith(('polo.', 'crm.', 'project.'))
                        )
                    ):
                        raise AccessError(
                            f"Model '{model_name}' is blocked or unsupported in analytics reports."
                        )
                    safe_domain = validate_and_sanitize_analytics_domain(raw_domain)
                    target_model = self.env[model_name].with_company(report.company_id)
                    if 'company_id' in target_model._fields:
                        final_domain = expression.AND([
                            safe_domain,
                            [('company_id', '=', report.company_id.id)],
                        ])
                    else:
                        final_domain = safe_domain
                    limit = max(1, min(int(query.get('limit', 200)), 1000))
                    fields_list = query.get('fields') or ['id', 'display_name']
                    valid_fields = [
                        f for f in fields_list
                        if isinstance(f, str)
                        and f in target_model._fields
                        and not any(m in f.lower() for m in SENSITIVE_FIELD_MARKERS)
                    ] or ['id', 'display_name']
                    rows = target_model.search_read(final_domain, valid_fields, limit=limit)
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
            except (AccessError, ValidationError):
                raise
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
        """Run scheduled reports strictly as each report's owner (NEVER .sudo()!) per-company."""
        companies = self.env['res.company'].sudo().search([])
        executed = 0
        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                reports = self.sudo().search([
                    ('company_id', '=', company.id),
                    ('active', '=', True),
                    ('schedule_cron', '!=', False),
                    ('schedule_cron', '!=', ''),
                ])
                for report in reports:
                    if not report.owner_id or not report.owner_id.active:
                        continue
                    try:
                        with self.env.cr.savepoint():
                            report.sudo(False).with_user(report.owner_id).with_company(
                                company
                            ).action_run_report()
                            executed += 1
                    except Exception:
                        continue
        return executed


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
    owner_id = fields.Many2one(
        'res.users',
        string='Owner',
        required=True,
        default=lambda self: self.env.user,
        index=True,
    )
    is_shared = fields.Boolean(string='Shared with Company', default=False, index=True)
    layout_json = fields.Text(string='Grid Layout (JSON)', default='{}')
    widget_ids = fields.One2many(
        'polo.analytics.dashboard.widget',
        'dashboard_id',
        string='Widgets',
    )


class PoloAnalyticsDashboardWidget(models.Model):
    _name = 'polo.analytics.dashboard.widget'
    _description = 'Polo Analytics Dashboard Widget'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'pos_y, pos_x, id'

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
    title = fields.Char(string='Widget Title', required=True)
    pos_x = fields.Integer(string='X', default=0)
    pos_y = fields.Integer(string='Y', default=0)
    width = fields.Integer(string='Width', default=6)
    height = fields.Integer(string='Height', default=4)
    config_json = fields.Text(string='Widget Config (JSON)', default='{}')
