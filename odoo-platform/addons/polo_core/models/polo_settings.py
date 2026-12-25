# -*- coding: utf-8 -*-
import json
import logging
import urllib.error
import urllib.request

from odoo import api, fields, models

from .fields_ext import BigIntField
from .mixins import is_airgapped_mode, is_url_allowed_by_egress_policy, set_rls_company

_logger = logging.getLogger(__name__)


class PoloOnboarding(models.Model):
    _name = 'polo.onboarding'
    _description = 'Polo Organization Onboarding State'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']

    template_key = fields.Selection(
        selection=[
            ('agency', 'Agency / Consulting'),
            ('b2b_saas', 'B2B SaaS'),
            ('enterprise', 'Enterprise Pre-Sales'),
            ('inside_sales', 'Inside Sales'),
        ],
        string='Vertical Template',
        default='enterprise',
        required=True,
    )
    status = fields.Selection(
        selection=[
            ('not_started', 'Not Started'),
            ('in_progress', 'In Progress'),
            ('completed', 'Completed'),
            ('skipped', 'Skipped'),
        ],
        string='Status',
        default='not_started',
        required=True,
    )
    sample_data_seeded = fields.Boolean(string='Sample Data Seeded', default=False)
    completed_steps_json = fields.Text(string='Completed Steps (JSON)', default='[]')
    completed_at = fields.Datetime(string='Completed At')
    completed_by_id = fields.Many2one('res.users', string='Completed By')

    _sql_constraints = [
        (
            'polo_onboarding_company_uniq',
            'UNIQUE (company_id)',
            'Only one onboarding state record is allowed per company.',
        ),
    ]


class PoloOrgSettings(models.Model):
    _name = 'polo.org.settings'
    _description = 'Polo Organization Settings, Deployment Posture & FX Sync'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']

    default_currency_id = fields.Many2one(
        'res.currency',
        string='Default Currency',
        default=lambda self: self.env.company.currency_id,
    )
    date_format = fields.Char(string='Date Format', default='YYYY-MM-DD')
    timezone = fields.Char(string='Timezone', default='UTC')
    email_from_name = fields.Char(string='Default Email From Name')
    email_from_address = fields.Char(string='Default Email From Address')
    ai_cost_cap_daily_micros = BigIntField(
        string='Daily AI Cost Cap (Micros)',
        default=50_000_000,  # $50.00 default daily cap
    )
    deployment_mode = fields.Selection(
        selection=[
            ('saas_pooled', 'SaaS Pooled (RLS + PgBouncer)'),
            ('saas_silo', 'SaaS Dedicated Silo'),
            ('onprem_airgapped', 'On-Premises Air-Gapped Sovereign'),
        ],
        string='Deployment Mode',
        default='saas_pooled',
        required=True,
    )
    require_dual_control = fields.Boolean(
        string='Require 4-Eyes Dual Control',
        default=False,
        help='When enabled, sensitive governance actions (API key minting, GDPR erasure, '
             'SERUM production publish, high-value Bid/No-Bid override, Gate 2 approval) '
             'require a distinct Checker approving a polo.approval.request.',
    )
    dual_control_threshold_micros = BigIntField(
        string='4-Eyes Override Deal Threshold (Micros)',
        default=500_000_000_000,  # 500,000.00 default; 0 = always require 4-eyes
    )
    opp_filter_rules_json = fields.Text(
        string='Opportunity Filter Rules (JSON)',
        default='{}',
    )
    app_modules_json = fields.Text(
        string='Enabled App Modules (JSON)',
        default='{"enable_q2c_erp": false}',
    )
    notification_defaults_json = fields.Text(
        string='Default Notification Preferences (JSON)',
        default='{}',
    )
    appflowy_url = fields.Char(string='AppFlowy Workspace Embed URL')
    fx_last_sync_at = fields.Datetime(string='Last FX Sync At', readonly=True)

    _sql_constraints = [
        (
            'polo_org_settings_company_uniq',
            'UNIQUE (company_id)',
            'Only one settings record is allowed per company.',
        ),
    ]

    @api.model
    def cron_sync_exchange_rates(self):
        """Fetch latest daily FX rates respecting POLO_DEPLOYMENT_MODE air-gap lock and batching SQL (<25 queries)."""
        url = (
            self.env['ir.config_parameter']
            .sudo()
            .get_param('polo.fx_api_url', default='https://open.er-api.com/v6/latest/EUR')
            or ''
        ).strip()

        allowed, reason = is_url_allowed_by_egress_policy(url, env=self.env)
        if not allowed:
            _logger.info('Polo FX sync skipped by egress policy (air-gap/SSRF): %s', reason)
            return 0
        if is_airgapped_mode(self.env) and 'open.er-api.com' in url.lower():
            _logger.info('Polo FX sync short-circuited in onprem_airgapped mode.')
            return 0

        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'PoloPreSales-Odoo18/1.0'})
            with urllib.request.urlopen(req, timeout=15) as resp:
                payload = json.loads(resp.read().decode('utf-8'))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            _logger.warning('Polo FX sync skipped due to upstream error: %s', exc)
            return False

        rates = payload.get('rates') or {}
        if not isinstance(rates, dict) or not rates:
            return False

        base_code = (payload.get('base_code') or 'EUR').upper()
        today = fields.Date.context_today(self)

        # Batch-prefetch ONLY active currencies once (reduces ~320C SQL -> <=5 SQL!)
        active_currencies = self.env['res.currency'].sudo().search([('active', '=', True)])
        currency_by_code = {c.name.upper(): c.id for c in active_currencies if c.name}
        if not currency_by_code:
            return 0

        Rate = self.env['res.currency.rate'].sudo()
        companies = self.env['res.company'].sudo().search([])
        existing_rates = Rate.search([
            ('name', '=', today),
            ('currency_id', 'in', list(currency_by_code.values())),
        ])
        existing_map = {
            (r.company_id.id, r.currency_id.id): r for r in existing_rates
        }

        to_create = []
        updated = 0
        for company in companies:
            set_rls_company(self.env, company.id)
            company_base = (company.currency_id.name or 'EUR').upper()
            base_rate = rates.get(company_base)
            if not base_rate:
                continue
            base_rate_f = float(base_rate)
            for code, curr_id in currency_by_code.items():
                if code == company_base:
                    continue
                eur_rate = rates.get(code)
                if not eur_rate:
                    continue
                relative_rate = float(eur_rate) / base_rate_f
                existing = existing_map.get((company.id, curr_id))
                if existing:
                    existing.write({'rate': relative_rate})
                else:
                    to_create.append({
                        'company_id': company.id,
                        'currency_id': curr_id,
                        'name': today,
                        'rate': relative_rate,
                    })
                updated += 1

        if to_create:
            Rate.create(to_create)

        now = fields.Datetime.now()
        self.sudo().search([]).write({'fx_last_sync_at': now})
        _logger.info('Polo FX sync completed (%s currency rates updated, base=%s).', updated, base_code)
        return updated
