# -*- coding: utf-8 -*-
import json
import logging
import urllib.error
import urllib.request

from odoo import api, fields, models

from .fields_ext import BigIntField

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
    _description = 'Polo Organization Settings & FX Sync'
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
        """Fetch latest daily FX rates and upsert into Odoo res.currency.rate."""
        url = (
            self.env['ir.config_parameter']
            .sudo()
            .get_param('polo.fx_api_url', default='https://open.er-api.com/v6/latest/EUR')
        )
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'PoloPreSales-Odoo18/1.0'})
            with urllib.request.urlopen(req, timeout=15) as resp:
                payload = json.loads(resp.read().decode('utf-8'))
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            _logger.warning('Polo FX sync skipped due to upstream error: %s', exc)
            return False

        rates = payload.get('rates') or {}
        if not isinstance(rates, dict) or not rates:
            return False

        base_code = (payload.get('base_code') or 'EUR').upper()
        today = fields.Date.context_today(self)
        Currency = self.env['res.currency'].sudo().with_context(active_test=False)
        Rate = self.env['res.currency.rate'].sudo()

        companies = self.env['res.company'].sudo().search([])
        updated = 0
        for company in companies:
            company_base = (company.currency_id.name or 'EUR').upper()
            base_rate = rates.get(company_base)
            if not base_rate:
                continue
            for code, eur_rate in rates.items():
                if not eur_rate or code == company_base:
                    continue
                currency = Currency.search([('name', '=', code)], limit=1)
                if not currency or not currency.active:
                    continue
                # Odoo res.currency.rate stores rate relative to company base currency.
                relative_rate = float(eur_rate) / float(base_rate)
                existing = Rate.search([
                    ('company_id', '=', company.id),
                    ('currency_id', '=', currency.id),
                    ('name', '=', today),
                ], limit=1)
                if existing:
                    existing.write({'rate': relative_rate})
                else:
                    Rate.create({
                        'company_id': company.id,
                        'currency_id': currency.id,
                        'name': today,
                        'rate': relative_rate,
                    })
                updated += 1

        self.sudo().search([]).write({'fx_last_sync_at': fields.Datetime.now()})
        _logger.info('Polo FX sync completed (%s currency rates updated, base=%s).', updated, base_code)
        return updated
