# -*- coding: utf-8 -*-
import urllib.error
import urllib.request

from odoo import api, fields, models


class ResConfigSettings(models.TransientModel):
    _inherit = 'res.config.settings'

    polo_mcp_enabled = fields.Boolean(
        string='Enable Native Odoo 34-Tool MCP Server (/polo/mcp)',
        default=True,
        config_parameter='polo.mcp_enabled',
    )
    polo_hindsight_url = fields.Char(
        string='Hindsight Memory API URL',
        config_parameter='polo.hindsight_url',
        help='Optional external Hindsight REST v1 URL (e.g. http://hindsight:8888). Leave blank to run 100% standalone inside Odoo.',
    )
    polo_hindsight_api_key = fields.Char(
        string='Hindsight API Key',
        config_parameter='polo.hindsight_api_key',
        help='Optional Bearer API key sent to Hindsight when Hindsight Memory API URL is configured.',
    )
    polo_engine_url = fields.Char(
        string='Rust polo-engine Acceleration URL',
        config_parameter='polo.engine_url',
        help='Optional Rust polo-engine URL (e.g. http://polo-engine:8090). Leave blank to use the built-in pure-Python ADR-0004 & 7-rule PII engine.',
    )
    polo_ai_url = fields.Char(
        string='Python polo-ai Acceleration URL',
        config_parameter='polo.ai_url',
        help='Optional Python polo-ai orchestration URL (e.g. http://polo-ai:8000). Leave blank for standalone zero-sidecar operation.',
    )
    polo_docusign_auth_host = fields.Char(
        string='DocuSign Auth Host',
        config_parameter='polo.docusign_auth_host',
        help='DocuSign authentication hostname (e.g. account.docusign.com). Never hardcoded to sandbox.',
    )
    polo_nps_token_secret = fields.Char(
        string='NPS HMAC Token Secret (>= 32 chars)',
        config_parameter='polo.nps_token_secret',
        help='High-entropy secret (>= 32 chars) used for fail-closed HMAC verification on /polo/nps/<token>.',
    )

    @api.model
    def get_values(self):
        res = super().get_values()
        params = self.env['ir.config_parameter'].sudo()
        raw_mcp = params.get_param('polo.mcp_enabled', default=None)
        if raw_mcp is None:
            res['polo_mcp_enabled'] = True
        return res

    def set_values(self):
        super().set_values()
        params = self.env['ir.config_parameter'].sudo()
        # Keep polo_esign and polo_cs module parameters synchronized automatically.
        if self.polo_docusign_auth_host is not False:
            params.set_param('polo_esign.docusign_auth_host', (self.polo_docusign_auth_host or '').strip())
        if self.polo_nps_token_secret is not False:
            params.set_param('polo_cs.nps_token_secret', (self.polo_nps_token_secret or '').strip())

    def _probe_url(self, base_url, health_paths=('/health', '/')):
        from odoo.addons.polo_core.models.mixins import is_url_allowed_by_egress_policy

        base = (base_url or '').strip().rstrip('/')
        if not base:
            return 'not_configured'
        allowed, _reason = is_url_allowed_by_egress_policy(base, env=self.env)
        if not allowed:
            return 'blocked_by_egress_policy'
        for path in health_paths:
            try:
                req = urllib.request.Request(f'{base}{path}', method='GET')
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    if 200 <= resp.status < 400:
                        return 'reachable'
            except (urllib.error.URLError, TimeoutError, OSError):
                continue
        return 'unreachable'

    def action_polo_health_check(self):
        """Inspect Standalone vs Accelerated mode and return a native Odoo notification."""
        self.ensure_one()
        params = self.env['ir.config_parameter'].sudo()
        hindsight_url = (self.polo_hindsight_url or params.get_param('polo.hindsight_url', '') or '').strip()
        engine_url = (self.polo_engine_url or params.get_param('polo.engine_url', '') or '').strip()
        ai_url = (self.polo_ai_url or params.get_param('polo.ai_url', '') or '').strip()

        accelerated = bool(hindsight_url or engine_url or ai_url)
        mode_label = 'Accelerated Mode' if accelerated else 'Standalone Zero-Sidecar Mode'

        details = [
            f"Native 34-Tool MCP (/polo/mcp): {'Enabled' if self.polo_mcp_enabled else 'Disabled'}",
            f"Pure-Python ADR-0004 & 7-Rule PII Engine: Active",
        ]
        notif_type = 'success'

        if hindsight_url:
            st = self._probe_url(hindsight_url, ('/health', '/v1/health', '/'))
            details.append(f'Hindsight ({hindsight_url}): {st}')
            if st != 'reachable':
                notif_type = 'warning'
        else:
            details.append('MemOS Memory: Local In-Odoo Standalone')

        if engine_url:
            st = self._probe_url(engine_url, ('/health', '/healthz', '/'))
            details.append(f'Rust polo-engine ({engine_url}): {st}')
            if st != 'reachable':
                notif_type = 'warning'

        if ai_url:
            st = self._probe_url(ai_url, ('/health', '/'))
            details.append(f'Python polo-ai ({ai_url}): {st}')
            if st != 'reachable':
                notif_type = 'warning'

        return {
            'type': 'ir.actions.client',
            'tag': 'display_notification',
            'params': {
                'title': f'Polo 360° (PreSales · GAM · KAM) — {mode_label}',
                'message': ' | '.join(details),
                'type': notif_type,
                'sticky': False,
            },
        }
