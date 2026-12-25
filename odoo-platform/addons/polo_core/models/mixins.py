# -*- coding: utf-8 -*-
import ipaddress
import os
import socket
import urllib.request
import uuid
from urllib.parse import urlparse

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed urllib redirect handler blocking HTTP 301/302/303/307/308 SSRF redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValidationError(
            f'Outbound HTTP {code} redirect to "{newurl}" is strictly blocked by SSRF policy.'
        )


_CGNAT_NETWORK = ipaddress.ip_network('100.64.0.0/10')


def _is_non_public_ip(ip_obj):
    if getattr(ip_obj, 'ipv4_mapped', None) is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if ip_obj.version == 4 and ip_obj in _CGNAT_NETWORK:
        return True
    return False


NON_HUMAN_ACTOR_TYPES = frozenset({
    'api',
    'api_key',
    'agent',
    'system',
    'bot',
    'mcp',
    'webhook',
    'public',
})

VALID_DEPLOYMENT_MODES = frozenset({
    'saas_pooled',
    'saas_silo',
    'onprem_airgapped',
})

KNOWN_PUBLIC_CLOUD_HOSTS = frozenset({
    'open.er-api.com',
    'api.openai.com',
    'api.anthropic.com',
    'api.moonshot.cn',
    'integrate.api.nvidia.com',
    'api.cohere.com',
    'api.deepgram.com',
    'dust.tt',
    'api.tavily.com',
    'account.docusign.com',
    'account-d.docusign.com',
})


def assert_human_actor(env, message=None):
    """Canonical fail-closed human-actor assertion shared across all Polo 360 addons.

    Uniformly rejects API keys, MCP sessions, AI agents, system/bot contexts,
    and public users — closing the ONT-13 'api' vs 'api_key' drift.
    """
    err_msg = message or 'This operation strictly requires an authenticated human actor.'
    actor_type = str(env.context.get('polo_actor_type') or '').strip().lower()
    if actor_type in NON_HUMAN_ACTOR_TYPES:
        raise AccessError(err_msg)
    if env.context.get('polo_api_key_id') or env.context.get('polo_mcp_session_id'):
        raise AccessError(err_msg)
    user = env.user
    if not user or user._is_public():
        raise AccessError(err_msg)
    if not env.su and (user.login or '').strip().lower() in ('__system__', 'public', 'default'):
        raise AccessError(err_msg)
    return user


def set_rls_company(env, company_id):
    """Bind PostgreSQL transaction-local RLS GUC `app.current_company_id` (PgBouncer-safe).

    Uses `set_config('app.current_company_id', '<id>', true)` which is equivalent to
    `SET LOCAL` and auto-clears at COMMIT/ROLLBACK. Safe no-op on vanilla PostgreSQL 16
    without custom extensions or pre-registered GUCs.
    """
    if not company_id:
        return None
    cid = company_id.id if hasattr(company_id, 'id') else int(company_id)
    if cid <= 0:
        return None
    env.cr.execute(
        "SELECT set_config('app.current_company_id', %s, true)",
        (str(cid),),
    )
    return cid


def get_deployment_mode(env=None):
    """Resolve active POLO_DEPLOYMENT_MODE (`saas_pooled` | `saas_silo` | `onprem_airgapped`)."""
    env_val = (os.environ.get('POLO_DEPLOYMENT_MODE') or '').strip().lower()
    if env_val in VALID_DEPLOYMENT_MODES:
        return env_val
    if env is not None:
        try:
            if 'polo.org.settings' in env and env.company:
                settings = env['polo.org.settings'].sudo().search(
                    [('company_id', '=', env.company.id)], limit=1
                )
                if settings and settings.deployment_mode in VALID_DEPLOYMENT_MODES:
                    return settings.deployment_mode
        except Exception:
            pass
        try:
            param_val = (
                env['ir.config_parameter']
                .sudo()
                .get_param('polo.deployment_mode', default='')
                or ''
            ).strip().lower()
            if param_val in VALID_DEPLOYMENT_MODES:
                return param_val
        except Exception:
            pass
    return 'saas_pooled'


def is_airgapped_mode(env=None):
    return get_deployment_mode(env) == 'onprem_airgapped'


def _parse_csv_env(var_name):
    raw = os.environ.get(var_name, '') or ''
    return [item.strip().lower() for item in raw.split(',') if item.strip()]


def _ip_in_cidrs(ip_obj, cidr_list):
    for cidr in cidr_list:
        try:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _host_matches_allowlist(host, netloc, allow_entries):
    host_l = (host or '').lower().strip()
    netloc_l = (netloc or '').lower().strip()
    for raw in allow_entries:
        entry = raw.lower().strip()
        if not entry:
            continue
        if ':' in entry and not entry.startswith('['):
            if netloc_l == entry:
                return True
        elif host_l == entry or host_l.endswith('.' + entry):
            return True
    return False


def is_url_allowed_by_egress_policy(
    url,
    env=None,
    allow_internal_services=True,
    extra_allowed_hosts_env=None,
):
    """Enforce mode-aware outbound egress & SSRF policy across Odoo addons.

    - `onprem_airgapped`: DENY all public routable IPs and cloud endpoints; ALLOW only
      loopback, cluster-internal service names (when `allow_internal_services=True`),
      or hosts/CIDRs explicitly listed in POLO_AIRGAP_ALLOWED_HOSTS / POLO_AIRGAP_ALLOWED_CIDRS.
    - `saas_pooled` / `saas_silo`: Always block link-local cloud metadata and non-EU
      api.moonshot.cn; when `allow_internal_services=False`, also strictly block loopback,
      RFC1918 private, CGNAT, single-label cluster hosts, and DNS-resolved private IPs
      (unless explicitly opted in via `extra_allowed_hosts_env`).
    """
    if not url or not isinstance(url, str):
        return False, 'Empty outbound URL.'
    parsed = urlparse(url.strip())
    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        return False, 'Outbound URL must use HTTP or HTTPS with a valid hostname.'
    if parsed.username is not None or parsed.password is not None:
        return False, 'Outbound URL must not contain embedded userinfo credentials.'
    host = parsed.hostname.lower().strip()
    netloc = (parsed.netloc or '').lower().strip()

    # Always block cloud instance metadata endpoints in every mode
    if host in ('metadata.google.internal', 'metadata', 'instance-data', '169.254.169.254'):
        return False, f'Cloud metadata host "{host}" is strictly blocked.'

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None and literal_ip.is_link_local:
        return False, f'Link-local IP "{host}" is strictly blocked.'

    mode = get_deployment_mode(env)
    allowed_hosts = _parse_csv_env('POLO_AIRGAP_ALLOWED_HOSTS')
    allowed_cidrs = _parse_csv_env('POLO_AIRGAP_ALLOWED_CIDRS')
    extra_allowed = _parse_csv_env(extra_allowed_hosts_env) if extra_allowed_hosts_env else []

    if mode == 'onprem_airgapped':
        if host in KNOWN_PUBLIC_CLOUD_HOSTS and host not in allowed_hosts:
            return False, f'Air-gap egress lock: public cloud host "{host}" is blocked.'
        if _host_matches_allowlist(host, netloc, allowed_hosts) or (
            extra_allowed and _host_matches_allowlist(host, netloc, extra_allowed)
        ):
            return True, None
        if host in ('localhost', 'localhost.localdomain') or host.endswith(
            ('.local', '.internal', '.svc.cluster.local', '.corp')
        ):
            return True, None
        if allow_internal_services and '.' not in host:
            # Docker Compose / Kubernetes single-label cluster service hostname (e.g. polo-engine, ollama)
            return True, None
        if literal_ip is not None:
            if literal_ip.is_loopback or _ip_in_cidrs(literal_ip, allowed_cidrs):
                return True, None
            if allow_internal_services and literal_ip.is_private and not literal_ip.is_link_local:
                return True, None
            return False, f'Air-gap egress lock: IP "{host}" is outside POLO_AIRGAP_ALLOWED_CIDRS.'
        # Resolve DNS for external FQDNs to verify whether IP is inside allowed corporate CIDRs
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            resolved_ips = [ipaddress.ip_address(info[4][0]) for info in infos]
            if resolved_ips and all(
                ip.is_loopback or _ip_in_cidrs(ip, allowed_cidrs) for ip in resolved_ips
            ):
                return True, None
        except OSError:
            pass
        return False, f'Air-gap egress lock: external host "{host}" is blocked in onprem_airgapped mode.'

    # SaaS modes: block non-EU Moonshot endpoint unless explicitly opted in
    if host == 'api.moonshot.cn' and os.environ.get('POLO_ALLOW_NON_EU_LLM', '').lower() != 'true':
        return False, 'Non-EU LLM endpoint api.moonshot.cn blocked (set POLO_ALLOW_NON_EU_LLM=true to opt in).'

    # SaaS SSRF protection for tenant-configurable outbound endpoints (SIEM, webhooks, external KMS)
    if not allow_internal_services:
        if extra_allowed and _host_matches_allowlist(host, netloc, extra_allowed):
            return True, None
        if host in ('localhost', 'localhost.localdomain') or host.endswith(
            ('.local', '.internal', '.svc.cluster.local', '.localhost')
        ):
            return False, f'SSRF blocked: internal hostname "{host}" is forbidden in SaaS mode.'
        if '.' not in host and literal_ip is None:
            return False, f'SSRF blocked: single-label cluster hostname "{host}" is forbidden in SaaS mode.'
        if literal_ip is not None:
            if _is_non_public_ip(literal_ip):
                return False, f'SSRF blocked: non-public IP "{host}" is forbidden in SaaS mode.'
            return True, None
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == 'https' else 80), type=socket.SOCK_STREAM)
            for info in infos:
                resolved_ip = ipaddress.ip_address(info[4][0])
                if _is_non_public_ip(resolved_ip):
                    return False, f'SSRF blocked: "{host}" resolves to non-public IP "{resolved_ip}".'
        except OSError:
            # Unresolvable DNS fails closed at socket connect time if not mocked in tests
            pass

    return True, None


class PoloLegacyUuidMixin(models.AbstractModel):
    _name = 'polo.legacy.uuid.mixin'
    _description = 'Polo Legacy UUID & Multi-Company Parity Mixin'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        required=True,
        index=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    company_id = fields.Many2one(
        'res.company',
        string='Company',
        required=True,
        default=lambda self: self.env.company,
        index=True,
    )

    _sql_constraints = [
        (
            'legacy_uuid_company_uniq',
            'UNIQUE (company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
        return super().create(vals_list)


class PoloSoftDeleteMixin(models.AbstractModel):
    _name = 'polo.soft.delete.mixin'
    _description = 'Polo Soft-Delete Lifecycle Mixin'

    # Low-selectivity boolean column: indexed via composite partial indexes (WHERE active = TRUE),
    # never a bloated standalone B-tree index.
    active = fields.Boolean(string='Active', default=True)
    deleted_at = fields.Datetime(
        string='Deleted At',
        readonly=True,
        copy=False,
    )

    def action_soft_delete(self):
        now = fields.Datetime.now()
        return self.write({'active': False, 'deleted_at': now})

    def action_restore(self):
        return self.with_context(active_test=False).write(
            {'active': True, 'deleted_at': False}
        )

    def write(self, vals):
        vals = dict(vals)
        if 'active' in vals:
            if not vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = fields.Datetime.now()
            elif vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = False
        return super().write(vals)
