from datetime import timedelta
import hashlib
import json
import re

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from odoo.addons.polo_core.models.mixins import assert_human_actor

_SERUM_STATE_TOKEN = object()
ALLOWED_AGENT_AUTONOMY = frozenset({'propose_only'})

SERUM_ENVIRONMENTS = [
    ('dev', 'Development'),
    ('staging', 'Staging'),
    ('production', 'Production'),
]

SERUM_POLICY_DOMAINS = [
    ('agents', 'Agents'),
    ('loops', 'Loops'),
    ('model_router', 'Model Router'),
    ('tools', 'Tools'),
    ('connectors', 'Connectors'),
    ('prompt_library', 'Prompt Library'),
    ('evals_quality_gates', 'Evals & Quality Gates'),
    ('dust_mcp_gateway', 'Dust MCP Gateway'),
    ('retrieval', 'Retrieval'),
]

# Canonical 34-tool MCP scope manifest (remediates SEC-05: sales_toolkits_list -> read)
MCP_TOOL_SCOPES = {
    'opportunities.list': 'read',
    'opportunities.get': 'read',
    'opportunity.update': 'write',
    'contacts.list': 'read',
    'contacts.get': 'read',
    'contacts.create': 'write',
    'tasks.create': 'write',
    'tasks.list': 'read',
    'tasks.update': 'write',
    'proposal.draft': 'read',
    'spotlight_ref': 'read',
    'leads.list': 'read',
    'leads.get': 'read',
    'leads.create': 'write',
    'leads.update': 'write',
    'leads.convert': 'write',
    'notes.list': 'read',
    'notes.create': 'write',
    'sales_toolkits_list': 'read',
    'crm_search_companies': 'read',
    'crm_create_deal': 'write',
    'crm_update_deal': 'write',
    'crm_enrich_company': 'write',
    'crm_list_activities': 'read',
    'crm_create_activity': 'write',
    'crm_generate_insights': 'read',
    'kam_list_accounts': 'read',
    'kam_list_initiatives': 'read',
    'kam_ingest_transcript': 'kam',
    'kam_propose_session_draft': 'kam',
    'kam_update_task_status': 'kam',
    'kam_get_kpis': 'read',
    'kam_read_prospections': 'read',
    'kam_log_prospection': 'kam',
}

SECRET_KEY_RE = re.compile(
    r'(api[_-]?key|password|passwd|private[_-]?key|credential|secret|access[_-]?token|refresh[_-]?token|bearer[_-]?token)$',
    re.IGNORECASE,
)

ALLOWED_SECRET_REFERENCE_KEYS = frozenset({
    'secretRef',
    'secretRefs',
    'secretReference',
    'secretReferences',
    'secret_ref',
    'secret_refs',
    'secret_reference',
    'secret_references',
    'hasSecret',
    'secretConfigured',
    'has_secret',
    'secret_configured',
})

RAW_SECRET_VALUE_PATTERNS = (
    ('openai_or_anthropic_key', re.compile(r'\bsk-[A-Za-z0-9_-]{8,}')),
    ('bearer_token', re.compile(r'\bBearer\s+[A-Za-z0-9._~+/=-]{6,}', re.IGNORECASE)),
    ('pem_block', re.compile(r'-----BEGIN\s+[A-Z0-9 ]*')),
    ('webhook_secret', re.compile(r'\bwhsec_[A-Za-z0-9_-]{8,}')),
    ('slack_token', re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{8,}')),
    ('github_token', re.compile(r'\bgh[pousr]_[A-Za-z0-9]{16,}')),
    ('aws_access_key', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
    ('inline_secret_assignment', re.compile(r'\b(api_key|password|secret)\s*[:=]\s*[^\s"\']{4,}', re.IGNORECASE)),
)



def collect_raw_secret_material(value, path=None):
    """Recursively scan parsed SERUM config structures for raw secret keys or values."""
    path = path or []
    violations = []
    if isinstance(value, dict):
        for key, child in value.items():
            key_str = str(key)
            child_path = path + [key_str]
            if SECRET_KEY_RE.search(key_str) and key_str not in ALLOWED_SECRET_REFERENCE_KEYS:
                violations.append('.'.join(child_path))
            violations.extend(collect_raw_secret_material(child, child_path))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            violations.extend(collect_raw_secret_material(item, path + [str(idx)]))
    elif isinstance(value, str):
        for label, pattern in RAW_SECRET_VALUE_PATTERNS:
            if pattern.search(value):
                loc = '.'.join(path) if path else '<root>'
                violations.append(f'{loc} ({label})')
                break
    return violations


def assert_no_raw_secret_material(value):
    """Reject any raw secret material inside SERUM config_json (keys or values)."""
    violations = collect_raw_secret_material(value)
    if violations:
        raise ValidationError(
            'Raw secret material is strictly prohibited in SERUM config_json '
            f'at: {", ".join(violations)}. Store a secretRef pointer instead.'
        )


def _parse_and_validate_config(raw_value):
    if isinstance(raw_value, dict):
        parsed = raw_value
    elif isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            parsed = {}
        else:
            try:
                parsed = json.loads(stripped)
            except ValueError as exc:
                raise ValidationError(f'SERUM config_json must be valid JSON: {exc}') from exc
            if not isinstance(parsed, dict):
                raise ValidationError('SERUM config_json root must be a JSON object.')
    else:
        raise ValidationError('SERUM config_json must be a JSON object or JSON string.')

    assert_no_raw_secret_material(parsed)
    canonical = json.dumps(parsed, sort_keys=True, separators=(',', ':'))
    checksum = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    return canonical, checksum


class PoloSerumConfigVersion(models.Model):
    _name = 'polo.serum.config.version'
    _description = 'SERUM Versioned Runtime Policy Configuration'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'environment asc, config_key asc, version_number desc, id desc'

    environment = fields.Selection(
        SERUM_ENVIRONMENTS,
        string='Environment',
        required=True,
        default='dev',
        index=True,
    )
    config_key = fields.Selection(
        SERUM_POLICY_DOMAINS,
        string='Policy Domain',
        required=True,
        index=True,
    )
    policy_name = fields.Char(
        string='Policy Sub-Key',
        required=True,
        default='default',
        index=True,
    )
    version_number = fields.Integer(
        string='Version Number',
        required=True,
        default=0,
    )
    status = fields.Selection(
        [
            ('draft', 'Draft'),
            ('pending_approval', 'Pending Approval'),
            ('approved', 'Approved'),
            ('published', 'Published'),
            ('rolled_back', 'Rolled Back'),
        ],
        string='Status',
        required=True,
        default='draft',
        index=True,
    )
    config_json = fields.Text(
        string='Policy Config JSON',
        required=True,
        default='{}',
    )
    checksum_sha256 = fields.Char(
        string='SHA-256 Checksum',
        size=64,
        readonly=True,
        index=True,
    )
    approved_by_id = fields.Many2one(
        'res.users',
        string='Approved By',
        readonly=True,
    )
    approved_at = fields.Datetime(string='Approved At', readonly=True)
    published_at = fields.Datetime(string='Published At', readonly=True)
    rollback_of_id = fields.Many2one(
        'polo.serum.config.version',
        string='Rollback Of',
        readonly=True,
    )
    change_reason = fields.Text(string='Change Reason')

    _sql_constraints = [
        (
            'polo_serum_cfg_version_uniq',
            'unique(company_id, environment, config_key, policy_name, version_number)',
            'SERUM config version number must be unique per company, environment, domain, and policy name.',
        ),
        (
            'polo_serum_cfg_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            canonical, checksum = _parse_and_validate_config(vals.get('config_json', '{}'))
            vals['config_json'] = canonical
            vals['checksum_sha256'] = checksum
            if not vals.get('version_number'):
                company_id = vals.get('company_id') or self.env.company.id
                latest = self.sudo().with_context(active_test=False).search(
                    [
                        ('company_id', '=', company_id),
                        ('environment', '=', vals.get('environment', 'dev')),
                        ('config_key', '=', vals.get('config_key')),
                        ('policy_name', '=', vals.get('policy_name', 'default')),
                    ],
                    order='version_number desc',
                    limit=1,
                )
                vals['version_number'] = (latest.version_number if latest else 0) + 1
        records = super().create(vals_list)
        for rec in records:
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'serum.config.created',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'environment': rec.environment,
                    'config_key': rec.config_key,
                    'version_number': rec.version_number,
                    'checksum_sha256': rec.checksum_sha256,
                },
            )
        return records

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_serum_active_published
                ON polo_serum_config_version (company_id, environment, config_key, policy_name, published_at DESC, version_number DESC)
                WHERE status = 'published';
            """
        )

    def write(self, vals):
        is_internal = self.env.context.get('_polo_serum_token') is _SERUM_STATE_TOKEN
        is_etl = self.env.su and self.env.context.get('polo_etl_mode')
        if not is_internal and not is_etl and any(
            k in vals for k in ('status', 'approved_by_id', 'approved_at', 'published_at')
        ):
            raise AccessError(
                'SERUM policy status transitions must go through action_submit_for_approval(), '
                'action_approve(), action_publish(), or action_rollback().'
            )
        if 'config_json' in vals:
            for rec in self:
                if rec.status in ('pending_approval', 'approved', 'published'):
                    raise ValidationError(
                        f"SERUM policy in status '{rec.status}' is frozen and immutable; "
                        'create a new draft version instead.'
                    )
            canonical, checksum = _parse_and_validate_config(vals['config_json'])
            vals = dict(vals)
            vals['config_json'] = canonical
            vals['checksum_sha256'] = checksum
        return super().write(vals)

    def _assert_human_approver(self):
        user = assert_human_actor(
            self.env,
            'SERUM approval and publishing strictly require an authenticated human actor.',
        )
        if not (
            user.has_group('polo_core.group_polo_admin')
            or user.has_group('polo_core.group_polo_manager')
            or self.env.su
        ):
            raise AccessError(
                'Only Polo Admin or Manager users can approve or publish SERUM policies.'
            )

    def action_submit_for_approval(self):
        for rec in self:
            if rec.status != 'draft':
                raise ValidationError('Only draft SERUM configs can be submitted for approval.')
            rec.with_context(_polo_serum_token=_SERUM_STATE_TOKEN).write({'status': 'pending_approval'})
        return True

    def action_approve(self):
        self._assert_human_approver()
        now = fields.Datetime.now()
        for rec in self:
            if rec.status not in ('draft', 'pending_approval'):
                raise ValidationError('Only draft or pending_approval configs can be approved.')
            rec.with_context(_polo_serum_token=_SERUM_STATE_TOKEN).write({
                'status': 'approved',
                'approved_by_id': self.env.user.id,
                'approved_at': now,
            })
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'serum.config.approved',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'environment': rec.environment,
                    'config_key': rec.config_key,
                    'version_number': rec.version_number,
                },
            )
        return True

    def action_publish(self, approval_request_id=None):
        self._assert_human_approver()
        now = fields.Datetime.now()
        for rec in self:
            if rec.status != 'approved':
                raise ValidationError(
                    'SERUM policy must be approved before it can be published.'
                )
            if rec.environment == 'production' and not self.env.su:
                settings = self.env['polo.org.settings'].sudo().search(
                    [('company_id', '=', rec.company_id.id)], limit=1
                )
                if settings and settings.require_dual_control:
                    if approval_request_id:
                        req = self.env['polo.approval.request'].browse(int(approval_request_id)).exists()
                        if not req:
                            raise ValidationError('Specified 4-Eyes approval request not found.')
                        req.consume_for_execution(
                            'serum.publish_prod',
                            rec.company_id.id,
                            expected_payload={
                                'version_id': rec.id,
                                'checksum_sha256': rec.checksum_sha256,
                            },
                        )
                    elif rec.create_uid and self.env.user.id == rec.create_uid.id:
                        raise AccessError(
                            '4-Eyes Maker-Checker violation: production SERUM policy cannot be '
                            'self-published by its author when dual control is enabled.'
                        )

            parsed = json.loads(rec.config_json or '{}')
            assert_no_raw_secret_material(parsed)
            rec.with_context(_polo_serum_token=_SERUM_STATE_TOKEN).write({
                'status': 'published',
                'published_at': now,
            })
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'serum.config.published',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'environment': rec.environment,
                    'config_key': rec.config_key,
                    'version_number': rec.version_number,
                    'checksum_sha256': rec.checksum_sha256,
                },
            )
        return True

    def action_rollback(self):
        """1-Eye emergency rollback brake: immediately rolls back a published policy."""
        self._assert_human_approver()
        for rec in self:
            if rec.status != 'published':
                raise ValidationError('Only published SERUM configs can be rolled back.')
            rec.with_context(_polo_serum_token=_SERUM_STATE_TOKEN).write({'status': 'rolled_back'})
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'serum.config.rolled_back',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'environment': rec.environment,
                    'config_key': rec.config_key,
                    'version_number': rec.version_number,
                },
            )
        return True

    @api.model
    def _get_active_published_policy(self, company_id, env, config_key, policy_name=None):
        cid = company_id.id if hasattr(company_id, 'id') else int(company_id)
        if not self.env.su:
            allowed_co_ids = set(self.env.user.company_ids.ids) | {self.env.user.company_id.id}
            if cid not in allowed_co_ids:
                raise AccessError('Cross-tenant SERUM policy evaluation is strictly forbidden.')
        domain = [
            ('company_id', '=', cid),
            ('environment', '=', env),
            ('config_key', '=', config_key),
            ('status', '=', 'published'),
        ]
        if policy_name:
            specific = self.sudo().search(
                domain + [('policy_name', '=', policy_name)],
                order='published_at desc, version_number desc, id desc',
                limit=1,
            )
            if specific:
                return specific
        return self.sudo().search(
            domain,
            order='published_at desc, version_number desc, id desc',
            limit=1,
        )

    @api.model
    def evaluate_agent_policy(self, company_id, env, agent_id, approval_confirmed, active_runs=0):
        """Evaluate ADR-0003 fail-closed agent execution policy."""
        rec = self._get_active_published_policy(company_id, env, 'agents')
        base = {
            'config_key': 'agents',
            'environment': env,
            'subject': agent_id,
            'version_id': rec.id if rec else None,
        }
        if not rec:
            return {
                **base,
                'allowed': False,
                'status': 'not_configured',
                'reason': 'No active SERUM Agents policy is published.',
            }
        cfg = json.loads(rec.config_json or '{}')
        if not bool(cfg.get('enabled', False)):
            return {
                **base,
                'allowed': False,
                'status': 'disabled',
                'reason': 'SERUM Agents policy is published but disabled.',
            }
        human_approval_required = bool(
            cfg.get('humanApprovalRequired', cfg.get('human_approval_required', True))
        )
        if not human_approval_required or not bool(approval_confirmed):
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': 'Human approval confirmation is required before an agent run can start.',
            }
        autonomy = str(cfg.get('autonomy', 'propose_only'))
        norm_autonomy = autonomy.strip().lower().replace('-', '_')
        if norm_autonomy not in ALLOWED_AGENT_AUTONOMY:
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': (
                    f"Agent autonomy '{autonomy}' is blocked by closed allowlist policy "
                    "(only 'propose_only' is permitted)."
                ),
            }
        allowed_agent_ids = cfg.get('allowedAgentIds') or cfg.get('allowed_agent_ids') or []
        if agent_id not in allowed_agent_ids:
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': 'Agent is not in the active SERUM allowlist.',
            }
        max_concurrent = int(
            cfg.get('maxConcurrentRuns', cfg.get('max_concurrent_runs', 0))
        )
        if max_concurrent <= 0 or int(active_runs) >= max_concurrent:
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': 'Agent concurrency cap is exhausted.',
            }
        return {
            **base,
            'allowed': True,
            'status': 'allowed',
            'reason': 'Agent run is allowed by the active SERUM policy.',
        }

    @api.model
    def evaluate_tool_policy(self, company_id, env, tool_name, dry_run=False):
        """Evaluate fail-closed MCP tool runtime policy (respects dry_run & sales_toolkits_list=read)."""
        scope = MCP_TOOL_SCOPES.get(tool_name, 'write')
        rec = self._get_active_published_policy(company_id, env, 'tools')
        base = {
            'config_key': 'tools',
            'environment': env,
            'subject': tool_name,
            'scope': scope,
            'dry_run': bool(dry_run),
            'version_id': rec.id if rec else None,
        }
        if not rec:
            return {
                **base,
                'allowed': False,
                'status': 'not_configured',
                'reason': 'No active SERUM Tools policy is published.',
            }
        cfg = json.loads(rec.config_json or '{}')
        if not bool(cfg.get('enabled', False)):
            return {
                **base,
                'allowed': False,
                'status': 'disabled',
                'reason': 'SERUM Tools policy is published but disabled.',
            }
        registry_mode = cfg.get('registryMode', cfg.get('registry_mode', 'explicit_allowlist'))
        if registry_mode != 'explicit_allowlist':
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': 'Tool registry must use explicit_allowlist mode.',
            }
        allowed_tools = cfg.get('allowedTools') or cfg.get('allowed_tools') or []
        if tool_name not in allowed_tools:
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': 'Tool is not in the active SERUM allowlist.',
            }
        allow_write_tools = bool(
            cfg.get('allowWriteTools', cfg.get('allow_write_tools', False))
        )
        is_mutating_scope = scope in ('write', 'kam')
        if is_mutating_scope and not allow_write_tools:
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': f"Mutating tool scope '{scope}' is disabled by the active SERUM policy.",
            }
        require_dry_run = bool(
            cfg.get(
                'requireDryRunForWriteTools',
                cfg.get('require_dry_run_for_write_tools', True),
            )
        )
        if is_mutating_scope and require_dry_run and not bool(dry_run):
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': f"Mutating tool scope '{scope}' requires a dry-run check before execution.",
            }
        return {
            **base,
            'allowed': True,
            'status': 'allowed',
            'reason': 'Tool call is allowed by the active SERUM policy.',
        }

    @api.model
    def evaluate_connector_policy(
        self,
        company_id,
        env,
        connector_key,
        write_requested=False,
        approval_confirmed=False,
        connection_test_probe=False,
    ):
        """Evaluate fail-closed external connector runtime policy including 30-day test evidence."""
        rec = self._get_active_published_policy(
            company_id, env, 'connectors', policy_name=connector_key
        )
        base = {
            'config_key': 'connectors',
            'environment': env,
            'subject': connector_key,
            'version_id': rec.id if rec else None,
        }
        if not rec:
            return {
                **base,
                'allowed': False,
                'status': 'not_configured',
                'reason': 'No active SERUM Connectors policy is published.',
            }
        cfg = json.loads(rec.config_json or '{}')
        if not bool(cfg.get('enabled', False)):
            return {
                **base,
                'allowed': False,
                'status': 'disabled',
                'reason': 'SERUM Connectors policy is published but disabled.',
            }
        secret_refs = cfg.get('secretRefs') or cfg.get('secret_refs') or []
        if not secret_refs:
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': 'Enabled connector policy requires secret references.',
            }
        allowed_connectors = cfg.get('allowedConnectors') or cfg.get('allowed_connectors')
        if allowed_connectors is not None and connector_key not in allowed_connectors:
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': 'Connector is not in the active SERUM allowlist.',
            }
        require_test = bool(
            cfg.get('requireConnectionTest', cfg.get('require_connection_test', True))
        )
        if require_test and not connection_test_probe:
            cutoff = fields.Datetime.now() - timedelta(days=30)
            fresh_pass = self.env['polo.serum.connector.test'].sudo().search_count([
                ('company_id', '=', company_id),
                ('connector_key', '=', connector_key),
                ('passed', '=', True),
                ('tested_at', '>=', cutoff),
            ])
            if fresh_pass == 0:
                return {
                    **base,
                    'allowed': False,
                    'status': 'denied',
                    'reason': 'Connector execution requires fresh (<30d) passing connection-test evidence.',
                }
        mode = cfg.get('connectorMode', cfg.get('connector_mode', 'read_only'))
        if mode in ('read_only', 'manual_sync', 'draft_write'):
            if write_requested:
                return {
                    **base,
                    'allowed': False,
                    'status': 'denied',
                    'reason': f'Connector mode "{mode}" blocks external write operations.',
                }
        elif mode == 'approved_write':
            if write_requested and not bool(approval_confirmed):
                return {
                    **base,
                    'allowed': False,
                    'status': 'denied',
                    'reason': 'Connector write operations require explicit approval confirmation.',
                }
        else:
            return {
                **base,
                'allowed': False,
                'status': 'denied',
                'reason': 'Connector mode is not safe for runtime use.',
            }
        return {
            **base,
            'allowed': True,
            'status': 'allowed',
            'reason': 'Connector operation is allowed by the active SERUM policy.',
        }
