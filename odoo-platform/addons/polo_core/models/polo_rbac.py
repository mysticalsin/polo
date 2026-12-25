# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

# Canonical 53 active permissions (27 :read, 26 :write — audit-log is read-only).
# Excludes the 6 retired Quote-to-Cash keys (invoices:*, products:*, sales-orders:*).
CANONICAL_PERMISSION_KEYS = (
    'accounts:read',
    'accounts:write',
    'activities:read',
    'activities:write',
    'agents:read',
    'agents:write',
    'audit-log:read',
    'bid-scores:read',
    'bid-scores:write',
    'comments:read',
    'comments:write',
    'companies:read',
    'companies:write',
    'contacts:read',
    'contacts:write',
    'customFields:read',
    'customFields:write',
    'customObjects:read',
    'customObjects:write',
    'documents:read',
    'documents:write',
    'files:read',
    'files:write',
    'integrations:read',
    'integrations:write',
    'kam:read',
    'kam:write',
    'leads:read',
    'leads:write',
    'mcp:read',
    'mcp:write',
    'opportunities:read',
    'opportunities:write',
    'proposals:read',
    'proposals:write',
    'reports:read',
    'reports:write',
    'service-desk:read',
    'service-desk:write',
    'settings:read',
    'settings:write',
    'tags:read',
    'tags:write',
    'tasks:read',
    'tasks:write',
    'territories:read',
    'territories:write',
    'users:read',
    'users:write',
    'webhooks:read',
    'webhooks:write',
    'workflows:read',
    'workflows:write',
)

CANONICAL_PERMISSION_SET = frozenset(CANONICAL_PERMISSION_KEYS)

# Legacy case-colliding alias map -> canonical role name (fixes SEC-06).
LEGACY_ROLE_ALIAS_MAP = {
    'read-only': 'Read-Only',
    'readonly': 'Read-Only',
    'viewer': 'Read-Only',
    'member': 'Read-Only',
    'admin': 'Admin',
    'sales manager': 'Sales Manager',
    'account executive': 'Account Executive',
    'sdr': 'SDR',
    'customer success': 'Customer Success',
    'sales': 'Sales',
    'presales': 'Presales',
    'finance': 'Finance',
    'manager': 'Manager',
    'executive': 'Executive',
    'service desk': 'Service Desk',
    'external partner': 'External Partner',
    'key account manager': 'Key Account Manager',
    'kam': 'Key Account Manager',
    'global account manager': 'Global Account Manager',
    'gam': 'Global Account Manager',
}


class PoloRbacPermission(models.Model):
    _name = 'polo.rbac.permission'
    _description = 'Polo Canonical RBAC Permission (53 Keys)'
    _order = 'key, id'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        required=True,
        index=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    key = fields.Char(string='Permission Key', required=True, index=True)
    name = fields.Char(string='Label', required=True)
    resource = fields.Char(
        string='Resource',
        compute='_compute_resource_action',
        store=True,
        index=True,
    )
    action = fields.Selection(
        selection=[('read', 'Read'), ('write', 'Write')],
        string='Action',
        compute='_compute_resource_action',
        store=True,
        index=True,
    )
    description = fields.Text(string='Description')

    _sql_constraints = [
        (
            'polo_rbac_permission_key_uniq',
            'UNIQUE (key)',
            'Permission key must be globally unique.',
        ),
        (
            'polo_rbac_permission_uuid_uniq',
            'UNIQUE (legacy_uuid)',
            'Permission Legacy UUID must be globally unique.',
        ),
    ]

    @api.depends('key')
    def _compute_resource_action(self):
        for rec in self:
            if rec.key and ':' in rec.key:
                res, act = rec.key.split(':', 1)
                rec.resource = res
                rec.action = act if act in ('read', 'write') else False
            else:
                rec.resource = rec.key or False
                rec.action = False

    def write(self, vals):
        if not self.env.su and not self.env.user.has_group('polo_core.group_polo_platform_superadmin'):
            raise AccessError('Global RBAC permission definitions are read-only for tenant administrators.')
        return super().write(vals)

    def unlink(self):
        if not self.env.su and not self.env.user.has_group('polo_core.group_polo_platform_superadmin'):
            raise AccessError('Global RBAC permission definitions cannot be deleted by tenant administrators.')
        return super().unlink()


class PoloRbacRole(models.Model):
    _name = 'polo.rbac.role'
    _description = 'Polo RBAC Role (15 Canonical Non-Colliding Roles)'
    _inherit = ['polo.soft.delete.mixin']
    _order = 'is_system desc, name, id'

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
        index=True,
        help='Empty for global canonical system roles; set for tenant-specific custom roles.',
    )
    name = fields.Char(string='Role Name', required=True, index=True)
    code = fields.Char(string='Role Code', required=True, index=True)
    description = fields.Text(string='Description')
    is_system = fields.Boolean(string='System Role', default=False, index=True)
    legacy_aliases = fields.Char(
        string='Legacy Aliases (CSV)',
        help='Comma-separated legacy role names mapped cleanly to this role (e.g. Read-only -> Read-Only).',
    )
    odoo_group_id = fields.Many2one(
        'res.groups',
        string='Mapped Odoo Security Group',
        index=True,
    )
    permission_ids = fields.Many2many(
        'polo.rbac.permission',
        'polo_rbac_role_permission_rel',
        'role_id',
        'permission_id',
        string='Permissions',
    )
    user_ids = fields.Many2many(
        'res.users',
        'polo_rbac_role_user_rel',
        'role_id',
        'user_id',
        string='Assigned Users',
    )

    _sql_constraints = [
        (
            'polo_rbac_role_uuid_uniq',
            'UNIQUE (legacy_uuid)',
            'Role Legacy UUID must be unique.',
        ),
        (
            'polo_rbac_role_code_company_uniq',
            'UNIQUE (company_id, code)',
            'Role code must be unique per company.',
        ),
    ]

    @api.constrains('name', 'company_id', 'active')
    def _check_case_insensitive_name_unique(self):
        """Prevent case-colliding roles such as legacy 'Read-only' vs 'Read-Only' (SEC-06)."""
        for rec in self:
            if not rec.name or not rec.active:
                continue
            domain = [
                ('id', '!=', rec.id),
                ('active', '=', True),
                ('name', '=ilike', rec.name.strip()),
            ]
            if rec.company_id:
                domain.append(('company_id', 'in', [False, rec.company_id.id]))
            else:
                domain.append(('company_id', '=', False))
            if self.sudo().search_count(domain):
                raise ValidationError(
                    f"A role colliding case-insensitively with '{rec.name}' already exists."
                )

    @api.constrains('code', 'permission_ids')
    def _check_readonly_no_audit_leak(self):
        """Enforce SEC-06 invariant: Read-Only role MUST NEVER hold audit-log:read or write perms."""
        for rec in self:
            if rec.code == 'read_only':
                keys = set(rec.permission_ids.mapped('key'))
                if 'audit-log:read' in keys:
                    raise ValidationError(
                        "Security invariant (SEC-06): 'Read-Only' role must never grant 'audit-log:read'."
                    )
                if any(k.endswith(':write') for k in keys):
                    raise ValidationError(
                        "Security invariant: 'Read-Only' role must never grant ':write' permissions."
                    )

    def _assert_platform_superadmin_for_system(self):
        if self.env.su or self.env.user.has_group('polo_core.group_polo_platform_superadmin'):
            return
        for rec in self:
            if rec.is_system or not rec.company_id:
                raise AccessError(
                    'Global system RBAC roles are read-only for tenant administrators; '
                    'clone a tenant-scoped custom role instead.'
                )

    def write(self, vals):
        self._assert_platform_superadmin_for_system()
        return super().write(vals)

    def unlink(self):
        self._assert_platform_superadmin_for_system()
        return super().unlink()

    @api.model
    def resolve_role_by_name(self, role_name, company=None):
        """Resolve a role name or legacy alias (e.g. 'Read-only' -> 'Read-Only') safely."""
        if not role_name:
            return self.browse()
        canonical = LEGACY_ROLE_ALIAS_MAP.get(role_name.strip().lower(), role_name.strip())
        target_company = company or self.env.company
        role = self.sudo().search([
            ('name', '=ilike', canonical),
            ('company_id', '=', target_company.id),
            ('active', '=', True),
        ], limit=1)
        if not role:
            role = self.sudo().search([
                ('name', '=ilike', canonical),
                ('company_id', '=', False),
                ('active', '=', True),
            ], limit=1)
        return role
