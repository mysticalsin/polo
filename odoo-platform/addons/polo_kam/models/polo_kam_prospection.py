# -*- coding: utf-8 -*-
from datetime import timedelta

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from odoo.addons.polo_core.models.mixins import set_rls_company


class PoloKamProspection(models.Model):
    _name = 'polo.kam.prospection'
    _description = 'Polo KAM Prospection Read-Mirror & Manual Capture'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'occurred_at desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Key Account',
        ondelete='set null',
        index=True,
    )
    owner_id = fields.Many2one(
        'res.users',
        string='Owner',
        default=lambda self: self.env.user,
        index=True,
    )
    external_id = fields.Char(string='External ABC Prospection ID', index=True)
    action_type = fields.Char(string='Prospection Action Type', required=True, default='outreach', index=True)
    occurred_at = fields.Datetime(string='Occurred At', required=True, default=fields.Datetime.now, index=True)
    linked_task_id = fields.Many2one('project.task', string='Linked Task', ondelete='set null')
    linked_initiative_id = fields.Many2one('polo.kam.initiative', string='Linked Initiative', ondelete='set null')
    source = fields.Selection(
        selection=[
            ('abc', 'ABC Read-Mirror Sync'),
            ('manual', 'Manual Entry'),
        ],
        string='Source',
        required=True,
        default='manual',
        index=True,
    )
    sync_batch_id = fields.Char(string='Sync Batch ID', index=True)
    synced_at = fields.Datetime(string='Last Synced At', default=fields.Datetime.now)
    notes = fields.Text(string='Notes')

    _sql_constraints = [
        (
            'polo_kam_prospection_source_ext_uniq',
            'UNIQUE (company_id, source, external_id)',
            'External prospection ID must be unique per company and source.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_kam_prosp_co_src_active
                ON polo_kam_prospection (company_id, source, external_id)
                WHERE active = TRUE;
            """
        )

    @api.model
    def log_manual_prospection(
        self,
        action_type,
        partner_id=None,
        owner_id=None,
        occurred_at=None,
        linked_initiative_id=None,
        linked_task_id=None,
        notes=None,
        company_id=None,
    ):
        """Log a manual prospection activity cleanly (never touched by ABC mirror reconciliation)."""
        if not action_type or not str(action_type).strip():
            raise ValidationError('action_type is required to log a manual prospection.')
        comp_id = company_id.id if hasattr(company_id, 'id') else (company_id or self.env.company.id)
        if not self.env.su and comp_id not in self.env.user.company_ids.ids and comp_id != self.env.company.id:
            raise AccessError('Cross-tenant prospection logging is strictly prohibited.')
        return self.create({
            'company_id': comp_id,
            'partner_id': partner_id.id if hasattr(partner_id, 'id') else (partner_id or False),
            'owner_id': owner_id.id if hasattr(owner_id, 'id') else (owner_id or self.env.user.id),
            'action_type': str(action_type).strip(),
            'occurred_at': occurred_at or fields.Datetime.now(),
            'linked_initiative_id': linked_initiative_id or False,
            'linked_task_id': linked_task_id or False,
            'source': 'manual',
            'notes': notes or False,
            'synced_at': fields.Datetime.now(),
        })

    @api.model
    def reconcile_batch(self, company_id, sync_batch_id, rows, source='abc'):
        """Reconcile an external read-mirror batch with strict tenant isolation and batched prefetch.

        BANK-04: Rejects cross-tenant callers and non-KAM users BEFORE any .sudo() query or delete!
        Strictly scopes absent soft-deletion to `(company_id, source)` so `source='manual'` rows
        are NEVER deleted by an ABC mirror sync!
        """
        if not sync_batch_id:
            raise ValidationError('sync_batch_id is required for prospection batch reconciliation.')
        comp_id = company_id.id if hasattr(company_id, 'id') else int(company_id)

        # BANK-04: Strict multi-company & RBAC authorization check BEFORE any .sudo() access!
        if not self.env.su:
            allowed_co_ids = set(self.env.user.company_ids.ids) | {self.env.user.company_id.id}
            if comp_id not in allowed_co_ids:
                raise AccessError(
                    'Cross-tenant prospection batch reconciliation is strictly forbidden (BANK-04).'
                )
            if not (
                self.env.user.has_group('polo_core.group_polo_kam')
                or self.env.user.has_group('polo_core.group_polo_manager')
                or self.env.user.has_group('polo_core.group_polo_admin')
            ):
                raise AccessError(
                    'KAM or Administrator privileges are required for prospection batch reconciliation.'
                )

        set_rls_company(self.env, comp_id)
        now = fields.Datetime.now()
        Model = self.sudo().with_context(active_test=False)

        normalized_items = []
        incoming_ext_ids = []
        incoming_ext_set = set()
        for item in rows or []:
            ext_id = str(item.get('external_id') or '').strip()
            if not ext_id:
                raise ValidationError('Every mirror row in reconcile_batch() must provide external_id.')
            normalized_items.append((ext_id, item))
            if ext_id not in incoming_ext_set:
                incoming_ext_set.add(ext_id)
                incoming_ext_ids.append(ext_id)

        # Single batch prefetch by external_id instead of N search() calls!
        existing_map = {}
        if incoming_ext_ids:
            existing_recs = Model.search([
                ('company_id', '=', comp_id),
                ('source', '=', source),
                ('external_id', 'in', incoming_ext_ids),
            ])
            existing_map = {rec.external_id: rec for rec in existing_recs}

        to_create = []
        created = 0
        updated = 0

        for ext_id, item in normalized_items:
            vals = {
                'partner_id': item.get('partner_id') or False,
                'owner_id': item.get('owner_id') or False,
                'action_type': item.get('action_type') or 'outreach',
                'occurred_at': item.get('occurred_at') or now,
                'linked_task_id': item.get('linked_task_id') or False,
                'linked_initiative_id': item.get('linked_initiative_id') or False,
                'notes': item.get('notes') or False,
                'sync_batch_id': sync_batch_id,
                'synced_at': now,
                'active': True,
                'deleted_at': False,
            }
            existing = existing_map.get(ext_id)
            if existing:
                existing.write(vals)
                updated += 1
            else:
                vals.update({
                    'company_id': comp_id,
                    'source': source,
                    'external_id': ext_id,
                })
                to_create.append(vals)

        if to_create:
            Model.create(to_create)
            created = len(to_create)

        # Soft-delete active mirror rows for this (company_id, source) absent from incoming batch
        absent_domain = [
            ('company_id', '=', comp_id),
            ('source', '=', source),
            ('active', '=', True),
            ('external_id', '!=', False),
        ]
        if incoming_ext_ids:
            absent_domain.append(('external_id', 'not in', incoming_ext_ids))

        absent_rows = self.sudo().search(absent_domain)
        soft_deleted = len(absent_rows)
        if absent_rows:
            absent_rows.action_soft_delete()

        return {
            'sync_batch_id': sync_batch_id,
            'source': source,
            'created': created,
            'updated': updated,
            'soft_deleted': soft_deleted,
        }

    @api.model
    def cron_check_kam_staleness(self, stale_days=14):
        """Per-company RLS-safe batched KAM nudge cron for stale open initiatives (> stale_days)."""
        cutoff = fields.Datetime.now() - timedelta(days=stale_days)
        today_str = fields.Date.context_today(self).isoformat()
        Initiative = self.env['polo.kam.initiative'].sudo()
        Notification = self.env['polo.notification'].sudo()
        companies = self.env['res.company'].sudo().search([])
        nudged = 0

        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                stale_inits = Initiative.search([
                    ('company_id', '=', company.id),
                    ('active', '=', True),
                    ('stage', 'in', ('initiative', 'lead')),
                    ('last_activity_at', '<=', cutoff),
                    ('owner_id', '!=', False),
                ])
                if not stale_inits:
                    continue

                notif_types = [f'kam_stale:initiative:{today_str}', f'kam_stale:lead:{today_str}']
                existing_notifs = Notification.search([
                    ('company_id', '=', company.id),
                    ('res_model', '=', 'polo.kam.initiative'),
                    ('res_id', 'in', stale_inits.ids),
                    ('notif_type', 'in', notif_types),
                ])
                already_sent = {
                    (n.user_id.id, n.res_id, n.notif_type) for n in existing_notifs
                }

                to_create = []
                for init in stale_inits:
                    notif_type = f'kam_stale:{init.stage}:{today_str}'
                    key = (init.owner_id.id, init.id, notif_type)
                    if key in already_sent:
                        continue
                    already_sent.add(key)
                    to_create.append({
                        'company_id': company.id,
                        'user_id': init.owner_id.id,
                        'notif_type': notif_type,
                        'title': f'Stale KAM Initiative: {init.title}',
                        'body': f'No activity recorded for >{stale_days} days on account {init.partner_id.name}.',
                        'res_model': 'polo.kam.initiative',
                        'res_id': init.id,
                    })
                if to_create:
                    Notification.create(to_create)
                    nudged += len(to_create)
        return nudged
