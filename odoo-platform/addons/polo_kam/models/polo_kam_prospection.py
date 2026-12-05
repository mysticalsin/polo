# -*- coding: utf-8 -*-
from datetime import timedelta

from odoo import api, fields, models
from odoo.exceptions import ValidationError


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
        """Reconcile an external read-mirror batch: upsert present rows and soft-delete absent ones.

        Strictly scopes absent soft-deletion to `(company_id, source)` so `source='manual'` rows
        are NEVER deleted by an ABC mirror sync!
        """
        if not sync_batch_id:
            raise ValidationError('sync_batch_id is required for prospection batch reconciliation.')
        comp_id = company_id.id if hasattr(company_id, 'id') else int(company_id)
        now = fields.Datetime.now()
        Model = self.sudo().with_context(active_test=False)

        incoming_ext_ids = set()
        created = 0
        updated = 0

        for item in rows or []:
            ext_id = str(item.get('external_id') or '').strip()
            if not ext_id:
                raise ValidationError('Every mirror row in reconcile_batch() must provide external_id.')
            incoming_ext_ids.add(ext_id)

            existing = Model.search([
                ('company_id', '=', comp_id),
                ('source', '=', source),
                ('external_id', '=', ext_id),
            ], limit=1)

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
            if existing:
                existing.write(vals)
                updated += 1
            else:
                vals.update({
                    'company_id': comp_id,
                    'source': source,
                    'external_id': ext_id,
                })
                Model.create(vals)
                created += 1

        # Soft-delete active mirror rows for this (company_id, source) absent from incoming batch
        absent_domain = [
            ('company_id', '=', comp_id),
            ('source', '=', source),
            ('active', '=', True),
            ('external_id', '!=', False),
        ]
        if incoming_ext_ids:
            absent_domain.append(('external_id', 'not in', list(incoming_ext_ids)))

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
        """Hourly/daily KAM nudge cron for stale open initiatives (initiative/lead > stale_days)."""
        cutoff = fields.Datetime.now() - timedelta(days=stale_days)
        today_str = fields.Date.context_today(self).isoformat()
        Initiative = self.env['polo.kam.initiative'].sudo()
        Notification = self.env['polo.notification'].sudo()

        stale_inits = Initiative.search([
            ('active', '=', True),
            ('stage', 'in', ('initiative', 'lead')),
            ('last_activity_at', '<=', cutoff),
        ])
        nudged = 0
        for init in stale_inits:
            if not init.owner_id:
                continue
            notif_type = f'kam_stale:{init.stage}:{today_str}'
            if Notification.search_count([
                ('company_id', '=', init.company_id.id),
                ('user_id', '=', init.owner_id.id),
                ('res_model', '=', 'polo.kam.initiative'),
                ('res_id', '=', init.id),
                ('notif_type', '=', notif_type),
            ]):
                continue
            Notification.create({
                'company_id': init.company_id.id,
                'user_id': init.owner_id.id,
                'notif_type': notif_type,
                'title': f'Stale KAM Initiative: {init.title}',
                'body': f'No activity recorded for >{stale_days} days on account {init.partner_id.name}.',
                'res_model': 'polo.kam.initiative',
                'res_id': init.id,
            })
            nudged += 1
        return nudged
