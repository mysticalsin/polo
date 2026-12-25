# -*- coding: utf-8 -*-
from datetime import timedelta

from odoo import api, fields, models

from odoo.addons.polo_core.models.mixins import set_rls_company

DEFAULT_ROT_DAYS = {
    'new': 7,
    'contacted': 14,
    'qualified': 21,
    'nurture': 30,
}

DEADLINE_ALERT_DAYS = (7, 3, 1)


class PoloBidAlertCron(models.AbstractModel):
    _name = 'polo.bid.alert.cron'
    _description = 'Polo Bid Deadline & Lead Rot Scheduled Alert Service'

    @api.model
    def cron_check_bid_deadlines(self):
        """Per-company RLS-safe batched 7d/3d/1d/overdue bid-deadline notifications."""
        today = fields.Date.context_today(self)
        today_iso = today.isoformat()
        Lead = self.env['crm.lead'].sudo()
        Notification = self.env['polo.notification'].sudo()
        companies = self.env['res.company'].sudo().search([])
        created = 0

        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                open_opps = Lead.search([
                    ('company_id', '=', company.id),
                    ('type', '=', 'opportunity'),
                    ('active', '=', True),
                    ('bid_deadline', '!=', False),
                    ('stage_key', 'not in', ('closed_won', 'closed_lost')),
                ])
                if not open_opps:
                    continue

                candidates = []
                for opp in open_opps:
                    days_left = (opp.bid_deadline - today).days
                    if days_left < 0:
                        bucket = 'overdue'
                        title = f'OVERDUE Bid Deadline: {opp.opp_code or opp.name}'
                        body = f'Bid deadline ({opp.bid_deadline}) passed {abs(days_left)} day(s) ago.'
                    elif days_left in DEADLINE_ALERT_DAYS:
                        bucket = f'{days_left}d'
                        title = f'Bid Deadline in {days_left}d: {opp.opp_code or opp.name}'
                        body = f'Submission deadline is {opp.bid_deadline} ({days_left} day(s) remaining).'
                    else:
                        continue
                    recipient = opp.user_id or company.partner_id.user_id
                    if not recipient:
                        continue
                    notif_type = f'bid_deadline:{bucket}:{today_iso}'
                    candidates.append((opp, recipient, notif_type, title, body))

                if not candidates:
                    continue

                opp_ids = list({c[0].id for c in candidates})
                notif_types = list({c[2] for c in candidates})
                existing = Notification.search([
                    ('company_id', '=', company.id),
                    ('res_model', '=', 'crm.lead'),
                    ('res_id', 'in', opp_ids),
                    ('notif_type', 'in', notif_types),
                ])
                already_sent = {(n.user_id.id, n.res_id, n.notif_type) for n in existing}

                to_create = []
                for opp, recipient, notif_type, title, body in candidates:
                    key = (recipient.id, opp.id, notif_type)
                    if key in already_sent:
                        continue
                    already_sent.add(key)
                    to_create.append({
                        'company_id': company.id,
                        'user_id': recipient.id,
                        'notif_type': notif_type,
                        'title': title,
                        'body': body,
                        'res_model': 'crm.lead',
                        'res_id': opp.id,
                    })
                if to_create:
                    Notification.create(to_create)
                    created += len(to_create)
        return created

    @api.model
    def cron_check_lead_rot(self):
        """Per-company RLS-safe batched stale/rotten lead detection."""
        now = fields.Datetime.now()
        today_str = fields.Date.context_today(self).isoformat()
        Lead = self.env['crm.lead'].sudo()
        RotConfig = self.env['polo.lead.rot.config'].sudo()
        Notification = self.env['polo.notification'].sudo()

        companies = self.env['res.company'].sudo().search([])
        alerts = 0
        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                custom_map = {
                    cfg.lead_status: cfg.rotten_days
                    for cfg in RotConfig.search([('company_id', '=', company.id), ('active', '=', True)])
                }
                thresholds = dict(DEFAULT_ROT_DAYS)
                thresholds.update(custom_map)

                candidates = []
                for status_key, days in thresholds.items():
                    if status_key in ('converted', 'disqualified') or days <= 0:
                        continue
                    cutoff = now - timedelta(days=days)
                    rotten_leads = Lead.search([
                        ('company_id', '=', company.id),
                        ('type', '=', 'lead'),
                        ('active', '=', True),
                        ('polo_lead_status', '=', status_key),
                        ('last_stage_change_at', '<=', cutoff),
                        ('user_id', '!=', False),
                    ])
                    notif_type = f'lead_rot:{status_key}:{today_str}'
                    for lead in rotten_leads:
                        candidates.append((lead, status_key, days, notif_type))

                if not candidates:
                    continue

                lead_ids = list({c[0].id for c in candidates})
                notif_types = list({c[3] for c in candidates})
                existing = Notification.search([
                    ('company_id', '=', company.id),
                    ('res_model', '=', 'crm.lead'),
                    ('res_id', 'in', lead_ids),
                    ('notif_type', 'in', notif_types),
                ])
                already_sent = {(n.user_id.id, n.res_id, n.notif_type) for n in existing}

                to_create = []
                for lead, status_key, days, notif_type in candidates:
                    key = (lead.user_id.id, lead.id, notif_type)
                    if key in already_sent:
                        continue
                    already_sent.add(key)
                    to_create.append({
                        'company_id': company.id,
                        'user_id': lead.user_id.id,
                        'notif_type': notif_type,
                        'title': f'Rotten Lead ({status_key}): {lead.name}',
                        'body': f'Lead has stayed in status "{status_key}" for more than {days} days.',
                        'res_model': 'crm.lead',
                        'res_id': lead.id,
                    })
                if to_create:
                    Notification.create(to_create)
                    alerts += len(to_create)
        return alerts
