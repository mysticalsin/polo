# -*- coding: utf-8 -*-
from datetime import timedelta

from odoo import api, fields, models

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
        """Send 7d, 3d, 1d, and overdue bid-deadline notifications for open opportunities."""
        today = fields.Date.context_today(self)
        Lead = self.env['crm.lead'].sudo()
        Notification = self.env['polo.notification'].sudo()

        open_opps = Lead.search([
            ('type', '=', 'opportunity'),
            ('active', '=', True),
            ('bid_deadline', '!=', False),
            ('stage_key', 'not in', ('closed_won', 'closed_lost')),
        ])

        created = 0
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

            recipient = opp.user_id or opp.company_id.partner_id.user_id
            if not recipient:
                continue

            notif_type = f'bid_deadline:{bucket}:{today.isoformat()}'
            already_sent = Notification.search_count([
                ('company_id', '=', opp.company_id.id),
                ('user_id', '=', recipient.id),
                ('res_model', '=', 'crm.lead'),
                ('res_id', '=', opp.id),
                ('notif_type', '=', notif_type),
            ])
            if already_sent:
                continue

            Notification.create({
                'company_id': opp.company_id.id,
                'user_id': recipient.id,
                'notif_type': notif_type,
                'title': title,
                'body': body,
                'res_model': 'crm.lead',
                'res_id': opp.id,
            })
            created += 1
        return created

    @api.model
    def cron_check_lead_rot(self):
        """Detect stale/rotten leads exceeding per-company polo.lead.rot.config thresholds."""
        now = fields.Datetime.now()
        today_str = fields.Date.context_today(self).isoformat()
        Lead = self.env['crm.lead'].sudo()
        RotConfig = self.env['polo.lead.rot.config'].sudo()
        Notification = self.env['polo.notification'].sudo()

        companies = self.env['res.company'].sudo().search([])
        alerts = 0
        for company in companies:
            custom_map = {
                cfg.lead_status: cfg.rotten_days
                for cfg in RotConfig.search([('company_id', '=', company.id), ('active', '=', True)])
            }
            thresholds = dict(DEFAULT_ROT_DAYS)
            thresholds.update(custom_map)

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
                ])
                for lead in rotten_leads:
                    if not lead.user_id:
                        continue
                    notif_type = f'lead_rot:{status_key}:{today_str}'
                    if Notification.search_count([
                        ('company_id', '=', company.id),
                        ('user_id', '=', lead.user_id.id),
                        ('res_model', '=', 'crm.lead'),
                        ('res_id', '=', lead.id),
                        ('notif_type', '=', notif_type),
                    ]):
                        continue
                    Notification.create({
                        'company_id': company.id,
                        'user_id': lead.user_id.id,
                        'notif_type': notif_type,
                        'title': f'Rotten Lead ({status_key}): {lead.name}',
                        'body': f'Lead has stayed in status "{status_key}" for more than {days} days.',
                        'res_model': 'crm.lead',
                        'res_id': lead.id,
                    })
                    alerts += 1
        return alerts
