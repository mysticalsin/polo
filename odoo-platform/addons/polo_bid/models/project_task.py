# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models


class ProjectTask(models.Model):
    _inherit = 'project.task'

    legacy_uuid = fields.Char(
        string='Legacy UUID',
        size=36,
        index=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    opportunity_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        ondelete='set null',
        index=True,
    )
    task_kind = fields.Selection(
        selection=[
            ('general', 'General'),
            ('bid', 'Bid / Qualification'),
            ('rfp', 'RFP Response'),
            ('kam', 'KAM Initiative'),
            ('follow_up', 'Follow-Up'),
            ('review', 'Review / Approval'),
            ('onboarding', 'Onboarding'),
        ],
        string='Task Kind',
        default='general',
        index=True,
    )
    polo_task_status = fields.Selection(
        selection=[
            ('open', 'Open'),
            ('in_progress', 'In Progress'),
            ('done', 'Done'),
            ('blocked', 'Blocked'),
        ],
        string='Polo Task Status',
        default='open',
        index=True,
    )
    deleted_at = fields.Datetime(string='Deleted At', index=True, readonly=True, copy=False)

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if not vals.get('legacy_uuid'):
                vals['legacy_uuid'] = str(uuid.uuid4())
        return super().create(vals_list)

    def write(self, vals):
        vals = dict(vals)
        if 'active' in vals:
            if not vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = fields.Datetime.now()
            elif vals['active'] and 'deleted_at' not in vals:
                vals['deleted_at'] = False
        return super().write(vals)
