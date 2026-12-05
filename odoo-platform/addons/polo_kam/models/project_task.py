# -*- coding: utf-8 -*-
from odoo import fields, models


class ProjectTaskKam(models.Model):
    _inherit = 'project.task'

    kam_initiative_id = fields.Many2one(
        'polo.kam.initiative',
        string='KAM Initiative',
        ondelete='set null',
        index=True,
    )
