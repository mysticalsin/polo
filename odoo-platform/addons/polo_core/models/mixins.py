# -*- coding: utf-8 -*-
import uuid

from odoo import api, fields, models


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

    active = fields.Boolean(string='Active', default=True, index=True)
    deleted_at = fields.Datetime(
        string='Deleted At',
        index=True,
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
