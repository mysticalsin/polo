# -*- coding: utf-8 -*-
import json

from odoo import api, fields, models
from odoo.exceptions import UserError, ValidationError

HANDOFF_STATUSES = [
    ('draft', 'Draft'),
    ('exported', 'Exported to ABC/OM'),
    ('confirmed', 'Confirmed in ABC/OM'),
]


class PoloKamHandoff(models.Model):
    _name = 'polo.kam.handoff'
    _description = 'Polo KAM -> ABC/OM Opportunity Handoff Export'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Key Account',
        required=True,
        ondelete='cascade',
        index=True,
    )
    initiative_id = fields.Many2one(
        'polo.kam.initiative',
        string='KAM Initiative',
        required=True,
        ondelete='cascade',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='CRM Opportunity',
        ondelete='set null',
        index=True,
    )
    status = fields.Selection(
        selection=HANDOFF_STATUSES,
        string='Handoff Status',
        required=True,
        default='draft',
        index=True,
    )
    target_system = fields.Char(
        string='Target External System',
        required=True,
        default='abc_om',
    )
    export_payload_json = fields.Text(
        string='Structured ABC/OM Export Payload (JSON)',
        default='{}',
    )
    external_ref = fields.Char(
        string='ABC/OM External Reference ID',
        index=True,
    )
    exported_at = fields.Datetime(string='Exported At', readonly=True)
    exported_by_id = fields.Many2one('res.users', string='Exported By', readonly=True)
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_kam_handoff_initiative_uniq',
            'UNIQUE (company_id, initiative_id)',
            'Only one 1:1 ABC/OM handoff is allowed per KAM initiative.',
        ),
    ]

    @api.constrains('status', 'external_ref')
    def _check_external_ref_on_confirmed(self):
        for rec in self:
            if rec.status == 'confirmed' and not (rec.external_ref or '').strip():
                raise ValidationError(
                    'A non-empty external_ref from ABC/OM is mandatory before confirming a handoff.'
                )

    def build_abc_payload(self):
        """Build structured ABC/OM JSON payload dict for downstream connector or manual export."""
        self.ensure_one()
        partner = self.partner_id
        init = self.initiative_id
        opp = self.lead_id
        consultants = partner.kam_consultant_ids.filtered(lambda c: c.active and c.switched_on)
        return {
            'schema': 'abc-om-handoff-v1',
            'handoff_uuid': self.legacy_uuid,
            'target_system': self.target_system,
            'company': {
                'id': self.company_id.id,
                'legacy_uuid': self.company_id.legacy_uuid,
                'name': self.company_id.name,
            },
            'account': {
                'partner_id': partner.id,
                'legacy_uuid': partner.legacy_uuid,
                'name': partner.name,
                'account_tier': partner.account_tier,
                'kam_status': partner.kam_status,
                'kam_owner_model': partner.kam_owner_model or None,
                'country_code': partner.country_id.code if partner.country_id else None,
            },
            'initiative': {
                'id': init.id,
                'legacy_uuid': init.legacy_uuid,
                'title': init.title,
                'description': init.description or '',
                'priority': init.priority,
                'estimated_value_micros': init.estimated_value_micros,
                'currency': init.currency_id.name if init.currency_id else 'EUR',
                'owner_login': init.owner_id.login if init.owner_id else None,
            },
            'opportunity': {
                'id': opp.id if opp else None,
                'legacy_uuid': opp.legacy_uuid if opp else None,
                'opp_code': opp.opp_code if opp else None,
                'value_micros': opp.value_micros if opp else init.estimated_value_micros,
                'stage_key': opp.stage_key if opp else None,
            },
            'switched_on_consultants': [
                {
                    'legacy_uuid': c.legacy_uuid,
                    'name': c.name,
                    'department': c.department or '',
                }
                for c in consultants
            ],
        }

    def build_abc_payload_json(self):
        return json.dumps(self.build_abc_payload(), sort_keys=True)

    def action_export(self):
        """Transition draft -> exported and persist fresh structured ABC/OM JSON payload."""
        self.ensure_one()
        if self.status != 'draft':
            raise UserError(
                f"Cannot export handoff in status '{self.status}'; must be 'draft'."
            )
        payload_json = self.build_abc_payload_json()
        now = fields.Datetime.now()
        self.write({
            'status': 'exported',
            'export_payload_json': payload_json,
            'exported_at': now,
            'exported_by_id': self.env.user.id,
        })
        self.env['polo.audit.log'].record(
            company_id=self.company_id.id,
            actor_user_id=self.env.user.id,
            action='kam_handoff.exported',
            model_name='polo.kam.handoff',
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={'target_system': self.target_system, 'opp_code': self.lead_id.opp_code if self.lead_id else None},
        )
        return json.loads(payload_json)

    def action_confirm(self, external_ref=None):
        """Transition exported -> confirmed; strictly requires non-empty external_ref!"""
        self.ensure_one()
        if self.status != 'exported':
            raise UserError(
                f"Cannot confirm handoff in status '{self.status}'; handoff must be exported first."
            )
        ref_value = (external_ref if external_ref is not None else self.external_ref or '').strip()
        if not ref_value:
            raise ValidationError(
                'Cannot confirm ABC/OM handoff without a non-empty external_ref.'
            )
        self.write({
            'status': 'confirmed',
            'external_ref': ref_value,
        })
        self.env['polo.audit.log'].record(
            company_id=self.company_id.id,
            actor_user_id=self.env.user.id,
            action='kam_handoff.confirmed',
            model_name='polo.kam.handoff',
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={'external_ref': ref_value, 'target_system': self.target_system},
        )
        return True
