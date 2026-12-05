# -*- coding: utf-8 -*-
import json
import uuid

from odoo import api, fields, models
from odoo.exceptions import AccessError


class PoloAuditLog(models.Model):
    _name = 'polo.audit.log'
    _description = 'Polo Immutable Audit Log (PostgreSQL Trigger Protected)'
    _order = 'occurred_at desc, id desc'

    company_id = fields.Many2one(
        'res.company',
        string='Company',
        required=True,
        default=lambda self: self.env.company,
        index=True,
        readonly=True,
    )
    actor_user_id = fields.Many2one(
        'res.users',
        string='Actor User',
        index=True,
        readonly=True,
        ondelete='set null',
    )
    actor_ref = fields.Char(
        string='Actor Reference',
        index=True,
        readonly=True,
        help='Holds user:<id>, apikey:<uuid>, or system so non-user actors never fail UUID/FK casts.',
    )
    action = fields.Char(
        string='Action',
        required=True,
        index=True,
        readonly=True,
    )
    model_name = fields.Char(
        string='Target Model',
        required=True,
        index=True,
        readonly=True,
    )
    res_id = fields.Integer(
        string='Target Record ID',
        index=True,
        readonly=True,
    )
    legacy_uuid = fields.Char(
        string='Target Legacy UUID',
        size=36,
        index=True,
        readonly=True,
    )
    entry_uuid = fields.Char(
        string='Audit Entry UUID',
        size=36,
        required=True,
        index=True,
        readonly=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    payload_json = fields.Text(
        string='Payload (JSON)',
        readonly=True,
    )
    ip_address = fields.Char(string='IP Address', readonly=True)
    user_agent = fields.Char(string='User Agent', readonly=True)
    occurred_at = fields.Datetime(
        string='Occurred At (UTC)',
        required=True,
        default=fields.Datetime.now,
        index=True,
        readonly=True,
    )

    def init(self):
        """Install DB-level PostgreSQL immutability trigger on polo_audit_log (SEC-03)."""
        super().init()
        self.env.cr.execute(
            """
            CREATE OR REPLACE FUNCTION polo_audit_log_immutable_fn()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION
                    'polo_audit_log is strictly append-only; % is prohibited', TG_OP
                    USING ERRCODE = '42501';
            END;
            $$ LANGUAGE plpgsql;

            DROP TRIGGER IF EXISTS polo_audit_log_immutable_trg ON polo_audit_log;
            CREATE TRIGGER polo_audit_log_immutable_trg
                BEFORE UPDATE OR DELETE OR TRUNCATE ON polo_audit_log
                FOR EACH STATEMENT
                EXECUTE FUNCTION polo_audit_log_immutable_fn();
            """
        )

    def write(self, vals):
        raise AccessError(
            'polo.audit.log is strictly immutable; UPDATE operations are prohibited.'
        )

    def unlink(self):
        raise AccessError(
            'polo.audit.log is strictly immutable; DELETE operations are prohibited.'
        )

    @api.model
    def record(
        self,
        company_id,
        actor_user_id,
        action,
        model_name,
        res_id=0,
        legacy_uuid=None,
        payload=None,
        actor_ref=None,
        ip_address=None,
        user_agent=None,
    ):
        """Append a single immutable audit event safely."""
        comp_id = company_id.id if hasattr(company_id, 'id') else int(company_id)
        if hasattr(actor_user_id, 'id'):
            uid = actor_user_id.id or False
        elif isinstance(actor_user_id, int) and actor_user_id > 0:
            uid = actor_user_id
        else:
            uid = False

        if not actor_ref:
            if self.env.context.get('polo_api_key_id'):
                actor_ref = f"apikey:{self.env.context['polo_api_key_id']}"
            elif uid:
                actor_ref = f'user:{uid}'
            else:
                actor_ref = 'system'

        if isinstance(payload, str):
            serialized_payload = payload
        elif payload is not None:
            serialized_payload = json.dumps(payload, default=str, sort_keys=True)
        else:
            serialized_payload = '{}'

        return self.sudo().create({
            'company_id': comp_id,
            'actor_user_id': uid,
            'actor_ref': actor_ref,
            'action': action,
            'model_name': model_name,
            'res_id': int(res_id or 0),
            'legacy_uuid': legacy_uuid or False,
            'payload_json': serialized_payload,
            'ip_address': ip_address or False,
            'user_agent': user_agent or False,
            'occurred_at': fields.Datetime.now(),
        })
