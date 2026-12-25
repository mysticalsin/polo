# -*- coding: utf-8 -*-
from datetime import timedelta
import hashlib
import hmac
import json

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from .mixins import assert_human_actor, set_rls_company

# Unforgeable in-process sentinel token (impossible to pass via JSON-RPC / HTTP context).
_APPROVAL_INTERNAL_TOKEN = object()

APPROVAL_ACTION_TYPES = [
    ('api_key.mint', 'API Key Minting'),
    ('gdpr.erasure', 'GDPR Art. 17 Subject Erasure'),
    ('gdpr.export', 'GDPR Art. 20 Bulk Tenant Export'),
    ('serum.publish_prod', 'SERUM Production Policy Publish'),
    ('rbac.role_elevate', 'RBAC Privilege Elevation'),
    ('bid_score.override', 'High-Value Bid/No-Bid Manual Override'),
    ('rfp.gate2_approve', 'RFP Gate 2 Final Compliance Approval'),
    ('review_issue.waive_critical', 'Critical Review Issue Waiver'),
    ('tenant_key.shred', 'Per-Tenant BYOK Crypto-Shredding'),
]

ADMIN_ONLY_APPROVAL_ACTIONS = frozenset({
    'api_key.mint',
    'gdpr.erasure',
    'gdpr.export',
    'rbac.role_elevate',
    'tenant_key.shred',
})

IMMUTABLE_APPROVAL_FIELDS = frozenset({
    'company_id',
    'action_type',
    'target_model',
    'target_res_id',
    'payload_json',
    'payload_sha256',
    'maker_user_id',
    'expires_at',
})

WORKFLOW_GUARDED_FIELDS = frozenset({
    'status',
    'checker_user_id',
    'decided_at',
    'executed_at',
})


def canonicalize_approval_payload(payload):
    """Return (canonical_json_str, sha256_hex) for tamper-evident 4-eyes payload freezing."""
    if isinstance(payload, str):
        stripped = payload.strip()
        parsed = json.loads(stripped) if stripped else {}
    elif isinstance(payload, dict):
        parsed = payload
    elif payload is None:
        parsed = {}
    else:
        raise ValidationError('Approval payload must be a JSON object.')
    if not isinstance(parsed, dict):
        raise ValidationError('Approval payload root must be a JSON object.')
    canonical = json.dumps(parsed, sort_keys=True, separators=(',', ':'), default=str)
    digest = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    return canonical, digest


class PoloApprovalRequest(models.Model):
    _name = 'polo.approval.request'
    _description = 'Polo Bank-Grade 4-Eyes Maker-Checker Approval Request'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'create_date desc, id desc'

    action_type = fields.Selection(
        selection=APPROVAL_ACTION_TYPES,
        string='Regulated Action',
        required=True,
        index=True,
    )
    target_model = fields.Char(
        string='Target Model',
        required=True,
        index=True,
    )
    target_res_id = fields.Integer(
        string='Target Record ID',
        default=0,
        index=True,
    )
    payload_json = fields.Text(
        string='Frozen Action Payload (JSON)',
        required=True,
        default='{}',
    )
    payload_sha256 = fields.Char(
        string='Payload SHA-256 Digest',
        size=64,
        required=True,
        readonly=True,
        index=True,
    )
    maker_user_id = fields.Many2one(
        'res.users',
        string='Maker (Requester)',
        required=True,
        readonly=True,
        default=lambda self: self.env.user,
        ondelete='restrict',
        index=True,
    )
    checker_user_id = fields.Many2one(
        'res.users',
        string='Checker (Second Approver)',
        readonly=True,
        ondelete='restrict',
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('pending', 'Pending Second Approval'),
            ('approved', 'Approved (Ready to Execute)'),
            ('executed', 'Executed'),
            ('rejected', 'Rejected'),
            ('expired', 'Expired'),
            ('cancelled', 'Cancelled'),
        ],
        string='Status',
        required=True,
        default='pending',
        index=True,
    )
    reason = fields.Text(string='Maker Justification')
    decision_note = fields.Text(string='Checker Decision Note')
    expires_at = fields.Datetime(
        string='Expires At (UTC)',
        required=True,
        index=True,
        default=lambda self: fields.Datetime.now() + timedelta(hours=24),
    )
    decided_at = fields.Datetime(string='Decided At (UTC)', readonly=True)
    executed_at = fields.Datetime(string='Executed At (UTC)', readonly=True)

    _sql_constraints = [
        (
            'polo_approval_maker_ne_checker',
            'CHECK (checker_user_id IS NULL OR maker_user_id <> checker_user_id)',
            '4-Eyes Maker-Checker invariant violated: checker_user_id must differ from maker_user_id.',
        ),
        (
            'polo_approval_approved_has_checker',
            "CHECK (status NOT IN ('approved', 'executed') OR checker_user_id IS NOT NULL)",
            '4-Eyes invariant violated: approved or executed requests must record checker_user_id.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_approval_req_co_status_exp
                ON polo_approval_request (company_id, status, expires_at)
                WHERE status = 'pending';
            """
        )

    @api.model_create_multi
    def create(self, vals_list):
        if not self.env.su:
            assert_human_actor(
                self.env,
                '4-Eyes approval requests may only be submitted by an authenticated human user.',
            )
        prepared = []
        now = fields.Datetime.now()
        for raw_vals in vals_list:
            vals = dict(raw_vals)
            canonical, digest = canonicalize_approval_payload(vals.get('payload_json', '{}'))
            vals['payload_json'] = canonical
            vals['payload_sha256'] = digest
            # Enforce clean initial pending state — never allow creating pre-approved rows!
            vals['status'] = 'pending'
            vals['checker_user_id'] = False
            vals['decided_at'] = False
            vals['executed_at'] = False
            if not self.env.su or not vals.get('maker_user_id'):
                vals['maker_user_id'] = self.env.user.id
            if not vals.get('expires_at'):
                vals['expires_at'] = now + timedelta(hours=24)
            prepared.append(vals)

        records = super().create(prepared)
        for rec in records:
            self.env['polo.audit.log'].sudo().record(
                company_id=rec.company_id.id,
                actor_user_id=rec.maker_user_id.id,
                action='approval_request.created',
                model_name=rec._name,
                res_id=rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={
                    'action_type': rec.action_type,
                    'target_model': rec.target_model,
                    'target_res_id': rec.target_res_id,
                    'payload_sha256': rec.payload_sha256,
                    'expires_at': rec.expires_at.isoformat() if rec.expires_at else None,
                },
            )
        return records

    def write(self, vals):
        is_internal = self.env.context.get('_polo_approval_token') is _APPROVAL_INTERNAL_TOKEN
        if not is_internal:
            forbidden_immut = IMMUTABLE_APPROVAL_FIELDS.intersection(vals.keys())
            if forbidden_immut:
                raise AccessError(
                    f'Immutable 4-Eyes approval fields cannot be modified directly: '
                    f'{", ".join(sorted(forbidden_immut))}.'
                )
            forbidden_wf = WORKFLOW_GUARDED_FIELDS.intersection(vals.keys())
            if forbidden_wf:
                raise AccessError(
                    'Approval request status/checker transitions must go through '
                    'action_approve(), action_reject(), action_cancel(), or mark_executed().'
                )
        return super().write(vals)

    def unlink(self):
        raise AccessError('4-Eyes approval requests are immutable compliance evidence and cannot be deleted.')

    def _assert_checker_authority(self):
        self.ensure_one()
        user = assert_human_actor(
            self.env,
            '4-Eyes dual-control decisions strictly require an authenticated human reviewer.',
        )
        if self.company_id not in user.company_ids and self.company_id != user.company_id and not self.env.su:
            raise AccessError('Cross-tenant 4-Eyes approval is strictly prohibited.')
        if self.action_type in ADMIN_ONLY_APPROVAL_ACTIONS:
            if not (user.has_group('polo_core.group_polo_admin') or self.env.su):
                raise AccessError(
                    f"Action '{self.action_type}' requires a second Polo Administrator checker."
                )
        else:
            if not (
                user.has_group('polo_core.group_polo_manager')
                or user.has_group('polo_core.group_polo_admin')
                or self.env.su
            ):
                raise AccessError(
                    f"Action '{self.action_type}' requires a Polo Manager or Administrator checker."
                )
        return user

    @api.model
    def submit_request(
        self,
        action_type,
        target_model,
        target_res_id=0,
        payload=None,
        reason='',
        expires_hours=24,
        company_id=None,
    ):
        """Canonical helper for submitting a frozen 4-Eyes Maker request."""
        assert_human_actor(self.env)
        target_co = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not target_co:
            raise ValidationError('Target company not found for 4-Eyes approval request.')
        if (
            not self.env.su
            and target_co not in self.env.user.company_ids
            and target_co != self.env.user.company_id
        ):
            raise AccessError('Cross-tenant 4-Eyes approval request is prohibited.')
        set_rls_company(self.env, target_co.id)
        canonical, digest = canonicalize_approval_payload(payload or {})
        hours = max(1, min(int(expires_hours or 24), 168))
        return self.with_company(target_co).create({
            'company_id': target_co.id,
            'action_type': action_type,
            'target_model': str(target_model).strip(),
            'target_res_id': int(target_res_id or 0),
            'payload_json': canonical,
            'payload_sha256': digest,
            'reason': (reason or '').strip(),
            'expires_at': fields.Datetime.now() + timedelta(hours=hours),
        })

    def action_approve(self, decision_note=None, expected_payload_sha256=None):
        """Approve a pending 4-Eyes request inside FOR UPDATE lock verifying maker != checker & SHA-256."""
        self.ensure_one()
        checker = self._assert_checker_authority()
        set_rls_company(self.env, self.company_id.id)
        self.flush_recordset()

        self.env.cr.execute(
            """
            SELECT status, maker_user_id, expires_at, payload_json, payload_sha256
            FROM polo_approval_request
            WHERE id = %s
            FOR UPDATE
            """,
            (self.id,),
        )
        row = self.env.cr.fetchone()
        if not row:
            raise ValidationError('Approval request not found.')
        db_status, db_maker_id, db_expires_at, db_payload_json, db_payload_sha256 = row

        if db_status != 'pending':
            raise ValidationError(
                f"Only 'pending' approval requests can be approved (current status: '{db_status}')."
            )
        now = fields.Datetime.now()
        if db_expires_at and db_expires_at <= now:
            self.with_context(_polo_approval_token=_APPROVAL_INTERNAL_TOKEN).write({
                'status': 'expired',
                'decided_at': now,
            })
            raise ValidationError('4-Eyes approval request has expired and cannot be approved.')

        if checker.id == db_maker_id:
            raise AccessError(
                '4-Eyes Maker-Checker violation: the Maker cannot self-approve their own request.'
            )

        _, recomputed_sha = canonicalize_approval_payload(db_payload_json or '{}')
        if not hmac.compare_digest(recomputed_sha, db_payload_sha256 or ''):
            raise ValidationError(
                'Integrity failure: approval payload SHA-256 mismatch detected; approval aborted.'
            )
        if expected_payload_sha256 is not None and str(expected_payload_sha256).strip():
            expected_clean = str(expected_payload_sha256).strip()
            if not hmac.compare_digest(expected_clean, (db_payload_sha256 or '').strip()):
                raise ValidationError(
                    'Payload digest mismatch: the frozen approval payload does not match the digest reviewed by the Checker.'
                )

        self.with_context(_polo_approval_token=_APPROVAL_INTERNAL_TOKEN).write({
            'status': 'approved',
            'checker_user_id': checker.id,
            'decision_note': (decision_note or self.decision_note or '').strip() or False,
            'decided_at': now,
        })
        self.flush_recordset()

        self.env['polo.audit.log'].sudo().record(
            company_id=self.company_id.id,
            actor_user_id=checker.id,
            action=f'approval_request.{self.action_type}.approved',
            model_name=self._name,
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={
                'action_type': self.action_type,
                'target_model': self.target_model,
                'target_res_id': self.target_res_id,
                'maker_user_id': db_maker_id,
                'checker_user_id': checker.id,
                'payload_sha256': db_payload_sha256,
            },
        )
        return True

    def action_reject(self, decision_note=None):
        """Reject a pending 4-Eyes request inside FOR UPDATE lock."""
        self.ensure_one()
        checker = self._assert_checker_authority()
        set_rls_company(self.env, self.company_id.id)
        self.flush_recordset()

        self.env.cr.execute(
            'SELECT status, maker_user_id FROM polo_approval_request WHERE id = %s FOR UPDATE',
            (self.id,),
        )
        row = self.env.cr.fetchone()
        if not row or row[0] != 'pending':
            raise ValidationError('Only pending approval requests can be rejected.')
        if checker.id == row[1]:
            raise AccessError('Maker should use action_cancel() rather than rejecting as Checker.')

        now = fields.Datetime.now()
        self.with_context(_polo_approval_token=_APPROVAL_INTERNAL_TOKEN).write({
            'status': 'rejected',
            'checker_user_id': checker.id,
            'decision_note': (decision_note or self.decision_note or '').strip() or False,
            'decided_at': now,
        })
        self.env['polo.audit.log'].sudo().record(
            company_id=self.company_id.id,
            actor_user_id=checker.id,
            action=f'approval_request.{self.action_type}.rejected',
            model_name=self._name,
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={
                'action_type': self.action_type,
                'maker_user_id': row[1],
                'checker_user_id': checker.id,
                'decision_note': (decision_note or '').strip(),
            },
        )
        return True

    def action_cancel(self):
        """Allow Maker or Admin to cancel a pending request."""
        self.ensure_one()
        user = assert_human_actor(self.env)
        if user.id != self.maker_user_id.id and not (
            user.has_group('polo_core.group_polo_admin') or self.env.su
        ):
            raise AccessError('Only the Maker or a Polo Administrator may cancel a pending request.')
        self.flush_recordset()
        self.env.cr.execute(
            'SELECT status FROM polo_approval_request WHERE id = %s FOR UPDATE',
            (self.id,),
        )
        row = self.env.cr.fetchone()
        if not row or row[0] != 'pending':
            raise ValidationError('Only pending approval requests can be cancelled.')
        now = fields.Datetime.now()
        self.with_context(_polo_approval_token=_APPROVAL_INTERNAL_TOKEN).write({
            'status': 'cancelled',
            'decided_at': now,
        })
        self.env['polo.audit.log'].sudo().record(
            company_id=self.company_id.id,
            actor_user_id=user.id,
            action=f'approval_request.{self.action_type}.cancelled',
            model_name=self._name,
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={'action_type': self.action_type},
        )
        return True

    def consume_for_execution(self, expected_action_type, expected_company_id, expected_payload=None):
        """Atomically verify and consume an approved 4-Eyes request (prevents replay)."""
        self.ensure_one()
        self.flush_recordset()
        self.env.cr.execute(
            """
            SELECT status, company_id, action_type, maker_user_id, checker_user_id,
                   expires_at, payload_json, payload_sha256
            FROM polo_approval_request
            WHERE id = %s
            FOR UPDATE
            """,
            (self.id,),
        )
        row = self.env.cr.fetchone()
        if not row:
            raise ValidationError('4-Eyes approval request not found.')
        (
            db_status,
            db_co_id,
            db_action,
            db_maker,
            db_checker,
            db_expires,
            db_payload_json,
            db_sha,
        ) = row
        if db_status != 'approved':
            raise AccessError(
                f"4-Eyes approval request #{self.id} must be in 'approved' state (got '{db_status}')."
            )
        if int(db_co_id) != int(expected_company_id):
            raise AccessError('Cross-tenant 4-Eyes approval request mismatch.')
        if db_action != expected_action_type:
            raise AccessError(
                f"4-Eyes approval action mismatch: expected '{expected_action_type}', got '{db_action}'."
            )
        if not db_checker or db_maker == db_checker:
            raise AccessError('4-Eyes approval request lacks a distinct Checker.')
        now = fields.Datetime.now()
        if db_expires and db_expires <= now:
            self.with_context(_polo_approval_token=_APPROVAL_INTERNAL_TOKEN).write({'status': 'expired'})
            raise ValidationError('4-Eyes approval request expired before execution.')
        _, recomputed = canonicalize_approval_payload(db_payload_json or '{}')
        if not hmac.compare_digest(recomputed, db_sha or ''):
            raise ValidationError('4-Eyes approval payload hash integrity check failed.')
        if expected_payload is not None:
            _, expected_sha = canonicalize_approval_payload(expected_payload)
            if not hmac.compare_digest(expected_sha, db_sha or ''):
                raise AccessError('Execution parameters do not match the frozen approved payload.')

        self.with_context(_polo_approval_token=_APPROVAL_INTERNAL_TOKEN).write({
            'status': 'executed',
            'executed_at': now,
        })
        self.flush_recordset()
        self.env['polo.audit.log'].sudo().record(
            company_id=db_co_id,
            actor_user_id=self.env.user.id,
            action=f'approval_request.{db_action}.executed',
            model_name=self._name,
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={
                'maker_user_id': db_maker,
                'checker_user_id': db_checker,
                'payload_sha256': db_sha,
            },
        )
        return True
