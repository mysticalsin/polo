# -*- coding: utf-8 -*-
import hashlib
import json

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from .fields_ext import BigIntField
from .mixins import set_rls_company

REDACTED_NAME = 'Redacted (GDPR Art. 17)'
REDACTED_MARKER = '[REDACTED_GDPR_ART17]'


class PoloGdprExport(models.Model):
    _name = 'polo.gdpr.export'
    _description = 'Polo GDPR Art. 20 Tenant Export'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    requested_by_id = fields.Many2one(
        'res.users',
        string='Requested By',
        required=True,
        default=lambda self: self.env.user,
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('pending', 'Pending'),
            ('running', 'Running'),
            ('ready', 'Ready'),
            ('failed', 'Failed'),
            ('expired', 'Expired'),
        ],
        string='Status',
        required=True,
        default='pending',
        index=True,
    )
    download_url = fields.Char(string='Presigned Download URL')
    expires_at = fields.Datetime(string='Expires At')
    error = fields.Text(string='Error')
    size_bytes = BigIntField(string='Export Size (Bytes)', default=0)
    storage_key = fields.Char(string='S3 Storage Key')
    started_at = fields.Datetime(string='Started At')
    completed_at = fields.Datetime(string='Completed At')

    @api.model
    def request_export(self, company_id=None, approval_request_id=None):
        """Request a single-flight GDPR Art. 20 export (Admin + human actor + optional 4-eyes)."""
        self.env['polo.api.key']._assert_human_admin_actor()
        target_company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not target_company:
            raise ValidationError('Target company not found for GDPR export.')
        if (
            not self.env.su
            and target_company not in self.env.user.company_ids
            and target_company != self.env.user.company_id
        ):
            raise AccessError('Cross-tenant GDPR export is prohibited.')

        set_rls_company(self.env, target_company.id)

        settings = self.env['polo.org.settings'].sudo().search(
            [('company_id', '=', target_company.id)], limit=1
        )
        if settings and settings.require_dual_control and not self.env.su:
            if not approval_request_id:
                raise AccessError(
                    '4-Eyes Maker-Checker dual control is enabled: an approved polo.approval.request '
                    "(action_type='gdpr.export') is required."
                )
            req = self.env['polo.approval.request'].browse(int(approval_request_id)).exists()
            if not req:
                raise ValidationError('Specified 4-Eyes approval request not found.')
            req.consume_for_execution('gdpr.export', target_company.id)

        in_flight = self.sudo().search([
            ('company_id', '=', target_company.id),
            ('status', 'in', ('pending', 'running')),
            ('active', '=', True),
        ], limit=1)
        if in_flight:
            raise ValidationError(
                'An active GDPR tenant export is already in progress for this company.'
            )
        export_rec = self.create({
            'company_id': target_company.id,
            'requested_by_id': self.env.user.id,
            'status': 'pending',
            'storage_key': f'orgs/{target_company.legacy_uuid}/exports/pending.ndjson.gz',
        })
        self.env['polo.audit.log'].record(
            company_id=target_company.id,
            actor_user_id=self.env.user.id,
            action='gdpr.export_requested',
            model_name='polo.gdpr.export',
            res_id=export_rec.id,
            legacy_uuid=export_rec.legacy_uuid,
            payload={'status': 'pending'},
        )
        return export_rec


class PoloGdprErasureLog(models.Model):
    _name = 'polo.gdpr.erasure.log'
    _description = 'Polo GDPR Art. 17 Subject Erasure Audit Log (PostgreSQL WORM Trigger Protected)'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'executed_at desc, id desc'

    subject_email_sha256 = fields.Char(
        string='Subject Email SHA-256 (Redacted Receipt)',
        size=64,
        required=True,
        readonly=True,
        index=True,
        help='One-way SHA-256 receipt of normalized email so the erasure log never re-stores PII.',
    )
    requested_by_id = fields.Many2one(
        'res.users',
        string='Executed By',
        required=True,
        readonly=True,
        default=lambda self: self.env.user,
        ondelete='restrict',
    )
    reason = fields.Text(string='Legal Basis / Ticket Reference', readonly=True)
    affected_counts_json = fields.Text(
        string='Anonymized Record Counts (JSON)',
        required=True,
        readonly=True,
        default='{}',
    )
    total_records_erased = fields.Integer(
        string='Total Records Anonymized',
        readonly=True,
        default=0,
    )
    executed_at = fields.Datetime(
        string='Executed At (UTC)',
        required=True,
        readonly=True,
        default=fields.Datetime.now,
    )

    def init(self):
        """Install DB-level PostgreSQL ENABLE ALWAYS WORM trigger on polo_gdpr_erasure_log."""
        super().init()
        self.env.cr.execute(
            """
            CREATE OR REPLACE FUNCTION polo_gdpr_erasure_log_immutable_fn()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION
                    'polo_gdpr_erasure_log is strictly append-only; % is prohibited', TG_OP
                    USING ERRCODE = '42501';
            END;
            $$ LANGUAGE plpgsql;

            DROP TRIGGER IF EXISTS polo_gdpr_erasure_log_immutable_trg ON polo_gdpr_erasure_log;
            CREATE TRIGGER polo_gdpr_erasure_log_immutable_trg
                BEFORE UPDATE OR DELETE OR TRUNCATE ON polo_gdpr_erasure_log
                FOR EACH STATEMENT
                EXECUTE FUNCTION polo_gdpr_erasure_log_immutable_fn();
            ALTER TABLE polo_gdpr_erasure_log ENABLE ALWAYS TRIGGER polo_gdpr_erasure_log_immutable_trg;
            """
        )

    def write(self, vals):
        raise AccessError('GDPR erasure logs are immutable compliance evidence.')

    def unlink(self):
        raise AccessError('GDPR erasure logs cannot be deleted.')

    @api.model
    def _anonymize_model_records(self, model_name, company_id, norm_email, email_hashes):
        """Safely scrub all matching PII rows in an installed model with active_test=False."""
        if model_name not in self.env:
            return 0
        Model = self.env[model_name].sudo().with_context(active_test=False)
        model_fields = Model._fields

        domain_clauses = []
        for email_col in (
            'email',
            'email_from',
            'attendee_email',
            'attendee_email_enc',
            'from_email',
            'contact_email',
            'contact_email_enc',
        ):
            if email_col in model_fields:
                domain_clauses.append((email_col, '=ilike', norm_email))
        if 'to_emails_json' in model_fields:
            domain_clauses.append(('to_emails_json', 'ilike', norm_email))
        if 'transcript_text' in model_fields:
            domain_clauses.append(('transcript_text', 'ilike', norm_email))
        if 'body' in model_fields and model_name == 'polo.sms.message':
            domain_clauses.append(('body', 'ilike', norm_email))
        if 'email_hash' in model_fields and email_hashes:
            domain_clauses.append(('email_hash', 'in', list(email_hashes)))

        if not domain_clauses:
            return 0

        or_domain = ['|'] * (len(domain_clauses) - 1) + domain_clauses
        full_domain = []
        if 'company_id' in model_fields:
            if model_name == 'res.partner':
                # Include company-owned contacts only; never erase company accounts themselves.
                full_domain.extend([('company_id', '=', company_id), ('is_company', '=', False)])
            else:
                full_domain.append(('company_id', '=', company_id))
        full_domain.extend(or_domain)

        records = Model.search(full_domain)
        if not records:
            return 0

        now = fields.Datetime.now()
        scrub_vals = {}
        if 'name' in model_fields and model_name in (
            'res.partner',
            'polo.kam.consultant',
            'polo.signature.signer',
        ):
            scrub_vals['name'] = REDACTED_NAME
        if 'contact_name' in model_fields:
            scrub_vals['contact_name'] = REDACTED_NAME
        if 'attendee_name' in model_fields:
            scrub_vals['attendee_name'] = REDACTED_NAME

        for clear_field in (
            'email',
            'email_from',
            'email_enc',
            'email_hash',
            'phone',
            'phone_enc',
            'mobile',
            'attendee_email',
            'attendee_email_enc',
            'attendee_phone',
            'attendee_phone_enc',
            'from_email',
            'to_emails_json',
            'body_html',
            'body_text',
            'contact_email',
            'contact_email_enc',
            'transcript_text',
            'recording_url',
            'recording_s3_key',
            'intel_json',
            'engagement_notes',
        ):
            if clear_field in model_fields:
                field_obj = model_fields[clear_field]
                if getattr(field_obj, 'required', False):
                    scrub_vals[clear_field] = REDACTED_MARKER
                else:
                    scrub_vals[clear_field] = False

        if model_name == 'polo.sms.message' and 'body' in model_fields:
            scrub_vals['body'] = REDACTED_MARKER

        if 'active' in model_fields:
            scrub_vals['active'] = False
        if 'deleted_at' in model_fields:
            scrub_vals['deleted_at'] = now
        if 'gdpr_erased' in model_fields:
            scrub_vals['gdpr_erased'] = True

        if scrub_vals:
            records.write(scrub_vals)
        return len(records)

    @api.model
    def action_execute_erasure(
        self,
        email,
        reason=None,
        company_id=None,
        extra_email_hashes=None,
        approval_request_id=None,
    ):
        """Execute GDPR Art. 17 erasure across all installed PII models with NULL/redacted tombstones.

        Strictly enforces:
          - Admin group + human actor + optional 4-eyes approval when require_dual_control is active.
          - active_test=False so already-soft-deleted PII is also scrubbed.
          - Covers res.partner, crm.lead, polo.kam.consultant, polo.booking, polo.signature.signer,
            polo.activity.attendee, polo.email.message, polo.sms.message, polo.cs.nps.survey,
            polo.call.recording, and polo.reference.
          - Records immutable WORM polo.gdpr.erasure.log + hash-chained polo.audit.log entry.
        """
        self.env['polo.api.key']._assert_human_admin_actor()

        if not email or not isinstance(email, str) or '@' not in email.strip():
            raise ValidationError('A valid subject email address is required for GDPR erasure.')

        norm_email = email.strip().lower()
        target_company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not target_company:
            raise ValidationError('Target company not found for GDPR erasure.')
        if (
            not self.env.su
            and target_company not in self.env.user.company_ids
            and target_company != self.env.user.company_id
        ):
            raise AccessError('Cross-tenant GDPR erasure is prohibited.')

        set_rls_company(self.env, target_company.id)

        email_sha256 = hashlib.sha256(norm_email.encode('utf-8')).hexdigest()

        settings = self.env['polo.org.settings'].sudo().search(
            [('company_id', '=', target_company.id)], limit=1
        )
        if settings and settings.require_dual_control and not self.env.su:
            if not approval_request_id:
                raise AccessError(
                    '4-Eyes Maker-Checker dual control is enabled: an approved polo.approval.request '
                    "(action_type='gdpr.erasure') is required to execute GDPR Art. 17 erasure."
                )
            req = self.env['polo.approval.request'].browse(int(approval_request_id)).exists()
            if not req:
                raise ValidationError('Specified 4-Eyes approval request not found.')
            req.consume_for_execution(
                expected_action_type='gdpr.erasure',
                expected_company_id=target_company.id,
                expected_payload={'email_sha256': email_sha256},
            )

        # Match any stored email_hash variants (plain SHA-256 or caller-supplied HKDF HMAC hash).
        email_hashes = {email_sha256}
        if extra_email_hashes:
            for h in extra_email_hashes:
                if isinstance(h, str) and h.strip():
                    email_hashes.add(h.strip())

        target_models = (
            'res.partner',
            'crm.lead',
            'polo.kam.consultant',
            'polo.booking',
            'polo.signature.signer',
            'polo.activity.attendee',
            'polo.email.message',
            'polo.sms.message',
            'polo.cs.nps.survey',
            'polo.call.recording',
            'polo.reference',
        )
        counts = {}
        total = 0
        for model_name in target_models:
            count = self._anonymize_model_records(
                model_name, target_company.id, norm_email, email_hashes
            )
            counts[model_name] = count
            total += count

        erasure_log = self.sudo().create({
            'company_id': target_company.id,
            'subject_email_sha256': email_sha256,
            'requested_by_id': self.env.user.id,
            'reason': reason or 'GDPR Art. 17 Right to Erasure',
            'affected_counts_json': json.dumps(counts, sort_keys=True),
            'total_records_erased': total,
            'executed_at': fields.Datetime.now(),
        })

        self.env['polo.audit.log'].record(
            company_id=target_company.id,
            actor_user_id=self.env.user.id,
            action='gdpr.erasure',
            model_name='polo.gdpr.erasure.log',
            res_id=erasure_log.id,
            legacy_uuid=erasure_log.legacy_uuid,
            payload={
                'subject_email_sha256': email_sha256,
                'counts': counts,
                'total_records_erased': total,
            },
        )
        return erasure_log
