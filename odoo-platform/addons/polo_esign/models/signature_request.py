from datetime import timedelta
import hashlib
import json
import os
import secrets
from urllib.parse import urlparse

from markupsafe import escape

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from odoo.addons.polo_core.models.mixins import set_rls_company


class PoloSignatureRequest(models.Model):
    _name = 'polo.signature.request'
    _description = 'E-Signature Envelope / Request'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin', 'portal.mixin']
    _order = 'create_date desc, id desc'

    name = fields.Char(string='Envelope Title', required=True)
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        ondelete='set null',
        index=True,
    )
    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        ondelete='set null',
        index=True,
    )
    template_id = fields.Many2one(
        'polo.document.template',
        string='Document Template',
        ondelete='set null',
    )
    template_version_id = fields.Many2one(
        'polo.document.template.version',
        string='Locked Template Version',
        readonly=True,
        ondelete='set null',
    )
    rendered_body_html = fields.Html(string='Rendered Document HTML')
    provider = fields.Selection(
        [
            ('internal', 'Internal E-Sign'),
            ('docusign', 'DocuSign'),
        ],
        string='Provider',
        required=True,
        default='internal',
        index=True,
    )
    docusign_auth_host = fields.Char(
        string='DocuSign Auth Host',
        default=lambda self: self._default_docusign_auth_host(),
        help='Configured via ir.config_parameter polo_esign.docusign_auth_host or DOCUSIGN_AUTH_HOST env (e.g. account.docusign.com). Never hardcoded to sandbox.',
    )
    docusign_envelope_id = fields.Char(string='DocuSign Envelope ID', index=True, copy=False)
    status = fields.Selection(
        [
            ('draft', 'Draft'),
            ('sent', 'Sent'),
            ('viewed', 'Viewed'),
            ('signed', 'Signed'),
            ('declined', 'Declined'),
            ('voided', 'Voided'),
            ('expired', 'Expired'),
        ],
        string='Status',
        required=True,
        default='draft',
        index=True,
    )
    public_token_hash = fields.Char(
        string='Public Signing Token Hash (SHA-256)',
        size=64,
        readonly=True,
        copy=False,
        index=True,
    )
    sent_at = fields.Datetime(string='Sent At', readonly=True, index=True)
    completed_at = fields.Datetime(string='Completed At', readonly=True)
    last_reminder_at = fields.Datetime(string='Last Reminder Sent At', readonly=True)
    reminder_count = fields.Integer(string='Reminders Sent', default=0, readonly=True)
    expires_at = fields.Datetime(string='Expires At', index=True)
    signed_attachment_id = fields.Many2one(
        'ir.attachment',
        string='Signed PDF Attachment',
        ondelete='set null',
    )
    signer_ids = fields.One2many(
        'polo.signature.signer',
        'request_id',
        string='Signers',
    )
    event_ids = fields.One2many(
        'polo.signature.event',
        'request_id',
        string='Immutable Event Log',
    )

    _sql_constraints = [
        (
            'polo_signature_request_token_hash_uniq',
            'unique(public_token_hash)',
            'Public signing token hash must be globally unique.',
        ),
        (
            'polo_signature_request_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_sig_req_access_token
                ON polo_signature_request (access_token)
                WHERE access_token IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_polo_sig_req_co_status_sent
                ON polo_signature_request (company_id, status, sent_at)
                WHERE active = TRUE AND status IN ('sent', 'viewed');
            """
        )

    @api.model
    def _default_docusign_auth_host(self):
        param = (
            self.env['ir.config_parameter']
            .sudo()
            .get_param('polo_esign.docusign_auth_host', default='')
        )
        if param and param.strip():
            return param.strip()
        env_host = os.environ.get('DOCUSIGN_AUTH_HOST', '').strip()
        return env_host or False

    @api.constrains('docusign_auth_host')
    def _check_docusign_auth_host(self):
        for rec in self:
            if rec.docusign_auth_host:
                host = rec.docusign_auth_host.strip()
                if '://' in host:
                    parsed = urlparse(host)
                    if parsed.scheme != 'https' or not parsed.hostname:
                        raise ValidationError('docusign_auth_host must be an HTTPS host or hostname.')
                elif any(ch.isspace() for ch in host) or '.' not in host:
                    raise ValidationError('docusign_auth_host must be a valid hostname (e.g. account.docusign.com).')

    def _compute_access_url(self):
        super()._compute_access_url()
        for rec in self:
            rec.access_url = f'/sign/{rec.legacy_uuid}'

    def action_send(self, template_variables=None):
        """Send signature request, locking template version, hashing public token, emailing signers, and logging immutable event."""
        self.ensure_one()
        if self.status != 'draft':
            raise ValidationError('Only draft signature requests can be sent.')
        if not self.signer_ids:
            raise ValidationError('At least one signer is required before sending an envelope.')
        if self.provider == 'docusign' and not self.docusign_auth_host:
            raise ValidationError(
                'DocuSign auth host is not configured. Set ir.config_parameter '
                '"polo_esign.docusign_auth_host" or DOCUSIGN_AUTH_HOST environment variable.'
            )

        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode('utf-8')).hexdigest()
        now = fields.Datetime.now()

        update_vals = {
            'status': 'sent',
            'sent_at': now,
            'public_token_hash': token_hash,
        }
        if not self.expires_at:
            update_vals['expires_at'] = now + timedelta(days=30)
        if self.template_id:
            version = self.template_id.active_version_id or self.template_id.action_publish_version()
            update_vals['template_version_id'] = version.id
            update_vals['rendered_body_html'] = self.template_id.render_body(template_variables)

        self.write(update_vals)

        self.env['polo.signature.event'].sudo().create({
            'company_id': self.company_id.id,
            'request_id': self.id,
            'event_type': 'sent',
            'occurred_at': now,
            'payload_json': f'{{"provider": "{self.provider}", "signer_count": {len(self.signer_ids)}}}',
        })

        mail_from = self.company_id.email or self.env.user.email or 'noreply@polo.local'
        for signer in self.signer_ids.sorted('sign_order'):
            self.env['mail.mail'].sudo().create({
                'subject': f'Signature Requested: {self.name}',
                'email_to': signer.email,
                'email_from': mail_from,
                'body_html': (
                    f'<p>Hello {signer.name},</p>'
                    f'<p>You have been requested to review and sign <strong>{self.name}</strong>.</p>'
                ),
            })

        self.env['polo.audit.log'].sudo().record(
            self.company_id.id,
            self.env.user.id,
            'esign.request.sent',
            self._name,
            self.id,
            legacy_uuid=self.legacy_uuid,
            payload={'provider': self.provider, 'signer_count': len(self.signer_ids)},
        )
        return raw_token

    def record_signer_signature(self, signer, ip_address=None, user_agent=None):
        """Record an individual signer signature and complete the request once all signers sign."""
        self.ensure_one()
        if self.status not in ('sent', 'viewed'):
            raise ValidationError(f'Cannot sign envelope in status "{self.status}".')
        if signer.request_id != self:
            raise ValidationError('Signer does not belong to this signature request.')
        now = fields.Datetime.now()
        signer.write({
            'status': 'signed',
            'signed_at': now,
            'ip_address': ip_address or '',
        })
        self.env['polo.signature.event'].sudo().create({
            'company_id': self.company_id.id,
            'request_id': self.id,
            'event_type': 'signed',
            'signer_email': signer.email,
            'occurred_at': now,
            'ip_address': ip_address or '',
            'user_agent': user_agent or '',
            'payload_json': f'{{"signer_id": {signer.id}}}',
        })
        if all(s.status == 'signed' for s in self.signer_ids):
            self.write({
                'status': 'signed',
                'completed_at': now,
            })
        return True

    def action_void(self, reason=''):
        self.ensure_one()
        if self.status in ('signed', 'voided'):
            raise ValidationError(f'Cannot void envelope in status "{self.status}".')
        now = fields.Datetime.now()
        self.write({'status': 'voided'})
        self.env['polo.signature.event'].sudo().create({
            'company_id': self.company_id.id,
            'request_id': self.id,
            'event_type': 'voided',
            'occurred_at': now,
            'payload_json': json.dumps({'reason': str(reason or '')}, sort_keys=True),
        })
        return True

    @api.model
    def cron_send_signature_reminders(self, reminder_after_days=3):
        """Per-company RLS-safe batched mail.mail reminders with HTML escaping."""
        now = fields.Datetime.now()
        cutoff = now - timedelta(days=int(reminder_after_days))
        companies = self.env['res.company'].sudo().search([])
        sent_mail_count = 0

        for company in companies:
            with self.env.cr.savepoint():
                set_rls_company(self.env, company.id)
                pending_requests = self.sudo().search([
                    ('company_id', '=', company.id),
                    ('status', 'in', ['sent', 'viewed']),
                    ('sent_at', '<=', cutoff),
                    '|',
                    ('expires_at', '=', False),
                    ('expires_at', '>', now),
                    '|',
                    ('last_reminder_at', '=', False),
                    ('last_reminder_at', '<=', cutoff),
                ])
                mail_from = company.email or 'noreply@polo.local'
                mail_vals = []
                event_vals = []
                for req in pending_requests:
                    unsigned_signers = req.signer_ids.filtered(lambda s: s.status in ('pending', 'viewed'))
                    if not unsigned_signers:
                        continue
                    safe_req_name = str(escape(req.name or ''))
                    for signer in unsigned_signers:
                        safe_signer_name = str(escape(signer.name or ''))
                        mail_vals.append({
                            'subject': f'Reminder: Signature Pending for {req.name}',
                            'email_to': signer.email,
                            'email_from': mail_from,
                            'body_html': (
                                f'<p>Hello {safe_signer_name},</p>'
                                f'<p>This is a friendly reminder that <strong>{safe_req_name}</strong> '
                                f'is awaiting your signature.</p>'
                            ),
                        })
                        sent_mail_count += 1
                    req.write({
                        'last_reminder_at': now,
                        'reminder_count': (req.reminder_count or 0) + 1,
                    })
                    event_vals.append({
                        'company_id': company.id,
                        'request_id': req.id,
                        'event_type': 'reminder_sent',
                        'occurred_at': now,
                        'payload_json': json.dumps({'reminded_signers': len(unsigned_signers)}),
                    })
                if mail_vals:
                    self.env['mail.mail'].sudo().create(mail_vals)
                if event_vals:
                    self.env['polo.signature.event'].sudo().create(event_vals)
        return sent_mail_count


class PoloSignatureSigner(models.Model):
    _name = 'polo.signature.signer'
    _description = 'E-Signature Envelope Signer'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'request_id asc, sign_order asc, id asc'

    request_id = fields.Many2one(
        'polo.signature.request',
        string='Signature Request',
        required=True,
        ondelete='cascade',
        index=True,
    )
    name = fields.Char(string='Signer Name', required=True)
    email = fields.Char(string='Signer Email', required=True, index=True)
    sign_order = fields.Integer(string='Signing Order', required=True, default=1)
    status = fields.Selection(
        [
            ('pending', 'Pending'),
            ('viewed', 'Viewed'),
            ('signed', 'Signed'),
            ('declined', 'Declined'),
        ],
        string='Status',
        required=True,
        default='pending',
        index=True,
    )
    signed_at = fields.Datetime(string='Signed At', readonly=True)
    ip_address = fields.Char(string='Signing IP Address', readonly=True)

    _sql_constraints = [
        (
            'polo_signature_signer_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]


class PoloSignatureEvent(models.Model):
    _name = 'polo.signature.event'
    _description = 'Immutable E-Signature Audit Event'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'occurred_at asc, id asc'

    request_id = fields.Many2one(
        'polo.signature.request',
        string='Signature Request',
        required=True,
        ondelete='restrict',
        index=True,
    )
    event_type = fields.Selection(
        [
            ('sent', 'Sent'),
            ('viewed', 'Viewed'),
            ('signed', 'Signed'),
            ('declined', 'Declined'),
            ('delivered', 'Delivered'),
            ('voided', 'Voided'),
            ('expired', 'Expired'),
            ('reminder_sent', 'Reminder Sent'),
        ],
        string='Event Type',
        required=True,
        index=True,
    )
    signer_email = fields.Char(string='Signer Email', readonly=True)
    occurred_at = fields.Datetime(
        string='Occurred At',
        required=True,
        default=fields.Datetime.now,
        readonly=True,
        index=True,
    )
    ip_address = fields.Char(string='IP Address', readonly=True)
    user_agent = fields.Char(string='User Agent', readonly=True)
    payload_json = fields.Text(string='Event Payload JSON', default='{}', readonly=True)

    _sql_constraints = [
        (
            'polo_signature_event_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE OR REPLACE FUNCTION polo_signature_event_immutable_fn()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION
                    'polo_signature_event is strictly append-only; % is prohibited', TG_OP
                    USING ERRCODE = '42501';
            END;
            $$ LANGUAGE plpgsql;

            DROP TRIGGER IF EXISTS polo_signature_event_immutable_trg ON polo_signature_event;
            CREATE TRIGGER polo_signature_event_immutable_trg
                BEFORE UPDATE OR DELETE OR TRUNCATE ON polo_signature_event
                FOR EACH STATEMENT
                EXECUTE FUNCTION polo_signature_event_immutable_fn();
            ALTER TABLE polo_signature_event ENABLE ALWAYS TRIGGER polo_signature_event_immutable_trg;
            """
        )

    def write(self, vals):
        raise AccessError(
            'Signature audit events are immutable and cannot be modified.'
        )

    def unlink(self):
        raise AccessError(
            'Signature audit events are immutable and cannot be deleted.'
        )
