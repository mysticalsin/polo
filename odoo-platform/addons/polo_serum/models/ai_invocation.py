# -*- coding: utf-8 -*-
from datetime import timedelta
import re

from odoo import api, fields, models
from odoo.exceptions import AccessError
from odoo.addons.polo_core.models.fields_ext import BigIntField

_RETENTION_PURGE_TOKEN = object()

PII_SCRUB_PATTERNS = (
    (re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'), '[EMAIL_REDACTED]'),
    (re.compile(r'\b(?:\+?\d[\d\s().-]{7,}\d)\b'), '[PHONE_REDACTED]'),
    (re.compile(r'\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b'), '[IBAN_REDACTED]'),
    (re.compile(r'\b(?:\d[ -]*?){13,19}\b'), '[CARD_REDACTED]'),
)


def scrub_prompt_preview(text):
    if not text:
        return ''
    scrubbed = str(text)
    for pattern, replacement in PII_SCRUB_PATTERNS:
        scrubbed = pattern.sub(replacement, scrubbed)
    return scrubbed[:200]


class PoloAiInvocation(models.Model):
    _name = 'polo.ai.invocation'
    _description = 'EU AI Act Art. 50 AI Invocation Audit Ledger'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'invoked_at desc, id desc'

    provider = fields.Char(string='LLM Provider', required=True, index=True)
    model_name = fields.Char(string='Model Name', required=True, index=True)
    feature_key = fields.Char(string='Feature Key', required=True, index=True)
    user_id = fields.Many2one('res.users', string='Actor', ondelete='set null', index=True)
    prompt_sha256 = fields.Char(string='Prompt SHA-256', size=64, required=True, index=True)
    response_sha256 = fields.Char(string='Response SHA-256', size=64)
    prompt_preview_scrubbed = fields.Char(string='Scrubbed Prompt Preview', size=200)
    tokens_in = fields.Integer(string='Input Tokens', default=0)
    tokens_out = fields.Integer(string='Output Tokens', default=0)
    latency_ms = fields.Integer(string='Latency (ms)', default=0)
    cost_micros = BigIntField(string='Cost (Micros)', default=0)
    status = fields.Selection(
        [
            ('success', 'Success'),
            ('error', 'Error'),
            ('blocked', 'Blocked'),
            ('timeout', 'Timeout'),
        ],
        string='Status',
        required=True,
        default='success',
        index=True,
    )
    error_message = fields.Text(string='Error Message')
    invoked_at = fields.Datetime(
        string='Invoked At',
        required=True,
        default=fields.Datetime.now,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_ai_invocation_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_ai_inv_co_invoked
                ON polo_ai_invocation (company_id, invoked_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_polo_ai_inv_invoked_brin
                ON polo_ai_invocation USING brin (invoked_at);
            """
        )

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'prompt_preview_scrubbed' in vals and vals['prompt_preview_scrubbed']:
                vals['prompt_preview_scrubbed'] = scrub_prompt_preview(
                    vals['prompt_preview_scrubbed']
                )
        return super().create(vals_list)

    def write(self, vals):
        raise AccessError(
            'EU AI Act Art. 50 invocation logs are immutable and cannot be modified.'
        )

    def unlink(self):
        if self.env.context.get('_polo_ai_purge_token') is not _RETENTION_PURGE_TOKEN:
            raise AccessError(
                'EU AI Act Art. 50 invocation logs can only be purged via the retention cron.'
            )
        return super().unlink()

    @api.model
    def cron_purge_expired_invocations(self, retention_days=90, batch_size=5000):
        """EU AI Act Art. 50 retention: chunked 5,000-row SQL purge preventing single-tx OOM."""
        cutoff = fields.Datetime.now() - timedelta(days=int(retention_days))
        chunk = max(100, min(int(batch_size or 5000), 20000))
        total_deleted = 0
        while True:
            self.env.cr.execute(
                """
                DELETE FROM polo_ai_invocation
                WHERE id IN (
                    SELECT id FROM polo_ai_invocation
                    WHERE invoked_at < %s
                    ORDER BY id ASC
                    LIMIT %s
                )
                """,
                (cutoff, chunk),
            )
            deleted = self.env.cr.rowcount or 0
            total_deleted += deleted
            if deleted < chunk:
                break
        if total_deleted:
            self.invalidate_model()
        return total_deleted
