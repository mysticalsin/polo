# -*- coding: utf-8 -*-
import hashlib

from odoo import api, fields, models
from odoo.exceptions import AccessError

from odoo.addons.polo_core.models.fields_ext import BigIntField

NDA_TIERS = [
    ('public', 'Public (Tier A — AI Allowed)'),
    ('standard', 'Standard NDA (Tier B — AI Allowed)'),
    ('strict', 'Strict NDA (Tier C — Private LLM Only)'),
    ('tier_d_no_ai', 'Tier D — Strictly No AI (Fail-Closed)'),
]

AI_ALLOWED_NDA_TIERS = frozenset({'public', 'standard', 'strict'})
PUBLIC_CLOUD_AI_NDA_TIERS = frozenset({'public', 'standard'})
IMMUTABLE_SOURCE_CHUNK_FIELDS = frozenset({
    'company_id',
    'bid_document_id',
    'document_version_id',
    'chunk_index',
    'page_start',
    'page_end',
    'text',
    'chunk_hash',
})


class PoloBidDocument(models.Model):
    _name = 'polo.bid.document'
    _description = 'Polo Bid / RFP Document with Fail-Closed NDA Tier-D Guard'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    workspace_id = fields.Many2one(
        'polo.bid.workspace',
        string='Bid Workspace',
        ondelete='cascade',
        index=True,
    )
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
    title = fields.Char(string='Document Title', required=True, index=True)
    document_type = fields.Selection(
        selection=[
            ('rfp', 'RFP'),
            ('rfi', 'RFI'),
            ('rfq', 'RFQ'),
            ('amendment', 'Amendment'),
            ('attachment', 'Attachment'),
            ('proposal', 'Proposal'),
            ('reference', 'Reference'),
            ('legal', 'Legal / Contract'),
            ('pricing', 'Pricing Schedule'),
            ('security', 'Security Questionnaire'),
            ('other', 'Other'),
        ],
        string='Document Type',
        required=True,
        default='rfp',
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('intake', 'Intake'),
            ('pending_extraction', 'Pending Extraction'),
            ('extracting', 'Extracting'),
            ('ready', 'Ready'),
            ('failed', 'Failed'),
            ('superseded', 'Superseded'),
            ('archived', 'Archived'),
        ],
        string='Status',
        required=True,
        default='intake',
        index=True,
    )
    source = fields.Char(string='Source', default='upload')
    nda_tier = fields.Selection(
        selection=NDA_TIERS,
        string='NDA Confidentiality Tier',
        required=True,
        default='standard',
        index=True,
        help='Tier D (tier_d_no_ai) enforces a fail-closed confidentiality block preventing all external AI/LLM transmission.',
    )
    metadata_json = fields.Text(string='Metadata (JSON)', default='{}')
    version_ids = fields.One2many(
        'polo.document.version',
        'bid_document_id',
        string='Document Versions',
    )
    chunk_ids = fields.One2many(
        'polo.source.chunk',
        'bid_document_id',
        string='Source Chunks',
    )

    def is_ai_safe(self):
        """Return True ONLY when nda_tier is explicitly in AI_ALLOWED_NDA_TIERS (fail-closed)."""
        self.ensure_one()
        return bool(self.nda_tier) and self.nda_tier in AI_ALLOWED_NDA_TIERS

    def is_public_cloud_ai_allowed(self):
        """Tier C ('strict') permits private/local LLM only; public cloud requires Tier A/B."""
        self.ensure_one()
        return bool(self.nda_tier) and self.nda_tier in PUBLIC_CLOUD_AI_NDA_TIERS

    def assert_ai_allowed(self, require_public_cloud=False):
        """Fail-closed NDA Tier-D (and Tier-C cloud) guard."""
        for doc in self:
            if not doc.is_ai_safe():
                raise AccessError(
                    f"Confidentiality block (Fail-Closed NDA Tier-D): Document '{doc.title}' "
                    f"(nda_tier='{doc.nda_tier or 'UNSET'}') cannot be sent to AI/LLM processing."
                )
            if require_public_cloud and not doc.is_public_cloud_ai_allowed():
                raise AccessError(
                    f"Confidentiality block (Tier-C Strict NDA): Document '{doc.title}' "
                    "requires private/local LLM only; public cloud egress is forbidden."
                )
        return True


class PoloDocumentVersion(models.Model):
    _name = 'polo.document.version'
    _description = 'Polo Versioned Bid Document File & OCR Extraction'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'bid_document_id, version_no desc, id desc'

    bid_document_id = fields.Many2one(
        'polo.bid.document',
        string='Bid Document',
        required=True,
        ondelete='cascade',
        index=True,
    )
    version_no = fields.Integer(string='Version Number', required=True, default=1)
    attachment_id = fields.Many2one(
        'ir.attachment',
        string='Attachment',
        ondelete='set null',
        index=True,
    )
    storage_key = fields.Char(string='S3 Storage Key', index=True)
    content_type = fields.Char(string='MIME Type', default='application/pdf')
    bytes_size = BigIntField(string='Size (Bytes, 64-bit)', default=0)
    checksum = fields.Char(string='SHA-256 Checksum', size=64, index=True)
    etag = fields.Char(string='S3 ETag')
    source_hash = fields.Char(string='Extracted Text Hash', size=64, index=True)
    ocr_status = fields.Selection(
        selection=[
            ('pending', 'Pending'),
            ('queued', 'Queued'),
            ('running', 'Running'),
            ('retrying', 'Retrying'),
            ('succeeded', 'Succeeded'),
            ('failed', 'Failed'),
            ('cancelled', 'Cancelled'),
        ],
        string='OCR Status',
        default='pending',
        required=True,
    )
    extraction_status = fields.Selection(
        selection=[
            ('pending', 'Pending'),
            ('queued', 'Queued'),
            ('running', 'Running'),
            ('retrying', 'Retrying'),
            ('succeeded', 'Succeeded'),
            ('failed', 'Failed'),
            ('cancelled', 'Cancelled'),
        ],
        string='Extraction Status',
        default='pending',
        required=True,
    )
    ocr_engine = fields.Char(string='OCR Engine')
    extracted_text = fields.Text(string='Extracted Plain Text')
    layout_json = fields.Text(string='Layout Blocks (JSON)', default='{}')
    metadata_json = fields.Text(string='Metadata (JSON)', default='{}')
    chunk_ids = fields.One2many(
        'polo.source.chunk',
        'document_version_id',
        string='Source Chunks',
    )

    _sql_constraints = [
        (
            'polo_doc_version_doc_num_uniq',
            'UNIQUE (company_id, bid_document_id, version_no)',
            'Document version number must be unique per bid document and company.',
        ),
    ]

    def assert_ai_allowed(self):
        for ver in self:
            ver.bid_document_id.assert_ai_allowed()
        return True


class PoloSourceChunk(models.Model):
    _name = 'polo.source.chunk'
    _description = 'Polo Immutable Grounded Source Chunk'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'document_version_id, chunk_index asc, id asc'

    bid_document_id = fields.Many2one(
        'polo.bid.document',
        string='Bid Document',
        required=True,
        ondelete='cascade',
        index=True,
    )
    document_version_id = fields.Many2one(
        'polo.document.version',
        string='Document Version',
        required=True,
        ondelete='cascade',
        index=True,
    )
    chunk_index = fields.Integer(string='Chunk Index', required=True, default=0)
    page_start = fields.Integer(string='Start Page')
    page_end = fields.Integer(string='End Page')
    section_path = fields.Char(string='Section Path')
    locator_json = fields.Text(string='Locator Coordinates (JSON)', default='{}')
    text = fields.Text(string='Verbatim Chunk Text', required=True)
    chunk_hash = fields.Char(
        string='Chunk SHA-256 Hash',
        size=64,
        compute='_compute_chunk_hash',
        store=True,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_source_chunk_ver_idx_uniq',
            'UNIQUE (company_id, document_version_id, chunk_index)',
            'Chunk index must be unique per document version.',
        ),
    ]

    def init(self):
        super().init()
        try:
            with self.env.cr.savepoint():
                self.env.cr.execute(
                    'ALTER TABLE polo_source_chunk ALTER COLUMN text SET COMPRESSION lz4;'
                )
        except Exception:
            pass

    @api.depends('text')
    def _compute_chunk_hash(self):
        for rec in self:
            rec.chunk_hash = hashlib.sha256((rec.text or '').encode('utf-8')).hexdigest()

    def write(self, vals):
        forbidden = IMMUTABLE_SOURCE_CHUNK_FIELDS.intersection(vals.keys())
        if forbidden and not (self.env.su and self.env.context.get('polo_etl_mode')):
            raise AccessError(
                f'polo.source.chunk is immutable grounded evidence; cannot modify: {sorted(forbidden)}.'
            )
        return super().write(vals)

    def unlink(self):
        if not (self.env.su and self.env.context.get('polo_etl_mode')):
            raise AccessError('polo.source.chunk is immutable grounded evidence and cannot be deleted.')
        return super().unlink()


class PoloDocumentExtraction(models.Model):
    _name = 'polo.document.extraction'
    _description = 'Polo Sandboxed OCR / Structured Document Extraction Job'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    attachment_id = fields.Many2one(
        'ir.attachment',
        string='Attachment',
        required=True,
        ondelete='cascade',
        index=True,
    )
    bid_document_id = fields.Many2one(
        'polo.bid.document',
        string='Bid Document',
        ondelete='set null',
        index=True,
    )
    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        ondelete='set null',
        index=True,
    )
    status = fields.Selection(
        selection=[
            ('pending', 'Pending'),
            ('running', 'Running'),
            ('review_required', 'Review Required'),
            ('committed', 'Committed'),
            ('failed', 'Failed'),
        ],
        string='Status',
        required=True,
        default='pending',
        index=True,
    )
    extracted_data_json = fields.Text(string='Extracted Data (JSON)', default='{}')
    error = fields.Text(string='Error')
    run_ref = fields.Char(string='Worker Run Reference')
    started_at = fields.Datetime(string='Started At')
    heartbeat_at = fields.Datetime(string='Last Heartbeat At')
