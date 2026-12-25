# -*- coding: utf-8 -*-
import hashlib
import logging

from odoo import api, fields, models
from odoo.exceptions import ValidationError

from odoo.addons.polo_core.models.fields_ext import (
    BigIntField,
    micros_to_monetary,
    monetary_to_micros,
)

_logger = logging.getLogger(__name__)

REFERENCE_STATUS_TRANSITIONS = {
    'draft': {'manager_review'},
    'manager_review': {'validated', 'draft'},
    'validated': {'dispatched', 'manager_review'},
    'dispatched': set(),
}


class PoloReference(models.Model):
    _name = 'polo.reference'
    _description = 'Polo Unified Project Reference Library & SpotlightRef Workflow'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'usage_count desc, create_date desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Client Account',
        ondelete='set null',
        index=True,
    )
    title = fields.Char(string='Reference Title', required=True, index=True)
    description = fields.Text(string='Description')
    technical_summary = fields.Text(string='Technical Summary')
    business_summary = fields.Text(string='Business Outcomes Summary')
    industry = fields.Char(string='Industry / Sector', index=True)
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    value_micros = BigIntField(string='Contract Value (Micros, 64-bit)', default=0)
    value_display = fields.Monetary(
        string='Contract Value',
        currency_field='currency_id',
        compute='_compute_value_display',
        inverse='_inverse_value_display',
        store=True,
    )
    contact_name = fields.Char(string='Reference Contact Name')
    contact_email_enc = fields.Char(string='Encrypted Reference Contact Email')
    usage_count = fields.Integer(string='Usage Count', default=0)
    last_used_at = fields.Datetime(string='Last Used At')
    document_url = fields.Char(string='Reference Deck / Document URL')
    tags_json = fields.Text(string='Tags (JSON)', default='[]')
    status = fields.Selection(
        selection=[
            ('draft', 'Draft'),
            ('manager_review', 'Manager Review'),
            ('validated', 'Validated'),
            ('dispatched', 'Dispatched'),
        ],
        string='Validation Status',
        required=True,
        default='draft',
        index=True,
    )
    source_system = fields.Char(string='Source System', default='reference_library')
    validated_by_id = fields.Many2one('res.users', string='Validated By', readonly=True)
    dispatched_at = fields.Datetime(string='Dispatched At', readonly=True)
    content_hash = fields.Char(
        string='Embedding Content SHA-256 Hash',
        size=64,
        compute='_compute_content_hash',
        store=True,
        index=True,
    )

    def init(self):
        """Install vanilla PG16 tsvector GIN + composite partial indexes, and optional pgvector table."""
        super().init()
        cr = self.env.cr

        # 100% vanilla PostgreSQL 16 indexes (zero extensions required!) — eliminates Q5 5k-row scan
        cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_reference_co_valid_usage
                ON polo_reference (company_id, status, usage_count DESC, id DESC)
                WHERE active = TRUE AND status IN ('validated', 'dispatched');

            CREATE INDEX IF NOT EXISTS idx_polo_reference_fts_gin
                ON polo_reference USING gin (
                    to_tsvector(
                        'simple',
                        COALESCE(title, '') || ' ' ||
                        COALESCE(description, '') || ' ' ||
                        COALESCE(technical_summary, '') || ' ' ||
                        COALESCE(business_summary, '') || ' ' ||
                        COALESCE(industry, '') || ' ' ||
                        COALESCE(tags_json, '')
                    )
                );
            """
        )

        cr.execute("SELECT 1 FROM pg_extension WHERE extname = 'vector'")
        has_vector = bool(cr.fetchone())
        if not has_vector:
            cr.execute("SELECT 1 FROM pg_available_extensions WHERE name = 'vector'")
            if cr.fetchone():
                try:
                    with cr.savepoint():
                        cr.execute('CREATE EXTENSION IF NOT EXISTS vector')
                        has_vector = True
                except Exception as exc:
                    _logger.warning('Could not enable pgvector extension automatically: %s', exc)
                    has_vector = False

        if has_vector:
            cr.execute(
                """
                CREATE TABLE IF NOT EXISTS polo_vector_embeddings (
                    id BIGSERIAL PRIMARY KEY,
                    company_id INTEGER NOT NULL REFERENCES res_company(id) ON DELETE CASCADE,
                    entity_type VARCHAR(24) NOT NULL DEFAULT 'reference' CHECK (entity_type IN ('reference', 'requirement')),
                    entity_id INTEGER NOT NULL DEFAULT 0,
                    legacy_uuid VARCHAR(36),
                    source_model VARCHAR(64) NOT NULL DEFAULT 'reference',
                    entity_uuid VARCHAR(36),
                    model VARCHAR(100) NOT NULL DEFAULT 'embed-multilingual-v3.0',
                    dim SMALLINT NOT NULL DEFAULT 1024 CHECK (dim = 1024),
                    content_hash VARCHAR(64) NOT NULL DEFAULT '',
                    embedding vector(1024),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    UNIQUE (company_id, entity_type, entity_id)
                );

                ALTER TABLE polo_vector_embeddings
                    ADD COLUMN IF NOT EXISTS source_model VARCHAR(64) NOT NULL DEFAULT 'reference';
                ALTER TABLE polo_vector_embeddings
                    ADD COLUMN IF NOT EXISTS entity_uuid VARCHAR(36);

                CREATE INDEX IF NOT EXISTS idx_polo_vec_company_type
                    ON polo_vector_embeddings (company_id, entity_type);

                CREATE INDEX IF NOT EXISTS idx_polo_vector_embeddings_source
                    ON polo_vector_embeddings (company_id, source_model, entity_uuid);

                CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_vec_company_legacy_uuid
                    ON polo_vector_embeddings (company_id, legacy_uuid);

                CREATE INDEX IF NOT EXISTS idx_polo_vec_hnsw_cosine
                    ON polo_vector_embeddings USING hnsw (embedding vector_cosine_ops)
                    WITH (m = 16, ef_construction = 64);
                """
            )
            _logger.info('polo_vector_embeddings (pgvector 1024d + HNSW cosine index) verified.')
        else:
            _logger.warning(
                'PostgreSQL pgvector extension not installed; skipping polo_vector_embeddings vector(1024) creation.'
            )

    @api.model
    def search_fts_validated(self, company_id, query_text='', limit=10):
        """Vanilla PostgreSQL tsvector GIN + ts_rank_cd spotlight reference search (0 extensions)."""
        cid = company_id.id if hasattr(company_id, 'id') else int(company_id)
        cap = max(1, min(int(limit or 10), 100))
        cleaned = (query_text or '').strip()
        if cleaned:
            self.env.cr.execute(
                """
                SELECT id,
                       ts_rank_cd(
                           to_tsvector(
                               'simple',
                               COALESCE(title, '') || ' ' ||
                               COALESCE(description, '') || ' ' ||
                               COALESCE(technical_summary, '') || ' ' ||
                               COALESCE(business_summary, '') || ' ' ||
                               COALESCE(industry, '') || ' ' ||
                               COALESCE(tags_json, '')
                           ),
                           websearch_to_tsquery('simple', %s)
                       ) AS rank
                FROM polo_reference
                WHERE company_id = %s
                  AND active = TRUE
                  AND status IN ('validated', 'dispatched')
                  AND to_tsvector(
                          'simple',
                          COALESCE(title, '') || ' ' ||
                          COALESCE(description, '') || ' ' ||
                          COALESCE(technical_summary, '') || ' ' ||
                          COALESCE(business_summary, '') || ' ' ||
                          COALESCE(industry, '') || ' ' ||
                          COALESCE(tags_json, '')
                      ) @@ websearch_to_tsquery('simple', %s)
                ORDER BY rank DESC, usage_count DESC, id DESC
                LIMIT %s
                """,
                (cleaned, cid, cleaned, cap),
            )
            rows = self.env.cr.fetchall()
            if rows:
                ids = [r[0] for r in rows]
                rank_map = {r[0]: float(r[1] or 0.0) for r in rows}
                recs = self.browse(ids)
                return recs, rank_map
        # Fallback to top validated/dispatched by usage_count using idx_polo_reference_co_valid_usage
        recs = self.search(
            [
                ('company_id', '=', cid),
                ('active', '=', True),
                ('status', 'in', ('validated', 'dispatched')),
            ],
            order='usage_count desc, id desc',
            limit=cap,
        )
        return recs, {r.id: 0.0 for r in recs}

    @api.model
    def enable_hnsw_iterative_scan_if_available(self):
        """Enable pgvector 0.8+ hnsw.iterative_scan = relaxed_order safely inside transaction when available."""
        try:
            with self.env.cr.savepoint():
                self.env.cr.execute("SET LOCAL hnsw.iterative_scan = 'relaxed_order'")
                return True
        except Exception:
            return False

    @api.depends('value_micros')
    def _compute_value_display(self):
        for rec in self:
            rec.value_display = micros_to_monetary(rec.value_micros)

    def _inverse_value_display(self):
        for rec in self:
            rec.value_micros = monetary_to_micros(rec.value_display)

    @api.depends('title', 'description', 'technical_summary', 'business_summary', 'industry', 'tags_json')
    def _compute_content_hash(self):
        for rec in self:
            canonical = '\n'.join([
                (rec.title or '').strip(),
                (rec.description or '').strip(),
                (rec.technical_summary or '').strip(),
                (rec.business_summary or '').strip(),
                (rec.industry or '').strip(),
                (rec.tags_json or '[]').strip(),
            ])
            rec.content_hash = hashlib.sha256(canonical.encode('utf-8')).hexdigest()

    def _transition_status(self, target_status):
        for rec in self:
            allowed = REFERENCE_STATUS_TRANSITIONS.get(rec.status, set())
            if target_status not in allowed:
                raise ValidationError(
                    f"Illegal polo.reference transition from '{rec.status}' to '{target_status}'."
                )
            vals = {'status': target_status}
            if target_status == 'validated':
                vals['validated_by_id'] = self.env.user.id
            elif target_status == 'dispatched':
                vals['dispatched_at'] = fields.Datetime.now()
            rec.write(vals)
        return True

    def action_submit_for_review(self):
        return self._transition_status('manager_review')

    def action_validate(self):
        return self._transition_status('validated')

    def action_dispatch(self):
        return self._transition_status('dispatched')


class PoloRequirementReferenceMatch(models.Model):
    _name = 'polo.requirement.reference.match'
    _description = 'Polo Hybrid Vector/Keyword Requirement-to-Reference Match'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'requirement_id, rank asc, score_bps desc, id asc'

    requirement_id = fields.Many2one(
        'polo.rfp.requirement',
        string='Requirement',
        required=True,
        ondelete='cascade',
        index=True,
    )
    reference_id = fields.Many2one(
        'polo.reference',
        string='Project Reference',
        required=True,
        ondelete='cascade',
        index=True,
    )
    score_bps = fields.Integer(string='Hybrid Match Score (bps 0-10000)', required=True, default=0)
    rank = fields.Integer(string='Rank', required=True, default=1)
    reasoning = fields.Text(string='Match Reasoning')
    which_fields_json = fields.Text(string='Matched Fields (JSON)', default='[]')
    matched_by_agent = fields.Char(string='Matched By Agent', default='story-matcher')
    agent_run_id = fields.Char(string='Agent Run ID')

    _sql_constraints = [
        (
            'polo_req_ref_match_uniq',
            'UNIQUE (company_id, requirement_id, reference_id)',
            'Only one match record is allowed per requirement and reference.',
        ),
    ]
