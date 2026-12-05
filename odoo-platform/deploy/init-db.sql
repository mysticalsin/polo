-- Polo PreSales PostgreSQL 16 initialization script
-- Creates polo_odoo (target Odoo 18 database), polo_legacy (optional migration source),
-- and polo_hindsight (Hindsight agentic memory store), installing required extensions.

SELECT 'CREATE DATABASE polo_odoo'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'polo_odoo')\gexec

SELECT 'CREATE DATABASE polo_legacy'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'polo_legacy')\gexec

SELECT 'CREATE DATABASE polo_hindsight'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'polo_hindsight')\gexec

\connect polo_odoo
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS citext;

-- Path-B Sidecar Tables (CRDT Yjs blobs & pgvector 1024-dim embeddings)
CREATE TABLE IF NOT EXISTS polo_yjs_documents (
    id BIGSERIAL PRIMARY KEY,
    company_id INTEGER NOT NULL,
    legacy_uuid VARCHAR(36) NOT NULL,
    entity_type VARCHAR(64),
    entity_uuid VARCHAR(36),
    ydoc_binary BYTEA,
    state_vector BYTEA,
    updated_at TIMESTAMPTZ DEFAULT now(),
    UNIQUE (company_id, legacy_uuid)
);
CREATE INDEX IF NOT EXISTS idx_polo_yjs_documents_entity
    ON polo_yjs_documents (company_id, entity_type, entity_uuid);

CREATE TABLE IF NOT EXISTS polo_yjs_updates (
    id BIGSERIAL PRIMARY KEY,
    company_id INTEGER NOT NULL,
    legacy_uuid VARCHAR(36) NOT NULL,
    document_uuid VARCHAR(36),
    update_binary BYTEA,
    created_at TIMESTAMPTZ DEFAULT now(),
    UNIQUE (company_id, legacy_uuid)
);
CREATE INDEX IF NOT EXISTS idx_polo_yjs_updates_doc
    ON polo_yjs_updates (company_id, document_uuid);

CREATE TABLE IF NOT EXISTS polo_vector_embeddings (
    id BIGSERIAL PRIMARY KEY,
    company_id INTEGER NOT NULL,
    legacy_uuid VARCHAR(36) NOT NULL,
    source_model VARCHAR(64) NOT NULL DEFAULT 'reference',
    entity_type VARCHAR(24) NOT NULL DEFAULT 'reference' CHECK (entity_type IN ('reference', 'requirement')),
    entity_id INTEGER NOT NULL DEFAULT 0,
    entity_uuid VARCHAR(36),
    model VARCHAR(100) NOT NULL DEFAULT 'embed-multilingual-v3.0',
    dim SMALLINT NOT NULL DEFAULT 1024 CHECK (dim = 1024),
    embedding vector(1024),
    content_hash VARCHAR(64) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (company_id, legacy_uuid)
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

\connect polo_legacy
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS citext;

\connect polo_hindsight
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

