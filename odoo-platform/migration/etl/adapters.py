"""Database & Odoo 18 Target Adapters for polo-migrate.

Provides:
- `PostgresAdapter`: Real PostgreSQL reader/writer using `psycopg` (`default_transaction_read_only = on` for dry-run).
- `OdooRpcAdapter`: Real Odoo 18 S2S Batch Upsert (`/polo/internal/v1/etl/batch-upsert`) AND standard JSON-RPC (`/jsonrpc`).
- `InMemoryStore`: Strict relational in-memory store with unique `(company_id, legacy_uuid)` upserts,
  exact 64-bit integers, and multi-company `ir.rule` filtering for deterministic pytest suites.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from decimal import Decimal
from typing import Any, Protocol

from .crypto import sign_s2s_request

_SAFE_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

PATH_B_SIDECAR_TABLES: frozenset[str] = frozenset(
    {
        "polo_yjs_documents",
        "polo_yjs_updates",
        "polo_vector_embeddings",
    }
)


def _validate_ident(name: str) -> str:
    if not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"Unsafe SQL identifier rejected: {name!r}")
    return name


def is_path_b_sidecar_table(target_table: str) -> bool:
    """Return True when target_table is a PostgreSQL Path-B sidecar table (bypassing Odoo ORM)."""
    return target_table in PATH_B_SIDECAR_TABLES


def _coerce_bytea(value: Any, *, field_name: str) -> bytes:
    """Coerce binary payloads strictly to Python bytes for PostgreSQL BYTEA parameters."""
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        if value.startswith("\\x"):
            return bytes.fromhex(value[2:])
        return value.encode("utf-8")
    raise TypeError(f"Expected binary payload for {field_name}, got {type(value).__name__}")


def _format_pgvector_embedding(value: Any) -> str | None:
    """Serialize float sequence or string embedding cleanly for PostgreSQL pgvector columns."""
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(str(float(x)) for x in value) + "]"
    raise TypeError(f"Unsupported embedding payload type: {type(value).__name__}")


def build_sidecar_upsert_sql(
    target_table: str,
    company_id: int,
    record: dict[str, Any],
    *,
    available_columns: set[str] | None = None,
) -> tuple[str, list[Any]]:
    """Build parameterized idempotent PostgreSQL UPSERT SQL + params for Path-B sidecar tables.

    Generates:
        INSERT INTO "<target_table>" (...) VALUES (...)
        ON CONFLICT (company_id, legacy_uuid) DO UPDATE SET ...
        RETURNING id, (xmax = 0) AS inserted

    Enforces:
    - `polo_yjs_documents`: `ydoc_binary` strictly coerced to `bytes` (`BYTEA`)
    - `polo_yjs_updates`: `update_binary` strictly coerced to `bytes` (`BYTEA`)
    - `polo_vector_embeddings`: writes `source_model` + pgvector-formatted `embedding`
    """
    safe_table = _validate_ident(target_table)
    if safe_table not in PATH_B_SIDECAR_TABLES:
        raise ValueError(f"Table {target_table!r} is not a recognized Path-B sidecar table.")

    legacy_uuid = str(record.get("legacy_uuid") or "").strip()
    if not legacy_uuid:
        raise ValueError(f"Missing legacy_uuid on Path-B sidecar record for {safe_table}")

    def _allow_opt(col: str) -> bool:
        return available_columns is None or col in available_columns

    col_vals: dict[str, Any] = {
        "company_id": int(company_id),
        "legacy_uuid": legacy_uuid,
    }

    if safe_table == "polo_yjs_documents":
        col_vals["ydoc_binary"] = _coerce_bytea(record.get("ydoc_binary"), field_name="ydoc_binary")
        for opt_col in ("entity_type", "entity_id", "entity_legacy_uuid", "field_key"):
            if opt_col in record and record[opt_col] is not None and _allow_opt(opt_col):
                col_vals[opt_col] = str(record[opt_col])
        if "version" in record and record["version"] is not None and _allow_opt("version"):
            col_vals["version"] = int(record["version"])
        if "recovered_from_zero_key" in record and _allow_opt("recovered_from_zero_key"):
            col_vals["recovered_from_zero_key"] = bool(record["recovered_from_zero_key"])
        if "active" in record and _allow_opt("active"):
            col_vals["active"] = bool(record["active"])
        if "deleted_at" in record and _allow_opt("deleted_at"):
            col_vals["deleted_at"] = record["deleted_at"]

    elif safe_table == "polo_yjs_updates":
        raw_update = (
            record.get("update_binary")
            if record.get("update_binary") is not None
            else (
                record.get("update")
                if record.get("update") is not None
                else record.get("update_blob")
            )
        )
        col_vals["update_binary"] = _coerce_bytea(raw_update, field_name="update_binary")
        for opt_col in ("ydoc_id", "ydoc_legacy_uuid", "client_id"):
            if opt_col in record and record[opt_col] is not None and _allow_opt(opt_col):
                col_vals[opt_col] = str(record[opt_col])
        if "recovered_from_zero_key" in record and _allow_opt("recovered_from_zero_key"):
            col_vals["recovered_from_zero_key"] = bool(record["recovered_from_zero_key"])
        if "active" in record and _allow_opt("active"):
            col_vals["active"] = bool(record["active"])
        if "deleted_at" in record and _allow_opt("deleted_at"):
            col_vals["deleted_at"] = record["deleted_at"]

    elif safe_table == "polo_vector_embeddings":
        source_model = str(
            record.get("source_model")
            or record.get("_source_prisma_model")
            or record.get("entity_type")
            or "ReferenceEmbedding"
        ).strip()
        raw_embedding = (
            record.get("embedding")
            if record.get("embedding") is not None
            else record.get("vector")
        )
        formatted_embedding = _format_pgvector_embedding(raw_embedding)

        if _allow_opt("source_model"):
            col_vals["source_model"] = source_model
        col_vals["embedding"] = formatted_embedding

        if "entity_type" in record or (available_columns is not None and "entity_type" in available_columns):
            if _allow_opt("entity_type"):
                inferred_type = "requirement" if "requirement" in source_model.lower() else "reference"
                col_vals["entity_type"] = str(record.get("entity_type") or inferred_type)
        if "entity_id" in record and record["entity_id"] is not None and _allow_opt("entity_id"):
            col_vals["entity_id"] = int(record["entity_id"])
        elif available_columns is not None and "entity_id" in available_columns:
            col_vals["entity_id"] = 0
        if "model" in record and record["model"] is not None and _allow_opt("model"):
            col_vals["model"] = str(record["model"])
        elif available_columns is not None and "model" in available_columns:
            col_vals["model"] = "embed-multilingual-v3.0"
        if "dim" in record and record["dim"] is not None and _allow_opt("dim"):
            col_vals["dim"] = int(record["dim"])
        elif isinstance(raw_embedding, (list, tuple)) and len(raw_embedding) > 0 and _allow_opt("dim"):
            col_vals["dim"] = len(raw_embedding)
        if "content_hash" in record and record["content_hash"] is not None and _allow_opt("content_hash"):
            col_vals["content_hash"] = str(record["content_hash"])
        elif available_columns is not None and "content_hash" in available_columns:
            col_vals["content_hash"] = hashlib.sha256(
                f"{source_model}:{legacy_uuid}".encode("utf-8")
            ).hexdigest()
        source_rec_uuid = (
            record.get("source_record_uuid")
            or record.get("reference_id")
            or record.get("requirement_id")
        )
        if source_rec_uuid is not None and _allow_opt("source_record_uuid"):
            col_vals["source_record_uuid"] = str(source_rec_uuid)
        if "active" in record and _allow_opt("active"):
            col_vals["active"] = bool(record["active"])
        if "deleted_at" in record and _allow_opt("deleted_at"):
            col_vals["deleted_at"] = record["deleted_at"]

    cols = [_validate_ident(c) for c in col_vals.keys()]
    quoted_cols = ", ".join(f'"{c}"' for c in cols)
    placeholders = ", ".join(["%s"] * len(cols))
    update_cols = [c for c in cols if c not in ("company_id", "legacy_uuid")]
    set_clauses = [f'"{c}" = EXCLUDED."{c}"' for c in update_cols]
    if available_columns is not None and "updated_at" in available_columns:
        set_clauses.append('"updated_at" = now()')
    if not set_clauses:
        set_clauses.append('"legacy_uuid" = EXCLUDED."legacy_uuid"')

    sql = (
        f'INSERT INTO "{safe_table}" ({quoted_cols}) '
        f"VALUES ({placeholders}) "
        f"ON CONFLICT (company_id, legacy_uuid) DO UPDATE SET "
        f'{", ".join(set_clauses)} '
        f"RETURNING id, (xmax = 0) AS inserted"
    )
    params = [col_vals[c] for c in cols]
    return sql, params


class SourceStore(Protocol):
    def list_tables(self) -> set[str]: ...
    def fetch_rows(self, table: str) -> list[dict[str, Any]]: ...
    def sum_micros(self, table: str, column: str) -> int: ...


class TargetStore(Protocol):
    def upsert_batch(
        self,
        *,
        odoo_model: str,
        target_table: str,
        company_uuid: str | None,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]: ...

    def fetch_rows(
        self,
        target_table: str,
        *,
        company_uuid: str | None = None,
        prisma_model: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def sum_micros(self, target_table: str, column: str, *, prisma_model: str | None = None) -> int: ...
    def probe_company_isolation(self, target_table: str, actor_company_uuid: str) -> list[dict[str, Any]]: ...


class PostgresSourceAdapter:
    """Read-only PostgreSQL extractor connecting to Legacy Polo via `--source-dsn`."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self._conn = None

    def _connect(self):
        if self._conn is None:
            import psycopg
            from psycopg.rows import dict_row

            self._conn = psycopg.connect(self.dsn, row_factory=dict_row, autocommit=True)
            self._conn.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
        return self._conn

    def list_tables(self) -> set[str]:
        conn = self._connect()
        cur = conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
        )
        return {row["table_name"] for row in cur.fetchall()}

    def fetch_rows(self, table: str) -> list[dict[str, Any]]:
        safe_table = _validate_ident(table)
        if safe_table not in self.list_tables():
            return []
        conn = self._connect()
        cur = conn.execute(f'SELECT * FROM "{safe_table}"')
        return [dict(r) for r in cur.fetchall()]

    def sum_micros(self, table: str, column: str) -> int:
        safe_table = _validate_ident(table)
        safe_col = _validate_ident(column)
        if safe_table not in self.list_tables():
            return 0
        conn = self._connect()
        cur = conn.execute(
            f'SELECT COALESCE(SUM("{safe_col}"::numeric(38,0)), 0) AS total FROM "{safe_table}"'
        )
        row = cur.fetchone()
        return int(Decimal(str(row["total"]))) if row else 0

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None


class OdooTargetAdapter:
    """Target Odoo 18 writer/verifier supporting S2S batch-upsert, JSON-RPC, and target Postgres verification."""

    def __init__(
        self,
        *,
        target_dsn: str | None = None,
        odoo_url: str | None = None,
        odoo_db: str | None = None,
        odoo_user: str | None = None,
        odoo_password: str | None = None,
        s2s_secret: str | None = None,
    ) -> None:
        self.target_dsn = target_dsn
        self.odoo_url = (odoo_url or "").rstrip("/")
        self.odoo_db = odoo_db or ""
        self.odoo_user = odoo_user or ""
        self.odoo_password = odoo_password or ""
        self.s2s_secret = s2s_secret or ""
        self._uid: int | None = None
        self._pg_conn = None
        self._pg_tables_cache: set[str] | None = None
        self._pg_cols_cache: dict[str, set[str]] = {}
        self._ensured_sidecar_tables: set[str] = set()
        self._migrated_company_uuids: set[str] = set()
        self._source_uuids_by_model: dict[str, set[str]] = {}

    def set_verification_scope(
        self,
        migrated_company_uuids: set[str],
        source_uuids_by_model: dict[str, set[str]],
    ) -> None:
        self._migrated_company_uuids = set(migrated_company_uuids)
        self._source_uuids_by_model = {k: set(v) for k, v in source_uuids_by_model.items()}

    def _connect_pg(self):
        if not self.target_dsn:
            raise RuntimeError("--target-dsn is required for direct PostgreSQL target operations.")
        if self._pg_conn is None:
            import psycopg
            from psycopg.rows import dict_row

            self._pg_conn = psycopg.connect(self.target_dsn, row_factory=dict_row, autocommit=True)
        return self._pg_conn

    def _pg_tables(self) -> set[str]:
        if self._pg_tables_cache is None:
            conn = self._connect_pg()
            cur = conn.execute(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
            )
            self._pg_tables_cache = {r["table_name"] for r in cur.fetchall()}
        return self._pg_tables_cache

    def _pg_columns(self, safe_table: str) -> set[str]:
        if safe_table not in self._pg_cols_cache:
            conn = self._connect_pg()
            cur = conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = %s",
                (safe_table,),
            )
            self._pg_cols_cache[safe_table] = {r["column_name"] for r in cur.fetchall()}
        return self._pg_cols_cache[safe_table]

    def _company_id_maps(self) -> tuple[dict[int, str], set[int], set[int]]:
        """Return (company_id -> legacy_uuid, migrated_company_ids, internal_company_partner_ids)."""
        conn = self._connect_pg()
        cur = conn.execute("SELECT id, legacy_uuid, partner_id FROM res_company")
        id_to_uuid: dict[int, str] = {}
        migrated_ids: set[int] = set()
        company_partner_ids: set[int] = set()
        for r in cur.fetchall():
            cid = int(r["id"])
            lu = str(r["legacy_uuid"] or "")
            id_to_uuid[cid] = lu
            if r.get("partner_id"):
                company_partner_ids.add(int(r["partner_id"]))
            if self._migrated_company_uuids and lu in self._migrated_company_uuids:
                migrated_ids.add(cid)
        return id_to_uuid, migrated_ids, company_partner_ids

    def _authenticate_jsonrpc(self) -> int:
        if self._uid is not None:
            return self._uid
        import httpx

        payload = {
            "jsonrpc": "2.0",
            "method": "call",
            "params": {
                "service": "common",
                "method": "authenticate",
                "args": [self.odoo_db, self.odoo_user, self.odoo_password, {}],
            },
            "id": 1,
        }
        resp = httpx.post(f"{self.odoo_url}/jsonrpc", json=payload, timeout=30.0)
        resp.raise_for_status()
        uid = resp.json().get("result")
        if not uid:
            raise RuntimeError("Odoo JSON-RPC authentication failed.")
        self._uid = int(uid)
        return self._uid

    def _resolve_company_id(self, company_uuid: str | None) -> int:
        """Resolve Odoo res_company.id from res_company.legacy_uuid (fail-loud if missing)."""
        cleaned = str(company_uuid or "").strip()
        if not cleaned:
            raise ValueError("Path-B sidecar upsert requires a non-empty company_uuid.")
        conn = self._connect_pg()
        cur = conn.execute(
            "SELECT id FROM res_company WHERE legacy_uuid = %s LIMIT 1",
            (cleaned,),
        )
        row = cur.fetchone()
        if row is None:
            raise ValueError(
                f"Cannot resolve res_company.id for legacy_uuid={cleaned!r}; "
                "ensure Wave 1 (Org -> res.company) completed before Path-B sidecar load."
            )
        return int(row["id"])

    def _ensure_sidecar_table(self, safe_table: str) -> None:
        """Ensure Path-B sidecar table and (company_id, legacy_uuid) unique index exist."""
        if safe_table in self._ensured_sidecar_tables:
            return
        conn = self._connect_pg()
        if safe_table == "polo_yjs_documents":
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS polo_yjs_documents (
                    id BIGSERIAL PRIMARY KEY,
                    company_id INTEGER NOT NULL REFERENCES res_company(id) ON DELETE CASCADE,
                    legacy_uuid VARCHAR(64) NOT NULL,
                    entity_type VARCHAR(64),
                    entity_id VARCHAR(64),
                    field_key VARCHAR(128),
                    ydoc_binary BYTEA NOT NULL,
                    version INTEGER NOT NULL DEFAULT 0,
                    recovered_from_zero_key BOOLEAN NOT NULL DEFAULT FALSE,
                    active BOOLEAN NOT NULL DEFAULT TRUE,
                    deleted_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    UNIQUE (company_id, legacy_uuid)
                )
                """
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_yjs_docs_company_legacy_uuid "
                "ON polo_yjs_documents (company_id, legacy_uuid)"
            )
        elif safe_table == "polo_yjs_updates":
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS polo_yjs_updates (
                    id BIGSERIAL PRIMARY KEY,
                    company_id INTEGER NOT NULL REFERENCES res_company(id) ON DELETE CASCADE,
                    legacy_uuid VARCHAR(64) NOT NULL,
                    ydoc_id VARCHAR(64),
                    client_id VARCHAR(128),
                    update_binary BYTEA NOT NULL,
                    recovered_from_zero_key BOOLEAN NOT NULL DEFAULT FALSE,
                    active BOOLEAN NOT NULL DEFAULT TRUE,
                    deleted_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                    UNIQUE (company_id, legacy_uuid)
                )
                """
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_yjs_updates_company_legacy_uuid "
                "ON polo_yjs_updates (company_id, legacy_uuid)"
            )
        elif safe_table == "polo_vector_embeddings":
            if safe_table not in self._pg_tables():
                ext_cur = conn.execute("SELECT 1 FROM pg_extension WHERE extname = 'vector'")
                has_vector = bool(ext_cur.fetchone())
                emb_type = "vector(1024)" if has_vector else "TEXT"
                conn.execute(
                    f"""
                    CREATE TABLE IF NOT EXISTS polo_vector_embeddings (
                        id BIGSERIAL PRIMARY KEY,
                        company_id INTEGER NOT NULL REFERENCES res_company(id) ON DELETE CASCADE,
                        legacy_uuid VARCHAR(64) NOT NULL,
                        source_model VARCHAR(64) NOT NULL,
                        entity_type VARCHAR(24) NOT NULL DEFAULT 'reference',
                        entity_id INTEGER NOT NULL DEFAULT 0,
                        source_record_uuid VARCHAR(64),
                        model VARCHAR(100) NOT NULL DEFAULT 'embed-multilingual-v3.0',
                        dim SMALLINT NOT NULL DEFAULT 1024,
                        content_hash VARCHAR(64) NOT NULL DEFAULT '',
                        embedding {emb_type},
                        active BOOLEAN NOT NULL DEFAULT TRUE,
                        deleted_at TIMESTAMPTZ,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        UNIQUE (company_id, legacy_uuid)
                    )
                    """
                )
            conn.execute(
                "ALTER TABLE polo_vector_embeddings "
                "ADD COLUMN IF NOT EXISTS source_model VARCHAR(64)"
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_vec_company_legacy_uuid "
                "ON polo_vector_embeddings (company_id, legacy_uuid)"
            )
        self._ensured_sidecar_tables.add(safe_table)
        self._pg_tables_cache = None
        self._pg_cols_cache.pop(safe_table, None)

    def _upsert_sidecar_batch(
        self,
        *,
        odoo_model: str,
        target_table: str,
        company_uuid: str | None,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Direct PostgreSQL Path-B upsert for sidecar tables (bypasses Odoo ORM)."""
        safe_table = _validate_ident(target_table)
        self._ensure_sidecar_table(safe_table)
        available_cols = self._pg_columns(safe_table) or None
        conn = self._connect_pg()

        uuid_to_cid: dict[str, int] = {}
        created = 0
        updated = 0
        id_map: dict[str, int] = {}

        for rec in records:
            rec_comp_uuid = str(rec.get("company_uuid") or company_uuid or "").strip()
            if rec_comp_uuid not in uuid_to_cid:
                uuid_to_cid[rec_comp_uuid] = self._resolve_company_id(rec_comp_uuid)
            cid = uuid_to_cid[rec_comp_uuid]

            sql, params = build_sidecar_upsert_sql(
                safe_table,
                cid,
                rec,
                available_columns=available_cols,
            )
            cur = conn.execute(sql, params)
            row = cur.fetchone()
            legacy_uuid = str(rec["legacy_uuid"])
            if row is not None:
                id_map[legacy_uuid] = int(row["id"])
                if bool(row.get("inserted", True)):
                    created += 1
                else:
                    updated += 1
            else:
                created += 1

        return {"model": odoo_model, "created": created, "updated": updated, "id_map": id_map}

    def upsert_batch(
        self,
        *,
        odoo_model: str,
        target_table: str,
        company_uuid: str | None,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if not records:
            return {"model": odoo_model, "created": 0, "updated": 0, "id_map": {}}

        # Path-B sidecar tables are direct PostgreSQL tables (BYTEA / pgvector), NOT Odoo ORM models!
        if is_path_b_sidecar_table(target_table):
            if self.target_dsn:
                return self._upsert_sidecar_batch(
                    odoo_model=odoo_model,
                    target_table=target_table,
                    company_uuid=company_uuid,
                    records=records,
                )
            raise RuntimeError(
                f"Path-B sidecar table {target_table!r} requires --target-dsn for direct PostgreSQL upsert "
                "(sidecar tables bypass Odoo ORM /polo/internal/v1/etl/batch-upsert)."
            )

        import httpx

        if self.odoo_url and self.s2s_secret:
            path = "/polo/internal/v1/etl/batch-upsert"
            body = json.dumps(
                {
                    "model": odoo_model,
                    "company_uuid": company_uuid,
                    "records": records,
                },
                default=str,
            ).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                **sign_s2s_request(self.s2s_secret, "POST", path, body),
            }
            resp = httpx.post(f"{self.odoo_url}{path}", content=body, headers=headers, timeout=60.0)
            resp.raise_for_status()
            return resp.json()

        if self.odoo_url and self.odoo_db and self.odoo_user:
            uid = self._authenticate_jsonrpc()
            created = 0
            updated = 0
            id_map: dict[str, int] = {}
            for rec in records:
                legacy_uuid = rec.get("legacy_uuid")
                existing_ids: list[int] = []
                if legacy_uuid:
                    search_payload = {
                        "jsonrpc": "2.0",
                        "method": "call",
                        "params": {
                            "service": "object",
                            "method": "execute_kw",
                            "args": [
                                self.odoo_db,
                                uid,
                                self.odoo_password,
                                odoo_model,
                                "search",
                                [[["legacy_uuid", "=", legacy_uuid]]],
                                {"limit": 1, "context": {"active_test": False}},
                            ],
                        },
                        "id": 2,
                    }
                    sr = httpx.post(f"{self.odoo_url}/jsonrpc", json=search_payload, timeout=30.0)
                    sr.raise_for_status()
                    existing_ids = sr.json().get("result") or []

                if existing_ids:
                    write_payload = {
                        "jsonrpc": "2.0",
                        "method": "call",
                        "params": {
                            "service": "object",
                            "method": "execute_kw",
                            "args": [
                                self.odoo_db,
                                uid,
                                self.odoo_password,
                                odoo_model,
                                "write",
                                [existing_ids, rec],
                                {"context": {"tracking_disable": True, "active_test": False}},
                            ],
                        },
                        "id": 3,
                    }
                    wr = httpx.post(f"{self.odoo_url}/jsonrpc", json=write_payload, timeout=30.0)
                    wr.raise_for_status()
                    updated += 1
                    if legacy_uuid:
                        id_map[str(legacy_uuid)] = int(existing_ids[0])
                else:
                    create_payload = {
                        "jsonrpc": "2.0",
                        "method": "call",
                        "params": {
                            "service": "object",
                            "method": "execute_kw",
                            "args": [
                                self.odoo_db,
                                uid,
                                self.odoo_password,
                                odoo_model,
                                "create",
                                [rec],
                                {"context": {"tracking_disable": True}},
                            ],
                        },
                        "id": 4,
                    }
                    cr = httpx.post(f"{self.odoo_url}/jsonrpc", json=create_payload, timeout=30.0)
                    cr.raise_for_status()
                    new_id = int(cr.json()["result"])
                    created += 1
                    if legacy_uuid:
                        id_map[str(legacy_uuid)] = new_id
            return {"model": odoo_model, "created": created, "updated": updated, "id_map": id_map}

        raise RuntimeError(
            "Configure either (--odoo-url + POLO_S2S_SECRET) or (--odoo-url + --odoo-db + --odoo-user + --odoo-password)."
        )

    def fetch_rows(
        self,
        target_table: str,
        *,
        company_uuid: str | None = None,
        prisma_model: str | None = None,
    ) -> list[dict[str, Any]]:
        safe_table = _validate_ident(target_table)
        if safe_table not in self._pg_tables():
            return []
        cols = self._pg_columns(safe_table)
        conn = self._connect_pg()
        id_to_uuid, migrated_company_ids, company_partner_ids = self._company_id_maps()

        where_clauses: list[str] = []
        params: list[Any] = []

        # Discriminate shared Odoo tables accurately by Prisma source entity
        if safe_table == "res_partner" and prisma_model == "Company":
            where_clauses.append("is_company IS TRUE")
            if company_partner_ids:
                where_clauses.append("id <> ALL(%s)")
                params.append(list(company_partner_ids))
        elif safe_table == "res_partner" and prisma_model == "Contact":
            where_clauses.append("COALESCE(is_company, FALSE) IS FALSE")
        elif safe_table == "crm_lead" and prisma_model == "Lead":
            where_clauses.append("type = 'lead'")
        elif safe_table == "crm_lead" and prisma_model == "Opportunity":
            where_clauses.append("type = 'opportunity'")
        elif safe_table == "polo_vector_embeddings" and prisma_model in (
            "ReferenceEmbedding",
            "RequirementEmbedding",
        ):
            if "source_model" in cols:
                where_clauses.append("source_model = %s")
                params.append(prisma_model)
            elif "entity_type" in cols:
                where_clauses.append("entity_type = %s")
                params.append("reference" if prisma_model == "ReferenceEmbedding" else "requirement")

        # Scope to migrated tenants + migrated legacy_uuids so built-in Odoo seed records
        # do not cause false positives, while duplicates, missing rows, and NULL-company bugs
        # STILL surface loudly!
        src_uuids = self._source_uuids_by_model.get(prisma_model or "", set())
        if safe_table == "res_company" and self._migrated_company_uuids:
            where_clauses.append("legacy_uuid = ANY(%s)")
            params.append(list(self._migrated_company_uuids))
        elif self._migrated_company_uuids:
            scope_parts: list[str] = []
            if "company_id" in cols and migrated_company_ids:
                scope_parts.append("company_id = ANY(%s)")
                params.append(list(migrated_company_ids))
            if "legacy_uuid" in cols and src_uuids:
                scope_parts.append("legacy_uuid = ANY(%s)")
                params.append(list(src_uuids))
            if scope_parts:
                where_clauses.append("(" + " OR ".join(scope_parts) + ")")
            elif not src_uuids:
                return []

        sql = f'SELECT * FROM "{safe_table}"'
        if where_clauses:
            sql += " WHERE " + " AND ".join(where_clauses)
        cur = conn.execute(sql, params)
        rows = [dict(r) for r in cur.fetchall()]

        # Hydrate company_uuid (and parent partner legacy_uuid for Contact FK audit)
        parent_uuid_map: dict[int, str] = {}
        if safe_table == "res_partner" and prisma_model == "Contact":
            p_ids = [int(r["parent_id"]) for r in rows if r.get("parent_id")]
            if p_ids:
                pcur = conn.execute(
                    "SELECT id, legacy_uuid FROM res_partner WHERE id = ANY(%s)",
                    (p_ids,),
                )
                parent_uuid_map = {int(pr["id"]): str(pr["legacy_uuid"] or "") for pr in pcur.fetchall()}

        for r in rows:
            if safe_table == "res_company":
                r["company_uuid"] = str(r.get("legacy_uuid") or "")
            elif "company_id" in r and r["company_id"] is not None:
                r["company_uuid"] = id_to_uuid.get(int(r["company_id"]), "")
            else:
                r["company_uuid"] = None
            if safe_table == "res_partner" and prisma_model == "Contact" and r.get("parent_id"):
                r["company_legacy_uuid"] = parent_uuid_map.get(int(r["parent_id"]))

        if company_uuid is not None:
            rows = [r for r in rows if str(r.get("company_uuid") or "") == company_uuid]
        return rows

    def sum_micros(self, target_table: str, column: str, *, prisma_model: str | None = None) -> int:
        safe_table = _validate_ident(target_table)
        safe_col = _validate_ident(column)
        if safe_table not in self._pg_tables():
            return 0
        cols = self._pg_columns(safe_table)
        if safe_col not in cols:
            return 0
        rows = self.fetch_rows(safe_table, prisma_model=prisma_model)
        total = 0
        for r in rows:
            val = r.get(safe_col)
            if val is not None:
                total += int(val)
        return total

    def probe_company_isolation(self, target_table: str, actor_company_uuid: str) -> list[dict[str, Any]]:
        safe_table = _validate_ident(target_table)
        if safe_table not in self._pg_tables():
            return []
        conn = self._connect_pg()

        # Verify that Odoo 18 actually enforces an active multi-company ir.rule for this model!
        table_to_model = {
            "res_partner": "res.partner",
            "crm_lead": "crm.lead",
            "polo_bid_fact": "polo.bid.fact",
            "polo_kam_session": "polo.kam.session",
            "polo_audit_log": "polo.audit.log",
        }
        odoo_model = table_to_model.get(safe_table)
        if odoo_model:
            rcur = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM ir_rule r
                JOIN ir_model m ON m.id = r.model_id
                WHERE m.model = %s
                  AND r.active IS TRUE
                  AND r.domain_force LIKE '%%company_id%%'
                """,
                (odoo_model,),
            )
            rule_row = rcur.fetchone()
            if not rule_row or int(rule_row["cnt"]) == 0:
                return [
                    {
                        "legacy_uuid": f"missing_ir_rule:{odoo_model}",
                        "company_uuid": "MISSING_MULTI_COMPANY_IR_RULE",
                    }
                ]

        id_to_uuid, _, _ = self._company_id_maps()
        actor_cid = next((cid for cid, u in id_to_uuid.items() if u == actor_company_uuid), None)
        if actor_cid is None:
            return []
        cur = conn.execute(
            f'SELECT * FROM "{safe_table}" WHERE company_id = %s',
            (actor_cid,),
        )
        out: list[dict[str, Any]] = []
        for r in cur.fetchall():
            row = dict(r)
            row["company_uuid"] = id_to_uuid.get(int(row["company_id"]), "") if row.get("company_id") else ""
            out.append(row)
        return out


class InMemorySourceStore:
    """In-memory Legacy Polo source database for deterministic automated tests."""

    def __init__(self, tables: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self._tables: dict[str, list[dict[str, Any]]] = defaultdict(list)
        if tables:
            for tbl, rows in tables.items():
                self._tables[tbl] = [dict(r) for r in rows]

    def list_tables(self) -> set[str]:
        return set(self._tables.keys())

    def fetch_rows(self, table: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self._tables.get(table, [])]

    def sum_micros(self, table: str, column: str) -> int:
        total = 0
        for row in self._tables.get(table, []):
            val = row.get(column)
            if val is not None:
                total += int(val)
        return total


class InMemoryTargetStore:
    """In-memory Odoo 18 target database enforcing unique (company_uuid, legacy_uuid) upserts,
    write counting (to assert 0 writes on dry-run), and simulated multi-company ir.rule checks."""

    def __init__(self, *, simulate_isolation_leak: bool = False) -> None:
        self._tables: dict[str, dict[tuple[str, str], dict[str, Any]]] = defaultdict(dict)
        self._seq: dict[str, int] = defaultdict(int)
        self.write_operations: int = 0
        self.simulate_isolation_leak = simulate_isolation_leak

    def upsert_batch(
        self,
        *,
        odoo_model: str,
        target_table: str,
        company_uuid: str | None,
        records: list[dict[str, Any]],
    ) -> dict[str, Any]:
        self.write_operations += 1
        bucket = self._tables[target_table]
        created = 0
        updated = 0
        id_map: dict[str, int] = {}

        for item in records:
            vals = dict(item)
            legacy_uuid = str(vals.get("legacy_uuid") or "")
            if not legacy_uuid:
                raise ValueError(f"Missing legacy_uuid on ETL record for {odoo_model}")
            comp_key = str(vals.get("company_uuid") or company_uuid or "__global__")
            # Differentiate shared target tables like res_partner (Company vs Contact) or crm_lead (Lead vs Opportunity)
            key = (comp_key, legacy_uuid)
            if key in bucket:
                existing_id = bucket[key]["id"]
                merged = {**bucket[key], **vals, "id": existing_id}
                bucket[key] = merged
                updated += 1
                id_map[legacy_uuid] = existing_id
            else:
                self._seq[target_table] += 1
                new_id = self._seq[target_table]
                bucket[key] = {**vals, "id": new_id, "company_uuid": comp_key}
                created += 1
                id_map[legacy_uuid] = new_id

        return {"model": odoo_model, "created": created, "updated": updated, "id_map": id_map}

    def fetch_rows(
        self,
        target_table: str,
        *,
        company_uuid: str | None = None,
        prisma_model: str | None = None,
    ) -> list[dict[str, Any]]:
        rows = [dict(r) for r in self._tables.get(target_table, {}).values()]
        if company_uuid is not None:
            rows = [r for r in rows if r.get("company_uuid") == company_uuid]
        if prisma_model is not None:
            rows = [r for r in rows if r.get("_source_prisma_model") == prisma_model]
        return rows

    def sum_micros(
        self,
        target_table: str,
        column: str,
        *,
        prisma_model: str | None = None,
    ) -> int:
        total = 0
        for row in self.fetch_rows(target_table, prisma_model=prisma_model):
            val = row.get(column)
            if val is not None:
                total += int(val)
        return total

    def probe_company_isolation(self, target_table: str, actor_company_uuid: str) -> list[dict[str, Any]]:
        all_rows = [dict(r) for r in self._tables.get(target_table, {}).values()]
        if self.simulate_isolation_leak:
            # Simulates a broken ir.rule leaking cross-company rows!
            return all_rows
        return [
            r
            for r in all_rows
            if r.get("company_uuid") in (actor_company_uuid, "__global__")
        ]
