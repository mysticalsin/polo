#!/usr/bin/env python3
"""Polo PreSales Legacy PostgreSQL -> Odoo 18.0 Community Edition ETL & Reconciliation CLI.

Implements all 4 operational modes specified in `docs/odoo-architecture/MIGRATION_AND_CUTOVER_PLAN.md`:
  --dry-run        Read-only analysis (149 active + 7 dead models, dedup, 13 micros columns,
                   enc:v1 PII & legacy all-zero APP_SECRET Yjs scan) — ZERO writes to target.
  --apply          Idempotent wave-ordered migration (Waves 1..14) keyed by (company_id, legacy_uuid)
                   so re-running produces zero duplicates.
  --verify         Full reconciliation: active/archived counts, 0-micro tolerance Decimal sums,
                   0-orphan FK integrity, multi-company ir.rule isolation probe, field diffs.
                   Exits non-zero (exit code 2) on ANY discrepancy.
  --rollback-plan  Emits timestamped, executable JSON + Markdown rollback manifest & checklist
                   without mutating state.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any

from etl.adapters import (
    InMemorySourceStore,
    InMemoryTargetStore,
    OdooTargetAdapter,
    PostgresSourceAdapter,
    SourceStore,
    TargetStore,
)
from etl.catalog import (
    ACTIVE_MODELS,
    ACTIVE_MODELS_BY_NAME,
    DEAD_MODELS,
    MICROS_COLUMNS,
    ModelMapping,
    models_by_wave,
)
from etl.crypto import (
    CryptoValidationError,
    MasterKey,
    detect_legacy_zero_key_yjs_blob,
    is_gdpr_tombstone,
    is_pii_encrypted,
    recover_and_reencrypt_yjs_blob,
    reencrypt_pii_record,
    secret_fingerprint,
)
from etl.dedup import (
    DedupPolicy,
    analyze_duplicates,
    audit_legacy_readonly_role_collision,
    normalize_company_name,
    normalize_domain,
    resolve_booking_slug_collisions,
)

MICROS_DIVISOR = Decimal("1000000")
SIX_DECIMALS = Decimal("0.000001")
MIN_INT64 = -(1 << 63)
MAX_INT64 = (1 << 63) - 1


def micros_to_decimal_revenue(micros: int | str | None) -> Decimal:
    """Convert exact 64-bit signed integer micros to exact Decimal currency units (0 float drift)."""
    if micros is None:
        return Decimal("0.000000")
    raw = int(micros)
    if raw < MIN_INT64 or raw > MAX_INT64:
        raise OverflowError(f"Micros value {raw} outside signed 64-bit integer range.")
    return (Decimal(raw) / MICROS_DIVISOR).quantize(SIX_DECIMALS, rounding=ROUND_HALF_UP)


def decimal_to_micros(amount: Decimal | str | int) -> int:
    """Convert exact Decimal currency amount back to signed 64-bit integer micros."""
    dec = amount if isinstance(amount, Decimal) else Decimal(str(amount))
    scaled = (dec * MICROS_DIVISOR).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    raw = int(scaled)
    if raw < MIN_INT64 or raw > MAX_INT64:
        raise OverflowError(f"Scaled micros value {raw} outside signed 64-bit integer range.")
    return raw


@dataclass
class MigrationConfig:
    run_id: str
    dedup_policy: DedupPolicy = "link-and-report"
    recover_legacy_zero_app_secret: bool = False
    source_pii_key: MasterKey | None = None
    target_pii_key: MasterKey | None = None
    source_app_secret: MasterKey | None = None
    target_app_secret: MasterKey | None = None
    output_dir: Path | None = None


@dataclass
class MigrationEngine:
    source: SourceStore
    target: TargetStore
    config: MigrationConfig
    _id_maps: dict[str, dict[str, int]] = field(default_factory=dict)

    # ------------------------------------------------------------------
    # Mode 1: --dry-run (strictly ZERO writes to target)
    # ------------------------------------------------------------------
    def run_dry_run(self) -> dict[str, Any]:
        present_tables = self.source.list_tables()

        dead_report: list[dict[str, Any]] = []
        for dm in DEAD_MODELS:
            rows = self.source.fetch_rows(dm.source_table) if dm.source_table in present_tables else []
            dead_report.append(
                {
                    "prisma_model": dm.prisma_model,
                    "source_table": dm.source_table,
                    "row_count": len(rows),
                    "disposition": "ARCHIVE_TO_S3_NDJSON_ONLY",
                }
            )

        active_model_counts: list[dict[str, Any]] = []
        total_active_rows = 0
        total_soft_deleted_rows = 0
        for am in ACTIVE_MODELS:
            rows = self.source.fetch_rows(am.source_table) if am.source_table in present_tables else []
            soft_deleted = sum(1 for r in rows if r.get("deleted_at") is not None)
            active_rows = len(rows) - soft_deleted
            total_active_rows += active_rows
            total_soft_deleted_rows += soft_deleted
            active_model_counts.append(
                {
                    "wave": am.wave,
                    "prisma_model": am.prisma_model,
                    "source_table": am.source_table,
                    "odoo_model": am.odoo_model,
                    "load_path": am.load_path,
                    "active_rows": active_rows,
                    "soft_deleted_rows": soft_deleted,
                    "total_rows": len(rows),
                }
            )

        # Deduplication & slug/RBAC audit
        companies = self.source.fetch_rows("companies")
        contacts = self.source.fetch_rows("contacts")
        leads = self.source.fetch_rows("leads")
        kam_consultants = self.source.fetch_rows("kam_consultants")
        booking_pages = self.source.fetch_rows("booking_pages")
        roles = self.source.fetch_rows("roles")
        user_roles = self.source.fetch_rows("user_roles")

        # Pre-compute contact email hashes / tombstones safely without writing anything
        enriched_contacts: list[dict[str, Any]] = []
        pii_encrypted_count = 0
        pii_plaintext_count = 0
        gdpr_tombstones = 0

        for table_rows in (contacts, leads, kam_consultants):
            for row in table_rows:
                email = row.get("email")
                phone = row.get("phone")
                notes = row.get("notes")
                if is_gdpr_tombstone(email, notes):
                    gdpr_tombstones += 1
                    continue
                if is_pii_encrypted(email) or is_pii_encrypted(phone):
                    pii_encrypted_count += 1
                elif email or phone:
                    pii_plaintext_count += 1

        for row in contacts:
            copy = dict(row)
            email = copy.get("email")
            org_id = str(copy.get("org_id") or "")
            if is_gdpr_tombstone(email, copy.get("notes")):
                copy["gdpr_erased"] = True
                copy["email_hash"] = None
            elif not copy.get("email_hash") and email:
                plain_email = email
                if is_pii_encrypted(email) and self.config.source_pii_key:
                    plain_email = self.config.source_pii_key.decrypt_pii_field(email, org_id)
                if not is_pii_encrypted(plain_email) and self.config.source_pii_key:
                    copy["email_hash"] = self.config.source_pii_key.email_hash(plain_email, org_id)
            enriched_contacts.append(copy)

        dedup = analyze_duplicates(companies, enriched_contacts, policy=self.config.dedup_policy)
        _, slug_collisions = resolve_booking_slug_collisions(booking_pages)
        rbac_audit = audit_legacy_readonly_role_collision(roles, user_roles)

        # Monetary BigInt micros checksum across all 13 schema columns (12 active + 1 dead)
        micros_summary: list[dict[str, Any]] = []
        for spec in MICROS_COLUMNS:
            total_micros = self.source.sum_micros(spec.source_table, spec.source_column)
            micros_summary.append(
                {
                    "field": f"{spec.prisma_model}.{spec.source_column}",
                    "active": spec.active,
                    "source_sum_micros": str(total_micros),
                    "decimal_units": str(micros_to_decimal_revenue(total_micros)),
                }
            )

        # Yjs all-zero APP_SECRET SEC-02 scan
        yjs_docs = self.source.fetch_rows("yjs_documents")
        yjs_updates = self.source.fetch_rows("yjs_updates")
        yjs_zero_key_rows = 0
        for row in yjs_docs:
            blob = row.get("ydoc_binary")
            if isinstance(blob, (bytes, bytearray)) and detect_legacy_zero_key_yjs_blob(bytes(blob)):
                yjs_zero_key_rows += 1
        for row in yjs_updates:
            blob = row.get("update_binary") or row.get("update")
            if isinstance(blob, (bytes, bytearray)) and detect_legacy_zero_key_yjs_blob(bytes(blob)):
                yjs_zero_key_rows += 1

        report = {
            "run_id": self.config.run_id,
            "mode": "dry-run",
            "status": "PASS",
            "executed_at_utc": datetime.now(timezone.utc).isoformat(),
            "dedup_policy": self.config.dedup_policy,
            "summary": {
                "active_models_cataloged": len(ACTIVE_MODELS),
                "dead_models_archived": len(DEAD_MODELS),
                "total_models_accounted": len(ACTIVE_MODELS) + len(DEAD_MODELS),
                "total_active_rows": total_active_rows,
                "total_soft_deleted_rows": total_soft_deleted_rows,
                "monetary_micros_columns_checked": len(MICROS_COLUMNS),
                "company_duplicate_clusters": len(dedup.company_clusters),
                "contact_duplicate_clusters": len(dedup.contact_clusters),
                "booking_slug_collisions": len(slug_collisions),
                "pii_encrypted_rows": pii_encrypted_count,
                "pii_plaintext_unbackfilled_rows": pii_plaintext_count,
                "gdpr_tombstones_detected": gdpr_tombstones,
                "yjs_zero_key_sec02_rows": yjs_zero_key_rows,
            },
            "dead_models": dead_report,
            "monetary_micros": micros_summary,
            "deduplication": {
                "company_clusters": [c.__dict__ for c in dedup.company_clusters],
                "contact_clusters": [c.__dict__ for c in dedup.contact_clusters],
                "booking_slug_collisions": slug_collisions,
            },
            "rbac_audit": rbac_audit,
            "active_models": active_model_counts,
        }
        self._emit_reports("dry-run", report)
        return report

    # ------------------------------------------------------------------
    # Mode 2: --apply (Idempotent Wave 1..14 load; zero dupes on repeat)
    # ------------------------------------------------------------------
    def run_apply(self) -> dict[str, Any]:
        if self.config.target_pii_key is None:
            raise CryptoValidationError(
                "TARGET_PII_ENCRYPTION_MASTER_KEY is mandatory for --apply (fail-closed)."
            )
        if self.config.target_app_secret is None:
            raise CryptoValidationError("TARGET_APP_SECRET is mandatory for --apply (fail-closed).")

        # Pre-compute deduplication & canonical account-key map before loading Waves 3..14
        raw_companies = self.source.fetch_rows("companies")
        raw_contacts = self.source.fetch_rows("contacts")

        # Decrypt/hash contact emails first so dedup matches encrypted contacts accurately
        prepared_contacts_for_dedup: list[dict[str, Any]] = []
        for row in raw_contacts:
            copy = dict(row)
            org_id = str(copy.get("org_id") or "")
            pii_info = reencrypt_pii_record(
                org_uuid=org_id,
                email=copy.get("email"),
                phone=copy.get("phone"),
                notes=copy.get("notes"),
                source_pii_key=self.config.source_pii_key,
                target_pii_key=self.config.target_pii_key,
            )
            copy["email_hash"] = pii_info["email_hash"]
            copy["gdpr_erased"] = pii_info["gdpr_erased"]
            prepared_contacts_for_dedup.append(copy)

        dedup = analyze_duplicates(
            raw_companies,
            prepared_contacts_for_dedup,
            policy=self.config.dedup_policy,
        )

        # Booking slug disambiguation
        resolved_bookings, slug_collisions = resolve_booking_slug_collisions(
            self.source.fetch_rows("booking_pages")
        )
        resolved_booking_by_id = {str(r["id"]): r for r in resolved_bookings}

        # Execute Waves 1..14 in strict topological dependency order
        wave_stats: list[dict[str, Any]] = []
        total_created = 0
        total_updated = 0
        total_merged_skipped = 0
        yjs_zero_key_recovered = 0
        yjs_reencrypted_total = 0
        pii_reencrypted_total = 0
        gdpr_tombstones_preserved = 0

        for wave_num in range(1, 15):
            wave_models = models_by_wave(wave_num)
            for mapping in wave_models:
                if mapping.odoo_model == "EPHEMERAL_SKIP":
                    continue
                src_rows = self.source.fetch_rows(mapping.source_table)
                if not src_rows:
                    continue

                grouped_by_company: dict[str | None, list[dict[str, Any]]] = {}
                for raw in src_rows:
                    legacy_uuid = str(raw["id"])
                    org_uuid = str(raw.get("org_id") or (legacy_uuid if mapping.prisma_model == "Org" else "__global__"))

                    # Respect merge alias suppression when --dedup-policy=merge
                    if mapping.prisma_model == "Company" and legacy_uuid in dedup.company_alias_map:
                        total_merged_skipped += 1
                        continue
                    if mapping.prisma_model == "Contact" and legacy_uuid in dedup.contact_alias_map:
                        total_merged_skipped += 1
                        continue

                    transformed, counters = self._transform_row(
                        mapping=mapping,
                        raw=raw,
                        org_uuid=org_uuid,
                        dedup_company_aliases=dedup.company_alias_map,
                        dedup_contact_aliases=dedup.contact_alias_map,
                        account_key_map=dedup.legacy_account_key_map,
                        resolved_booking_by_id=resolved_booking_by_id,
                    )
                    yjs_zero_key_recovered += counters["yjs_zero_recovered"]
                    yjs_reencrypted_total += counters["yjs_reencrypted"]
                    pii_reencrypted_total += counters["pii_reencrypted"]
                    gdpr_tombstones_preserved += counters["gdpr_tombstones"]

                    comp_key = None if org_uuid == "__global__" else org_uuid
                    grouped_by_company.setdefault(comp_key, []).append(transformed)

                model_created = 0
                model_updated = 0
                for comp_uuid, batch in grouped_by_company.items():
                    resp = self.target.upsert_batch(
                        odoo_model=mapping.odoo_model,
                        target_table=mapping.target_table,
                        company_uuid=comp_uuid,
                        records=batch,
                    )
                    model_created += int(resp.get("created", 0))
                    model_updated += int(resp.get("updated", 0))
                    self._id_maps.setdefault(mapping.prisma_model, {}).update(resp.get("id_map", {}))

                total_created += model_created
                total_updated += model_updated
                wave_stats.append(
                    {
                        "wave": wave_num,
                        "prisma_model": mapping.prisma_model,
                        "odoo_model": mapping.odoo_model,
                        "created": model_created,
                        "updated": model_updated,
                    }
                )

        report = {
            "run_id": self.config.run_id,
            "mode": "apply",
            "status": "PASS",
            "executed_at_utc": datetime.now(timezone.utc).isoformat(),
            "dedup_policy": self.config.dedup_policy,
            "summary": {
                "total_created": total_created,
                "total_updated": total_updated,
                "total_merged_skipped": total_merged_skipped,
                "pii_records_reencrypted": pii_reencrypted_total,
                "gdpr_tombstones_preserved_null": gdpr_tombstones_preserved,
                "yjs_blobs_recovered_from_zero_key": yjs_zero_key_recovered,
                "yjs_blobs_reencrypted": yjs_reencrypted_total,
                "booking_slug_collisions_resolved": len(slug_collisions),
                "target_pii_key_fp": secret_fingerprint(self.config.target_pii_key._raw),
                "target_app_secret_fp": secret_fingerprint(self.config.target_app_secret._raw),
            },
            "company_aliases": dedup.company_alias_map,
            "contact_aliases": dedup.contact_alias_map,
            "waves": wave_stats,
        }
        self._emit_reports("apply", report)
        return report

    def _transform_row(
        self,
        *,
        mapping: ModelMapping,
        raw: dict[str, Any],
        org_uuid: str,
        dedup_company_aliases: dict[str, str],
        dedup_contact_aliases: dict[str, str],
        account_key_map: dict[tuple[str, str], str],
        resolved_booking_by_id: dict[str, dict[str, Any]],
    ) -> tuple[dict[str, Any], dict[str, int]]:
        counters = {
            "yjs_zero_recovered": 0,
            "yjs_reencrypted": 0,
            "pii_reencrypted": 0,
            "gdpr_tombstones": 0,
        }
        out: dict[str, Any] = {
            "legacy_uuid": str(raw["id"]),
            "company_uuid": org_uuid,
            "_source_prisma_model": mapping.prisma_model,
            "active": raw.get("deleted_at") is None,
            "deleted_at": raw.get("deleted_at"),
        }

        # Copy non-secret scalar fields cleanly.
        # NOTE: Legacy Polo `company_id` is the CRM customer Account UUID (`companies.id` -> `res.partner`),
        # NOT Odoo's multi-company tenant `res.company.id` (`org_id` -> `company_uuid`). Never copy it
        # into Odoo's `company_id` field!
        for k, v in raw.items():
            if k in {"id", "company_id", "email", "phone", "ydoc_binary", "update_binary", "update"}:
                continue
            out[k] = v

        # Resolve company_id alias or legacy account_key/customer slug -> canonical Company UUID
        if "company_id" in raw and raw["company_id"]:
            cid = str(raw["company_id"])
            resolved_cid = dedup_company_aliases.get(cid, cid)
            out["company_legacy_uuid"] = resolved_cid
            if mapping.prisma_model == "Contact":
                out["parent_uuid"] = resolved_cid
            else:
                out["partner_uuid"] = resolved_cid
        elif raw.get("account_key") or raw.get("customer"):
            slug = str(raw.get("account_key") or "").strip().lower()
            norm_cust = normalize_company_name(raw.get("customer"))
            resolved_company = (
                account_key_map.get((org_uuid, slug))
                or account_key_map.get((org_uuid, norm_cust))
            )
            if resolved_company:
                out["company_legacy_uuid"] = resolved_company
                if mapping.prisma_model == "Contact":
                    out["parent_uuid"] = resolved_company
                else:
                    out["partner_uuid"] = resolved_company

        if "contact_id" in raw and raw["contact_id"]:
            ctid = str(raw["contact_id"])
            out["contact_legacy_uuid"] = dedup_contact_aliases.get(ctid, ctid)

        # Model-specific transformations
        if mapping.prisma_model == "Company":
            out["is_company"] = True
            out["normalized_name"] = normalize_company_name(raw.get("name"))
            out["normalized_domain"] = normalize_domain(raw.get("domain") or raw.get("website"))

        elif mapping.prisma_model == "Contact":
            out["is_company"] = False
            assert self.config.target_pii_key is not None
            pii = reencrypt_pii_record(
                org_uuid=org_uuid,
                email=raw.get("email"),
                phone=raw.get("phone"),
                notes=raw.get("notes"),
                source_pii_key=self.config.source_pii_key,
                target_pii_key=self.config.target_pii_key,
            )
            out.update(
                {
                    "email_enc": pii["email_enc"],
                    "phone_enc": pii["phone_enc"],
                    "email_hash": pii["email_hash"],
                    "gdpr_erased": pii["gdpr_erased"],
                }
            )
            if pii["gdpr_erased"]:
                out["active"] = False
                counters["gdpr_tombstones"] += 1
            elif pii["email_enc"] or pii["phone_enc"]:
                counters["pii_reencrypted"] += 1

        elif mapping.prisma_model in {"Lead", "KamConsultant"}:
            if mapping.prisma_model == "Lead":
                out["type"] = "lead"
            assert self.config.target_pii_key is not None
            pii = reencrypt_pii_record(
                org_uuid=org_uuid,
                email=raw.get("email"),
                phone=raw.get("phone"),
                notes=raw.get("notes"),
                source_pii_key=self.config.source_pii_key,
                target_pii_key=self.config.target_pii_key,
            )
            out.update(
                {
                    "email_enc": pii["email_enc"],
                    "phone_enc": pii["phone_enc"],
                    "email_hash": pii["email_hash"],
                    "gdpr_erased": pii["gdpr_erased"],
                }
            )
            if pii["gdpr_erased"]:
                out["active"] = False
                counters["gdpr_tombstones"] += 1
            elif pii["email_enc"] or pii["phone_enc"]:
                counters["pii_reencrypted"] += 1

        elif mapping.prisma_model == "Opportunity":
            out["type"] = "opportunity"
            val_micros = int(raw.get("value_micros") or 0)
            out["value_micros"] = val_micros
            out["expected_revenue"] = str(micros_to_decimal_revenue(val_micros))
            out["opp_code"] = raw.get("code") or raw.get("opp_code")

        elif mapping.prisma_model == "BidDocument":
            meta = raw.get("metadata") or {}
            if isinstance(meta, str):
                try:
                    meta = json.loads(meta)
                except ValueError:
                    meta = {}
            out["nda_tier"] = raw.get("nda_tier") or (meta.get("ndaTier") if isinstance(meta, dict) else "A") or "A"

        elif mapping.prisma_model == "Role":
            # Collapse legacy case-duplicate 'Read-only' into clean 'Read-Only'
            if str(raw.get("name") or "") == "Read-only":
                out["name"] = "Read-Only"
                out["legacy_readonly_cleaned"] = True

        elif mapping.prisma_model == "BookingPage":
            resolved = resolved_booking_by_id.get(str(raw["id"]))
            if resolved:
                out["slug"] = resolved["slug"]

        elif mapping.prisma_model in {"YjsDocument", "YjsUpdate"}:
            blob_key = "ydoc_binary" if mapping.prisma_model == "YjsDocument" else "update_binary"
            raw_blob = raw.get(blob_key) or raw.get("update")
            if isinstance(raw_blob, (bytes, bytearray)):
                assert self.config.target_app_secret is not None
                reenc, recovered = recover_and_reencrypt_yjs_blob(
                    bytes(raw_blob),
                    org_uuid=org_uuid,
                    source_app_secret=self.config.source_app_secret,
                    target_app_secret=self.config.target_app_secret,
                    recover_zero_key=self.config.recover_legacy_zero_app_secret,
                )
                out[blob_key] = reenc
                out["recovered_from_zero_key"] = recovered
                counters["yjs_reencrypted"] += 1
                if recovered:
                    counters["yjs_zero_recovered"] += 1

        elif mapping.prisma_model == "AuditLog":
            out["model_name"] = raw.get("model_name") or raw.get("entity_type") or "legacy.audit"
            out["entry_uuid"] = str(raw.get("entry_uuid") or raw["id"])
            payload = raw.get("payload")
            if isinstance(payload, (dict, list)):
                out["payload_json"] = json.dumps(payload, default=str, sort_keys=True)
            elif payload is not None:
                out["payload_json"] = str(payload)

        elif mapping.prisma_model == "Subscription":
            if raw.get("arr_amount_micros") is not None:
                out["arr_micros"] = int(raw["arr_amount_micros"])

        elif mapping.prisma_model == "ExpansionOpportunity":
            if raw.get("value_micros") is not None:
                out["estimated_arr_micros"] = int(raw["value_micros"])

        # Exact 64-bit integer normalization for all monetary micros columns
        for col in mapping.micros_columns:
            if col in raw and raw[col] is not None:
                out[col] = int(raw[col])

        return out, counters

    # ------------------------------------------------------------------
    # Mode 3: --verify (Zero-tolerance reconciliation; exit 2 on ANY diff)
    # ------------------------------------------------------------------
    def run_verify(
        self,
        *,
        merged_counts: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        merged_counts = merged_counts or {}
        present_source_tables = self.source.list_tables()

        # Pass migrated tenant & legacy UUID scope to live PostgreSQL/Odoo target adapters
        # so built-in Odoo seed records (My Company, OdooBot, Admin) do not cause false positives
        # while duplicates, missing rows, orphans, and cross-tenant leaks STILL fail loudly.
        set_scope = getattr(self.target, "set_verification_scope", None)
        if callable(set_scope):
            migrated_company_uuids = {
                str(r["id"]) for r in self.source.fetch_rows("orgs")
            } if "orgs" in present_source_tables else set()
            source_uuids_by_model: dict[str, set[str]] = {}
            for am in ACTIVE_MODELS:
                if am.odoo_model != "EPHEMERAL_SKIP" and am.source_table in present_source_tables:
                    source_uuids_by_model[am.prisma_model] = {
                        str(r["id"]) for r in self.source.fetch_rows(am.source_table)
                    }
            set_scope(migrated_company_uuids, source_uuids_by_model)

        entity_counts: list[dict[str, Any]] = []
        row_count_mismatches = 0
        total_source_rows = 0
        total_target_rows = 0

        for mapping in ACTIVE_MODELS:
            if mapping.odoo_model == "EPHEMERAL_SKIP":
                continue
            src_rows = (
                self.source.fetch_rows(mapping.source_table)
                if mapping.source_table in present_source_tables
                else []
            )
            tgt_rows = self.target.fetch_rows(
                mapping.target_table,
                prisma_model=mapping.prisma_model,
            )
            merged_n = int(merged_counts.get(mapping.prisma_model, 0))
            expected_tgt = len(src_rows) - merged_n
            delta = len(tgt_rows) - expected_tgt
            status = "PASS" if delta == 0 else "FAIL"
            if delta != 0:
                row_count_mismatches += 1
            total_source_rows += len(src_rows)
            total_target_rows += len(tgt_rows)

            if src_rows or tgt_rows:
                entity_counts.append(
                    {
                        "prisma_model": mapping.prisma_model,
                        "odoo_model": mapping.odoo_model,
                        "source_rows": len(src_rows),
                        "merged_rows": merged_n,
                        "target_rows": len(tgt_rows),
                        "delta": delta,
                        "status": status,
                    }
                )

        # Gate 2: Exact 0-micro tolerance across all 12 active monetary BigInt columns
        micros_reconciliation: list[dict[str, Any]] = []
        monetary_mismatches = 0
        for spec in MICROS_COLUMNS:
            if not spec.active:
                continue
            src_sum = self.source.sum_micros(spec.source_table, spec.source_column)
            tgt_sum = self.target.sum_micros(
                spec.target_table,
                spec.target_column,
                prisma_model=spec.prisma_model,
            )
            delta_micros = tgt_sum - src_sum
            ok = delta_micros == 0
            if not ok:
                monetary_mismatches += 1
            micros_reconciliation.append(
                {
                    "field": f"{spec.prisma_model}.{spec.source_column} -> {spec.target_table}.{spec.target_column}",
                    "source_sum_micros": str(src_sum),
                    "target_sum_micros": str(tgt_sum),
                    "delta_micros": str(delta_micros),
                    "status": "PASS" if ok else "FAIL",
                }
            )

        # Gate 3: Foreign-key orphan audit (0 orphans allowed)
        orphan_violations = self._audit_foreign_key_orphans()

        # Gate 4: Cross-company ir.rule isolation probe
        isolation_probe = self._probe_multi_company_isolation()

        # Gate 5: Sample field-by-field diffs (code, name, value_micros, expected_revenue, active)
        field_diff_failures = self._run_sample_field_diffs()

        all_passed = (
            row_count_mismatches == 0
            and monetary_mismatches == 0
            and len(orphan_violations) == 0
            and isolation_probe["leaks_detected"] == 0
            and len(field_diff_failures) == 0
        )

        report = {
            "run_id": self.config.run_id,
            "mode": "verify",
            "status": "PASS" if all_passed else "FAIL",
            "executed_at_utc": datetime.now(timezone.utc).isoformat(),
            "dedup_policy": self.config.dedup_policy,
            "summary": {
                "active_models_expected": len(ACTIVE_MODELS),
                "dead_models_archived": len(DEAD_MODELS),
                "total_source_rows": total_source_rows,
                "total_target_rows": total_target_rows,
                "row_count_mismatches": row_count_mismatches,
                "monetary_micros_mismatches": monetary_mismatches,
                "orphan_fk_violations": len(orphan_violations),
                "tenant_isolation_leaks": isolation_probe["leaks_detected"],
                "field_diff_failures": len(field_diff_failures),
            },
            "entity_counts": entity_counts,
            "monetary_micros_reconciliation": micros_reconciliation,
            "orphan_violations": orphan_violations,
            "tenant_isolation_probe": isolation_probe,
            "field_diff_failures": field_diff_failures,
        }
        self._emit_reports("verify", report)
        return report

    def _audit_foreign_key_orphans(self) -> list[dict[str, Any]]:
        violations: list[dict[str, Any]] = []
        valid_companies = {
            r["legacy_uuid"]
            for r in self.target.fetch_rows("res_company", prisma_model="Org")
        }
        valid_partners = {
            r["legacy_uuid"]
            for r in self.target.fetch_rows("res_partner", prisma_model="Company")
        }
        valid_opps = {
            r["legacy_uuid"]
            for r in self.target.fetch_rows("crm_lead", prisma_model="Opportunity")
        }

        # Every tenant-scoped target record must reference a migrated res_company
        for model_name in ("Company", "Contact", "Opportunity", "BidScore", "KamInitiative", "AuditLog"):
            mapping = ACTIVE_MODELS_BY_NAME[model_name]
            for row in self.target.fetch_rows(mapping.target_table, prisma_model=model_name):
                comp = row.get("company_uuid")
                if valid_companies and comp not in valid_companies:
                    violations.append(
                        {
                            "model": model_name,
                            "legacy_uuid": row.get("legacy_uuid"),
                            "fk": "company_uuid",
                            "missing_ref": comp,
                        }
                    )

        # Every Contact with company_legacy_uuid must reference a valid migrated Company
        for row in self.target.fetch_rows("res_partner", prisma_model="Contact"):
            ref = row.get("company_legacy_uuid")
            if ref and ref not in valid_partners:
                violations.append(
                    {
                        "model": "Contact",
                        "legacy_uuid": row.get("legacy_uuid"),
                        "fk": "company_legacy_uuid",
                        "missing_ref": ref,
                    }
                )

        # Every BidScore / DecisionUnit must reference a valid migrated Opportunity
        for model_name in ("BidScore", "OpportunityContact", "WinLossRecord"):
            mapping = ACTIVE_MODELS_BY_NAME[model_name]
            for row in self.target.fetch_rows(mapping.target_table, prisma_model=model_name):
                opp_ref = row.get("opportunity_id")
                if opp_ref and str(opp_ref) not in valid_opps:
                    violations.append(
                        {
                            "model": model_name,
                            "legacy_uuid": row.get("legacy_uuid"),
                            "fk": "opportunity_id",
                            "missing_ref": str(opp_ref),
                        }
                    )

        return violations

    def _probe_multi_company_isolation(self) -> dict[str, Any]:
        companies = self.target.fetch_rows("res_company", prisma_model="Org")
        company_uuids = [str(c["legacy_uuid"]) for c in companies]
        probed_tables = ("res_partner", "crm_lead", "polo_bid_fact", "polo_kam_session", "polo_audit_log")
        leaks: list[dict[str, Any]] = []

        for comp_uuid in company_uuids:
            for tbl in probed_tables:
                visible = self.target.probe_company_isolation(tbl, comp_uuid)
                for row in visible:
                    owner = str(row.get("company_uuid") or "")
                    if owner and owner not in (comp_uuid, "__global__"):
                        leaks.append(
                            {
                                "table": tbl,
                                "actor_company_uuid": comp_uuid,
                                "leaked_company_uuid": owner,
                                "leaked_legacy_uuid": row.get("legacy_uuid"),
                            }
                        )

        return {
            "companies_tested": len(company_uuids),
            "tables_probed": list(probed_tables),
            "leaks_detected": len(leaks),
            "leaks": leaks,
        }

    def _run_sample_field_diffs(self) -> list[dict[str, Any]]:
        diffs: list[dict[str, Any]] = []
        src_opps = {str(r["id"]): r for r in self.source.fetch_rows("opportunities")}
        tgt_opps = {
            str(r["legacy_uuid"]): r
            for r in self.target.fetch_rows("crm_lead", prisma_model="Opportunity")
        }

        for opp_id, src in src_opps.items():
            tgt = tgt_opps.get(opp_id)
            if not tgt:
                continue
            src_micros = int(src.get("value_micros") or 0)
            tgt_micros = int(tgt.get("value_micros") or 0)
            if src_micros != tgt_micros:
                diffs.append(
                    {
                        "model": "Opportunity",
                        "legacy_uuid": opp_id,
                        "field": "value_micros",
                        "source": str(src_micros),
                        "target": str(tgt_micros),
                    }
                )
            expected_rev = micros_to_decimal_revenue(src_micros)
            raw_tgt_rev = tgt.get("expected_revenue")
            try:
                tgt_rev = Decimal(str(raw_tgt_rev if raw_tgt_rev is not None else 0)).quantize(
                    SIX_DECIMALS, rounding=ROUND_HALF_UP
                )
            except Exception:
                tgt_rev = None
            if tgt_rev != expected_rev:
                diffs.append(
                    {
                        "model": "Opportunity",
                        "legacy_uuid": opp_id,
                        "field": "expected_revenue",
                        "source": str(expected_rev),
                        "target": str(raw_tgt_rev),
                    }
                )
            if (src.get("deleted_at") is None) != bool(tgt.get("active", True)):
                diffs.append(
                    {
                        "model": "Opportunity",
                        "legacy_uuid": opp_id,
                        "field": "active",
                        "source": str(src.get("deleted_at") is None),
                        "target": str(tgt.get("active")),
                    }
                )
            if src.get("name") and tgt.get("name") != src.get("name"):
                diffs.append(
                    {
                        "model": "Opportunity",
                        "legacy_uuid": opp_id,
                        "field": "name",
                        "source": str(src.get("name")),
                        "target": str(tgt.get("name")),
                    }
                )

        return diffs

    # ------------------------------------------------------------------
    # Mode 4: --rollback-plan (Read-only executable rollback manifest)
    # ------------------------------------------------------------------
    def generate_rollback_plan(self) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        reverse_waves = [
            {
                "step": idx + 1,
                "wave": w,
                "models": [m.odoo_model for m in models_by_wave(w) if m.odoo_model != "EPHEMERAL_SKIP"],
            }
            for idx, w in enumerate(range(14, 0, -1))
        ]
        commands = [
            "# 1. Place target polo-gateway into read-only maintenance mode (503 Retry-After: 900)",
            "kubectl scale deployment/polo-gateway --replicas=0 -n polo-odoo",
            "# 2. Export any post-cutover Odoo deltas since cutover timestamp to NDJSON before reverting",
            f"pg_dump --format=custom --file=backup_odoo_pre_rollback_{ts}.dump \"$TARGET_PG_DSN\"",
            "# 3. Restore frozen legacy PostgreSQL snapshot (verified SHA-256 pre-cutover backup)",
            f"pg_restore --clean --if-exists --dbname=\"$SOURCE_PG_DSN\" backup_legacy_frozen_{self.config.run_id}.dump",
            "# 4. Repoint Ingress / Azure Front Door origin back to legacy apps/api + apps/web",
            "kubectl patch ingress polo-edge --type='json' -p='[{\"op\":\"replace\",\"path\":\"/spec/rules/0/http/paths/0/backend/service/name\",\"value\":\"legacy-api\"}]'",
            "# 5. Resume legacy API, MCP server, and BullMQ workers; verify /healthz & /api/v1/opportunities",
            "kubectl scale deployment/legacy-api deployment/legacy-worker deployment/legacy-mcp --replicas=2 -n polo-legacy",
        ]
        checklist = [
            "Confirm written incident/rollback authorization from Platform SRE & Release Manager.",
            "Verify frozen legacy PostgreSQL snapshot checksum & WAL LSN prior to restore.",
            "Ensure target Odoo 18 ir.cron & polo-ai Arq workers are halted to prevent split-brain writes.",
            "Revert external webhook URLs (Clerk, Dust, Graph, Slack, Twilio, Zoom, DocuSign) if already switched.",
            "Execute post-rollback smoke check on legacy /api/v1/opportunities and /mcp tools/list.",
        ]
        plan = {
            "run_id": self.config.run_id,
            "mode": "rollback-plan",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "read_only_plan": True,
            "requires_explicit_flag_to_execute": "--confirm-execute-rollback",
            "target_rto_minutes": 10,
            "reverse_wave_cleanup_order": reverse_waves,
            "executable_commands": commands,
            "snapshot_restoration_checklist": checklist,
        }
        self._emit_reports("rollback-plan", plan)
        return plan

    def _emit_reports(self, mode: str, payload: dict[str, Any]) -> None:
        if self.config.output_dir is None:
            return
        self.config.output_dir.mkdir(parents=True, exist_ok=True)
        json_path = self.config.output_dir / f"{mode}-{self.config.run_id}.json"
        md_path = self.config.output_dir / f"{mode}-{self.config.run_id}.md"
        json_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        md_path.write_text(render_markdown_report(payload), encoding="utf-8")


def render_markdown_report(payload: dict[str, Any]) -> str:
    mode = payload.get("mode", "unknown")
    run_id = payload.get("run_id", "unknown")
    lines = [
        f"# Polo PreSales Migration Report — `{mode}` (`{run_id}`)",
        "",
        f"- **Status:** `{payload.get('status', 'GENERATED')}`",
        f"- **Timestamp (UTC):** `{payload.get('executed_at_utc') or payload.get('generated_at_utc')}`",
        "",
    ]
    if "summary" in payload:
        lines.append("## Summary")
        lines.append("")
        lines.append("| Metric | Value |")
        lines.append("| :--- | :--- |")
        for k, v in payload["summary"].items():
            lines.append(f"| `{k}` | `{v}` |")
        lines.append("")

    if "executable_commands" in payload:
        lines.append("## Executable Rollback Commands")
        lines.append("")
        lines.append("```bash")
        lines.extend(payload["executable_commands"])
        lines.append("```")
        lines.append("")
        lines.append("## Snapshot Restoration Checklist")
        lines.append("")
        for item in payload.get("snapshot_restoration_checklist", []):
            lines.append(f"- [ ] {item}")
        lines.append("")

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="polo_migrate",
        description="Repeatable Legacy Polo PostgreSQL -> Odoo 18.0 Community ETL & Reconciliation CLI",
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--dry-run", action="store_true", help="Read-only pre-flight & dedup analysis (0 writes)")
    mode_group.add_argument("--apply", action="store_true", help="Idempotent Waves 1..14 migration load")
    mode_group.add_argument("--verify", action="store_true", help="Zero-tolerance reconciliation verification gate")
    mode_group.add_argument("--rollback-plan", action="store_true", help="Emit executable rollback manifest & checklist")

    parser.add_argument("--source-dsn", default=os.environ.get("SOURCE_PG_DSN", ""), help="Legacy Polo PostgreSQL DSN")
    parser.add_argument("--target-dsn", default=os.environ.get("TARGET_PG_DSN", ""), help="Target Odoo 18 PostgreSQL DSN")
    parser.add_argument("--odoo-url", default=os.environ.get("ODOO_URL", ""), help="Target Odoo 18 base URL")
    parser.add_argument("--odoo-db", default=os.environ.get("ODOO_DB", ""), help="Target Odoo 18 database name")
    parser.add_argument("--odoo-user", default=os.environ.get("ODOO_USER", ""), help="Target Odoo 18 RPC user")
    parser.add_argument("--odoo-password", default=os.environ.get("ODOO_PASSWORD", ""), help="Target Odoo 18 RPC password")
    parser.add_argument(
        "--dedup-policy",
        choices=("link-and-report", "merge"),
        default="link-and-report",
        help="Deduplication policy (default: link-and-report for 1:1 parity)",
    )
    parser.add_argument(
        "--recover-legacy-zero-app-secret",
        action="store_true",
        help="Explicitly allow recovering legacy SEC-02 all-zero APP_SECRET Yjs blobs and re-encrypting with TARGET_APP_SECRET",
    )
    parser.add_argument(
        "--output-dir",
        default="migration-reports",
        help="Directory for JSON + Markdown reports",
    )
    parser.add_argument(
        "--run-id",
        default=datetime.now(timezone.utc).strftime("mig_%Y%m%d_%H%M%S"),
        help="Deterministic migration run identifier",
    )
    return parser


def _load_optional_key(env_var: str) -> MasterKey | None:
    raw = os.environ.get(env_var, "")
    if not raw:
        return None
    return MasterKey.from_hex(raw, var_name=env_var)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    config = MigrationConfig(
        run_id=args.run_id,
        dedup_policy=args.dedup_policy,
        recover_legacy_zero_app_secret=args.recover_legacy_zero_app_secret,
        source_pii_key=_load_optional_key("SOURCE_PII_ENCRYPTION_MASTER_KEY"),
        target_pii_key=_load_optional_key("TARGET_PII_ENCRYPTION_MASTER_KEY"),
        source_app_secret=_load_optional_key("SOURCE_APP_SECRET"),
        target_app_secret=_load_optional_key("TARGET_APP_SECRET"),
        output_dir=Path(args.output_dir) if args.output_dir else None,
    )

    if args.rollback_plan:
        engine = MigrationEngine(
            source=InMemorySourceStore(),
            target=InMemoryTargetStore(),
            config=config,
        )
        plan = engine.generate_rollback_plan()
        print(json.dumps(plan, indent=2))
        return 0

    if not args.source_dsn:
        parser.error("--source-dsn (or SOURCE_PG_DSN) is required for --dry-run, --apply, and --verify.")

    source = PostgresSourceAdapter(args.source_dsn)
    target = OdooTargetAdapter(
        target_dsn=args.target_dsn or None,
        odoo_url=args.odoo_url or None,
        odoo_db=args.odoo_db or None,
        odoo_user=args.odoo_user or None,
        odoo_password=args.odoo_password or None,
        s2s_secret=os.environ.get("POLO_S2S_SECRET") or None,
    )
    engine = MigrationEngine(source=source, target=target, config=config)

    try:
        if args.dry_run:
            report = engine.run_dry_run()
            print(json.dumps(report, indent=2))
            return 0
        if args.apply:
            report = engine.run_apply()
            print(json.dumps(report, indent=2))
            return 0
        if args.verify:
            report = engine.run_verify()
            print(json.dumps(report, indent=2))
            return 0 if report["status"] == "PASS" else 2
    finally:
        source.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
