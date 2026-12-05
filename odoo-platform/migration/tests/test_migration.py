"""Comprehensive pytest verification suite for polo_migrate.py.

Verifies:
1. Exact 156-model catalog (149 active across Waves 1..14 + 7 archived dead + 13 micros columns).
2. Read-only --dry-run (0 writes to target; PII/Yjs/dedup/micros/dead-model reporting).
3. Deterministic Company & Contact deduplication (legal suffixes, webmail exclusion,
   tenant boundary, GDPR tombstone non-merge guard, link-and-report vs merge policies).
4. Exact 64-bit BigInt <-> Decimal micros conversion (0-micro precision at 2^63-1 scale).
5. Idempotent repeated --apply runs (zero duplicates on re-run) + PII & NDA/RBAC transforms.
6. SEC-02 fail-closed key validation + Yjs all-zero APP_SECRET detection & recovery.
7. --verify reconciliation gate passing on parity and FAILING loudly on row mismatch,
   1-micro drift, orphan FK, field drift, or cross-company ir.rule isolation leak.
8. --rollback-plan read-only manifest & checklist generation.
"""

from __future__ import annotations

import json
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

# Ensure migration root is importable regardless of pytest working directory
MIGRATION_ROOT = Path(__file__).resolve().parent.parent
if str(MIGRATION_ROOT) not in sys.path:
    sys.path.insert(0, str(MIGRATION_ROOT))

import polo_migrate
from etl.adapters import (
    PATH_B_SIDECAR_TABLES,
    InMemorySourceStore,
    InMemoryTargetStore,
    OdooTargetAdapter,
    build_sidecar_upsert_sql,
    is_path_b_sidecar_table,
)
from etl.catalog import ACTIVE_MODELS, DEAD_MODELS, MICROS_COLUMNS
from etl.crypto import (
    CryptoValidationError,
    MasterKey,
    detect_legacy_zero_key_yjs_blob,
    encrypt_legacy_zero_key_yjs_blob,
    sign_s2s_request,
)
from etl.dedup import (
    analyze_duplicates,
    normalize_company_name,
    normalize_domain,
    resolve_booking_slug_collisions,
)

SOURCE_PII_HEX = "11" * 32
TARGET_PII_HEX = "22" * 32
SOURCE_APP_HEX = "33" * 32
TARGET_APP_HEX = "44" * 32


def _build_realistic_source(
    *,
    include_zero_key_yjs: bool = True,
) -> tuple[InMemorySourceStore, bytes]:
    src_pii = MasterKey.from_hex(SOURCE_PII_HEX)
    src_app = MasterKey.from_hex(SOURCE_APP_HEX)
    yjs_plaintext = b"\x01\x02POLO-PROPOSAL-YJS-STATE-VECTOR-V1"
    yjs_zero_blob = encrypt_legacy_zero_key_yjs_blob(yjs_plaintext)
    yjs_normal_blob = src_app.encrypt_yjs_blob(b"NORMAL-YJS-DOC", "org-a")

    org_a_email_enc = src_pii.encrypt_pii_field("Claire.Moreau@Airbus.com", "org-a")
    org_a_phone_enc = src_pii.encrypt_pii_field("+33 6 12 34 56 78", "org-a")

    tables: dict[str, list[dict[str, Any]]] = {
        "orgs": [
            {"id": "org-a", "name": "Polo France SAS", "deleted_at": None},
            {"id": "org-b", "name": "Polo DACH GmbH", "deleted_at": None},
        ],
        "org_settings": [
            {"id": "os-a", "org_id": "org-a", "ai_cost_cap_daily_micros": 500_000_000, "deleted_at": None},
            {"id": "os-b", "org_id": "org-b", "ai_cost_cap_daily_micros": 250_000_000, "deleted_at": None},
        ],
        "roles": [
            {"id": "role-ro-bad", "org_id": "org-a", "name": "Read-only", "deleted_at": None},
            {"id": "role-admin", "org_id": "org-a", "name": "Admin", "deleted_at": None},
        ],
        "users": [
            {"id": "usr-1", "org_id": "org-a", "name": "Claire Moreau", "login": "claire@polo.eu", "deleted_at": None},
            {"id": "usr-2", "org_id": "org-b", "name": "Hans Weber", "login": "hans@polo.eu", "deleted_at": None},
        ],
        "user_roles": [
            {"id": "ur-1", "org_id": "org-a", "user_id": "usr-1", "role_id": "role-ro-bad", "deleted_at": None},
        ],
        "companies": [
            {
                "id": "comp-airbus-1",
                "org_id": "org-a",
                "name": "Airbus Defence SAS",
                "domain": "https://www.airbus.com/en",
                "account_tier": "key",
                "kam_status": "active",
                "created_at": "2024-01-10T00:00:00Z",
                "deleted_at": None,
            },
            {
                "id": "comp-airbus-dup",
                "org_id": "org-a",
                "name": "Airbus Defence S.A.",
                "domain": "airbus.com",
                "account_tier": "standard",
                "kam_status": "identified",
                "created_at": "2025-02-15T00:00:00Z",
                "deleted_at": None,
            },
            {
                "id": "comp-airbus-orgb",
                "org_id": "org-b",
                "name": "Airbus Defence GmbH",
                "domain": "airbus.com",
                "account_tier": "standard",
                "kam_status": "identified",
                "created_at": "2024-06-01T00:00:00Z",
                "deleted_at": None,
            },
        ],
        "contacts": [
            {
                "id": "ct-1",
                "org_id": "org-a",
                "company_id": "comp-airbus-1",
                "name": "Claire Moreau",
                "email": org_a_email_enc,
                "phone": org_a_phone_enc,
                "created_at": "2024-02-01T00:00:00Z",
                "deleted_at": None,
            },
            {
                "id": "ct-2-dup",
                "org_id": "org-a",
                "company_id": "comp-airbus-dup",
                "name": "Claire Moreau (dup)",
                "email": "claire.moreau@airbus.com",  # unbackfilled plaintext duplicate!
                "phone": None,
                "created_at": "2025-03-01T00:00:00Z",
                "deleted_at": None,
            },
            {
                "id": "ct-3-gdpr",
                "org_id": "org-a",
                "company_id": "comp-airbus-1",
                "name": "Erased Subject",
                "email": "erased+991@erased.invalid",
                "phone": None,
                "notes": "[erased]",
                "created_at": "2024-05-01T00:00:00Z",
                "deleted_at": "2026-01-12T00:00:00Z",
            },
        ],
        "opportunities": [
            {
                "id": "opp-1",
                "org_id": "org-a",
                "company_id": "comp-airbus-1",
                "code": "OPP-0142",
                "name": "Airbus Zero-Trust Sovereign Cloud",
                "value_micros": 2_450_000_500_001,  # exact sub-cent micros!
                "deleted_at": None,
            },
            {
                "id": "opp-2",
                "org_id": "org-b",
                "company_id": "comp-airbus-orgb",
                "code": "OPP-0201",
                "name": "DACH Archived Tender",
                "value_micros": 980_000_000_000,
                "deleted_at": "2026-08-01T00:00:00Z",  # soft-deleted -> active=False
            },
        ],
        "bid_scores": [
            {
                "id": "bs-1",
                "org_id": "org-a",
                "opportunity_id": "opp-1",
                "total_score": 84,
                "verdict": "bid",
                "deleted_at": None,
            }
        ],
        "kam_initiatives": [
            {
                "id": "kam-1",
                "org_id": "org-a",
                "company_id": "comp-airbus-1",
                "title": "Sovereign GenAI Copilot",
                "stage": "initiative",
                "estimated_value_micros": 1_400_000_000_000,
                "deleted_at": None,
            }
        ],
        "bid_documents": [
            {
                "id": "bdoc-1",
                "org_id": "org-a",
                "opportunity_id": "opp-1",
                "name": "CCTP_ZeroTrust.pdf",
                "metadata": {"ndaTier": "D"},
                "deleted_at": None,
            }
        ],
        "booking_pages": [
            {"id": "bp-1", "org_id": "org-a", "slug": "discovery", "created_at": "2024-01-01T00:00:00Z", "deleted_at": None},
            {"id": "bp-2", "org_id": "org-b", "slug": "discovery", "created_at": "2025-01-01T00:00:00Z", "deleted_at": None},
        ],
        "yjs_documents": (
            [
                {"id": "yjs-1", "org_id": "org-a", "ydoc_binary": yjs_zero_blob, "deleted_at": None},
                {"id": "yjs-2", "org_id": "org-a", "ydoc_binary": yjs_normal_blob, "deleted_at": None},
            ]
            if include_zero_key_yjs
            else [{"id": "yjs-2", "org_id": "org-a", "ydoc_binary": yjs_normal_blob, "deleted_at": None}]
        ),
        "audit_log": [
            {"id": "aud-1", "org_id": "org-a", "action": "opportunity.create", "deleted_at": None},
        ],
        # Dead model with historical row -> reported & quarantined in Wave 0, NEVER loaded to Odoo
        "dust_runs": [
            {"id": "dr-legacy-1", "org_id": "org-a", "cost_micros": 42_000},
        ],
    }

    return InMemorySourceStore(tables), yjs_plaintext


def test_catalog_covers_all_156_prisma_models_and_13_micros_columns() -> None:
    assert len(ACTIVE_MODELS) == 149
    assert len(DEAD_MODELS) == 7
    assert len(ACTIVE_MODELS) + len(DEAD_MODELS) == 156
    assert len(MICROS_COLUMNS) == 13
    assert sum(1 for c in MICROS_COLUMNS if c.active) == 12
    assert ACTIVE_MODELS[-1].prisma_model == "AuditLog"
    assert ACTIVE_MODELS[-1].wave == 14


def test_exact_64bit_micros_decimal_parity() -> None:
    # Exact sub-cent and negative values
    assert polo_migrate.micros_to_decimal_revenue(2_450_000_500_001) == Decimal("2450000.500001")
    assert polo_migrate.decimal_to_micros(Decimal("2450000.500001")) == 2_450_000_500_001
    assert polo_migrate.micros_to_decimal_revenue(-1) == Decimal("-0.000001")

    # Max signed 64-bit integer: IEEE-754 float64 would corrupt the bottom ~11 bits,
    # whereas Decimal preserves every single micro with 0 drift!
    max_i64 = (1 << 63) - 1  # 9,223,372,036,854,775,807
    dec = polo_migrate.micros_to_decimal_revenue(max_i64)
    assert dec == Decimal("9223372036854.775807")
    assert polo_migrate.decimal_to_micros(dec) == max_i64

    with pytest.raises(OverflowError):
        polo_migrate.micros_to_decimal_revenue(max_i64 + 1)


def test_dry_run_performs_zero_target_writes_and_emits_reports(tmp_path: Path) -> None:
    source, _ = _build_realistic_source(include_zero_key_yjs=True)
    target = InMemoryTargetStore()
    cfg = polo_migrate.MigrationConfig(
        run_id="test_dry_001",
        dedup_policy="link-and-report",
        source_pii_key=MasterKey.from_hex(SOURCE_PII_HEX),
        output_dir=tmp_path,
    )
    engine = polo_migrate.MigrationEngine(source=source, target=target, config=cfg)

    report = engine.run_dry_run()

    # Non-negotiable: dry-run MUST NOT write a single byte to target!
    assert target.write_operations == 0
    assert report["status"] == "PASS"
    assert report["summary"]["active_models_cataloged"] == 149
    assert report["summary"]["dead_models_archived"] == 7
    assert report["summary"]["monetary_micros_columns_checked"] == 13
    assert report["summary"]["company_duplicate_clusters"] == 1
    assert report["summary"]["contact_duplicate_clusters"] == 1
    assert report["summary"]["booking_slug_collisions"] == 1
    assert report["summary"]["pii_encrypted_rows"] == 1
    assert report["summary"]["pii_plaintext_unbackfilled_rows"] == 1
    assert report["summary"]["gdpr_tombstones_detected"] == 1
    assert report["summary"]["yjs_zero_key_sec02_rows"] == 1
    assert report["rbac_audit"]["duplicate_readonly_roles_found"] == 1
    assert report["rbac_audit"]["affected_users_migrated_to_clean_readonly"] == 1

    # Verify both JSON & Markdown dry-run reports were written cleanly
    assert (tmp_path / "dry-run-test_dry_001.json").exists()
    assert (tmp_path / "dry-run-test_dry_001.md").exists()


def test_deduplication_normalization_guards_and_policies() -> None:
    assert normalize_company_name("Airbus Defence SAS") == "airbus defence"
    assert normalize_company_name("Airbus Defence S.A.") == "airbus defence s a" or normalize_company_name("Airbus Defence SA") == "airbus defence"
    assert normalize_company_name("Acme Corp LLC") == "acme"
    assert normalize_domain("https://www.Airbus.com/fr/contact") == "airbus.com"
    assert normalize_domain("user@gmail.com") is None
    assert normalize_domain("outlook.com") is None

    companies = [
        {"id": "c1", "org_id": "org-a", "name": "Airbus Defence SAS", "domain": "airbus.com", "account_tier": "key", "created_at": "2024-01-01"},
        {"id": "c2", "org_id": "org-a", "name": "Airbus Defence Inc", "domain": "https://www.airbus.com", "account_tier": "standard", "created_at": "2025-01-01"},
        # Cross-tenant company with same domain MUST NEVER be merged with org-a!
        {"id": "c3", "org_id": "org-b", "name": "Airbus Defence GmbH", "domain": "airbus.com", "account_tier": "standard", "created_at": "2024-01-01"},
    ]
    contacts = [
        {"id": "k1", "org_id": "org-a", "email_hash": "hash-abc", "gdpr_erased": False, "created_at": "2024-01-01"},
        {"id": "k2", "org_id": "org-a", "email_hash": "hash-abc", "gdpr_erased": False, "created_at": "2025-01-01"},
        # Cross-tenant same hash MUST NOT cluster
        {"id": "k3", "org_id": "org-b", "email_hash": "hash-abc", "gdpr_erased": False, "created_at": "2024-01-01"},
        # GDPR erased tombstones MUST NEVER cluster/merge
        {"id": "k4", "org_id": "org-a", "email_hash": "hash-abc", "gdpr_erased": True, "created_at": "2024-01-02"},
    ]

    link_res = analyze_duplicates(companies, contacts, policy="link-and-report")
    assert len(link_res.company_clusters) == 1
    assert link_res.company_clusters[0].survivor_uuid == "c1"
    assert link_res.company_clusters[0].member_uuids == ["c1", "c2"]
    assert link_res.company_alias_map == {}  # link-and-report preserves 1:1 rows
    assert link_res.legacy_account_key_map[("org-a", "airbus.com")] == "c1"
    assert link_res.legacy_account_key_map[("org-b", "airbus.com")] == "c3"

    merge_res = analyze_duplicates(companies, contacts, policy="merge")
    assert merge_res.company_alias_map == {"c2": "c1"}
    assert merge_res.contact_alias_map == {"k2": "k1"}
    assert "k4" not in merge_res.contact_alias_map  # GDPR tombstone untouched

    resolved_bp, collisions = resolve_booking_slug_collisions(
        [
            {"id": "b1", "org_id": "org-a", "slug": "demo", "created_at": "2024-01-01"},
            {"id": "b2", "org_id": "org-b", "slug": "demo", "created_at": "2025-01-01"},
        ]
    )
    assert len(collisions) == 1
    assert {b["slug"] for b in resolved_bp} == {"demo", "demo-orgb"}


def test_fail_closed_crypto_and_yjs_zero_key_recovery() -> None:
    # SEC-02: all-zero, empty, short, whitespace, and placeholder keys MUST fail closed
    for bad in ("", "abcd", "0" * 64, "change-me-in-production", f"{TARGET_PII_HEX}\n", "z" * 64):
        with pytest.raises(CryptoValidationError):
            MasterKey.from_hex(bad, var_name="TEST_KEY")

    # S2S signing fails closed on weak secret and produces canonical sha256= header on valid secret
    with pytest.raises(CryptoValidationError):
        sign_s2s_request("change-me-in-production", "POST", "/polo/internal/v1/etl/batch-upsert", b"{}")
    headers = sign_s2s_request("a" * 40, "POST", "/polo/internal/v1/etl/batch-upsert", b"{}", timestamp=1_700_000_000)
    assert headers["X-Polo-S2S-Timestamp"] == "1700000000"
    assert headers["X-Polo-S2S-Signature"].startswith("sha256=")

    # Zero-key Yjs blob MUST fail when recovery flag is False
    source, expected_yjs_pt = _build_realistic_source(include_zero_key_yjs=True)
    target_fail = InMemoryTargetStore()
    cfg_no_recover = polo_migrate.MigrationConfig(
        run_id="yjs_fail",
        recover_legacy_zero_app_secret=False,
        source_pii_key=MasterKey.from_hex(SOURCE_PII_HEX),
        target_pii_key=MasterKey.from_hex(TARGET_PII_HEX),
        source_app_secret=MasterKey.from_hex(SOURCE_APP_HEX),
        target_app_secret=MasterKey.from_hex(TARGET_APP_HEX),
    )
    with pytest.raises(CryptoValidationError, match="all-zero APP_SECRET"):
        polo_migrate.MigrationEngine(source=source, target=target_fail, config=cfg_no_recover).run_apply()

    # With explicit --recover-legacy-zero-app-secret, recovers & re-encrypts cleanly under HKDF target key
    target_ok = InMemoryTargetStore()
    cfg_recover = polo_migrate.MigrationConfig(
        run_id="yjs_ok",
        recover_legacy_zero_app_secret=True,
        source_pii_key=MasterKey.from_hex(SOURCE_PII_HEX),
        target_pii_key=MasterKey.from_hex(TARGET_PII_HEX),
        source_app_secret=MasterKey.from_hex(SOURCE_APP_HEX),
        target_app_secret=MasterKey.from_hex(TARGET_APP_HEX),
    )
    apply_report = polo_migrate.MigrationEngine(source=source, target=target_ok, config=cfg_recover).run_apply()
    assert apply_report["summary"]["yjs_blobs_recovered_from_zero_key"] == 1
    assert apply_report["summary"]["yjs_blobs_reencrypted"] == 2

    migrated_yjs = {
        r["legacy_uuid"]: r for r in target_ok.fetch_rows("polo_yjs_documents", prisma_model="YjsDocument")
    }
    new_blob = migrated_yjs["yjs-1"]["ydoc_binary"]
    assert not detect_legacy_zero_key_yjs_blob(new_blob)
    decrypted = MasterKey.from_hex(TARGET_APP_HEX).decrypt_yjs_blob(new_blob, org_uuid="org-a")
    assert decrypted == expected_yjs_pt


def test_idempotent_apply_repeat_produces_zero_duplicates_and_passes_verify(tmp_path: Path) -> None:
    source, _ = _build_realistic_source(include_zero_key_yjs=True)
    target = InMemoryTargetStore()
    cfg = polo_migrate.MigrationConfig(
        run_id="idem_001",
        dedup_policy="link-and-report",
        recover_legacy_zero_app_secret=True,
        source_pii_key=MasterKey.from_hex(SOURCE_PII_HEX),
        target_pii_key=MasterKey.from_hex(TARGET_PII_HEX),
        source_app_secret=MasterKey.from_hex(SOURCE_APP_HEX),
        target_app_secret=MasterKey.from_hex(TARGET_APP_HEX),
        output_dir=tmp_path,
    )
    engine = polo_migrate.MigrationEngine(source=source, target=target, config=cfg)

    # First --apply run
    run1 = engine.run_apply()
    assert run1["summary"]["total_created"] > 0
    assert run1["summary"]["total_updated"] == 0

    # Second --apply run -> ZERO duplicates created!
    run2 = engine.run_apply()
    assert run2["summary"]["total_created"] == 0
    assert run2["summary"]["total_updated"] == run1["summary"]["total_created"]

    # Verify PII rotation, GDPR NULL tombstone, NDA Tier-D promotion, & Read-only cleanup
    contacts = {r["legacy_uuid"]: r for r in target.fetch_rows("res_partner", prisma_model="Contact")}
    target_pii = MasterKey.from_hex(TARGET_PII_HEX)
    assert target_pii.decrypt_pii_field(contacts["ct-1"]["email_enc"], "org-a") == "Claire.Moreau@Airbus.com"
    assert contacts["ct-1"]["email_hash"] == contacts["ct-2-dup"]["email_hash"]
    assert contacts["ct-3-gdpr"]["email_enc"] is None
    assert contacts["ct-3-gdpr"]["email_hash"] is None
    assert contacts["ct-3-gdpr"]["active"] is False
    assert contacts["ct-3-gdpr"]["gdpr_erased"] is True

    bdocs = target.fetch_rows("polo_bid_document", prisma_model="BidDocument")
    assert bdocs[0]["nda_tier"] == "D"

    roles = {r["legacy_uuid"]: r for r in target.fetch_rows("polo_rbac_role", prisma_model="Role")}
    assert roles["role-ro-bad"]["name"] == "Read-Only"

    # Dead model `dust_runs` MUST NOT exist in target
    assert target.fetch_rows("ARCHIVE") == []

    # Full --verify passes with 0 discrepancies
    verify = engine.run_verify()
    assert verify["status"] == "PASS"
    assert verify["summary"]["row_count_mismatches"] == 0
    assert verify["summary"]["monetary_micros_mismatches"] == 0
    assert verify["summary"]["orphan_fk_violations"] == 0
    assert verify["summary"]["tenant_isolation_leaks"] == 0
    assert verify["summary"]["field_diff_failures"] == 0


def test_verify_detects_micros_drift_row_mismatch_orphans_and_isolation_leaks() -> None:
    source, _ = _build_realistic_source(include_zero_key_yjs=False)
    target = InMemoryTargetStore()
    cfg = polo_migrate.MigrationConfig(
        run_id="verify_fail_checks",
        source_pii_key=MasterKey.from_hex(SOURCE_PII_HEX),
        target_pii_key=MasterKey.from_hex(TARGET_PII_HEX),
        source_app_secret=MasterKey.from_hex(SOURCE_APP_HEX),
        target_app_secret=MasterKey.from_hex(TARGET_APP_HEX),
    )
    engine = polo_migrate.MigrationEngine(source=source, target=target, config=cfg)
    engine.run_apply()
    assert engine.run_verify()["status"] == "PASS"

    # 1. Inject 1-micro drift -> MUST FAIL reconciliation!
    target._tables["crm_lead"][("org-a", "opp-1")]["value_micros"] += 1
    res_micro = engine.run_verify()
    assert res_micro["status"] == "FAIL"
    assert res_micro["summary"]["monetary_micros_mismatches"] == 1
    assert res_micro["summary"]["field_diff_failures"] >= 1
    target._tables["crm_lead"][("org-a", "opp-1")]["value_micros"] -= 1

    # 2. Inject orphan FK -> MUST FAIL!
    target._tables["polo_bid_score"][("org-a", "bs-1")]["opportunity_id"] = "opp-does-not-exist"
    res_orphan = engine.run_verify()
    assert res_orphan["status"] == "FAIL"
    assert res_orphan["summary"]["orphan_fk_violations"] == 1
    target._tables["polo_bid_score"][("org-a", "bs-1")]["opportunity_id"] = "opp-1"

    # 3. Inject cross-company ir.rule isolation leak -> MUST FAIL!
    target.simulate_isolation_leak = True
    res_leak = engine.run_verify()
    assert res_leak["status"] == "FAIL"
    assert res_leak["summary"]["tenant_isolation_leaks"] > 0
    target.simulate_isolation_leak = False

    # 4. Inject missing target row -> MUST FAIL!
    removed = target._tables["crm_lead"].pop(("org-b", "opp-2"))
    res_count = engine.run_verify()
    assert res_count["status"] == "FAIL"
    assert res_count["summary"]["row_count_mismatches"] == 1
    target._tables["crm_lead"][("org-b", "opp-2")] = removed
    assert engine.run_verify()["status"] == "PASS"


def test_rollback_plan_cli_emits_manifest_and_checklist(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = polo_migrate.main(
        [
            "--rollback-plan",
            "--run-id",
            "mig_test_rb",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["mode"] == "rollback-plan"
    assert parsed["read_only_plan"] is True
    assert len(parsed["reverse_wave_cleanup_order"]) == 14
    assert len(parsed["executable_commands"]) >= 5
    assert len(parsed["snapshot_restoration_checklist"]) >= 5
    assert (tmp_path / "rollback-plan-mig_test_rb.json").exists()
    assert (tmp_path / "rollback-plan-mig_test_rb.md").exists()


def test_path_b_sidecar_detection_and_sql_parameter_generation() -> None:
    assert PATH_B_SIDECAR_TABLES == frozenset(
        {"polo_yjs_documents", "polo_yjs_updates", "polo_vector_embeddings"}
    )
    for tbl in ("polo_yjs_documents", "polo_yjs_updates", "polo_vector_embeddings"):
        assert is_path_b_sidecar_table(tbl) is True
    for orm_tbl in ("crm_lead", "res_partner", "polo_bid_fact", "polo_audit_log"):
        assert is_path_b_sidecar_table(orm_tbl) is False

    # 1. polo_yjs_documents -> ydoc_binary strictly BYTEA (bytes) + ON CONFLICT (company_id, legacy_uuid)
    yjs_doc_sql, yjs_doc_params = build_sidecar_upsert_sql(
        "polo_yjs_documents",
        7,
        {
            "legacy_uuid": "yjs-doc-001",
            "entity_type": "proposal",
            "entity_id": "prop-1",
            "field_key": "body",
            "ydoc_binary": bytearray(b"\x01\x02\x03ENCRYPTED-YJS"),
            "version": 4,
            "recovered_from_zero_key": True,
            "active": True,
        },
    )
    assert 'INSERT INTO "polo_yjs_documents"' in yjs_doc_sql
    assert "ON CONFLICT (company_id, legacy_uuid) DO UPDATE SET" in yjs_doc_sql
    assert '"ydoc_binary" = EXCLUDED."ydoc_binary"' in yjs_doc_sql
    assert yjs_doc_params[0] == 7
    assert yjs_doc_params[1] == "yjs-doc-001"
    assert isinstance(yjs_doc_params[2], bytes)
    assert yjs_doc_params[2] == b"\x01\x02\x03ENCRYPTED-YJS"

    # 2. polo_yjs_updates -> update_binary strictly BYTEA (bytes)
    yjs_upd_sql, yjs_upd_params = build_sidecar_upsert_sql(
        "polo_yjs_updates",
        7,
        {
            "legacy_uuid": "yjs-upd-001",
            "ydoc_id": "yjs-doc-001",
            "client_id": "client-42",
            "update_binary": memoryview(b"\xaa\xbbDELTA-BYTES"),
            "active": True,
        },
    )
    assert 'INSERT INTO "polo_yjs_updates"' in yjs_upd_sql
    assert "ON CONFLICT (company_id, legacy_uuid) DO UPDATE SET" in yjs_upd_sql
    assert '"update_binary" = EXCLUDED."update_binary"' in yjs_upd_sql
    assert isinstance(yjs_upd_params[2], bytes)
    assert yjs_upd_params[2] == b"\xaa\xbbDELTA-BYTES"

    # 3. polo_vector_embeddings -> source_model + pgvector formatted embedding
    vec_sql, vec_params = build_sidecar_upsert_sql(
        "polo_vector_embeddings",
        7,
        {
            "legacy_uuid": "emb-ref-001",
            "_source_prisma_model": "ReferenceEmbedding",
            "embedding": [0.25, -0.5, 0.75],
            "model": "embed-multilingual-v3.0",
            "content_hash": "a" * 64,
        },
    )
    assert 'INSERT INTO "polo_vector_embeddings"' in vec_sql
    assert "ON CONFLICT (company_id, legacy_uuid) DO UPDATE SET" in vec_sql
    assert '"source_model" = EXCLUDED."source_model"' in vec_sql
    assert '"embedding" = EXCLUDED."embedding"' in vec_sql
    assert vec_params[0] == 7
    assert vec_params[1] == "emb-ref-001"
    assert vec_params[2] == "ReferenceEmbedding"
    assert vec_params[3] == "[0.25,-0.5,0.75]"

    with pytest.raises(ValueError, match="not a recognized Path-B sidecar table"):
        build_sidecar_upsert_sql("crm_lead", 7, {"legacy_uuid": "opp-1"})
    with pytest.raises(ValueError, match="Missing legacy_uuid"):
        build_sidecar_upsert_sql("polo_yjs_documents", 7, {"ydoc_binary": b"abc"})


def test_odoo_target_adapter_routes_path_b_sidecars_directly_to_postgres(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx

    # Guardrail: Path-B sidecars MUST NEVER call Odoo ORM /polo/internal/v1/etl/batch-upsert!
    def _forbid_orm_http(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Path-B sidecar table must bypass Odoo ORM HTTP endpoint!")

    monkeypatch.setattr(httpx, "post", _forbid_orm_http)

    class _FakeCursor:
        def __init__(self, row: dict[str, Any] | None = None, rows: list[dict[str, Any]] | None = None) -> None:
            self._row = row
            self._rows = rows or []

        def fetchone(self) -> dict[str, Any] | None:
            return self._row

        def fetchall(self) -> list[dict[str, Any]]:
            return list(self._rows)

    class _FakePGConn:
        def __init__(self) -> None:
            self.executed: list[tuple[str, Any]] = []
            self._seen_keys: dict[tuple[str, int, str], int] = {}
            self._seq = 100

        def execute(self, sql: str, params: Any = None) -> _FakeCursor:
            self.executed.append((sql.strip(), params))
            normalized = " ".join(sql.split())
            if normalized.startswith("SELECT id FROM res_company WHERE legacy_uuid"):
                if params == ("org-a",):
                    return _FakeCursor(row={"id": 42})
                return _FakeCursor(row=None)
            if "FROM information_schema.tables" in normalized:
                return _FakeCursor(
                    rows=[
                        {"table_name": "polo_yjs_documents"},
                        {"table_name": "polo_yjs_updates"},
                        {"table_name": "polo_vector_embeddings"},
                    ]
                )
            if "FROM information_schema.columns" in normalized:
                tbl = params[0]
                cols_by_table = {
                    "polo_yjs_documents": ["id", "company_id", "legacy_uuid", "ydoc_binary", "active", "updated_at"],
                    "polo_yjs_updates": ["id", "company_id", "legacy_uuid", "update_binary", "ydoc_id", "active", "updated_at"],
                    "polo_vector_embeddings": [
                        "id",
                        "company_id",
                        "legacy_uuid",
                        "source_model",
                        "entity_type",
                        "entity_id",
                        "model",
                        "dim",
                        "content_hash",
                        "embedding",
                        "updated_at",
                    ],
                }
                return _FakeCursor(rows=[{"column_name": c} for c in cols_by_table.get(tbl, [])])
            if normalized.startswith('INSERT INTO "'):
                tbl = normalized.split('"')[1]
                key = (tbl, int(params[0]), str(params[1]))
                if key in self._seen_keys:
                    return _FakeCursor(row={"id": self._seen_keys[key], "inserted": False})
                self._seq += 1
                self._seen_keys[key] = self._seq
                return _FakeCursor(row={"id": self._seq, "inserted": True})
            return _FakeCursor(row={"ok": 1})

    fake_conn = _FakePGConn()
    adapter = OdooTargetAdapter(
        target_dsn="postgresql://stub:stub@localhost/polo_odoo",
        odoo_url="http://odoo:8069",
        s2s_secret="a" * 40,
    )
    adapter._pg_conn = fake_conn

    # 1. YjsDocument -> INSERT INTO "polo_yjs_documents" with BYTEA bytes
    res_doc_1 = adapter.upsert_batch(
        odoo_model="polo_yjs_documents",
        target_table="polo_yjs_documents",
        company_uuid="org-a",
        records=[{"legacy_uuid": "yjs-1", "company_uuid": "org-a", "ydoc_binary": b"\x00\xffDOC", "active": True}],
    )
    assert res_doc_1["created"] == 1
    assert res_doc_1["updated"] == 0
    assert "yjs-1" in res_doc_1["id_map"]

    # Re-run same row -> idempotent UPDATE (created=0, updated=1)
    res_doc_2 = adapter.upsert_batch(
        odoo_model="polo_yjs_documents",
        target_table="polo_yjs_documents",
        company_uuid="org-a",
        records=[{"legacy_uuid": "yjs-1", "company_uuid": "org-a", "ydoc_binary": b"\x00\xffDOC2", "active": True}],
    )
    assert res_doc_2["created"] == 0
    assert res_doc_2["updated"] == 1
    assert res_doc_2["id_map"]["yjs-1"] == res_doc_1["id_map"]["yjs-1"]

    # 2. YjsUpdate -> INSERT INTO "polo_yjs_updates" with BYTEA bytes
    res_upd = adapter.upsert_batch(
        odoo_model="polo_yjs_updates",
        target_table="polo_yjs_updates",
        company_uuid="org-a",
        records=[{"legacy_uuid": "upd-1", "company_uuid": "org-a", "ydoc_id": "yjs-1", "update_binary": b"\x10\x20UPD"}],
    )
    assert res_upd["created"] == 1

    # 3. VectorEmbedding -> INSERT INTO "polo_vector_embeddings" with source_model + pgvector string
    res_vec = adapter.upsert_batch(
        odoo_model="polo_vector_embeddings",
        target_table="polo_vector_embeddings",
        company_uuid="org-a",
        records=[
            {
                "legacy_uuid": "vec-1",
                "company_uuid": "org-a",
                "_source_prisma_model": "RequirementEmbedding",
                "embedding": [0.1, 0.2, 0.3],
            }
        ],
    )
    assert res_vec["created"] == 1

    inserts = [(sql, params) for sql, params in fake_conn.executed if sql.startswith('INSERT INTO "')]
    assert len(inserts) == 4
    # Verify resolved company_id=42 and strict BYTEA / pgvector parameter types
    assert inserts[0][1][0] == 42 and isinstance(inserts[0][1][2], bytes)
    assert inserts[2][1][0] == 42 and isinstance(inserts[2][1][2], bytes)
    assert inserts[3][1][0] == 42 and "RequirementEmbedding" in inserts[3][1] and "[0.1,0.2,0.3]" in inserts[3][1]
    for sql, _ in inserts:
        assert "ON CONFLICT (company_id, legacy_uuid) DO UPDATE SET" in sql

    # 4. Fail loud when --target-dsn is NOT configured for a Path-B sidecar table
    adapter_no_dsn = OdooTargetAdapter(odoo_url="http://odoo:8069", s2s_secret="a" * 40)
    with pytest.raises(RuntimeError, match="requires --target-dsn"):
        adapter_no_dsn.upsert_batch(
            odoo_model="polo_yjs_documents",
            target_table="polo_yjs_documents",
            company_uuid="org-a",
            records=[{"legacy_uuid": "yjs-1", "ydoc_binary": b"x"}],
        )

