"""Deterministic Company & Contact deduplication analyzer, BookingPage slug collision
resolver, and legacy RBAC role-collision auditor.

Matches docs/odoo-architecture/MIGRATION_AND_CUTOVER_PLAN.md Section 3.1 verbatim:
- Company normalization: Unicode NFKC -> lowercase -> strip legal suffixes -> collapse whitespace.
- Domain normalization: lowercase -> strip scheme/www/path/port -> exclude public webmail domains.
- Contact deduplication: per-company HMAC-SHA256 `email_hash`.
- Hard Safety Guard: GDPR-erased tombstones and cross-tenant records are NEVER merged.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Literal

DedupPolicy = Literal["link-and-report", "merge"]

LEGAL_SUFFIXES = frozenset(
    {
        "inc",
        "incorporated",
        "llc",
        "ltd",
        "limited",
        "sas",
        "sa",
        "gmbh",
        "sarl",
        "corp",
        "corporation",
        "plc",
        "bv",
        "ag",
        "srl",
        "sl",
        "spa",
        "nv",
    }
)

PUBLIC_WEBMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "yahoo.com",
        "yahoo.fr",
        "icloud.com",
        "me.com",
        "protonmail.com",
        "proton.me",
        "orange.fr",
        "wanadoo.fr",
        "free.fr",
        "gmx.de",
        "web.de",
    }
)

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def normalize_company_name(raw_name: str | None) -> str:
    """NFKC -> lowercase -> collapse non-alphanumeric -> strip trailing legal entity suffixes."""
    if not raw_name:
        return ""
    text = unicodedata.normalize("NFKC", str(raw_name)).strip().lower()
    tokens = [tok for tok in _NON_ALNUM_RE.split(text) if tok]
    while len(tokens) > 1 and tokens[-1] in LEGAL_SUFFIXES:
        tokens.pop()
    return " ".join(tokens)


def normalize_domain(raw_domain: str | None) -> str | None:
    """Normalize company web domain; returns None for empty or public webmail domains."""
    if not raw_domain:
        return None
    val = unicodedata.normalize("NFKC", str(raw_domain)).strip().lower()
    if "@" in val:
        val = val.split("@", 1)[1]
    val = re.sub(r"^https?://", "", val)
    val = val.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    val = val.split(":", 1)[0]
    if val.startswith("www."):
        val = val[4:]
    val = val.strip(".")
    if not val or "." not in val or val in PUBLIC_WEBMAIL_DOMAINS:
        return None
    return val


class _UnionFind:
    def __init__(self, items: list[str]) -> None:
        self.parent = {x: x for x in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


@dataclass
class DuplicateCluster:
    entity_type: Literal["company", "contact"]
    org_id: str
    survivor_uuid: str
    member_uuids: list[str]
    match_reason: str


@dataclass
class DedupAnalysis:
    policy: DedupPolicy
    company_clusters: list[DuplicateCluster] = field(default_factory=list)
    contact_clusters: list[DuplicateCluster] = field(default_factory=list)
    # Maps (org_id, normalized_key_or_domain_or_slug) -> canonical Company legacy_uuid
    legacy_account_key_map: dict[tuple[str, str], str] = field(default_factory=dict)
    # Populated in policy="merge": alias_uuid -> survivor_uuid
    company_alias_map: dict[str, str] = field(default_factory=dict)
    contact_alias_map: dict[str, str] = field(default_factory=dict)


def _company_survivor_sort_key(row: dict[str, Any]) -> tuple[int, int, str, str]:
    """Select canonical survivor: active first, non-standard/KAM tier preferred, then oldest created_at."""
    is_deleted = 1 if row.get("deleted_at") else 0
    tier = str(row.get("account_tier") or "standard").lower()
    kam_status = str(row.get("kam_status") or "identified").lower()
    has_kam_priority = 0 if (tier != "standard" or kam_status != "identified") else 1
    created_at = str(row.get("created_at") or "9999-12-31T23:59:59Z")
    return (is_deleted, has_kam_priority, created_at, str(row.get("id") or ""))


def _contact_survivor_sort_key(row: dict[str, Any]) -> tuple[int, str, str]:
    is_deleted = 1 if row.get("deleted_at") else 0
    created_at = str(row.get("created_at") or "9999-12-31T23:59:59Z")
    return (is_deleted, created_at, str(row.get("id") or ""))


def analyze_duplicates(
    companies: list[dict[str, Any]],
    contacts: list[dict[str, Any]],
    *,
    policy: DedupPolicy = "link-and-report",
) -> DedupAnalysis:
    """Run deterministic per-tenant deduplication analysis across Companies and Contacts.

    Guarantees:
    - Cross-tenant rows (different `org_id`) are NEVER clustered or merged.
    - GDPR-erased tombstones (`gdpr_erased=True`) are NEVER clustered or merged.
    """
    result = DedupAnalysis(policy=policy)

    # --- 1. Companies (scoped strictly per org_id) ---
    companies_by_org: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in companies:
        org_id = str(row.get("org_id") or "")
        if not org_id:
            continue
        companies_by_org[org_id].append(row)

    for org_id, org_rows in companies_by_org.items():
        by_id = {str(r["id"]): r for r in org_rows}
        uf = _UnionFind(list(by_id.keys()))
        name_buckets: dict[str, list[str]] = defaultdict(list)
        domain_buckets: dict[str, list[str]] = defaultdict(list)
        reasons: dict[tuple[str, str], str] = {}

        for row in org_rows:
            cid = str(row["id"])
            if row.get("gdpr_erased"):
                continue
            norm_name = normalize_company_name(row.get("name"))
            norm_dom = normalize_domain(row.get("domain") or row.get("website"))
            if norm_name:
                name_buckets[norm_name].append(cid)
            if norm_dom:
                domain_buckets[norm_dom].append(cid)

        for norm_name, ids in name_buckets.items():
            for other in ids[1:]:
                uf.union(ids[0], other)
                reasons[(ids[0], other)] = f"norm_name:{norm_name}"
        for norm_dom, ids in domain_buckets.items():
            for other in ids[1:]:
                uf.union(ids[0], other)
                reasons[(ids[0], other)] = f"norm_domain:{norm_dom}"

        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for cid, row in by_id.items():
            groups[uf.find(cid)].append(row)

        for members in groups.values():
            ordered = sorted(members, key=_company_survivor_sort_key)
            survivor = ordered[0]
            survivor_id = str(survivor["id"])

            # Populate canonical account-key lookup map for un-FK'd legacy slugs/names/domains
            for m in ordered:
                norm_name = normalize_company_name(m.get("name"))
                norm_dom = normalize_domain(m.get("domain") or m.get("website"))
                slug = str(m.get("slug") or m.get("account_key") or "").strip().lower()
                if norm_name:
                    result.legacy_account_key_map[(org_id, norm_name)] = survivor_id
                if norm_dom:
                    result.legacy_account_key_map[(org_id, norm_dom)] = survivor_id
                if slug:
                    result.legacy_account_key_map[(org_id, slug)] = survivor_id

            if len(ordered) > 1:
                member_ids = [str(m["id"]) for m in ordered]
                match_reason = next(
                    (
                        r
                        for (a, b), r in reasons.items()
                        if a in member_ids and b in member_ids
                    ),
                    "normalized_key",
                )
                result.company_clusters.append(
                    DuplicateCluster(
                        entity_type="company",
                        org_id=org_id,
                        survivor_uuid=survivor_id,
                        member_uuids=member_ids,
                        match_reason=match_reason,
                    )
                )
                if policy == "merge":
                    for dup in ordered[1:]:
                        result.company_alias_map[str(dup["id"])] = survivor_id

    # --- 2. Contacts (strictly per org_id + non-null email_hash; NEVER merge GDPR tombstones) ---
    contacts_by_org: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in contacts:
        org_id = str(row.get("org_id") or "")
        if not org_id:
            continue
        contacts_by_org[org_id].append(row)

    for org_id, org_rows in contacts_by_org.items():
        email_hash_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in org_rows:
            if row.get("gdpr_erased"):
                continue
            email_hash = row.get("email_hash")
            if email_hash:
                email_hash_buckets[str(email_hash)].append(row)

        for email_hash, members in email_hash_buckets.items():
            if len(members) <= 1:
                continue
            ordered = sorted(members, key=_contact_survivor_sort_key)
            survivor_id = str(ordered[0]["id"])
            member_ids = [str(m["id"]) for m in ordered]
            result.contact_clusters.append(
                DuplicateCluster(
                    entity_type="contact",
                    org_id=org_id,
                    survivor_uuid=survivor_id,
                    member_uuids=member_ids,
                    match_reason=f"email_hash:{email_hash[:12]}",
                )
            )
            if policy == "merge":
                for dup in ordered[1:]:
                    result.contact_alias_map[str(dup["id"])] = survivor_id

    return result


def resolve_booking_slug_collisions(
    booking_pages: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Detect & disambiguate cross-org BookingPage.slug collisions before enforcing global uniqueness."""
    seen: dict[str, str] = {}
    resolved: list[dict[str, Any]] = []
    collisions: list[dict[str, str]] = []

    ordered = sorted(
        booking_pages,
        key=lambda r: (str(r.get("created_at") or "9999-12-31"), str(r.get("id") or "")),
    )
    for page in ordered:
        copy = dict(page)
        slug = str(copy.get("slug") or "").strip().lower()
        org_id = str(copy.get("org_id") or "org")
        if slug in seen:
            short_org = re.sub(r"[^a-z0-9]", "", org_id.lower())[:6] or "org"
            new_slug = f"{slug}-{short_org}"
            suffix = 2
            while new_slug in seen:
                new_slug = f"{slug}-{short_org}-{suffix}"
                suffix += 1
            collisions.append(
                {
                    "booking_page_id": str(copy.get("id")),
                    "org_id": org_id,
                    "original_slug": slug,
                    "resolved_slug": new_slug,
                }
            )
            copy["slug"] = new_slug
            slug = new_slug
        seen[slug] = str(copy.get("id"))
        resolved.append(copy)
    return resolved, collisions


def audit_legacy_readonly_role_collision(
    roles: list[dict[str, Any]],
    user_roles: list[dict[str, Any]],
) -> dict[str, Any]:
    """Identify legacy case-duplicate 'Read-only' roles carrying unintended audit-log:read."""
    bad_role_ids = {
        str(r["id"])
        for r in roles
        if str(r.get("name") or "") == "Read-only"
    }
    affected_user_ids = sorted(
        {
            str(ur.get("user_id"))
            for ur in user_roles
            if str(ur.get("role_id")) in bad_role_ids
        }
    )
    return {
        "duplicate_readonly_roles_found": len(bad_role_ids),
        "affected_users_migrated_to_clean_readonly": len(affected_user_ids),
        "affected_user_ids": affected_user_ids,
    }
