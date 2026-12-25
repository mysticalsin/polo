#!/usr/bin/env bash
# ==============================================================================
# Polo 360° — Bank-Grade Disaster Recovery Restore & Hardening Verification
# ==============================================================================
# Fail-closed DR restore pipeline:
#   1. Verifies `SHA256SUMS` BEFORE touching any database (fails closed on
#      tampered, truncated, or missing backup artifacts).
#   2. Requires explicit `--target-db <name>` and NEVER overwrites an existing
#      or production-named database without `--force`.
#   3. Restores `database.dump` (`pg_restore --no-owner --no-acl --exit-on-error`).
#   4. Automatically re-applies `deploy/rls-hardening.sql` so `FORCE RLS`,
#      `polo_app_user` (`NOSUPERUSER NOBYPASSRLS`), and WORM table grants are
#      guaranteed active post-restore.
#   5. Verifies `public.polo_rls_posture_v` (all tenant tables `rls_forced = true`)
#      AND `polo_app_user` non-superuser/nobypassrls flags.
#   6. Compares restored `public.polo_audit_chain_head` against
#      `audit_chain_anchor.json` and fails closed on ANY divergence.
#
# Security guarantees:
#   - NEVER prints or embeds PGPASSWORD / credentials in stdout, logs, or argv.
# ==============================================================================

set -euo pipefail
umask 077

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_RLS_SQL="$(cd "${SCRIPT_DIR}/.." && pwd)/rls-hardening.sql"

BACKUP_DIR=""
TARGET_DB=""
FORCE="false"
SKIP_CREATE_DB="false"
DOCKER_CONTAINER=""
RLS_SQL="${DEFAULT_RLS_SQL}"
FILESTORE_TARGET=""

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-${POSTGRES_USER:-odoo}}"
PGMAINTENANCE_DB="${PGMAINTENANCE_DB:-postgres}"

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} --backup-dir <dir> --target-db <dbname> [OPTIONS]

Verify integrity, restore a Polo 360° DR backup, re-apply FORCE RLS hardening,
and attest post-restore RLS posture and WORM audit chain anchors.

Required:
  --backup-dir <dir>             Directory created by backup.sh (must contain SHA256SUMS)
  --target-db <dbname>           Explicit target PostgreSQL database name

Options:
  --force                        Allow overwriting an existing or production-named database
  --docker-container <name>      Run psql/pg_restore inside the named PostgreSQL container
  --rls-sql <path>               Path to rls-hardening.sql (default: ${DEFAULT_RLS_SQL})
  --filestore-target <dir>       Restore odoo_filestore.tar.gz into this directory (if present)
  --skip-create-db               Restore into an already-created empty target database
  -h, --help                     Show this help message

Environment Variables:
  PGHOST             PostgreSQL host (default: 127.0.0.1; ignored with --docker-container)
  PGPORT             PostgreSQL port (default: 5432; ignored with --docker-container)
  PGUSER             PostgreSQL superuser/owner role for restore & DDL (default: 'odoo')
  PGPASSWORD         PostgreSQL password (optional; inherited securely, NEVER logged)
  PGMAINTENANCE_DB   Maintenance database for CREATE/DROP DATABASE (default: 'postgres')
EOF
}

log_info() {
  printf '[restore][INFO] %s\n' "$*"
}

log_err() {
  printf '[restore][ERROR] %s\n' "$*" >&2
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    log_err "Required command not found: $1"
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backup-dir)
      [[ $# -ge 2 ]] || { log_err "--backup-dir requires a path"; exit 2; }
      BACKUP_DIR="$2"
      shift 2
      ;;
    --target-db)
      [[ $# -ge 2 ]] || { log_err "--target-db requires a database name"; exit 2; }
      TARGET_DB="$2"
      shift 2
      ;;
    --force)
      FORCE="true"
      shift
      ;;
    --skip-create-db)
      SKIP_CREATE_DB="true"
      shift
      ;;
    --docker-container)
      [[ $# -ge 2 ]] || { log_err "--docker-container requires a container name"; exit 2; }
      DOCKER_CONTAINER="$2"
      shift 2
      ;;
    --rls-sql)
      [[ $# -ge 2 ]] || { log_err "--rls-sql requires a file path"; exit 2; }
      RLS_SQL="$2"
      shift 2
      ;;
    --filestore-target)
      [[ $# -ge 2 ]] || { log_err "--filestore-target requires a directory path"; exit 2; }
      FILESTORE_TARGET="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      log_err "Unknown argument: $1"
      usage >&2
      exit 2
      ;;
  esac
done

# Strict required-argument validation
if [[ -z "$BACKUP_DIR" || -z "$TARGET_DB" ]]; then
  log_err "Both --backup-dir and --target-db are strictly required."
  usage >&2
  exit 2
fi

if [[ ! "$TARGET_DB" =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$ ]]; then
  log_err "Invalid --target-db identifier '${TARGET_DB}' (allowed: ^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$)"
  exit 2
fi

if [[ ! -d "$BACKUP_DIR" ]]; then
  log_err "Backup directory does not exist: ${BACKUP_DIR}"
  exit 1
fi

if [[ ! -f "$RLS_SQL" ]]; then
  log_err "Required RLS hardening script not found: ${RLS_SQL}"
  exit 1
fi

if [[ -n "$DOCKER_CONTAINER" ]]; then
  require_cmd docker
else
  require_cmd psql
  require_cmd pg_restore
fi

if command -v sha256sum >/dev/null 2>&1; then
  SHA256_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA256_TOOL="shasum"
else
  log_err "Neither sha256sum nor shasum is installed"
  exit 1
fi

if command -v python3 >/dev/null 2>&1; then
  JSON_TOOL="python3"
elif command -v jq >/dev/null 2>&1; then
  JSON_TOOL="jq"
else
  log_err "Either python3 or jq is required to verify audit_chain_anchor.json"
  exit 1
fi

# Helpers: execute psql / pg_restore locally or via docker exec (inherits PGPASSWORD securely)
run_psql_cmd() {
  local db="$1"
  local sql="$2"
  if [[ -n "$DOCKER_CONTAINER" ]]; then
    local -a env_args=()
    if [[ -n "${PGPASSWORD:-}" ]]; then
      env_args+=(-e PGPASSWORD)
    fi
    docker exec -i "${env_args[@]}" "$DOCKER_CONTAINER" \
      psql -X -v ON_ERROR_STOP=1 -U "$PGUSER" -d "$db" -t -A -c "$sql"
  else
    PGHOST="$PGHOST" PGPORT="$PGPORT" PGUSER="$PGUSER" PGDATABASE="$db" \
      psql -X -v ON_ERROR_STOP=1 -t -A -c "$sql"
  fi
}

run_psql_file() {
  local db="$1"
  local sql_file="$2"
  if [[ -n "$DOCKER_CONTAINER" ]]; then
    local -a env_args=()
    if [[ -n "${PGPASSWORD:-}" ]]; then
      env_args+=(-e PGPASSWORD)
    fi
    docker exec -i "${env_args[@]}" "$DOCKER_CONTAINER" \
      psql -X -v ON_ERROR_STOP=1 -U "$PGUSER" -d "$db" < "$sql_file"
  else
    PGHOST="$PGHOST" PGPORT="$PGPORT" PGUSER="$PGUSER" PGDATABASE="$db" \
      psql -X -v ON_ERROR_STOP=1 -f "$sql_file"
  fi
}

run_pg_restore() {
  local db="$1"
  local dump_file="$2"
  if [[ -n "$DOCKER_CONTAINER" ]]; then
    local -a env_args=()
    if [[ -n "${PGPASSWORD:-}" ]]; then
      env_args+=(-e PGPASSWORD)
    fi
    docker exec -i "${env_args[@]}" "$DOCKER_CONTAINER" \
      pg_restore --no-owner --no-acl --exit-on-error -U "$PGUSER" -d "$db" < "$dump_file"
  else
    PGHOST="$PGHOST" PGPORT="$PGPORT" PGUSER="$PGUSER" PGDATABASE="$db" \
      pg_restore --no-owner --no-acl --exit-on-error -d "$db" "$dump_file"
  fi
}

DUMP_FILE="${BACKUP_DIR}/database.dump"
ANCHOR_FILE="${BACKUP_DIR}/audit_chain_anchor.json"
MANIFEST_FILE="${BACKUP_DIR}/SHA256SUMS"
FILESTORE_FILE="${BACKUP_DIR}/odoo_filestore.tar.gz"

# ==============================================================================
# STEP 1: FAIL-CLOSED SHA-256 INTEGRITY CHECK BEFORE TOUCHING ANY DATABASE
# ==============================================================================
log_info "Step 1/6: Verifying cryptographic integrity manifest (${MANIFEST_FILE})"
for required_file in "$MANIFEST_FILE" "$DUMP_FILE" "$ANCHOR_FILE"; do
  if [[ ! -f "$required_file" ]]; then
    log_err "Fail-closed abort: missing required backup artifact: ${required_file}"
    exit 1
  fi
done

# Ensure both database.dump and audit_chain_anchor.json are covered in SHA256SUMS
for required_entry in "database.dump" "audit_chain_anchor.json"; do
  if ! grep -Eq "^[0-9a-fA-F]{64}[[:space:]]+\*?(\./)?${required_entry}$" "$MANIFEST_FILE"; then
    log_err "Fail-closed abort: ${required_entry} is not attested in ${MANIFEST_FILE}"
    exit 1
  fi
done

(
  cd "$BACKUP_DIR"
  if [[ "$SHA256_TOOL" == "sha256sum" ]]; then
    sha256sum -c SHA256SUMS
  else
    shasum -a 256 -c SHA256SUMS
  fi
)
log_info "All SHA-256 checksums verified cleanly."

# ==============================================================================
# STEP 2: PRODUCTION & EXISTING DATABASE OVERWRITE GUARD
# ==============================================================================
log_info "Step 2/6: Checking target database '${TARGET_DB}' safety guard"
LOWER_DB="$(printf '%s' "$TARGET_DB" | tr '[:upper:]' '[:lower:]')"
IS_PROTECTED_NAME="false"
if [[ "$LOWER_DB" == "polo_odoo" || "$LOWER_DB" == *prod* || "$LOWER_DB" == "postgres" ]]; then
  IS_PROTECTED_NAME="true"
fi

if [[ "$LOWER_DB" == "postgres" ]]; then
  log_err "Refusing to restore into PostgreSQL system database 'postgres'."
  exit 1
fi

if [[ "$IS_PROTECTED_NAME" == "true" && "$FORCE" != "true" ]]; then
  log_err "Fail-closed safety guard: refusing to restore into production-named database '${TARGET_DB}' without explicit --force."
  exit 1
fi

DB_EXISTS="$(run_psql_cmd "$PGMAINTENANCE_DB" "SELECT 1 FROM pg_database WHERE datname = '${TARGET_DB}';" | tr -d '[:space:]')"
if [[ "$DB_EXISTS" == "1" ]]; then
  if [[ "$FORCE" != "true" ]]; then
    log_err "Fail-closed safety guard: target database '${TARGET_DB}' already exists. Pass --force to overwrite."
    exit 1
  fi
  if [[ "$SKIP_CREATE_DB" != "true" ]]; then
    log_info "Terminating active sessions and recreating database '${TARGET_DB}' (--force confirmed)"
    run_psql_cmd "$PGMAINTENANCE_DB" "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${TARGET_DB}' AND pid <> pg_backend_pid();" >/dev/null
    run_psql_cmd "$PGMAINTENANCE_DB" "DROP DATABASE IF EXISTS \"${TARGET_DB}\";" >/dev/null
    run_psql_cmd "$PGMAINTENANCE_DB" "CREATE DATABASE \"${TARGET_DB}\" ENCODING 'UTF8';" >/dev/null
  fi
else
  if [[ "$SKIP_CREATE_DB" == "true" ]]; then
    log_err "--skip-create-db was set, but target database '${TARGET_DB}' does not exist."
    exit 1
  fi
  log_info "Creating target database '${TARGET_DB}'"
  run_psql_cmd "$PGMAINTENANCE_DB" "CREATE DATABASE \"${TARGET_DB}\" ENCODING 'UTF8';" >/dev/null
fi

# Best-effort pgvector extension pre-creation when available on the PostgreSQL server
run_psql_cmd "$TARGET_DB" "DO \$\$ BEGIN IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector') THEN CREATE EXTENSION IF NOT EXISTS vector; END IF; END \$\$;" >/dev/null

# Ensure least-privilege runtime role exists BEFORE pg_restore executes CREATE POLICY ... TO polo_app_user
# (essential for true bare-metal DR restores onto a brand-new PostgreSQL 16 server).
run_psql_cmd "$TARGET_DB" "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polo_app_user') THEN CREATE ROLE polo_app_user LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; END IF; END \$\$;" >/dev/null

# ==============================================================================
# STEP 3: RESTORE LOGICAL ARCHIVE (+ OPTIONAL FILESTORE)
# ==============================================================================
log_info "Step 3/6: Restoring ${DUMP_FILE} into '${TARGET_DB}'"
run_pg_restore "$TARGET_DB" "$DUMP_FILE"
log_info "PostgreSQL logical restore completed."

if [[ -n "$FILESTORE_TARGET" ]]; then
  if [[ ! -f "$FILESTORE_FILE" ]]; then
    log_err "--filestore-target specified, but ${FILESTORE_FILE} is not present in backup bundle"
    exit 1
  fi
  require_cmd tar
  # Guard against zip-slip / path traversal inside tar archive
  if tar -tzf "$FILESTORE_FILE" | grep -Eq '(^/|^\.\./|/\.\./|/\.\.$)'; then
    log_err "Fail-closed abort: unsafe path entry detected inside ${FILESTORE_FILE}"
    exit 1
  fi
  mkdir -p "$FILESTORE_TARGET"
  log_info "Extracting Odoo filestore into ${FILESTORE_TARGET}"
  tar -xzf "$FILESTORE_FILE" -C "$FILESTORE_TARGET"
fi

# ==============================================================================
# STEP 4: AUTOMATICALLY RE-APPLY FORCE RLS & WORM HARDENING
# ==============================================================================
log_info "Step 4/6: Re-applying bank-grade RLS & WORM hardening (${RLS_SQL})"
run_psql_file "$TARGET_DB" "$RLS_SQL" >/dev/null
log_info "RLS hardening re-applied cleanly."

# ==============================================================================
# STEP 5: VERIFY polo_rls_posture_v & polo_app_user LEAST-PRIVILEGE POSTURE
# ==============================================================================
log_info "Step 5/6: Verifying public.polo_rls_posture_v (all tenant tables rls_forced = true)"

ROLE_CHECK="$(run_psql_cmd "$TARGET_DB" "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polo_app_user' AND NOT rolsuper AND NOT rolbypassrls) THEN 'OK' ELSE 'FAIL' END;" | tr -d '[:space:]')"
if [[ "$ROLE_CHECK" != "OK" ]]; then
  log_err "Post-restore security failure: role 'polo_app_user' is missing or holds SUPERUSER/BYPASSRLS!"
  exit 1
fi

UNPROTECTED_TABLES="$(run_psql_cmd "$TARGET_DB" "
  SELECT v.table_name
  FROM public.polo_rls_posture_v v
  JOIN information_schema.columns c
    ON c.table_schema = 'public'
   AND c.table_name = v.table_name
   AND c.column_name = 'company_id'
  WHERE v.table_name NOT IN ('polo_audit_chain_head', 'polo_rbac_permission')
    AND (NOT v.rls_enabled OR NOT v.rls_forced OR v.policy_count < 2)
  ORDER BY v.table_name;
")"

if [[ -n "$UNPROTECTED_TABLES" ]]; then
  log_err "Post-restore FORCE RLS verification FAILED for tenant tables:"
  printf '%s\n' "$UNPROTECTED_TABLES" >&2
  exit 1
fi

FORCED_COUNT="$(run_psql_cmd "$TARGET_DB" "
  SELECT count(*)
  FROM public.polo_rls_posture_v v
  JOIN information_schema.columns c
    ON c.table_schema = 'public'
   AND c.table_name = v.table_name
   AND c.column_name = 'company_id'
  WHERE v.table_name NOT IN ('polo_audit_chain_head', 'polo_rbac_permission')
    AND v.rls_enabled
    AND v.rls_forced;
" | tr -d '[:space:]')"
log_info "FORCE RLS verified across ${FORCED_COUNT} tenant tables; polo_app_user is NOSUPERUSER NOBYPASSRLS."

# ==============================================================================
# STEP 6: VERIFY RESTORED polo_audit_chain_head AGAINST audit_chain_anchor.json
# ==============================================================================
log_info "Step 6/6: Comparing restored public.polo_audit_chain_head against ${ANCHOR_FILE}"

RESTORED_CHAINS="$(run_psql_cmd "$TARGET_DB" "
  SELECT CASE
    WHEN to_regclass('public.polo_audit_chain_head') IS NULL THEN '__TABLE_MISSING__'
    ELSE COALESCE(
      (SELECT json_agg(row_to_json(t))::text
       FROM (
         SELECT company_id, last_seq, trim(last_hash) AS last_hash
         FROM public.polo_audit_chain_head
         ORDER BY company_id ASC
       ) t),
      '[]'
    )
  END;
" | tr -d '\r')"

if [[ "$JSON_TOOL" == "python3" ]]; then
  python3 - "$ANCHOR_FILE" "$RESTORED_CHAINS" <<'PY'
import hashlib, json, sys

anchor_path, restored_raw = sys.argv[1:3]
with open(anchor_path, 'r', encoding='utf-8') as fh:
    expected_doc = json.load(fh)

expected_present = bool(expected_doc.get('table_present', True))
expected_chains = sorted(
    [
        {
            'company_id': int(c['company_id']),
            'last_seq': int(c['last_seq']),
            'last_hash': str(c['last_hash']).strip(),
        }
        for c in expected_doc.get('chains', [])
    ],
    key=lambda r: r['company_id'],
)

if restored_raw == '__TABLE_MISSING__':
    if expected_present:
        print('[restore][ERROR] Audit chain verification FAILED: public.polo_audit_chain_head missing after restore!', file=sys.stderr)
        sys.exit(1)
    print('[restore][INFO] Audit chain anchor matched (table_present=false in pre-init backup).')
    sys.exit(0)

restored_parsed = json.loads(restored_raw or '[]')
restored_chains = sorted(
    [
        {
            'company_id': int(c['company_id']),
            'last_seq': int(c['last_seq']),
            'last_hash': str(c['last_hash']).strip(),
        }
        for c in restored_parsed
    ],
    key=lambda r: r['company_id'],
)

if restored_chains != expected_chains:
    print('[restore][ERROR] Audit chain anchor MISMATCH after restore!', file=sys.stderr)
    print(f'  Expected ({len(expected_chains)} chains): {json.dumps(expected_chains)}', file=sys.stderr)
    print(f'  Restored ({len(restored_chains)} chains): {json.dumps(restored_chains)}', file=sys.stderr)
    sys.exit(1)

canonical = json.dumps(restored_chains, sort_keys=True, separators=(',', ':')).encode('utf-8')
restored_digest = hashlib.sha256(canonical).hexdigest()
expected_digest = str(expected_doc.get('anchor_sha256', '')).strip()
if expected_digest and restored_digest != expected_digest:
    print(
        f'[restore][ERROR] Anchor digest mismatch: expected={expected_digest} restored={restored_digest}',
        file=sys.stderr,
    )
    sys.exit(1)

print(f'[restore][INFO] Audit chain head verified: {len(restored_chains)} tenant chain(s) match anchor_sha256={restored_digest[:16]}...')
PY
else
  EXPECTED_PRESENT="$(jq -r '.table_present' "$ANCHOR_FILE")"
  if [[ "$RESTORED_CHAINS" == "__TABLE_MISSING__" ]]; then
    if [[ "$EXPECTED_PRESENT" == "true" ]]; then
      log_err "Audit chain verification FAILED: public.polo_audit_chain_head missing after restore!"
      exit 1
    fi
  else
    EXPECTED_CANON="$(jq -c '.chains | sort_by(.company_id) | map({company_id: (.company_id | tonumber), last_seq: (.last_seq | tonumber), last_hash: (.last_hash | tostring)})' "$ANCHOR_FILE")"
    RESTORED_CANON="$(printf '%s' "${RESTORED_CHAINS:-[]}" | jq -c 'sort_by(.company_id) | map({company_id: (.company_id | tonumber), last_seq: (.last_seq | tonumber), last_hash: (.last_hash | tostring)})')"
    if [[ "$EXPECTED_CANON" != "$RESTORED_CANON" ]]; then
      log_err "Audit chain anchor MISMATCH after restore!"
      exit 1
    fi
  fi
  log_info "Audit chain head verified against ${ANCHOR_FILE}."
fi

log_info "Disaster recovery restore & security attestation PASSED for database '${TARGET_DB}'."
