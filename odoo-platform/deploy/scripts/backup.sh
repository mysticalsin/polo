#!/usr/bin/env bash
# ==============================================================================
# Polo 360° — Bank-Grade Disaster Recovery Backup Script
# ==============================================================================
# Produces a cryptographically attested backup bundle containing:
#   1. database.dump             — PostgreSQL custom-format logical dump
#                                  (`pg_dump -Fc --no-owner --no-acl`)
#   2. odoo_filestore.tar.gz     — Optional Odoo attachment filestore archive
#   3. audit_chain_anchor.json   — Per-tenant WORM hash-chain head anchor
#                                  queried from `public.polo_audit_chain_head`
#   4. backup_metadata.json      — Non-sensitive backup attestation metadata
#   5. SHA256SUMS                — SHA-256 integrity manifest for all artifacts
#
# Security guarantees:
#   - Strict `umask 077` on all created files and directories.
#   - NEVER prints or embeds PGPASSWORD / credentials in stdout, logs, or argv.
# ==============================================================================

set -euo pipefail
umask 077

SCRIPT_NAME="$(basename "$0")"
UTC_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
UTC_ISO="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

OUT_DIR=""
DOCKER_CONTAINER=""
FILESTORE_DIR="${ODOO_FILESTORE_DIR:-}"
FILESTORE_CONTAINER=""
COMPRESS_LEVEL="6"

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-${POSTGRES_USER:-odoo}}"
PGDATABASE="${PGDATABASE:-${POSTGRES_DB:-polo_odoo}}"

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Create a cryptographically verifiable Polo 360° PostgreSQL + Odoo DR backup.

Options:
  --out <dir>                    Output directory (default: ./backups/polo-backup-<UTC>)
  --docker-container <name>      Run pg_dump/psql inside the named PostgreSQL container
  --filestore-dir <path>         Path to local Odoo filestore directory (env: ODOO_FILESTORE_DIR)
  --filestore-container <name>   Capture /var/lib/odoo/filestore from an Odoo container
  --compress <0-9>               pg_dump compression level (default: 6)
  -h, --help                     Show this help message

Environment Variables:
  PGHOST       PostgreSQL host (default: 127.0.0.1; ignored with --docker-container)
  PGPORT       PostgreSQL port (default: 5432; ignored with --docker-container)
  PGUSER       PostgreSQL user (default: POSTGRES_USER or 'odoo')
  PGPASSWORD   PostgreSQL password (optional; inherited securely, NEVER logged)
  PGDATABASE   Database name (default: POSTGRES_DB or 'polo_odoo')
  ODOO_FILESTORE_DIR  Optional local Odoo filestore path
EOF
}

log_info() {
  printf '[backup][INFO] %s\n' "$*"
}

log_err() {
  printf '[backup][ERROR] %s\n' "$*" >&2
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    log_err "Required command not found: $1"
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      [[ $# -ge 2 ]] || { log_err "--out requires a directory path"; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --docker-container)
      [[ $# -ge 2 ]] || { log_err "--docker-container requires a container name"; exit 2; }
      DOCKER_CONTAINER="$2"
      shift 2
      ;;
    --filestore-dir)
      [[ $# -ge 2 ]] || { log_err "--filestore-dir requires a directory path"; exit 2; }
      FILESTORE_DIR="$2"
      shift 2
      ;;
    --filestore-container)
      [[ $# -ge 2 ]] || { log_err "--filestore-container requires a container name"; exit 2; }
      FILESTORE_CONTAINER="$2"
      shift 2
      ;;
    --compress)
      [[ $# -ge 2 ]] || { log_err "--compress requires a level 0..9"; exit 2; }
      COMPRESS_LEVEL="$2"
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

if [[ ! "$COMPRESS_LEVEL" =~ ^[0-9]$ ]]; then
  log_err "--compress must be an integer between 0 and 9"
  exit 2
fi

if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="./backups/polo-backup-${UTC_STAMP}"
fi

# Verify required tooling without leaking environment variables
if [[ -n "$DOCKER_CONTAINER" ]]; then
  require_cmd docker
else
  require_cmd pg_dump
  require_cmd psql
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
  log_err "Either python3 or jq is required to generate audit_chain_anchor.json"
  exit 1
fi

# Helper: run psql query cleanly (inherits PGPASSWORD via env, NEVER in argv)
run_psql_scalar() {
  local sql="$1"
  if [[ -n "$DOCKER_CONTAINER" ]]; then
    local -a env_args=()
    if [[ -n "${PGPASSWORD:-}" ]]; then
      env_args+=(-e PGPASSWORD)
    fi
    docker exec -i "${env_args[@]}" "$DOCKER_CONTAINER" \
      psql -X -v ON_ERROR_STOP=1 -U "$PGUSER" -d "$PGDATABASE" -t -A -c "$sql"
  else
    PGHOST="$PGHOST" PGPORT="$PGPORT" PGUSER="$PGUSER" PGDATABASE="$PGDATABASE" \
      psql -X -v ON_ERROR_STOP=1 -t -A -c "$sql"
  fi
}

# Helper: run pg_dump custom format to file
run_pg_dump() {
  local dest_file="$1"
  if [[ -n "$DOCKER_CONTAINER" ]]; then
    local -a env_args=()
    if [[ -n "${PGPASSWORD:-}" ]]; then
      env_args+=(-e PGPASSWORD)
    fi
    docker exec -i "${env_args[@]}" "$DOCKER_CONTAINER" \
      pg_dump -Fc --no-owner --no-acl -Z "$COMPRESS_LEVEL" -U "$PGUSER" -d "$PGDATABASE" \
      > "$dest_file"
  else
    PGHOST="$PGHOST" PGPORT="$PGPORT" PGUSER="$PGUSER" PGDATABASE="$PGDATABASE" \
      pg_dump -Fc --no-owner --no-acl -Z "$COMPRESS_LEVEL" -f "$dest_file"
  fi
}

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

DUMP_FILE="${OUT_DIR}/database.dump"
ANCHOR_FILE="${OUT_DIR}/audit_chain_anchor.json"
META_FILE="${OUT_DIR}/backup_metadata.json"
FILESTORE_FILE="${OUT_DIR}/odoo_filestore.tar.gz"
MANIFEST_FILE="${OUT_DIR}/SHA256SUMS"

if [[ -n "$DOCKER_CONTAINER" ]]; then
  log_info "Starting PostgreSQL logical backup (mode=docker container=${DOCKER_CONTAINER} db=${PGDATABASE} user=${PGUSER})"
else
  log_info "Starting PostgreSQL logical backup (mode=host target=${PGHOST}:${PGPORT}/${PGDATABASE} user=${PGUSER})"
fi

# 1. Logical custom-format dump (`pg_dump -Fc --no-owner --no-acl`)
run_pg_dump "$DUMP_FILE"

if [[ ! -s "$DUMP_FILE" ]]; then
  log_err "pg_dump produced an empty archive at ${DUMP_FILE}"
  exit 1
fi

# Verify PostgreSQL custom-format magic header ("PGDMP")
DUMP_MAGIC="$(LC_ALL=C head -c 5 "$DUMP_FILE" || true)"
if [[ "$DUMP_MAGIC" != "PGDMP" ]]; then
  log_err "Backup file ${DUMP_FILE} does not start with valid PostgreSQL custom archive magic 'PGDMP'"
  exit 1
fi

DUMP_BYTES="$(wc -c < "$DUMP_FILE" | tr -d '[:space:]')"
log_info "PostgreSQL dump captured (${DUMP_BYTES} bytes, format=custom)"

# 2. Optional Odoo filestore archive
FILESTORE_INCLUDED="false"
if [[ -n "$FILESTORE_DIR" ]]; then
  if [[ ! -d "$FILESTORE_DIR" ]]; then
    log_err "Specified Odoo filestore directory does not exist: ${FILESTORE_DIR}"
    exit 1
  fi
  require_cmd tar
  log_info "Archiving local Odoo filestore from ${FILESTORE_DIR}"
  tar -C "$FILESTORE_DIR" -czf "$FILESTORE_FILE" .
  FILESTORE_INCLUDED="true"
elif [[ -n "$FILESTORE_CONTAINER" ]]; then
  require_cmd docker
  log_info "Archiving Odoo filestore from container ${FILESTORE_CONTAINER}:/var/lib/odoo/filestore"
  docker exec "$FILESTORE_CONTAINER" tar -C /var/lib/odoo -czf - filestore > "$FILESTORE_FILE"
  FILESTORE_INCLUDED="true"
fi

# 3. Query WORM hash-chain head anchor (`public.polo_audit_chain_head`)
log_info "Capturing WORM audit chain anchors from public.polo_audit_chain_head"
ANCHOR_QUERY="SELECT CASE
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
END;"

RAW_CHAINS="$(run_psql_scalar "$ANCHOR_QUERY" | tr -d '\r')"

if [[ "$JSON_TOOL" == "python3" ]]; then
  python3 - "$RAW_CHAINS" "$ANCHOR_FILE" "$UTC_ISO" "$PGDATABASE" <<'PY'
import hashlib, json, sys

raw_chains, out_path, captured_at, db_name = sys.argv[1:5]
if raw_chains == '__TABLE_MISSING__':
    table_present = False
    chains = []
else:
    table_present = True
    parsed = json.loads(raw_chains or '[]')
    chains = sorted(
        [
            {
                'company_id': int(item['company_id']),
                'last_seq': int(item['last_seq']),
                'last_hash': str(item['last_hash']).strip(),
            }
            for item in parsed
        ],
        key=lambda r: r['company_id'],
    )

canonical = json.dumps(chains, sort_keys=True, separators=(',', ':')).encode('utf-8')
anchor_sha256 = hashlib.sha256(canonical).hexdigest()

payload = {
    'schema_version': 'polo.dr.audit_anchor/v1',
    'captured_at_utc': captured_at,
    'database': db_name,
    'table_present': table_present,
    'chain_count': len(chains),
    'anchor_sha256': anchor_sha256,
    'chains': chains,
}
with open(out_path, 'w', encoding='utf-8') as fh:
    json.dump(payload, fh, indent=2)
    fh.write('\n')
PY
else
  if [[ "$RAW_CHAINS" == "__TABLE_MISSING__" ]]; then
    TABLE_PRESENT="false"
    CHAINS_JSON="[]"
  else
    TABLE_PRESENT="true"
    CHAINS_JSON="${RAW_CHAINS:-[]}"
  fi
  CANONICAL_CHAINS="$(printf '%s' "$CHAINS_JSON" | jq -c 'sort_by(.company_id) | map({company_id: (.company_id | tonumber), last_seq: (.last_seq | tonumber), last_hash: (.last_hash | tostring)})')"
  if [[ "$SHA256_TOOL" == "sha256sum" ]]; then
    ANCHOR_SHA256="$(printf '%s' "$CANONICAL_CHAINS" | sha256sum | awk '{print $1}')"
  else
    ANCHOR_SHA256="$(printf '%s' "$CANONICAL_CHAINS" | shasum -a 256 | awk '{print $1}')"
  fi
  jq -n \
    --arg captured_at "$UTC_ISO" \
    --arg db "$PGDATABASE" \
    --argjson table_present "$TABLE_PRESENT" \
    --arg anchor_sha256 "$ANCHOR_SHA256" \
    --argjson chains "$CANONICAL_CHAINS" \
    '{
      schema_version: "polo.dr.audit_anchor/v1",
      captured_at_utc: $captured_at,
      database: $db,
      table_present: $table_present,
      chain_count: ($chains | length),
      anchor_sha256: $anchor_sha256,
      chains: $chains
    }' > "$ANCHOR_FILE"
fi

# 4. Write non-sensitive backup metadata (never includes secrets)
BACKUP_MODE="host"
if [[ -n "$DOCKER_CONTAINER" ]]; then
  BACKUP_MODE="docker"
fi
cat > "$META_FILE" <<EOF
{
  "schema_version": "polo.dr.backup_metadata/v1",
  "captured_at_utc": "${UTC_ISO}",
  "database": "${PGDATABASE}",
  "mode": "${BACKUP_MODE}",
  "pg_dump_format": "custom",
  "database_dump_bytes": ${DUMP_BYTES},
  "filestore_included": ${FILESTORE_INCLUDED}
}
EOF

# 5. Generate deterministic SHA256SUMS manifest covering every backup artifact
log_info "Generating SHA256SUMS integrity manifest"
(
  cd "$OUT_DIR"
  rm -f SHA256SUMS
  mapfile -t ARTIFACTS < <(find . -maxdepth 1 -type f ! -name 'SHA256SUMS' -printf '%f\n' | LC_ALL=C sort)
  if [[ "$SHA256_TOOL" == "sha256sum" ]]; then
    sha256sum "${ARTIFACTS[@]}" > SHA256SUMS
  else
    shasum -a 256 "${ARTIFACTS[@]}" > SHA256SUMS
  fi
)

log_info "Backup completed successfully at ${OUT_DIR}"
log_info "Artifacts verified in ${MANIFEST_FILE}:"
sed 's/^/  /' "$MANIFEST_FILE"
