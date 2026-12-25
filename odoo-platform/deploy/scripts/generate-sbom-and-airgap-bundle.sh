#!/usr/bin/env bash
# ==============================================================================
# Polo 360° — CycloneDX 1.5 SBOM & Sovereign Air-Gapped Transfer Bundle Generator
# ==============================================================================
# Generates genuine CycloneDX 1.5 JSON Software Bills of Materials directly from
# live dependency manifests across all 4 Polo 360° service ecosystems:
#   1. Go Gateway   — services/polo-gateway/go.mod + go.sum
#   2. Rust Engine  — services/polo-engine/Cargo.lock
#   3. Python AI    — services/polo-ai/requirements.prod.txt
#   4. React Web    — web/package-lock.json
#   5. Combined BOM — unified CycloneDX 1.5 platform inventory
#
# Also packages air-gapped sovereign deployment descriptors (`docker-compose.onprem.yml`,
# `rls-hardening.sql`, `backup.sh`, `restore.sh`), optionally exports compressed
# container archives (`--save-images` via `docker save | gzip`), and signs the
# entire transfer directory with a deterministic `MANIFEST.sha256`.
# ==============================================================================

set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PLATFORM_DIR="$(cd "${DEPLOY_DIR}/.." && pwd)"

OUT_DIR=""
SAVE_IMAGES="false"
CUSTOM_IMAGES=""
COMPOSE_FILE="${DEPLOY_DIR}/docker-compose.onprem.yml"

usage() {
  cat <<EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Generate genuine CycloneDX 1.5 JSON SBOMs from live dependency lockfiles,
package sovereign on-premises transfer artifacts, optionally export compressed
Docker image tarballs, and emit a deterministic SHA-256 MANIFEST.sha256.

Options:
  --out <dir>                    Output bundle directory (default: ./dist/polo-airgap-<UTC>)
  --save-images                  Export Docker images via 'docker save | gzip' into images/
  --images <img1,img2,...>       Explicit comma-separated image list for --save-images
  --compose-file <path>          Compose file for image discovery (default: deploy/docker-compose.onprem.yml)
  -h, --help                     Show this help message
EOF
}

log_info() {
  printf '[sbom-airgap][INFO] %s\n' "$*"
}

log_err() {
  printf '[sbom-airgap][ERROR] %s\n' "$*" >&2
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
    --save-images)
      SAVE_IMAGES="true"
      shift
      ;;
    --images)
      [[ $# -ge 2 ]] || { log_err "--images requires a comma-separated list"; exit 2; }
      CUSTOM_IMAGES="$2"
      shift 2
      ;;
    --compose-file)
      [[ $# -ge 2 ]] || { log_err "--compose-file requires a path"; exit 2; }
      COMPOSE_FILE="$2"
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

require_cmd python3

if command -v sha256sum >/dev/null 2>&1; then
  SHA256_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA256_TOOL="shasum"
else
  log_err "Neither sha256sum nor shasum is installed"
  exit 1
fi

if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="${PLATFORM_DIR}/dist/polo-airgap-$(date -u +%Y%m%dT%H%M%SZ)"
fi

GO_MOD="${PLATFORM_DIR}/services/polo-gateway/go.mod"
GO_SUM="${PLATFORM_DIR}/services/polo-gateway/go.sum"
CARGO_LOCK="${PLATFORM_DIR}/services/polo-engine/Cargo.lock"
PY_REQS="${PLATFORM_DIR}/services/polo-ai/requirements.prod.txt"
WEB_LOCK="${PLATFORM_DIR}/web/package-lock.json"

for manifest in "$GO_MOD" "$CARGO_LOCK" "$PY_REQS" "$WEB_LOCK"; do
  if [[ ! -f "$manifest" ]]; then
    log_err "Required dependency manifest missing: ${manifest}"
    exit 1
  fi
done

mkdir -p "${OUT_DIR}/sbom" "${OUT_DIR}/deploy/scripts"

log_info "Generating CycloneDX 1.5 JSON SBOMs into ${OUT_DIR}/sbom"

python3 - "$PLATFORM_DIR" "$OUT_DIR" "$GO_MOD" "$GO_SUM" "$CARGO_LOCK" "$PY_REQS" "$WEB_LOCK" <<'PY'
import base64
import datetime
import json
import os
import re
import sys
import urllib.parse
import uuid

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None

platform_dir, out_dir, go_mod_path, go_sum_path, cargo_lock_path, py_reqs_path, web_lock_path = sys.argv[1:8]
now_iso = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
sbom_dir = os.path.join(out_dir, 'sbom')


def make_bom(root_name, root_version, root_purl, components, dependencies=None, root_type='application'):
    root_bom_ref = root_purl
    bom = {
        '$schema': 'http://cyclonedx.org/schema/bom-1.5.schema.json',
        'bomFormat': 'CycloneDX',
        'specVersion': '1.5',
        'serialNumber': f'urn:uuid:{uuid.uuid4()}',
        'version': 1,
        'metadata': {
            'timestamp': now_iso,
            'tools': {
                'components': [
                    {
                        'type': 'application',
                        'name': 'polo-sbom-airgap-generator',
                        'version': '1.5.0',
                    }
                ]
            },
            'component': {
                'type': root_type,
                'bom-ref': root_bom_ref,
                'name': root_name,
                'version': root_version,
                'purl': root_purl,
            },
        },
        'components': components,
    }
    if dependencies is not None:
        bom['dependencies'] = dependencies
    return bom


# ---------------------------------------------------------------------------
# 1. Go Gateway SBOM (go.mod + go.sum)
# ---------------------------------------------------------------------------
def build_go_sbom():
    go_sum_hashes = {}
    if os.path.isfile(go_sum_path):
        with open(go_sum_path, 'r', encoding='utf-8') as fh:
            for raw_line in fh:
                parts = raw_line.strip().split()
                if len(parts) == 3:
                    mod, ver, h1 = parts
                    if not ver.endswith('/go.mod'):
                        go_sum_hashes[(mod, ver)] = h1

    module_name = 'github.com/mysticalsin/polo/odoo-platform/services/polo-gateway'
    go_version = '1.24.0'
    requires = []
    in_require_block = False

    with open(go_mod_path, 'r', encoding='utf-8') as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped or stripped.startswith('//'):
                continue
            if stripped.startswith('module '):
                module_name = stripped.split()[1]
                continue
            if stripped.startswith('go '):
                go_version = stripped.split()[1]
                continue
            if stripped == 'require (':
                in_require_block = True
                continue
            if in_require_block and stripped == ')':
                in_require_block = False
                continue

            entry = None
            if in_require_block:
                entry = stripped
            elif stripped.startswith('require ') and '(' not in stripped:
                entry = stripped[len('require '):].strip()

            if entry:
                indirect = '// indirect' in entry
                code_part = entry.split('//', 1)[0].strip()
                parts = code_part.split()
                if len(parts) >= 2:
                    requires.append((parts[0], parts[1], indirect))

    root_purl = f'pkg:golang/{module_name}@2.0.0'
    components = []
    direct_refs = []
    for mod, ver, indirect in sorted(set(requires)):
        purl = f'pkg:golang/{mod}@{ver}'
        comp = {
            'type': 'library',
            'bom-ref': purl,
            'name': mod,
            'version': ver,
            'purl': purl,
            'scope': 'required',
            'properties': [
                {'name': 'polo:ecosystem', 'value': 'golang'},
                {'name': 'polo:golang:indirect', 'value': 'true' if indirect else 'false'},
            ],
        }
        h1 = go_sum_hashes.get((mod, ver))
        if h1:
            comp['properties'].append({'name': 'polo:golang:go_sum_h1', 'value': h1})
        components.append(comp)
        direct_refs.append(purl)

    deps = [{'ref': root_purl, 'dependsOn': direct_refs}]
    bom = make_bom('polo-gateway', '2.0.0', root_purl, components, deps)
    bom['metadata']['properties'] = [{'name': 'polo:golang:toolchain', 'value': go_version}]
    return bom


# ---------------------------------------------------------------------------
# 2. Rust Engine SBOM (Cargo.lock)
# ---------------------------------------------------------------------------
def parse_cargo_lock_fallback(path):
    packages = []
    current = None
    in_deps = False
    with open(path, 'r', encoding='utf-8') as fh:
        for raw in fh:
            line = raw.strip()
            if line == '[[package]]':
                if current:
                    packages.append(current)
                current = {'dependencies': []}
                in_deps = False
                continue
            if current is None:
                continue
            if in_deps:
                if line == ']':
                    in_deps = False
                else:
                    m = re.search(r'"([^"]+)"', line)
                    if m:
                        current['dependencies'].append(m.group(1))
                continue
            if line.startswith('dependencies = ['):
                if ']' not in line:
                    in_deps = True
                continue
            m = re.match(r'^([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"$', line)
            if m:
                current[m.group(1)] = m.group(2)
    if current:
        packages.append(current)
    return {'package': packages}


def build_rust_sbom():
    if tomllib is not None:
        with open(cargo_lock_path, 'rb') as fh:
            data = tomllib.load(fh)
    else:
        data = parse_cargo_lock_fallback(cargo_lock_path)

    pkgs = data.get('package', [])
    root_pkg = next((p for p in pkgs if p.get('name') == 'polo-engine' and not p.get('source')), None)
    root_name = root_pkg.get('name', 'polo-engine') if root_pkg else 'polo-engine'
    root_ver = root_pkg.get('version', '1.0.0') if root_pkg else '1.0.0'
    root_purl = f'pkg:cargo/{root_name}@{root_ver}'

    # Build lookup by name -> list of purls for dependency resolution
    by_name = {}
    for p in pkgs:
        purl = f"pkg:cargo/{p['name']}@{p['version']}"
        by_name.setdefault(p['name'], []).append((p['version'], purl))

    components = []
    dependencies = []
    for p in sorted(pkgs, key=lambda x: (x['name'], x['version'])):
        purl = f"pkg:cargo/{p['name']}@{p['version']}"
        is_root = (p is root_pkg)
        if not is_root:
            comp = {
                'type': 'library',
                'bom-ref': purl,
                'name': p['name'],
                'version': p['version'],
                'purl': purl,
                'scope': 'required',
                'properties': [{'name': 'polo:ecosystem', 'value': 'cargo'}],
            }
            if p.get('checksum'):
                comp['hashes'] = [{'alg': 'SHA-256', 'content': p['checksum']}]
            if p.get('source'):
                comp['externalReferences'] = [{'type': 'distribution', 'url': p['source']}]
            components.append(comp)

        dep_refs = []
        for dep_spec in p.get('dependencies', []):
            parts = dep_spec.split()
            d_name = parts[0]
            d_ver = parts[1] if len(parts) >= 2 else None
            candidates = by_name.get(d_name, [])
            if d_ver:
                matched = [u for v, u in candidates if v == d_ver]
                if matched:
                    dep_refs.append(matched[0])
            elif candidates:
                dep_refs.append(candidates[0][1])
        dependencies.append({'ref': purl, 'dependsOn': sorted(set(dep_refs))})

    return make_bom(root_name, root_ver, root_purl, components, dependencies)


# ---------------------------------------------------------------------------
# 3. Python AI Service SBOM (requirements.prod.txt)
# ---------------------------------------------------------------------------
def build_python_sbom():
    req_re = re.compile(r'^([A-Za-z0-9_.-]+)(?:\[([^\]]+)\])?\s*(.*)$')
    components = []
    dep_refs = []
    root_purl = 'pkg:pypi/polo-ai@1.0.0'

    with open(py_reqs_path, 'r', encoding='utf-8') as fh:
        for raw_line in fh:
            line = raw_line.split('#', 1)[0].strip()
            if not line or line.startswith('-'):
                continue
            m = req_re.match(line)
            if not m:
                continue
            raw_name, extras, spec = m.group(1), m.group(2), m.group(3).strip()
            norm_name = re.sub(r'[-_.]+', '-', raw_name).lower()
            exact_ver = ''
            eq_match = re.search(r'==\s*([A-Za-z0-9._+-]+)', spec)
            if eq_match:
                exact_ver = eq_match.group(1)
            else:
                ge_match = re.search(r'>=\s*([A-Za-z0-9._+-]+)', spec)
                exact_ver = ge_match.group(1) if ge_match else (spec or 'unpinned')

            purl = f'pkg:pypi/{norm_name}@{urllib.parse.quote(exact_ver, safe="._+-")}'
            props = [
                {'name': 'polo:ecosystem', 'value': 'pypi'},
                {'name': 'polo:pypi:specifier', 'value': spec or '*'},
            ]
            if extras:
                props.append({'name': 'polo:pypi:extras', 'value': extras})
            components.append({
                'type': 'library',
                'bom-ref': purl,
                'name': raw_name,
                'version': exact_ver,
                'purl': purl,
                'scope': 'required',
                'properties': props,
            })
            dep_refs.append(purl)

    components.sort(key=lambda c: (c['name'].lower(), c['version']))
    deps = [{'ref': root_purl, 'dependsOn': sorted(set(dep_refs))}]
    return make_bom('polo-ai', '1.0.0', root_purl, components, deps)


# ---------------------------------------------------------------------------
# 4. React SPA Web SBOM (web/package-lock.json lockfileVersion 3)
# ---------------------------------------------------------------------------
def sri_to_cdx_hash(integrity):
    if not integrity or '-' not in integrity:
        return None
    alg_raw, b64_val = integrity.split('-', 1)
    alg_map = {
        'sha512': 'SHA-512',
        'sha384': 'SHA-384',
        'sha256': 'SHA-256',
        'sha1': 'SHA-1',
    }
    alg = alg_map.get(alg_raw.lower())
    if not alg:
        return None
    try:
        hex_digest = base64.b64decode(b64_val).hex()
        return {'alg': alg, 'content': hex_digest}
    except Exception:
        return None


def npm_purl(pkg_name, version):
    if pkg_name.startswith('@') and '/' in pkg_name:
        scope, name = pkg_name.split('/', 1)
        return f'pkg:npm/{urllib.parse.quote(scope, safe="")}/{urllib.parse.quote(name, safe="")}@{version}'
    return f'pkg:npm/{urllib.parse.quote(pkg_name, safe="")}@{version}'


def build_npm_sbom():
    with open(web_lock_path, 'r', encoding='utf-8') as fh:
        lock = json.load(fh)

    root_name = lock.get('name', '@polo/odoo-web')
    root_ver = lock.get('version', '1.0.0')
    root_purl = npm_purl(root_name, root_ver)
    packages = lock.get('packages', {})

    seen = {}
    for path_key, meta in packages.items():
        if path_key == '' or not isinstance(meta, dict):
            continue
        version = meta.get('version')
        if not version:
            continue
        # Extract package name from deepest node_modules/<pkg>
        idx = path_key.rfind('node_modules/')
        if idx == -1:
            continue
        pkg_name = meta.get('name') or path_key[idx + len('node_modules/'):]
        purl = npm_purl(pkg_name, version)
        if purl in seen:
            continue

        is_dev = bool(meta.get('dev', False))
        comp = {
            'type': 'library',
            'bom-ref': purl,
            'name': pkg_name,
            'version': version,
            'purl': purl,
            'scope': 'optional' if is_dev else 'required',
            'properties': [
                {'name': 'polo:ecosystem', 'value': 'npm'},
                {'name': 'polo:npm:dev', 'value': 'true' if is_dev else 'false'},
            ],
        }
        if meta.get('license'):
            comp['licenses'] = [{'license': {'id': str(meta['license'])}}]
        cdx_hash = sri_to_cdx_hash(meta.get('integrity', ''))
        if cdx_hash:
            comp['hashes'] = [cdx_hash]
        if meta.get('resolved'):
            comp['externalReferences'] = [{'type': 'distribution', 'url': meta['resolved']}]
        seen[purl] = comp

    components = sorted(seen.values(), key=lambda c: (c['name'], c['version']))
    deps = [{'ref': root_purl, 'dependsOn': [c['bom-ref'] for c in components]}]
    return make_bom(root_name, root_ver, root_purl, components, deps)


# Build & write all 4 service SBOMs + combined platform SBOM
go_bom = build_go_sbom()
rust_bom = build_rust_sbom()
py_bom = build_python_sbom()
npm_bom = build_npm_sbom()

service_boms = {
    'polo-gateway-go.cdx.json': go_bom,
    'polo-engine-rust.cdx.json': rust_bom,
    'polo-ai-python.cdx.json': py_bom,
    'polo-web-npm.cdx.json': npm_bom,
}

for fname, bom in service_boms.items():
    out_path = os.path.join(sbom_dir, fname)
    with open(out_path, 'w', encoding='utf-8') as fh:
        json.dump(bom, fh, indent=2)
        fh.write('\n')

# Combined unified CycloneDX 1.5 Platform SBOM
combined_components = []
combined_seen = set()
service_refs = []
for bom in service_boms.values():
    meta_comp = bom['metadata']['component']
    service_refs.append(meta_comp['bom-ref'])
    if meta_comp['bom-ref'] not in combined_seen:
        combined_seen.add(meta_comp['bom-ref'])
        combined_components.append(meta_comp)
    for comp in bom['components']:
        if comp['bom-ref'] not in combined_seen:
            combined_seen.add(comp['bom-ref'])
            combined_components.append(comp)

combined_bom = make_bom(
    'polo-360-odoo-platform',
    '2.0.0',
    'pkg:generic/polo-360-odoo-platform@2.0.0',
    combined_components,
    [{'ref': 'pkg:generic/polo-360-odoo-platform@2.0.0', 'dependsOn': sorted(service_refs)}],
    root_type='platform',
)
combined_path = os.path.join(sbom_dir, 'polo-platform-combined.cdx.json')
with open(combined_path, 'w', encoding='utf-8') as fh:
    json.dump(combined_bom, fh, indent=2)
    fh.write('\n')

# Self-validate every emitted CycloneDX 1.5 JSON artifact (fail loud on schema defect)
uuid_re = re.compile(r'^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
all_files = list(service_boms.keys()) + ['polo-platform-combined.cdx.json']
summary = {
    'schema_version': 'polo.airgap.sbom_summary/v1',
    'generated_at_utc': now_iso,
    'cyclonedx_spec_version': '1.5',
    'sboms': {},
}
for fname in all_files:
    p = os.path.join(sbom_dir, fname)
    with open(p, 'r', encoding='utf-8') as fh:
        doc = json.load(fh)
    assert doc.get('bomFormat') == 'CycloneDX', f'{fname}: invalid bomFormat'
    assert doc.get('specVersion') == '1.5', f'{fname}: invalid specVersion'
    assert uuid_re.match(doc.get('serialNumber', '')), f'{fname}: invalid serialNumber'
    comps = doc.get('components', [])
    assert isinstance(comps, list) and len(comps) > 0, f'{fname}: empty components'
    for c in comps:
        assert c.get('name') and c.get('purl', '').startswith('pkg:'), f'{fname}: invalid component {c}'
    summary['sboms'][fname] = {
        'component_count': len(comps),
        'serial_number': doc['serialNumber'],
    }

with open(os.path.join(out_dir, 'BUNDLE_SUMMARY.json'), 'w', encoding='utf-8') as fh:
    json.dump(summary, fh, indent=2)
    fh.write('\n')

print(
    f"[sbom-airgap][INFO] Validated 5 CycloneDX 1.5 SBOMs: "
    f"go={len(go_bom['components'])}, rust={len(rust_bom['components'])}, "
    f"python={len(py_bom['components'])}, npm={len(npm_bom['components'])}, "
    f"combined={len(combined_bom['components'])}"
)
PY

# Copy sovereign air-gap deployment assets into transfer bundle
log_info "Packaging sovereign on-premises deployment descriptors & DR scripts"
for rel_file in \
  docker-compose.onprem.yml \
  rls-hardening.sql \
  init-db.sql \
  nginx.conf \
  odoo.conf \
  .env.example
do
  if [[ -f "${DEPLOY_DIR}/${rel_file}" ]]; then
    cp "${DEPLOY_DIR}/${rel_file}" "${OUT_DIR}/deploy/${rel_file}"
  fi
done

for dr_script in backup.sh restore.sh; do
  if [[ -f "${SCRIPT_DIR}/${dr_script}" ]]; then
    cp "${SCRIPT_DIR}/${dr_script}" "${OUT_DIR}/deploy/scripts/${dr_script}"
    chmod +x "${OUT_DIR}/deploy/scripts/${dr_script}"
  fi
done

# Optional --save-images mode for air-gapped USB / bastion container transfer
if [[ "$SAVE_IMAGES" == "true" ]]; then
  require_cmd docker
  require_cmd gzip
  mkdir -p "${OUT_DIR}/images"

  declare -a IMAGE_LIST=()
  if [[ -n "$CUSTOM_IMAGES" ]]; then
    IFS=',' read -r -a IMAGE_LIST <<< "$CUSTOM_IMAGES"
  else
    if [[ ! -f "$COMPOSE_FILE" ]]; then
      log_err "Compose file not found for --save-images discovery: ${COMPOSE_FILE}"
      exit 1
    fi
    mapfile -t IMAGE_LIST < <(
      awk '/^[[:space:]]*image:[[:space:]]*/ { sub(/^[[:space:]]*image:[[:space:]]*/, ""); gsub(/["'\'']/, ""); print }' "$COMPOSE_FILE" \
      | LC_ALL=C sort -u
    )
  fi

  if [[ "${#IMAGE_LIST[@]}" -eq 0 ]]; then
    log_err "No Docker images discovered for --save-images"
    exit 1
  fi

  for raw_img in "${IMAGE_LIST[@]}"; do
    img="$(printf '%s' "$raw_img" | tr -d '[:space:]')"
    [[ -n "$img" ]] || continue
    if ! docker image inspect "$img" >/dev/null 2>&1; then
      log_err "Docker image '${img}' is not present locally. Pull or build it before running --save-images."
      exit 1
    fi
    safe_name="$(printf '%s' "$img" | tr '/:@' '___')"
    tarball="${OUT_DIR}/images/${safe_name}.tar.gz"
    log_info "Exporting container image ${img} -> images/${safe_name}.tar.gz"
    docker save "$img" | gzip -n > "$tarball"
  done

  cat > "${OUT_DIR}/images/load-images.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "[airgap-load] Verifying bundle MANIFEST.sha256 before loading images..."
(cd "${BUNDLE_ROOT}" && sha256sum -c MANIFEST.sha256)

for archive in "${SCRIPT_DIR}"/*.tar.gz; do
  [[ -e "$archive" ]] || continue
  echo "[airgap-load] Loading $(basename "$archive")..."
  gunzip -c "$archive" | docker load
done
echo "[airgap-load] All air-gapped container images loaded cleanly."
EOF
  chmod +x "${OUT_DIR}/images/load-images.sh"
fi

# Generate deterministic SHA-256 MANIFEST.sha256 covering EVERY file in bundle
log_info "Writing deterministic SHA-256 manifest (${OUT_DIR}/MANIFEST.sha256)"
(
  cd "$OUT_DIR"
  rm -f MANIFEST.sha256
  mapfile -t BUNDLE_FILES < <(find . -type f ! -name 'MANIFEST.sha256' | sed 's|^\./||' | LC_ALL=C sort)
  if [[ "$SHA256_TOOL" == "sha256sum" ]]; then
    sha256sum "${BUNDLE_FILES[@]}" > MANIFEST.sha256
  else
    shasum -a 256 "${BUNDLE_FILES[@]}" > MANIFEST.sha256
  fi
)

log_info "Air-gap SBOM & transfer bundle ready at ${OUT_DIR}"
log_info "Verify offline with: (cd \"${OUT_DIR}\" && sha256sum -c MANIFEST.sha256)"
