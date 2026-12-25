#!/usr/bin/env bash
# Polo 360° — Hermetic Bank-Grade Enterprise Verification Gate Runner
# Fails loud on ANY gate failure (Rule 12: never silently skip a gate).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERIFY_PY="${VERIFY_PY:-/tmp/polo-verify-venv/bin/python}"
if [[ ! -x "$VERIFY_PY" ]]; then
  VERIFY_PY="$(command -v python3)"
fi

echo "=== [1/7] Static Architecture, Security & Docker Layer-Cache Linter ==="
"$VERIFY_PY" "$ROOT_DIR/scripts/arch_lint.py"

echo "=== [2/7] Formal Mathematical Verification (Z3 SMT Proofs) ==="
if [[ -f "$ROOT_DIR/tests/formal_z3_proofs.py" ]]; then
  "$VERIFY_PY" "$ROOT_DIR/tests/formal_z3_proofs.py"
else
  echo "ERROR: missing tests/formal_z3_proofs.py" >&2
  exit 1
fi

echo "=== [3/7] Rust polo-engine Unit + HTTP + Cross-Compat + Proptest Suite ==="
(cd "$ROOT_DIR/services/polo-engine" && cargo test --all-targets)

echo "=== [4/7] Go polo-gateway Unit + Security + Fuzz/Property Suite (-race) ==="
(cd "$ROOT_DIR/services/polo-gateway" && go vet ./... && go test -race ./...)

echo "=== [5/7] Python polo-ai Unit + Sovereignty + Hypothesis Suite ==="
(cd "$ROOT_DIR/services/polo-ai" && .venv/bin/pytest -v)

echo "=== [6/7] React 18 Web SPA Tests + Production Build ==="
(cd "$ROOT_DIR/web" && npm test -- --run && npm run build)

echo "=== [7/7] Air-Gapped On-Premises Docker Compose Validation ==="
docker compose -f "$ROOT_DIR/deploy/docker-compose.onprem.yml" config --quiet

echo "ALL_ENTERPRISE_GATES_PASSED"
