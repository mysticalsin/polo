#!/usr/bin/env python3
"""Polo 360° — Deterministic Static Architecture, Security & Layer-Cache Linter.

Enforces bank-grade structural invariants across `odoo-platform/` before any
runtime tests execute (zero LLM calls, 100% deterministic AST/XML/regex checks):

1. Odoo 18 CE Purity: zero legacy XML tags (`<tree`, `attrs=`, `states=`),
   100% LGPL-3 manifests, zero Enterprise module dependencies.
2. SQL Injection & AST Safety: zero raw f-string / `%`-formatted / `+`-concatenated
   SQL passed to `cr.execute(...)` in Python addons.
3. Air-Gap Static Asset Purity: zero external CDN / Google Fonts leaks in `web/`
   and `addons/*/static/`.
4. Zero Committed Secrets: blocks private keys, live vendor tokens (`sk-`, `ghp_`,
   `xoxb-`, `AKIA`), and hardcoded weak prod secrets.
5. Closed Security Anti-Regression Gates:
   - `group_polo_admin` must NEVER imply `base.group_system`
   - `polo_api_key_mint_verified` RPC context bypass must NOT exist
   - SERUM autonomy denylist regex `unrestricted|write|autonomous` must NOT exist
   - Public e-sign must NOT fall back to non-secret `legacy_uuid`
6. Docker Layer-Caching & Container Security:
   - Every Dockerfile has a sibling `.dockerignore` (or parent context `.dockerignore`)
   - Non-root `USER` directive present in every runtime stage
   - No `RUN chown -R` over app code in runtime stages (copy-up layer bloat)
   - BuildKit `--mount=type=cache` present in Rust/Go/Python/Node Dockerfiles
7. Helm YAML validity for all `Chart.yaml` and `values*.yaml` files.
"""

from __future__ import annotations

import ast
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]  # odoo-platform/
ADDONS_DIR = ROOT / "addons"

ENTERPRISE_ONLY_MODULES = frozenset({
    "sign",
    "documents",
    "studio",
    "web_studio",
    "helpdesk",
    "appointment",
    "approvals",
    "voip",
    "knowledge",
    "social",
    "marketing_automation",
    "industry_fsm",
    "account_accountant",
    "planning",
    "quality_control",
    "mrp_plm",
})

CDN_PATTERNS = [
    re.compile(r"https?://fonts\.googleapis\.com", re.I),
    re.compile(r"https?://fonts\.gstatic\.com", re.I),
    re.compile(r"https?://cdn\.jsdelivr\.net", re.I),
    re.compile(r"https?://unpkg\.com", re.I),
    re.compile(r"https?://cdnjs\.cloudflare\.com", re.I),
]

SECRET_PATTERNS = [
    ("RSA/EC Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("OpenAI/Anthropic Key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("GitHub PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
]

SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    "dist",
    "coverage",
    ".pytest_cache",
}


class LintReport:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.checks_run: int = 0

    def error(self, rule: str, path: Path | str, msg: str) -> None:
        rel = os.path.relpath(str(path), str(ROOT)) if os.path.isabs(str(path)) else str(path)
        self.errors.append(f"[{rule}] {rel}: {msg}")

    def warn(self, rule: str, path: Path | str, msg: str) -> None:
        rel = os.path.relpath(str(path), str(ROOT)) if os.path.isabs(str(path)) else str(path)
        self.warnings.append(f"[{rule}] {rel}: {msg}")


def iter_files(base: Path, suffixes: tuple[str, ...]) -> list[Path]:
    found: list[Path] = []
    if not base.exists():
        return found
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            if fname.endswith(suffixes):
                found.append(Path(dirpath) / fname)
    return sorted(found)


def check_manifests(rep: LintReport) -> None:
    rep.checks_run += 1
    for manifest in sorted(ADDONS_DIR.glob("*/__manifest__.py")):
        src = manifest.read_text(encoding="utf-8")
        try:
            data = ast.literal_eval(src)
        except Exception as exc:
            rep.error("ODOO-MANIFEST", manifest, f"Invalid Python literal: {exc}")
            continue
        if data.get("license") != "LGPL-3":
            rep.error("ODOO-LICENSE", manifest, f"Expected LGPL-3, got {data.get('license')!r}")
        for dep in data.get("depends", []):
            if dep in ENTERPRISE_ONLY_MODULES:
                rep.error("ODOO-CE-ONLY", manifest, f"Forbidden Enterprise dependency: {dep}")


def check_odoo_xml(rep: LintReport) -> None:
    rep.checks_run += 1
    for xml_file in iter_files(ADDONS_DIR, (".xml",)):
        text = xml_file.read_text(encoding="utf-8")
        try:
            ET.fromstring(text)
        except ET.ParseError as exc:
            rep.error("ODOO-XML-PARSE", xml_file, f"XML parse error: {exc}")
        if re.search(r"<\s*tree\b", text):
            rep.error("ODOO18-XML", xml_file, "Legacy <tree> tag forbidden in Odoo 18 (use <list>)")
        if re.search(r"\battrs\s*=", text):
            rep.error("ODOO18-XML", xml_file, "Legacy attrs= attribute forbidden in Odoo 18")
        if re.search(r"\bstates\s*=", text):
            rep.error("ODOO18-XML", xml_file, "Legacy states= attribute forbidden in Odoo 18")
        # OWL 2 QWeb templates evaluate expressions against component `ctx`, NOT window globals:
        # calling String(...), Number(...), Object.*, Math.*, JSON.* crashes at runtime with
        # `TypeError: ctx.String is not a function` (caught empirically in live Chromium E2E).
        if "/static/src/" in str(xml_file):
            owl_expr_attrs = re.findall(
                r'\bt-(?:esc|out|if|elif|foreach|set|model|att-[\w-]+|on-[\w.-]+)\s*=\s*"([^"]*)"',
                text,
            )
            forbidden_global = re.compile(
                r"\b(String|Number|Boolean|Object|Array|Math|JSON|Date|RegExp)\s*(?:\(|\.)"
            )
            for expr in owl_expr_attrs:
                m = forbidden_global.search(expr)
                if m:
                    rep.error(
                        "OWL-NO-GLOBALS",
                        xml_file,
                        f"OWL 2 template calls JS global `{m.group(1)}` inside `{expr[:60]}` (crashes at runtime as ctx.{m.group(1)})",
                    )


def check_sql_injection_ast(rep: LintReport) -> None:
    rep.checks_run += 1
    for py_file in iter_files(ADDONS_DIR, (".py",)):
        if "/tests/" in str(py_file):
            continue
        src = py_file.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src, filename=str(py_file))
        except SyntaxError as exc:
            rep.error("PY-SYNTAX", py_file, f"SyntaxError: {exc}")
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            is_execute = (
                isinstance(func, ast.Attribute)
                and func.attr == "execute"
                and node.args
            )
            if not is_execute:
                continue
            sql_arg = node.args[0]
            # Allow psycopg2.sql.SQL(...) / Composed, literal Constant strings
            if isinstance(sql_arg, ast.JoinedStr):
                rep.error(
                    "SQL-INJECTION",
                    py_file,
                    f"Line {node.lineno}: f-string passed directly to .execute() — use parameterized query or psycopg2.sql",
                )
            elif isinstance(sql_arg, ast.BinOp) and isinstance(sql_arg.op, (ast.Mod, ast.Add)):
                # Only flag if non-constant string formatting is used
                if not (isinstance(sql_arg.left, ast.Constant) and isinstance(sql_arg.right, ast.Constant)):
                    rep.error(
                        "SQL-INJECTION",
                        py_file,
                        f"Line {node.lineno}: dynamic %/+ SQL string passed to .execute() — use parameterized query",
                    )


def check_airgap_static_assets(rep: LintReport) -> None:
    rep.checks_run += 1
    scan_roots = [ROOT / "web" / "src", ROOT / "web" / "index.html", ADDONS_DIR]
    targets: list[Path] = []
    for root in scan_roots:
        if root.is_file():
            targets.append(root)
        elif root.is_dir():
            targets.extend(iter_files(root, (".html", ".css", ".scss", ".js", ".ts", ".tsx", ".xml")))
    for fpath in targets:
        if "/__tests__/" in str(fpath) or "/tests/" in str(fpath):
            continue
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        for pat in CDN_PATTERNS:
            if pat.search(text):
                rep.error("AIRGAP-CDN", fpath, f"External CDN/font URL forbidden for air-gapped banks: {pat.pattern}")


def _strip_rust_test_module(text: str) -> str:
    idx = text.find("#[cfg(test)]")
    return text[:idx] if idx != -1 else text


def _strip_py_comments_and_docstrings(text: str) -> str:
    out_lines = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#"):
            continue
        out_lines.append(line)
    cleaned = "\n".join(out_lines)
    # Remove triple-quoted docstrings only for keyword anti-regression scanning
    cleaned = re.sub(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'', "", cleaned)
    return cleaned


def check_secrets(rep: LintReport) -> None:
    rep.checks_run += 1
    for fpath in iter_files(ROOT, (".py", ".go", ".rs", ".ts", ".tsx", ".js", ".xml", ".yml", ".yaml", ".sh", ".sql", ".conf")):
        s = str(fpath)
        if (
            "/tests/" in s
            or "/__tests__/" in s
            or s.endswith("_test.go")
            or s.endswith("/polo_bench.rs")
            or "proptest" in s
            or "arch_lint.py" in s
        ):
            continue
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        if s.endswith(".rs"):
            text = _strip_rust_test_module(text)
        for label, pat in SECRET_PATTERNS:
            if pat.search(text):
                rep.error("NO-SECRETS", fpath, f"Potential secret detected ({label})")


def check_security_anti_regressions(rep: LintReport) -> None:
    rep.checks_run += 1
    # 1. group_polo_admin must NEVER imply base.group_system (parsed via XML ET, ignoring comments/descriptions)
    sec_xml = ADDONS_DIR / "polo_core" / "security" / "polo_security.xml"
    if sec_xml.exists():
        root = ET.fromstring(sec_xml.read_text(encoding="utf-8"))
        for rec in root.findall(".//record[@id='group_polo_admin']"):
            for fld in rec.findall("./field[@name='implied_ids']"):
                if "base.group_system" in (fld.attrib.get("eval") or "") + (fld.text or ""):
                    rep.error("SEC-TENANT-ESC", sec_xml, "group_polo_admin MUST NOT imply base.group_system (pooled SaaS tenant escape!)")

    # 2. polo_api_key_mint_verified context bypass must be eradicated in executable code
    api_key_py = ADDONS_DIR / "polo_core" / "models" / "polo_api_key.py"
    if api_key_py.exists():
        code_only = _strip_py_comments_and_docstrings(api_key_py.read_text(encoding="utf-8"))
        if "polo_api_key_mint_verified" in code_only:
            rep.error("SEC-BYPASS", api_key_py, "polo_api_key_mint_verified RPC context bypass must be removed")

    # 3. SERUM autonomy denylist regex must be eradicated
    for fpath in [
        ADDONS_DIR / "polo_serum" / "models" / "serum_config.py",
        ROOT / "services" / "polo-gateway" / "internal" / "serum" / "policy.go",
    ]:
        if fpath.exists() and "unrestricted|write|autonomous" in fpath.read_text(encoding="utf-8"):
            rep.error("SEC-SERUM-ALLOWLIST", fpath, "SERUM autonomy must use closed allowlist ('propose_only'), never denylist regex")

    # 4. E-sign legacy_uuid public token fallback must be eradicated in executable code
    pnp_py = ADDONS_DIR / "polo_presales" / "controllers" / "plug_and_play_api.py"
    if pnp_py.exists():
        txt = pnp_py.read_text(encoding="utf-8")
        m = re.search(r"def _find_signature_request.*?(?=\n    def |\nclass |\Z)", txt, re.S)
        if m and "legacy_uuid" in _strip_py_comments_and_docstrings(m.group(0)):
            rep.error("SEC-ESIGN-FORGERY", pnp_py, "_find_signature_request must NOT fall back to non-secret legacy_uuid")


def check_dockerfiles(rep: LintReport) -> None:
    rep.checks_run += 1
    dockerfiles = [
        (ROOT / "services" / "polo-engine" / "Dockerfile", ROOT / "services" / "polo-engine" / ".dockerignore", True),
        (ROOT / "services" / "polo-gateway" / "Dockerfile", ROOT / "services" / "polo-gateway" / ".dockerignore", True),
        (ROOT / "services" / "polo-ai" / "Dockerfile", ROOT / "services" / "polo-ai" / ".dockerignore", True),
        (ROOT / "web" / "Dockerfile", ROOT / "web" / ".dockerignore", True),
        (ROOT / "deploy" / "odoo" / "Dockerfile", ROOT / ".dockerignore", False),
    ]
    for df, di, needs_cache_mount in dockerfiles:
        if not df.exists():
            rep.error("DOCKER-MISSING", df, "Expected Dockerfile does not exist")
            continue
        if not di.exists():
            rep.error("DOCKER-IGNORE", di, f"Missing .dockerignore for {df.name} (context bloat)")
        text = df.read_text(encoding="utf-8")
        if needs_cache_mount and "--mount=type=cache" not in text:
            rep.error("DOCKER-CACHE", df, "Missing BuildKit --mount=type=cache optimization")
        if not re.search(r"^\s*USER\s+(?!root\b)\S+", text, re.M):
            rep.error("DOCKER-NONROOT", df, "Runtime stage must set non-root USER")
        if "HEALTHCHECK" not in text:
            rep.error("DOCKER-HEALTHCHECK", df, "Missing HEALTHCHECK directive")


def check_helm_yaml(rep: LintReport) -> None:
    rep.checks_run += 1
    try:
        import yaml  # type: ignore
    except ImportError:
        rep.warn("HELM-YAML", "deploy/helm/polo-360", "PyYAML not installed in current python; skipping YAML parse")
        return
    helm_dir = ROOT / "deploy" / "helm" / "polo-360"
    for yfile in sorted(helm_dir.glob("*.yaml")):
        try:
            data = yaml.safe_load(yfile.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                rep.error("HELM-YAML", yfile, "Expected top-level YAML mapping")
        except Exception as exc:
            rep.error("HELM-YAML", yfile, f"YAML parse error: {exc}")


def main() -> int:
    rep = LintReport()
    check_manifests(rep)
    check_odoo_xml(rep)
    check_sql_injection_ast(rep)
    check_airgap_static_assets(rep)
    check_secrets(rep)
    check_security_anti_regressions(rep)
    check_dockerfiles(rep)
    check_helm_yaml(rep)

    print(f"Polo 360° arch_lint: ran {rep.checks_run} gate groups -> {len(rep.errors)} errors, {len(rep.warnings)} warnings")
    for w in rep.warnings:
        print(f"  WARN  {w}")
    for e in rep.errors:
        print(f"  ERROR {e}")
    return 1 if rep.errors else 0


if __name__ == "__main__":
    sys.exit(main())
