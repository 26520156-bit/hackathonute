#!/usr/bin/env python3
"""
MÁY 5 (KHA) — CIS DOCKER BENCHMARK v1.6 & NIST SP 800-190 COMPLIANCE AUDITOR
Static read-only security auditor for all Dockerfiles, docker-compose.yml, and .dockerignore files.
Outputs:
  - security-qa/reports/cis_docker_audit.json
  - security-qa/reports/CIS_DOCKER_BENCHMARK_AUDIT.md
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
REPORT_DIR = SCRIPT_DIR / "reports"

SKIP_DIRS = {"node_modules", ".git", "dist", ".next", "__pycache__", ".venv", "venv"}
INTERNAL_SERVICE_HINTS = ("ai-defense", "anti-scam", "db", "postgres", "mysql", "mongo", "redis", "internal", "worker")
REQUIRED_DOCKERIGNORE_PATTERNS = (".env", ".git", "node_modules", "*.pem", "*.key")
HARDCODED_SECRET_PATTERNS = [
    ("OpenAI/Stripe Key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{18,}|sk_live_[A-Za-z0-9]{16,})\b")),
    ("Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("Private Key PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


def rel_posix(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def discover_files() -> tuple[list[Path], list[Path], list[Path]]:
    dockerfiles: list[Path] = []
    compose_files: list[Path] = []
    ignore_files: list[Path] = []

    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        root_path = Path(root)
        for fname in sorted(files):
            fpath = root_path / fname
            lower = fname.lower()
            if lower == "dockerfile" or lower.startswith("dockerfile."):
                dockerfiles.append(fpath)
            elif re.match(r"^(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml$", lower):
                compose_files.append(fpath)
            elif lower == ".dockerignore":
                ignore_files.append(fpath)

    return sorted(dockerfiles), sorted(compose_files), sorted(ignore_files)


def add_check(
    checks: list[dict[str, Any]],
    control_id: str,
    standard: str,
    target: str,
    title: str,
    status: str,
    severity: str,
    detail: str,
    remediation: str = "",
) -> None:
    checks.append(
        {
            "controlId": control_id,
            "standard": standard,
            "target": target,
            "title": title,
            "status": status,  # PASS | FAIL | WARN
            "severity": severity,  # CRITICAL | HIGH | MEDIUM | LOW | INFO
            "detail": detail,
            "remediation": remediation,
        }
    )


def audit_dockerfile(df_path: Path, checks: list[dict[str, Any]]) -> None:
    rel = rel_posix(df_path)
    lines = df_path.read_text(encoding="utf-8", errors="replace").splitlines()
    code_lines = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]

    from_lines = [ln for ln in code_lines if ln.upper().startswith("FROM ")]
    last_from_idx = 0
    for idx, ln in enumerate(code_lines):
        if ln.upper().startswith("FROM "):
            last_from_idx = idx
    final_stage_lines = code_lines[last_from_idx:]

    # CIS 4.1: Non-root USER in final runtime stage
    user_lines = [ln for ln in final_stage_lines if ln.upper().startswith("USER ")]
    if not user_lines:
        add_check(
            checks,
            "CIS-4.1",
            "CIS Docker Benchmark 4.1 / NIST SP 800-190 4.4",
            rel,
            "Container runs as non-root USER",
            "FAIL",
            "CRITICAL",
            "Final runtime stage does not specify a USER directive (defaults to root UID 0).",
            f"Add `USER node` (or non-root UID) in the final stage of {rel}.",
        )
    else:
        final_user = user_lines[-1].split(None, 1)[1].strip().lower()
        if final_user in {"root", "0", "0:0", "root:root"}:
            add_check(
                checks,
                "CIS-4.1",
                "CIS Docker Benchmark 4.1 / NIST SP 800-190 4.4",
                rel,
                "Container runs as non-root USER",
                "FAIL",
                "CRITICAL",
                f"Final runtime stage explicitly sets privileged `{user_lines[-1]}`.",
                f"Switch to non-root user (e.g. `USER node`) in {rel}.",
            )
        else:
            add_check(
                checks,
                "CIS-4.1",
                "CIS Docker Benchmark 4.1 / NIST SP 800-190 4.4",
                rel,
                "Container runs as non-root USER",
                "PASS",
                "INFO",
                f"Non-root user enforced in runtime stage: `{user_lines[-1]}`.",
            )

    # CIS 4.6: HEALTHCHECK instruction
    has_healthcheck = any(ln.upper().startswith("HEALTHCHECK ") for ln in final_stage_lines)
    add_check(
        checks,
        "CIS-4.6",
        "CIS Docker Benchmark 4.6",
        rel,
        "HEALTHCHECK instruction configured",
        "PASS" if has_healthcheck else "FAIL",
        "INFO" if has_healthcheck else "HIGH",
        "Native HEALTHCHECK instruction found in runtime stage."
        if has_healthcheck
        else "No HEALTHCHECK directive found in runtime stage.",
        "" if has_healthcheck else f"Add HEALTHCHECK probing /health in {rel}.",
    )

    # CIS 4.7 / NIST 4.1: Base image pinning & multi-stage minimalism
    uses_latest = any(re.search(r":latest(?:\s|$)", ln, re.IGNORECASE) for ln in from_lines)
    untagged = any(":" not in ln.split()[1] and "@" not in ln.split()[1] for ln in from_lines if len(ln.split()) >= 2)
    is_multistage = len(from_lines) >= 2
    add_check(
        checks,
        "CIS-4.7",
        "CIS Docker Benchmark 4.7 / NIST SP 800-190 4.1",
        rel,
        "Pinned minimal base image & multi-stage build",
        "FAIL" if (uses_latest or untagged) else "PASS",
        "MEDIUM" if (uses_latest or untagged) else "INFO",
        f"FROM stages={len(from_lines)} (multi-stage={is_multistage}), usesLatest={uses_latest}, untagged={untagged}.",
        f"Pin base image versions (e.g. `node:20-alpine`) and avoid `:latest` in {rel}."
        if (uses_latest or untagged)
        else "",
    )

    # CIS 4.9: COPY instead of ADD & avoid blanket COPY . .
    has_add = any(ln.upper().startswith("ADD ") for ln in code_lines)
    has_blanket_copy = any(re.match(r"^COPY\s+(?:--[^\s]+\s+)*\.\s+", ln, re.IGNORECASE) for ln in code_lines)
    add_check(
        checks,
        "CIS-4.9",
        "CIS Docker Benchmark 4.9",
        rel,
        "Use COPY instead of ADD and avoid blanket repo copy",
        "WARN" if (has_add or has_blanket_copy) else "PASS",
        "MEDIUM" if (has_add or has_blanket_copy) else "INFO",
        f"Uses ADD={has_add}, blanket `COPY .`={has_blanket_copy} (selective workspace copy enforced={not has_blanket_copy}).",
        f"Replace ADD with COPY and copy only required service directories in {rel}."
        if (has_add or has_blanket_copy)
        else "",
    )

    # CIS 4.10: Secret files or hardcoded keys copied into image
    copies_secrets = [
        ln
        for ln in code_lines
        if ln.upper().startswith(("COPY ", "ADD "))
        and re.search(r"(?:\.env\b|\.git\b|id_rsa|\.pem\b|\.key\b|secrets?\.)", ln, re.IGNORECASE)
    ]
    hardcoded_hits: list[str] = []
    full_text = "\n".join(code_lines)
    for label, pat in HARDCODED_SECRET_PATTERNS:
        if pat.search(full_text):
            hardcoded_hits.append(label)

    if copies_secrets or hardcoded_hits:
        add_check(
            checks,
            "CIS-4.10",
            "CIS Docker Benchmark 4.10 / NIST SP 800-190 4.1.3",
            rel,
            "No secrets or credentials baked into image",
            "FAIL",
            "CRITICAL",
            f"Secret exposure detected: copyMatches={copies_secrets}, keyHits={hardcoded_hits}.",
            f"Remove secret COPY/ENV instructions from {rel} and pass secrets at runtime only.",
        )
    else:
        add_check(
            checks,
            "CIS-4.10",
            "CIS Docker Benchmark 4.10 / NIST SP 800-190 4.1.3",
            rel,
            "No secrets or credentials baked into image",
            "PASS",
            "INFO",
            "Zero .env/.git/private-key COPY instructions or hardcoded cloud secrets found.",
        )


def parse_compose_services(compose_text: str) -> tuple[dict[str, str], dict[str, str]]:
    """Lightweight indentation-based YAML section splitter (stdlib only, no PyYAML needed)."""
    lines = compose_text.splitlines()
    sections: dict[str, list[str]] = {"networks": [], "services": []}
    current_top = ""
    for line in lines:
        if re.match(r"^[a-zA-Z0-9_-]+:\s*(?:#.*)?$", line):
            current_top = line.split(":", 1)[0].strip()
            continue
        if current_top in sections:
            sections[current_top].append(line)

    def split_level2(block_lines: list[str]) -> dict[str, str]:
        items: dict[str, list[str]] = {}
        cur_name = ""
        for ln in block_lines:
            m = re.match(r"^  ([a-zA-Z0-9_.-]+):\s*(?:#.*)?$", ln)
            if m:
                cur_name = m.group(1)
                items[cur_name] = []
            elif cur_name:
                items[cur_name].append(ln)
        return {k: "\n".join(v) for k, v in items.items()}

    return split_level2(sections["networks"]), split_level2(sections["services"])


def audit_compose(compose_path: Path, checks: list[dict[str, Any]]) -> None:
    rel = rel_posix(compose_path)
    text = compose_path.read_text(encoding="utf-8", errors="replace")
    networks, services = parse_compose_services(text)

    # NIST SP 800-190 4.3: Isolated internal bridge network
    internal_nets = [name for name, body in networks.items() if re.search(r"^\s*internal:\s*true\b", body, re.MULTILINE)]
    add_check(
        checks,
        "NIST-4.3-NET",
        "NIST SP 800-190 4.3 / CIS 5.1",
        rel,
        "Isolated internal Docker network defined for backend services",
        "PASS" if internal_nets else "FAIL",
        "INFO" if internal_nets else "HIGH",
        f"Internal isolated networks detected: {internal_nets}"
        if internal_nets
        else "No `internal: true` network found; backend microservices share external bridge.",
        "" if internal_nets else f"Define an `internal: true` bridge network in {rel} for backend microservices.",
    )

    for svc_name, body in services.items():
        target = f"{rel}::{svc_name}"
        is_internal_svc = any(hint in svc_name.lower() for hint in INTERNAL_SERVICE_HINTS)

        # CIS 5.13: Port exposure check (detect 0.0.0.0 wildcard exposure for internal/DB services)
        port_bindings = re.findall(r'^\s*-\s*["\']?([^"\'\n#]+)["\']?', body, re.MULTILINE)
        ports_block_match = re.search(r"^\s*ports:\s*\n((?:\s+-.*\n?)*)", body, re.MULTILINE)
        exposed_ports: list[str] = []
        wildcard_ports: list[str] = []
        if ports_block_match:
            for p_line in ports_block_match.group(1).splitlines():
                pm = re.search(r'-\s*["\']?([0-9a-zA-Z.:/-]+)["\']?', p_line)
                if not pm:
                    continue
                spec = pm.group(1).strip()
                exposed_ports.append(spec)
                # Binding like "4001:4001" or "0.0.0.0:4001:4001" exposes on 0.0.0.0
                if spec.startswith("0.0.0.0:") or (spec.count(":") == 1 and not spec.startswith("127.0.0.1:")):
                    wildcard_ports.append(spec)

        if is_internal_svc and wildcard_ports:
            add_check(
                checks,
                "CIS-5.13",
                "CIS Docker Benchmark 5.13 / NIST SP 800-190 4.3",
                target,
                "Internal service avoids 0.0.0.0 wildcard port exposure",
                "FAIL",
                "HIGH",
                f"Internal service `{svc_name}` exposes ports on 0.0.0.0: {wildcard_ports}.",
                f"Bind {svc_name} ports to 127.0.0.1 or remove host port publishing in {rel}.",
            )
        else:
            add_check(
                checks,
                "CIS-5.13",
                "CIS Docker Benchmark 5.13 / NIST SP 800-190 4.3",
                target,
                "Port exposure scoped safely (no wildcard exposure on internal/DB services)",
                "PASS",
                "INFO",
                f"Service `{svc_name}` port bindings={exposed_ports or ['none (internal only)']} (internalService={is_internal_svc}).",
            )

        # CIS 5.10 & 5.11: Memory & CPU limits
        has_mem = bool(re.search(r"^\s*(?:mem_limit|memory):\s*\S+", body, re.MULTILINE))
        has_cpu = bool(re.search(r"^\s*cpus:\s*\S+", body, re.MULTILINE))
        add_check(
            checks,
            "CIS-5.10/5.11",
            "CIS Docker Benchmark 5.10 & 5.11",
            target,
            "CPU and Memory resource limits configured",
            "PASS" if (has_mem and has_cpu) else "FAIL",
            "INFO" if (has_mem and has_cpu) else "HIGH",
            f"memoryLimit={has_mem}, cpuLimit={has_cpu}.",
            "" if (has_mem and has_cpu) else f"Add deploy.resources.limits (cpus + memory) for `{svc_name}` in {rel}.",
        )

        # CIS 5.12: Read-only root filesystem
        has_ro = bool(re.search(r"^\s*read_only:\s*true\b", body, re.MULTILINE))
        add_check(
            checks,
            "CIS-5.12",
            "CIS Docker Benchmark 5.12",
            target,
            "Container root filesystem mounted read-only",
            "PASS" if has_ro else "FAIL",
            "INFO" if has_ro else "MEDIUM",
            f"read_only={has_ro}.",
            "" if has_ro else f"Set `read_only: true` with `tmpfs: [/tmp]` for `{svc_name}` in {rel}.",
        )

        # CIS 5.3 & 5.25: Drop ALL capabilities & no-new-privileges
        has_cap_drop = bool(re.search(r"cap_drop:[\s\S]{0,60}-\s*ALL\b", body))
        has_no_new_priv = bool(re.search(r"no-new-privileges:\s*true", body))
        add_check(
            checks,
            "CIS-5.3/5.25",
            "CIS Docker Benchmark 5.3 & 5.25",
            target,
            "Linux capabilities dropped (ALL) & no-new-privileges enforced",
            "PASS" if (has_cap_drop and has_no_new_priv) else "FAIL",
            "INFO" if (has_cap_drop and has_no_new_priv) else "HIGH",
            f"cap_drop ALL={has_cap_drop}, no-new-privileges={has_no_new_priv}.",
            "" if (has_cap_drop and has_no_new_priv) else f"Add `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]` for `{svc_name}`.",
        )

        # CIS 5.26: Runtime HEALTHCHECK
        has_hc = bool(re.search(r"^\s*healthcheck:\s*$", body, re.MULTILINE))
        add_check(
            checks,
            "CIS-5.26",
            "CIS Docker Benchmark 5.26",
            target,
            "Compose runtime healthcheck configured",
            "PASS" if has_hc else "FAIL",
            "INFO" if has_hc else "MEDIUM",
            f"healthcheck={has_hc}.",
            "" if has_hc else f"Add `healthcheck:` block for `{svc_name}` in {rel}.",
        )

        # Default fallback secret warning in compose environment
        if re.search(r"HUB_SECRET_TOKEN=\$\{HUB_SECRET_TOKEN:-", body) or re.search(r"GUARDIAN_PIN=\$\{GUARDIAN_PIN:-", body):
            add_check(
                checks,
                "NIST-4.2-SEC",
                "NIST SP 800-190 4.2.4",
                target,
                "Secrets must not rely on weak default fallbacks in production",
                "WARN",
                "MEDIUM",
                f"Service `{svc_name}` defines fallback default value for HUB_SECRET_TOKEN or GUARDIAN_PIN via `:-` syntax (acceptable for local hackathon demo, must use Docker/Vault secrets in production).",
                f"Require mandatory env var (`${{HUB_SECRET_TOKEN:?required}}`) or Docker secrets before production deployment.",
            )

        _ = port_bindings  # suppress unused


def audit_dockerignore(ignore_files: list[Path], checks: list[dict[str, Any]]) -> None:
    root_ignore = REPO_ROOT / ".dockerignore"
    if not ignore_files or not root_ignore.exists():
        add_check(
            checks,
            "CIS-4.10-IGN",
            "CIS Docker Benchmark 4.10 / NIST SP 800-190 4.1.3",
            ".dockerignore (repo root)",
            "Root .dockerignore exists and excludes .env, .git, keys & node_modules",
            "FAIL",
            "HIGH",
            "Missing `.dockerignore` at repository root! Build context (`context: ..`) sends `.git/`, `.env` (if present locally), and `node_modules/` to Docker daemon.",
            "Tech Lead (M1): Add root `.dockerignore` excluding `.env`, `.env.*`, `.git`, `node_modules`, `*.pem`, `*.key`, `security-qa/reports/`.",
        )
        return

    content = root_ignore.read_text(encoding="utf-8", errors="replace")
    lines = {ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")}
    missing = [pat for pat in REQUIRED_DOCKERIGNORE_PATTERNS if not any(pat in ln for ln in lines)]
    add_check(
        checks,
        "CIS-4.10-IGN",
        "CIS Docker Benchmark 4.10 / NIST SP 800-190 4.1.3",
        rel_posix(root_ignore),
        "Root .dockerignore excludes .env, .git, keys & node_modules",
        "PASS" if not missing else "FAIL",
        "INFO" if not missing else "HIGH",
        "All required secret & VCS ignore rules present."
        if not missing
        else f"Missing exclusion patterns in .dockerignore: {missing}.",
        "" if not missing else f"Add {missing} to root `.dockerignore`.",
    )


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    rows = []
    for c in report["checks"]:
        rows.append(
            f"| `{c['controlId']}` | {c['standard']} | `{c['target']}` | {c['title']} | **{c['status']}** | {c['severity']} | {c['detail']} |"
        )
    remediations = [c for c in report["checks"] if c["status"] in ("FAIL", "WARN") and c["remediation"]]
    rem_lines = (
        "\n".join(
            f"- **[{c['severity']}] `{c['controlId']}` ({c['target']}):** {c['remediation']}"
            for c in remediations
        )
        if remediations
        else "> All CIS Docker Benchmark & NIST SP 800-190 checks passed with 0 remediations."
    )

    return f"""# CIS DOCKER BENCHMARK & NIST SP 800-190 COMPLIANCE AUDIT

- **Generated At:** `{report['generatedAt']}`
- **Owner:** Máy 5 (Kha — Principal AppSec & DevSecOps)
- **Audited Files:** {len(report['discovered']['dockerfiles'])} Dockerfiles · {len(report['discovered']['composeFiles'])} Compose files · {len(report['discovered']['dockerignoreFiles'])} `.dockerignore` files

## Executive Compliance Score

| Metric | Value |
| :--- | :---: |
| **Total Controls Evaluated** | **{s['total']}** |
| **Passed** | **{s['passed']}/{s['total']} ({s['compliancePct']}%)** |
| **Failed (Action Required)** | **{s['failed']}** |
| **Warnings (Production Hardening)** | **{s['warnings']}** |

## Detailed CIS & NIST SP 800-190 Matrix

| Control | Standard | Target | Check | Status | Severity | Evidence |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
{chr(10).join(rows)}

## Remediation Guidance (For Tech Lead / M1 — Read-Only Boundary)

{rem_lines}
"""


def main() -> int:
    dockerfiles, compose_files, ignore_files = discover_files()
    checks: list[dict[str, Any]] = []

    for df in dockerfiles:
        audit_dockerfile(df, checks)
    for cf in compose_files:
        audit_compose(cf, checks)
    audit_dockerignore(ignore_files, checks)

    total = len(checks)
    passed = sum(1 for c in checks if c["status"] == "PASS")
    failed = sum(1 for c in checks if c["status"] == "FAIL")
    warnings = sum(1 for c in checks if c["status"] == "WARN")
    pct = round((passed / max(1, total)) * 100, 2)

    report = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "owner": "Máy 5 (Kha — Principal AppSec & DevSecOps)",
        "discovered": {
            "dockerfiles": [rel_posix(p) for p in dockerfiles],
            "composeFiles": [rel_posix(p) for p in compose_files],
            "dockerignoreFiles": [rel_posix(p) for p in ignore_files],
        },
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "warnings": warnings,
            "compliancePct": pct,
        },
        "checks": checks,
    }

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    json_path = REPORT_DIR / "cis_docker_audit.json"
    md_path = REPORT_DIR / "CIS_DOCKER_BENCHMARK_AUDIT.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")

    print(
        f"[M5-CIS-DOCKER] Audited {len(dockerfiles)} Dockerfiles, {len(compose_files)} Compose, {len(ignore_files)} .dockerignore"
    )
    print(f"[M5-CIS-DOCKER] Score: {passed}/{total} PASS ({pct}%), FAIL={failed}, WARN={warnings}")
    for c in checks:
        if c["status"] != "PASS":
            print(f"  [{c['status']}/{c['severity']}] {c['controlId']} {c['target']}: {c['detail']}")
    print(f"[M5-CIS-DOCKER] Reports written:\n  - {json_path}\n  - {md_path}")

    if "--strict" in sys.argv and failed > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
