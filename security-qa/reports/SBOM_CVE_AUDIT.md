# SOFTWARE BILL OF MATERIALS (CYCLONEDX 1.5) & CVE AUDIT REPORT

- **Generated At:** `2026-12-12T06:24:45.454965+00:00`
- **Owner:** Máy 5 (Kha — Principal AppSec & DevSecOps)
- **SBOM Artifact:** `security-qa/sbom.cyclonedx.json` (`CycloneDX 1.5`)
- **CVE Audit Source:** `npm-audit-live`

## Executive Supply-Chain Summary

| Metric | Value | Status |
| :--- | :---: | :---: |
| **Manifests Scanned** | **7 `package.json`** · **1 `package-lock.json`** · **0 `requirements.txt`** | COMPLETE |
| **Total SBOM Components Inventoried** | **38** (6 internal workspaces + 32 third-party libraries) | CYCLONEDX 1.5 |
| **Third-Party Runtime Footprint** | **Zero external runtime npm deps** (pure Node.js built-ins + TypeScript/tsx dev toolchain) | MINIMAL ATTACK SURFACE |
| **Known CVEs / Advisories Found** | **0** | PASS (0 CVEs) |

## Monorepo Workspace Manifests

| Manifest Path | Workspace Name | Version | Runtime Deps | Dev Deps |
| :--- | :--- | :---: | :---: | :---: |
| `apps/web-dashboard/package.json` | `@hackathon/web-dashboard` | `1.0.0` | 0 | 0 |
| `contracts/package.json` | `@hackathon/contracts` | `1.0.0` | 0 | 0 |
| `package.json` | `ai-defense-anti-scam-2026` | `1.0.0` | 0 | 3 |
| `security-qa/package.json` | `@hackathon/security-qa` | `1.0.0` | 0 | 0 |
| `services/ai-defense/package.json` | `@hackathon/ai-defense` | `1.0.0` | 0 | 0 |
| `services/anti-scam/package.json` | `@hackathon/anti-scam` | `1.0.0` | 0 | 0 |
| `shared/security-core/package.json` | `@hackathon/security-core` | `1.0.0` | 0 | 0 |

## Known Vulnerabilities (CVE) & Upgrade Advisory

> **0 known vulnerabilities (CVEs)** detected across all installed npm/Python dependencies!
