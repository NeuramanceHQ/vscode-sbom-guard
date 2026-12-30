# Changelog

## 1.1.0 - 2026-12-30

- Recompiled bundled `sbom_policy_kernel.wasm` on `idris-llvm 0f9835ed` (`0` imports, `1` `idris2ts` section, `0` memory growth).
- Bundled `entitlement_kernel.wasm` (`0`-import `%default total` Idris 2 Wasm64) for offline Pro/Team license verification and Stripe `cs_live_...` session auto-claim.
- Added Pro command `neuramanceSbom.exportProAuditSuite` generating SARIF 2.1.0 (`sbom-audit.sarif.json`), signed Markdown audit report (`sbom-audit-report.md`), and GitHub Actions CI gate workflow (`.github/workflows/neuramance-sbom-gate.yml`).
- Added `neuramanceSbom.activateLicense` and upgraded checkout selector wired to live Stripe/Whop URLs (`https://verify.neuramance.com/go/pass`, `/go/all-access`, `/go/pro`, `/go/team`).

## 1.0.0 - 2026-12-28

- Initial OpenVSX release with local OSV.dev CVE scanning, SPDX policy enforcement, CycloneDX 1.5 export, and `sbom_policy_kernel.wasm`.
