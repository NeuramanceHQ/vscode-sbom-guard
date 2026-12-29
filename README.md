# Neuramance SBOM Guard for VS Code & OpenVSX

**Zero-login, zero-dependency local CVE, SPDX license, and CycloneDX 1.5 SBOM guard** directly inside VS Code, Cursor, and Windsurf — powered by a bundled `%default total` `idris-llvm` freestanding **0-import Wasm64** formal proof kernel.

No mandatory cloud account, no background language server freezes, no Java/Python/CLI install required, and zero npm runtime dependencies.

## Why Developers Switch

- **Zero Login / Zero Telemetry:** Works immediately after install without creating an account or uploading your source tree.
- **Line-Accurate Inline Diagnostics:** Highlights vulnerable packages (via OSV.dev), denied SPDX licenses (`AGPL-3.0`, `GPL-3.0`, `SSPL-1.0`, configurable), and unpinned ranges directly on the exact line of `package-lock.json`, `package.json`, `Cargo.lock`, `requirements.txt`, and `go.mod`.
- **100% Offline Mode:** Toggle `neuramanceSbom.offlineMode` to run SPDX license, pinning, CycloneDX 1.5 SBOM export, and formal Wasm64 policy proofs with zero network calls.
- **Fast In-Memory TTL Cache:** Avoids re-querying unchanged packages on save so editing large lockfiles stays instant.
- **Formal Wasm64 Policy Proof Kernel (`0` Imports):** Every policy verdict (`PASS`/`FAIL`, score `0-100`, grade `A-F`) is evaluated inside a SHA-256-verified freestanding Wasm64 binary compiled from `%default total` Idris 2 with zero host imports and zero memory growth.

## Bundled Formal Proof Kernel (0 Imports)

| Kernel | Size | Imports | SHA-256 |
| --- | ---: | ---: | --- |
| `wasm/sbom_policy_kernel.wasm` | 21,576 B | `0` | `c7f0a6665855ab55b49ce352e9d14fda717c99aba5d9603361bba15067d2bc40` |

## Commands

1. **Neuramance SBOM: Scan Active Manifest (Wasm64 + OSV)** (`neuramanceSbom.scanActiveFile`)
   - Scans the open `package-lock.json`, `package.json`, `Cargo.lock`, `requirements.txt`, or `go.mod` buffer and populates inline squiggles + status bar verdict.
2. **Neuramance SBOM: Scan Workspace Dependencies & Licenses** (`neuramanceSbom.scanWorkspace`)
   - Scans all supported lockfiles and manifests across the workspace, skipping `.git`, `node_modules`, `target`, `.venv`, and build directories.
3. **Neuramance SBOM: Export CycloneDX 1.5 SBOM & SHA-256 Receipt** (`neuramanceSbom.exportSbom`)
   - Writes deterministic `sbom-cyclonedx-1.5.json` and `sbom-receipt.json` (with canonical `receipt_sha256` and Wasm64 kernel proof metadata) to the workspace root.
4. **Neuramance SBOM: Open Compliance Pass ($19) & Pro Plans** (`neuramanceSbom.openUpgrade`)
   - Opens Neuramance Verify's Instant Compliance Pass (`$19` one-time) and Pro/Team plans for signed enterprise compliance receipts (OFAC/BIS, HHS OIG LEIE, SEC XBRL, openFDA, ADA PDF/UA) and CI/CD enforcement via `NeuramanceHQ/sbom-cve-policy-action@v1`.

## Settings

- `neuramanceSbom.autoScanOnSave` (default: `true`)
- `neuramanceSbom.offlineMode` (default: `false`)
- `neuramanceSbom.deniedLicenses` (default: `["AGPL-3.0", "GPL-3.0", "SSPL-1.0"]`)
- `neuramanceSbom.maxCritical` (default: `0`)
- `neuramanceSbom.maxHigh` (default: `0`)
- `neuramanceSbom.maxDeniedLicenses` (default: `0`)
- `neuramanceSbom.maxUnpinned` (default: `1000`)
- `neuramanceSbom.timeoutMs` (default: `10000`)
- `neuramanceSbom.upgradeUrl` (default: `https://buy.stripe.com/fZueVcgVJ0R78ms6SIeUU0h`)

## Companion CI Gate & Compliance Suite

- **GitHub Action:** [NeuramanceHQ/sbom-cve-policy-action](https://github.com/NeuramanceHQ/sbom-cve-policy-action) (uses the exact same `sbom_policy_kernel.wasm` binary in GitHub Actions CI).
- **Enterprise Compliance Receipts:** [verify.neuramance.com/#pricing](https://verify.neuramance.com/#pricing) (`$19` Instant Pass, `$49/mo` Pro, `$199/mo` Team).

## Free Pass & $19 9-in-1 Unified All-Access Pass

- **Live Browser Wasm64 Playground (Free, Zero Login):** [verify.neuramance.com/#wasm-playground](https://verify.neuramance.com/#wasm-playground)
- **$0 Free Pass (Instant Keyless/API Onboarding):** [edgetape.neuramance.com/go/free](https://edgetape.neuramance.com/go/free)
- **$19 9-in-1 Unified All-Access 30-Day Pass (One-Time, Zero Auto-Renewal — 1 Key Unlocks All 9 Live APIs & MCP Servers):** [verify.neuramance.com/go/all-access](https://verify.neuramance.com/go/all-access) (`EdgeTape`, `FilingPulse`, `InsiderTape`, `Verify`, `AccessTag`, `TaxPacket`, `E-Rate`, `BuildoutPulse`, `DirectATS`)
- **All Neuramance Trading, Compliance & Developer Tools (50% Affiliate Program on Whop):** [whop.com/neuramance/](https://whop.com/neuramance/)

## Disclaimer

Informational supply-chain and dependency analysis tooling provided by Neuramance, LLC; not legal or security-audit certification advice.
