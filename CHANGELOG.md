# Changelog

## 1.0.0 (2026-12-28)

- Initial release of Neuramance SBOM Guard for VS Code, Cursor, Windsurf, and OpenVSX.
- Bundled `%default total` `idris-llvm` freestanding `0`-import Wasm64 formal proof kernel (`wasm/sbom_policy_kernel.wasm`, SHA-256 `c7f0a6665855ab55b49ce352e9d14fda717c99aba5d9603361bba15067d2bc40`).
- Added line-accurate local parsers and live inline diagnostics for `package-lock.json`, `package.json`, `Cargo.lock`, `requirements.txt`, and `go.mod` with zero account login and zero npm runtime dependencies.
- Added bounded-timeout, TTL-cached OSV.dev batch CVE lookup with full `offlineMode` support.
- Added deterministic CycloneDX 1.5 SBOM + canonical SHA-256 receipt exporter and live status bar verdict indicator.
