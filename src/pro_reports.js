"use strict";

const { canonicalReceipt } = require("./sbom");

function buildSbomSarif(report, entitlement) {
  const results = [];
  for (const f of report.findings) {
    results.push({
      ruleId: `SBOM/CVE/${f.severity}`,
      level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
      message: {
        text: `${f.id} (${f.severity}) in ${f.ecosystem}:${f.packageName}@${f.packageVersion}: ${f.summary}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: f.sourceFile },
            region: {
              startLine: Math.max(1, Number(f.line || 0) + 1),
              startColumn: Math.max(1, Number(f.column || 0) + 1)
            }
          }
        }
      ]
    });
  }
  for (const lic of report.denied_license_hits) {
    results.push({
      ruleId: "SBOM/SPDX_DENIED",
      level: "error",
      message: {
        text: `Denied SPDX license ${lic.license} in ${lic.ecosystem}:${lic.name}@${lic.version}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: lic.sourceFile },
            region: {
              startLine: Math.max(1, Number(lic.licenseLine || 0) + 1),
              startColumn: Math.max(1, Number(lic.licenseColumn || 0) + 1)
            }
          }
        }
      ]
    });
  }
  if (report.counts.unpinnedDeps > report.limits.maxUnpinned) {
    for (const u of report.unpinned_hits) {
      results.push({
        ruleId: "SBOM/UNPINNED_DEP",
        level: "warning",
        message: {
          text: `Unpinned dependency range ${u.ecosystem}:${u.name} (${u.version || "any"})`
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: u.sourceFile },
              region: {
                startLine: Math.max(1, Number(u.line || 0) + 1),
                startColumn: Math.max(1, Number(u.column || 0) + 1)
              }
            }
          }
        ]
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Neuramance SBOM Guard Pro",
            version: "1.1.0",
            informationUri: "https://verify.neuramance.com",
            rules: [
              { id: "SBOM/CVE/CRITICAL", shortDescription: { text: "Critical OSV vulnerability detected" } },
              { id: "SBOM/CVE/HIGH", shortDescription: { text: "High OSV vulnerability detected" } },
              { id: "SBOM/CVE/MEDIUM", shortDescription: { text: "Medium OSV vulnerability detected" } },
              { id: "SBOM/CVE/LOW", shortDescription: { text: "Low OSV vulnerability detected" } },
              { id: "SBOM/SPDX_DENIED", shortDescription: { text: "Denied SPDX license detected" } },
              { id: "SBOM/UNPINNED_DEP", shortDescription: { text: "Unpinned dependency range exceeds policy ceiling" } }
            ]
          }
        },
        properties: {
          receiptSha256: report.receipt_sha256,
          sbomKernelSha256: report.policy.kernelSha256,
          entitlementKernelSha256: entitlement.kernelMeta.sha256,
          entitlementTier: entitlement.tier,
          policyDecision: report.policy.decision,
          policyGrade: report.policy.grade,
          policyScore: report.policy.score
        },
        results
      }
    ]
  };
}

function buildSignedMarkdownAudit(report, entitlement) {
  const signedDigest = canonicalReceipt({
    receipt_sha256: report.receipt_sha256,
    policy: report.policy,
    counts: report.counts,
    entitlement_kernel_sha256: entitlement.kernelMeta.sha256,
    entitlement_tier: entitlement.tier
  });
  const lines = [
    "# Neuramance SBOM Guard Pro — Signed Supply-Chain Audit Report",
    "",
    `- **Policy Decision:** ${report.policy.decision} (${report.policy.score}/100, Grade ${report.policy.grade}, Reason: ${report.policy.reason})`,
    `- **Timestamp (UTC):** ${report.as_of_utc}`,
    `- **Manifests Scanned:** ${report.files_scanned.length} (${report.files_scanned.join(", ") || "none"})`,
    `- **Dependencies:** ${report.counts.totalDeps} total | Critical CVEs: ${report.counts.criticalCves} | High CVEs: ${report.counts.highCves} | Denied SPDX: ${report.counts.deniedLicenses} | Unpinned: ${report.counts.unpinnedDeps}`,
    `- **SBOM Wasm64 Kernel SHA-256:** \`${report.policy.kernelSha256}\` (0 imports, \`%default total\`)`,
    `- **Entitlement Wasm64 Kernel SHA-256:** \`${entitlement.kernelMeta.sha256}\` (tier: \`${entitlement.tier}\`)`,
    `- **Signed Audit Digest SHA-256:** \`${signedDigest}\``,
    ""
  ];
  if (report.findings.length > 0) {
    lines.push("## Vulnerability Findings", "", "| Severity | ID | Package | File | Summary |", "| --- | --- | --- | --- | --- |");
    for (const f of report.findings) {
      lines.push(`| ${f.severity} | \`${f.id}\` | \`${f.ecosystem}:${f.packageName}@${f.packageVersion}\` | \`${f.sourceFile}:${f.line + 1}\` | ${f.summary} |`);
    }
    lines.push("");
  }
  if (report.denied_license_hits.length > 0) {
    lines.push("## Denied SPDX License Violations", "", "| License | Package | File |", "| --- | --- | --- |");
    for (const l of report.denied_license_hits) {
      lines.push(`| \`${l.license}\` | \`${l.ecosystem}:${l.name}@${l.version}\` | \`${l.sourceFile}:${l.licenseLine + 1}\` |`);
    }
    lines.push("");
  }
  return { markdown: lines.join("\n"), signedDigest };
}

function buildCiGateWorkflow(cfg) {
  const deniedCsv = (cfg.deniedLicenses || ["AGPL-3.0", "GPL-3.0", "SSPL-1.0"]).join(",");
  return [
    "name: Neuramance SBOM & CVE Policy Gate",
    "on:",
    "  push:",
    "    branches: [main]",
    "  pull_request:",
    "permissions:",
    "  contents: read",
    "  security-events: write",
    "jobs:",
    "  sbom-policy-gate:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - name: Run Neuramance SBOM Wasm64 Policy Gate",
    "        uses: NeuramanceHQ/sbom-cve-policy-action@v1",
    "        with:",
    `          max-critical: "${cfg.maxCritical ?? 0}"`,
    `          max-high: "${cfg.maxHigh ?? 0}"`,
    `          max-denied-licenses: "${cfg.maxDeniedLicenses ?? 0}"`,
    `          max-unpinned: "${cfg.maxUnpinned ?? 1000}"`,
    `          denied-licenses: "${deniedCsv}"`,
    "          sarif-out: sbom-audit.sarif.json",
    "      - name: Upload SARIF to GitHub Code Scanning",
    "        if: always() && hashFiles('sbom-audit.sarif.json') != ''",
    "        uses: github/codeql-action/upload-sarif@v3",
    "        with:",
    "          sarif_file: sbom-audit.sarif.json",
    ""
  ].join("\n");
}

module.exports = {
  buildSbomSarif,
  buildSignedMarkdownAudit,
  buildCiGateWorkflow
};
