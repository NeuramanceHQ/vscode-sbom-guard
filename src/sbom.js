"use strict";

const crypto = require("node:crypto");

const DEFAULT_UPGRADE_URL = "https://buy.stripe.com/fZueVcgVJ0R78ms6SIeUU0h";
const PRICING_URL = "https://verify.neuramance.com/#pricing";

function canonicalReceipt(obj) {
  function sortValue(v) {
    if (Array.isArray(v)) {
      return v.map(sortValue);
    }
    if (v && typeof v === "object") {
      const out = {};
      for (const k of Object.keys(v).sort()) {
        if (k !== "receipt_sha256") {
          out[k] = sortValue(v[k]);
        }
      }
      return out;
    }
    return v;
  }
  const json = JSON.stringify(sortValue(obj));
  return crypto.createHash("sha256").update(json).digest("hex");
}

function matchDeniedLicenses(dependencies, deniedList) {
  const denied = (Array.isArray(deniedList) ? deniedList : [])
    .map((s) => String(s || "").trim().toLowerCase())
    .filter(Boolean);
  if (denied.length === 0) {
    return [];
  }
  const hits = [];
  for (const dep of dependencies) {
    if (!dep.license) {
      continue;
    }
    const low = dep.license.toLowerCase();
    if (denied.some((pat) => low === pat || low.includes(pat))) {
      hits.push(dep);
    }
  }
  return hits;
}

function deterministicUuidFromHex(hex) {
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    `5${hex.slice(13, 16)}`,
    `8${hex.slice(17, 20)}`,
    hex.slice(20, 32)
  ].join("-");
}

function buildCycloneDxSbom(dependencies, timestampUtc) {
  const components = dependencies
    .filter((d) => !d.manifestOnly)
    .map((d) => {
      const comp = {
        type: "library",
        name: d.name,
        version: d.version || "unpinned",
        purl: d.purl
      };
      if (d.license) {
        comp.licenses = [{ license: { id: d.license } }];
      }
      return comp;
    });
  const serialSeed = crypto
    .createHash("sha256")
    .update(JSON.stringify(components))
    .digest("hex");
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${deterministicUuidFromHex(serialSeed)}`,
    version: 1,
    metadata: {
      timestamp: timestampUtc,
      tools: [
        {
          vendor: "Neuramance, LLC",
          name: "neuramance-sbom-guard",
          version: "1.1.0"
        }
      ]
    },
    components
  };
}

function buildDiagnosticsByFile(report) {
  const byFile = new Map();
  function pushEntry(absPath, entry) {
    if (!absPath) {
      return;
    }
    if (!byFile.has(absPath)) {
      byFile.set(absPath, []);
    }
    byFile.get(absPath).push(entry);
  }

  for (const f of report.findings) {
    const level = f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning";
    const aliasText = f.aliases.length > 0 ? ` [${f.aliases.join(", ")}]` : "";
    pushEntry(f.absPath, {
      line: f.line,
      column: f.column,
      endColumn: f.endColumn,
      level,
      code: f.id,
      message: `${f.id}${aliasText} (${f.severity}) in ${f.ecosystem}:${f.packageName}@${f.packageVersion} — ${f.summary}`
    });
  }

  for (const lic of report.denied_license_hits) {
    pushEntry(lic.absPath, {
      line: lic.licenseLine,
      column: lic.licenseColumn,
      endColumn: lic.licenseEndColumn,
      level: "error",
      code: `SPDX/${lic.license}`,
      message: `Denied SPDX license "${lic.license}" on ${lic.ecosystem}:${lic.name}@${lic.version}`
    });
  }

  const unpinnedExceeded = report.counts.unpinnedDeps > report.limits.maxUnpinned;
  for (const u of report.unpinned_hits) {
    pushEntry(u.absPath, {
      line: u.line,
      column: u.column,
      endColumn: u.endColumn,
      level: unpinnedExceeded ? "warning" : "information",
      code: "POLICY/UNPINNED",
      message: `Unpinned dependency range on ${u.ecosystem}:${u.name} (${u.version || "any"})`
    });
  }

  return byFile;
}

function formatOutputReport(report, upgradeUrl = DEFAULT_UPGRADE_URL) {
  const lines = [
    `[Neuramance SBOM Guard] ${report.policy.decision} | Score ${report.policy.score}/100 (Grade ${report.policy.grade}) | Reason: ${report.policy.reason}`,
    `Mode: ${report.offline ? "OFFLINE (SPDX + Pinning + Wasm64)" : "LIVE OSV.dev + Wasm64"} | Files: ${report.files_scanned.length} | Deps: ${report.counts.totalDeps}`,
    `Counts: Critical=${report.counts.criticalCves}/${report.limits.maxCritical} | High=${report.counts.highCves}/${report.limits.maxHigh} | TotalCVEs=${report.counts.totalCves} | DeniedSPDX=${report.counts.deniedLicenses}/${report.limits.maxDeniedLicenses} | Unpinned=${report.counts.unpinnedDeps}/${report.limits.maxUnpinned}`,
    `Wasm64 Formal Proof: sha256=${report.policy.kernelSha256} | imports=0 | pages=${report.policy.memoryPagesBefore}->${report.policy.memoryPagesAfter}`,
    `Receipt SHA-256: ${report.receipt_sha256}`
  ];

  if (report.findings.length > 0) {
    lines.push("CVE Findings:");
    for (const f of report.findings.slice(0, 40)) {
      lines.push(`  - [${f.severity}] ${f.id} ${f.ecosystem}:${f.packageName}@${f.packageVersion} (${f.sourceFile}:${f.line + 1}) — ${f.summary}`);
    }
  }
  if (report.denied_license_hits.length > 0) {
    lines.push("Denied SPDX Licenses:");
    for (const lic of report.denied_license_hits.slice(0, 40)) {
      lines.push(`  - [${lic.license}] ${lic.ecosystem}:${lic.name}@${lic.version} (${lic.sourceFile}:${lic.licenseLine + 1})`);
    }
  }
  if (report.parse_errors.length > 0) {
    lines.push("Parse Warnings:");
    for (const err of report.parse_errors) {
      lines.push(`  - ${err.sourceFile}: ${err.message}`);
    }
  }
  lines.push(`Compliance Upgrade: Instant Pass ($19): ${upgradeUrl} | Pro ($49/mo) & CI Action: ${PRICING_URL}`);
  return lines.join("\n");
}

module.exports = {
  DEFAULT_UPGRADE_URL,
  PRICING_URL,
  canonicalReceipt,
  matchDeniedLicenses,
  buildCycloneDxSbom,
  buildDiagnosticsByFile,
  formatOutputReport
};
