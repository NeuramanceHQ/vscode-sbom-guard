"use strict";

const fs = require("node:fs");
const path = require("node:path");

const { createOsvClient } = require("./osv");
const { isSupportedManifestName, parseManifestText, scanWorkspaceDependencies } = require("./parsers");
const {
  DEFAULT_UPGRADE_URL,
  buildCycloneDxSbom,
  buildDiagnosticsByFile,
  canonicalReceipt,
  formatOutputReport,
  matchDeniedLicenses
} = require("./sbom");
const { loadSbomPolicyKernel } = require("./wasm_kernel");
const {
  CHECKOUT_URLS,
  evaluateProAccess,
  readStoredLicenseKey,
  promptActivateLicense,
  promptUpgradeOrActivate
} = require("./entitlement");
const {
  buildSbomSarif,
  buildSignedMarkdownAudit,
  buildCiGateWorkflow
} = require("./pro_reports");

const COMMAND_IDS = Object.freeze({
  scanActiveFile: "neuramanceSbom.scanActiveFile",
  scanWorkspace: "neuramanceSbom.scanWorkspace",
  exportSbom: "neuramanceSbom.exportSbom",
  exportProAuditSuite: "neuramanceSbom.exportProAuditSuite",
  activateLicense: "neuramanceSbom.activateLicense",
  openUpgrade: "neuramanceSbom.openUpgrade"
});

function resolveSafeUpgradeUrl(rawUrl) {
  const candidate = String(rawUrl || "").trim();
  if (!candidate) {
    return DEFAULT_UPGRADE_URL;
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === "https:") {
      return parsed.toString();
    }
  } catch {
    return DEFAULT_UPGRADE_URL;
  }
  return DEFAULT_UPGRADE_URL;
}

function readConfig(vscodeApi) {
  const cfg = vscodeApi.workspace.getConfiguration("neuramanceSbom");
  const deniedRaw = cfg.get("deniedLicenses", ["AGPL-3.0", "GPL-3.0", "SSPL-1.0"]);
  return {
    autoScanOnSave: Boolean(cfg.get("autoScanOnSave", true)),
    offlineMode: Boolean(cfg.get("offlineMode", false)),
    deniedLicenses: Array.isArray(deniedRaw) ? deniedRaw : ["AGPL-3.0", "GPL-3.0", "SSPL-1.0"],
    maxCritical: clampNonNegInt(cfg.get("maxCritical", 0), 0),
    maxHigh: clampNonNegInt(cfg.get("maxHigh", 0), 0),
    maxDeniedLicenses: clampNonNegInt(cfg.get("maxDeniedLicenses", 0), 0),
    maxUnpinned: clampNonNegInt(cfg.get("maxUnpinned", 1000), 1000),
    timeoutMs: clampRangeInt(cfg.get("timeoutMs", 10000), 1000, 60000, 10000),
    licenseKey: String(cfg.get("licenseKey", "") || "").trim(),
    upgradeUrl: resolveSafeUpgradeUrl(cfg.get("upgradeUrl", DEFAULT_UPGRADE_URL))
  };
}

function clampNonNegInt(raw, fallback) {
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 && n <= 0xffffffff ? n : fallback;
}

function clampRangeInt(raw, min, max, fallback) {
  const n = Number(raw);
  return Number.isInteger(n) && n >= min && n <= max ? n : fallback;
}

function mapDiagnosticSeverity(vscodeApi, level) {
  const sev = vscodeApi.DiagnosticSeverity || { Error: 0, Warning: 1, Information: 2, Hint: 3 };
  if (level === "error") return sev.Error;
  if (level === "warning") return sev.Warning;
  return sev.Information;
}

function buildVscodeDiagnostic(vscodeApi, entry) {
  const range = new vscodeApi.Range(entry.line, entry.column, entry.line, Math.max(entry.endColumn, entry.column + 1));
  const diag = new vscodeApi.Diagnostic(range, entry.message, mapDiagnosticSeverity(vscodeApi, entry.level));
  diag.source = "Neuramance SBOM Guard";
  diag.code = entry.code;
  return diag;
}

function createExtensionController(vscodeApi, deps = {}, context) {
  const kernel = deps.kernel || loadSbomPolicyKernel();
  const osvClient = deps.osvClient || createOsvClient();
  const outputChannel = vscodeApi.window.createOutputChannel("Neuramance SBOM Guard");
  const diagnostics = vscodeApi.languages.createDiagnosticCollection("neuramance-sbom-guard");
  const statusBar = vscodeApi.window.createStatusBarItem(
    vscodeApi.StatusBarAlignment ? vscodeApi.StatusBarAlignment.Left : 1,
    100
  );
  statusBar.command = COMMAND_IDS.scanWorkspace;
  statusBar.text = "$(shield) SBOM Guard";
  statusBar.tooltip = "Neuramance SBOM Guard — Click to scan workspace dependencies & SPDX licenses";
  statusBar.show();

  let lastReport = null;
  let proActive = false;

  async function resolveCurrentLicense() {
    const cfg = readConfig(vscodeApi);
    const rawKey = await readStoredLicenseKey(context, cfg.licenseKey);
    const status = evaluateProAccess(rawKey, {
      serviceCode: 1,
      kernel: deps.entitlementKernel,
      wasmPath: deps.entitlementWasmPath
    });
    proActive = status.active;
    if (lastReport) {
      updateStatusBar(lastReport);
    } else if (proActive) {
      statusBar.text = "$(verified) SBOM Guard PRO";
    }
    return { rawKey, status, cfg };
  }

  function updateStatusBar(report) {
    const badge = proActive ? " PRO" : "";
    if (report.policy.passed) {
      statusBar.text = `$(shield) SBOM${badge} PASS ${report.policy.grade} (${report.policy.score})`;
    } else {
      statusBar.text = `$(warning) SBOM${badge} FAIL ${report.policy.grade} (${report.policy.score}) · ${report.counts.criticalCves}C/${report.counts.highCves}H · ${report.counts.deniedLicenses} SPDX`;
    }
    statusBar.tooltip = `Neuramance SBOM Guard${badge}: ${report.counts.totalDeps} deps, ${report.counts.totalCves} CVEs, ${report.counts.deniedLicenses} denied SPDX, Wasm64 receipt ${report.receipt_sha256.slice(0, 12)}`;
  }

  function applyDiagnostics(report, clearedFiles) {
    const byFile = buildDiagnosticsByFile(report);
    const allTargets = new Set([...(clearedFiles || []), ...byFile.keys()]);
    for (const absPath of allTargets) {
      const entries = byFile.get(absPath) || [];
      const uri = vscodeApi.Uri.file(absPath);
      diagnostics.set(
        uri,
        entries.map((entry) => buildVscodeDiagnostic(vscodeApi, entry))
      );
    }
  }

  async function evaluateDependencies(scanned, cfg, opts = {}) {
    const findings = await osvClient.queryVulnerabilities(scanned.dependencies, {
      offline: cfg.offlineMode,
      timeoutMs: cfg.timeoutMs,
      batchUrl: opts.osvBatchUrl || deps.osvBatchUrl,
      vulnUrlBase: opts.osvVulnUrlBase || deps.osvVulnUrlBase
    });
    const criticalCves = findings.filter((f) => f.severity === "CRITICAL").length;
    const highCves = findings.filter((f) => f.severity === "HIGH").length;
    const deniedLicenseHits = matchDeniedLicenses(scanned.dependencies, cfg.deniedLicenses);
    const unpinnedHits = scanned.dependencies.filter((d) => !d.pinned);
    const policy = kernel.evaluate({
      totalDeps: scanned.dependencies.length,
      criticalCves,
      highCves,
      deniedLicenses: deniedLicenseHits.length,
      unpinnedDeps: unpinnedHits.length,
      maxCritical: cfg.maxCritical,
      maxHigh: cfg.maxHigh,
      maxDeniedLicenses: cfg.maxDeniedLicenses,
      maxUnpinned: cfg.maxUnpinned
    });
    const nowUtc = opts.timestampUtc || new Date().toISOString();
    const report = {
      as_of_utc: nowUtc,
      offline: cfg.offlineMode,
      files_scanned: scanned.filesScanned,
      counts: {
        totalDeps: scanned.dependencies.length,
        criticalCves,
        highCves,
        totalCves: findings.length,
        deniedLicenses: deniedLicenseHits.length,
        unpinnedDeps: unpinnedHits.length
      },
      limits: {
        maxCritical: cfg.maxCritical,
        maxHigh: cfg.maxHigh,
        maxDeniedLicenses: cfg.maxDeniedLicenses,
        maxUnpinned: cfg.maxUnpinned
      },
      policy,
      findings,
      denied_license_hits: deniedLicenseHits.map((d) => ({
        name: d.name,
        version: d.version,
        ecosystem: d.ecosystem,
        license: d.license,
        sourceFile: d.sourceFile,
        absPath: d.absPath,
        licenseLine: d.licenseLine,
        licenseColumn: d.licenseColumn,
        licenseEndColumn: d.licenseEndColumn
      })),
      unpinned_hits: unpinnedHits.map((d) => ({
        name: d.name,
        version: d.version,
        ecosystem: d.ecosystem,
        sourceFile: d.sourceFile,
        absPath: d.absPath,
        line: d.line,
        column: d.column,
        endColumn: d.endColumn
      })),
      parse_errors: scanned.parseErrors || [],
      dependencies: scanned.dependencies
    };
    report.receipt_sha256 = canonicalReceipt({
      as_of_utc: report.as_of_utc,
      files_scanned: report.files_scanned,
      counts: report.counts,
      limits: report.limits,
      policy: report.policy,
      findings: report.findings.map((f) => ({
        id: f.id,
        severity: f.severity,
        ecosystem: f.ecosystem,
        packageName: f.packageName,
        packageVersion: f.packageVersion,
        sourceFile: f.sourceFile,
        line: f.line
      })),
      denied_license_hits: report.denied_license_hits.map((d) => ({
        name: d.name,
        version: d.version,
        ecosystem: d.ecosystem,
        license: d.license,
        sourceFile: d.sourceFile,
        line: d.licenseLine
      }))
    });
    return report;
  }

  async function scanDocument(doc, interactive) {
    const filePath = doc?.uri?.fsPath || doc?.fileName || "";
    if (!isSupportedManifestName(filePath)) {
      if (interactive) {
        await vscodeApi.window.showInformationMessage(
          "Open package-lock.json, package.json, Cargo.lock, requirements.txt, or go.mod to scan the active manifest."
        );
      }
      return null;
    }
    const cfg = readConfig(vscodeApi);
    const workspaceRoot = vscodeApi.workspace.workspaceFolders?.[0]?.uri?.fsPath || path.dirname(filePath);
    const relPath = path.relative(workspaceRoot, filePath).replaceAll("\\", "/");
    let dependencies;
    const parseErrors = [];
    try {
      dependencies = parseManifestText(filePath, doc.getText(), relPath);
    } catch (err) {
      dependencies = [];
      parseErrors.push({ sourceFile: relPath, absPath: path.resolve(filePath), message: err.message });
    }
    const scanned = {
      rootDir: workspaceRoot,
      filesScanned: [relPath],
      absFilesScanned: [path.resolve(filePath)],
      dependencies,
      parseErrors
    };
    try {
      const report = await evaluateDependencies(scanned, cfg);
      lastReport = report;
      applyDiagnostics(report, scanned.absFilesScanned);
      updateStatusBar(report);
      const text = formatOutputReport(report, cfg.upgradeUrl);
      outputChannel.appendLine(text);
      outputChannel.appendLine("");
      if (interactive) {
        outputChannel.show(true);
        await presentInteractiveSummary(report, cfg.upgradeUrl);
      }
      return report;
    } catch (err) {
      if (interactive) {
        await vscodeApi.window.showErrorMessage(`Neuramance SBOM Guard scan failed: ${err.message}`);
      } else {
        outputChannel.appendLine(`[Neuramance SBOM Guard] Auto-scan warning: ${err.message}`);
      }
      return null;
    }
  }

  async function scanActiveFile() {
    const editor = vscodeApi.window.activeTextEditor;
    if (!editor || !editor.document) {
      await vscodeApi.window.showInformationMessage("No active manifest open. Run Workspace Scan to inspect the repository.");
      return null;
    }
    return scanDocument(editor.document, true);
  }

  async function scanWorkspace(opts = {}) {
    const folder = vscodeApi.workspace.workspaceFolders?.[0];
    if (!folder || !folder.uri?.fsPath) {
      await vscodeApi.window.showInformationMessage("Open a folder or workspace to run Neuramance SBOM Guard.");
      return null;
    }
    const cfg = readConfig(vscodeApi);
    try {
      const scanned = scanWorkspaceDependencies(folder.uri.fsPath);
      const report = await evaluateDependencies(scanned, cfg, opts);
      lastReport = report;
      diagnostics.clear();
      applyDiagnostics(report, scanned.absFilesScanned);
      updateStatusBar(report);
      const text = formatOutputReport(report, cfg.upgradeUrl);
      outputChannel.appendLine(text);
      outputChannel.appendLine("");
      if (!opts.silent) {
        outputChannel.show(true);
        await presentInteractiveSummary(report, cfg.upgradeUrl);
      }
      return report;
    } catch (err) {
      await vscodeApi.window.showErrorMessage(`Neuramance SBOM Guard workspace scan failed: ${err.message}`);
      return null;
    }
  }

  async function exportSbom(opts = {}) {
    const folder = vscodeApi.workspace.workspaceFolders?.[0];
    if (!folder || !folder.uri?.fsPath) {
      await vscodeApi.window.showInformationMessage("Open a workspace folder before exporting CycloneDX 1.5 SBOM.");
      return null;
    }
    const report = opts.forceRescan || !lastReport ? await scanWorkspace({ silent: true, timestampUtc: opts.timestampUtc }) : lastReport;
    if (!report) {
      return null;
    }
    const rootDir = folder.uri.fsPath;
    const sbomPath = path.join(rootDir, "sbom-cyclonedx-1.5.json");
    const receiptPath = path.join(rootDir, "sbom-receipt.json");
    const sbom = buildCycloneDxSbom(report.dependencies, report.as_of_utc);
    const receiptPayload = {
      as_of_utc: report.as_of_utc,
      files_scanned: report.files_scanned,
      counts: report.counts,
      limits: report.limits,
      policy: report.policy,
      sbom_serial_number: sbom.serialNumber,
      sbom_components: sbom.components.length,
      receipt_sha256: report.receipt_sha256
    };
    fs.writeFileSync(sbomPath, JSON.stringify(sbom, null, 2) + "\n", "utf8");
    fs.writeFileSync(receiptPath, JSON.stringify(receiptPayload, null, 2) + "\n", "utf8");
    outputChannel.appendLine(`Exported CycloneDX 1.5 SBOM: ${sbomPath}`);
    outputChannel.appendLine(`Exported SHA-256 Receipt: ${receiptPath} (${report.receipt_sha256})`);
    outputChannel.show(true);
    await vscodeApi.window.showInformationMessage(
      `Exported CycloneDX 1.5 SBOM (${sbom.components.length} components) & Wasm64 receipt ${report.receipt_sha256.slice(0, 12)}.`
    );
    return { sbomPath, receiptPath, sbom, receipt: receiptPayload };
  }

  async function exportProAuditSuite(opts = {}) {
    const { status, cfg } = await resolveCurrentLicense();
    if (!status.active) {
      await openUpgrade("Pro SARIF 2.1.0 + Signed Audit Report + GitHub Actions CI Gate Generator");
      return { gated: true, entitlement: status };
    }
    const folder = vscodeApi.workspace.workspaceFolders?.[0];
    if (!folder || !folder.uri?.fsPath) {
      await vscodeApi.window.showInformationMessage("Open a workspace folder before exporting the Pro SBOM Audit Suite.");
      return null;
    }
    const report = opts.forceRescan || !lastReport ? await scanWorkspace({ silent: true, timestampUtc: opts.timestampUtc }) : lastReport;
    if (!report) {
      return null;
    }
    const rootDir = folder.uri.fsPath;
    const sarif = buildSbomSarif(report, status);
    const { markdown, signedDigest } = buildSignedMarkdownAudit(report, status);
    const ciWorkflow = buildCiGateWorkflow(cfg);
    const sarifPath = path.join(rootDir, "sbom-audit.sarif.json");
    const reportPath = path.join(rootDir, "sbom-audit-report.md");
    const workflowDir = path.join(rootDir, ".github", "workflows");
    const workflowPath = path.join(workflowDir, "neuramance-sbom-gate.yml");
    fs.mkdirSync(workflowDir, { recursive: true });
    fs.writeFileSync(sarifPath, JSON.stringify(sarif, null, 2) + "\n", "utf8");
    fs.writeFileSync(reportPath, markdown, "utf8");
    fs.writeFileSync(workflowPath, ciWorkflow, "utf8");
    outputChannel.appendLine(`Exported Pro SARIF 2.1.0: ${sarifPath}`);
    outputChannel.appendLine(`Exported Signed Audit Report: ${reportPath} (digest ${signedDigest})`);
    outputChannel.appendLine(`Generated CI Gate Workflow: ${workflowPath}`);
    outputChannel.show(true);
    await vscodeApi.window.showInformationMessage(
      `Neuramance SBOM Pro exported SARIF 2.1.0, signed Markdown report (${signedDigest.slice(0, 12)}), and GitHub Actions CI gate.`
    );
    return { sarifPath, reportPath, workflowPath, sarif, signedDigest, entitlement: status };
  }

  async function activateLicense() {
    const cfg = readConfig(vscodeApi);
    const status = await promptActivateLicense(vscodeApi, context, {
      serviceCode: 1,
      kernel: deps.entitlementKernel,
      wasmPath: deps.entitlementWasmPath,
      timeoutMs: cfg.timeoutMs,
      fetchFn: deps.fetchFn,
      claimBaseUrl: deps.claimBaseUrl
    });
    if (status) {
      proActive = status.active;
      if (lastReport) {
        updateStatusBar(lastReport);
      } else if (proActive) {
        statusBar.text = "$(verified) SBOM Guard PRO";
      }
    }
    return status;
  }

  async function openUpgrade(featureLabel) {
    const cfg = readConfig(vscodeApi);
    if (typeof vscodeApi.window.showQuickPick !== "function") {
      await vscodeApi.env.openExternal(vscodeApi.Uri.parse(cfg.upgradeUrl));
      return cfg.upgradeUrl;
    }
    const res = await promptUpgradeOrActivate(vscodeApi, context, {
      serviceCode: 1,
      featureLabel,
      upgradeUrl: cfg.upgradeUrl || CHECKOUT_URLS.allAccessStripe,
      kernel: deps.entitlementKernel,
      wasmPath: deps.entitlementWasmPath,
      timeoutMs: cfg.timeoutMs,
      fetchFn: deps.fetchFn,
      claimBaseUrl: deps.claimBaseUrl,
      onActivated: (_key, status) => {
        proActive = status.active;
        if (lastReport) {
          updateStatusBar(lastReport);
        }
      }
    });
    return res && res.openedUrl ? res.openedUrl : res;
  }

  async function presentInteractiveSummary(report, upgradeUrl) {
    if (report.policy.passed) {
      await vscodeApi.window.showInformationMessage(
        `SBOM Guard PASS (${report.policy.score}/100, Grade ${report.policy.grade}) — ${report.counts.totalDeps} deps, ${report.counts.totalCves} CVEs, 0 denied SPDX.`
      );
      return;
    }
    const action = await vscodeApi.window.showWarningMessage(
      `SBOM Guard FAIL (${report.policy.score}/100, ${report.policy.reason}) — ${report.counts.criticalCves} Critical, ${report.counts.highCves} High, ${report.counts.deniedLicenses} Denied SPDX.`,
      "Compliance Pass ($19)",
      "Activate Pro License"
    );
    if (action === "Compliance Pass ($19)") {
      await vscodeApi.env.openExternal(vscodeApi.Uri.parse(upgradeUrl));
    } else if (action === "Activate Pro License") {
      await activateLicense();
    }
  }

  function dispose() {
    diagnostics.dispose();
    statusBar.dispose();
    outputChannel.dispose();
  }

  return {
    scanDocument,
    scanActiveFile,
    scanWorkspace,
    exportSbom,
    exportProAuditSuite,
    activateLicense,
    openUpgrade,
    resolveCurrentLicense,
    getLastReport: () => lastReport,
    dispose
  };
}

function activateWithApi(context, vscodeApi, deps = {}) {
  const controller = createExtensionController(vscodeApi, deps, context);
  const subscriptions = [
    controller,
    vscodeApi.commands.registerCommand(COMMAND_IDS.scanActiveFile, () => controller.scanActiveFile()),
    vscodeApi.commands.registerCommand(COMMAND_IDS.scanWorkspace, () => controller.scanWorkspace()),
    vscodeApi.commands.registerCommand(COMMAND_IDS.exportSbom, () => controller.exportSbom()),
    vscodeApi.commands.registerCommand(COMMAND_IDS.exportProAuditSuite, (opts) => controller.exportProAuditSuite(opts)),
    vscodeApi.commands.registerCommand(COMMAND_IDS.activateLicense, () => controller.activateLicense()),
    vscodeApi.commands.registerCommand(COMMAND_IDS.openUpgrade, (label) => controller.openUpgrade(label))
  ];

  if (typeof vscodeApi.workspace.onDidSaveTextDocument === "function") {
    subscriptions.push(
      vscodeApi.workspace.onDidSaveTextDocument((doc) => {
        const cfg = readConfig(vscodeApi);
        if (cfg.autoScanOnSave && isSupportedManifestName(doc?.uri?.fsPath || doc?.fileName)) {
          void controller.scanDocument(doc, false);
        }
      })
    );
  }
  if (typeof vscodeApi.workspace.onDidOpenTextDocument === "function") {
    subscriptions.push(
      vscodeApi.workspace.onDidOpenTextDocument((doc) => {
        const cfg = readConfig(vscodeApi);
        if (cfg.autoScanOnSave && isSupportedManifestName(doc?.uri?.fsPath || doc?.fileName)) {
          void controller.scanDocument(doc, false);
        }
      })
    );
  }

  context.subscriptions.push(...subscriptions);
  void controller.resolveCurrentLicense();
  return controller;
}

function activate(context) {
  const vscode = require("vscode");
  return activateWithApi(context, vscode);
}

function deactivate() {}

module.exports = {
  COMMAND_IDS,
  createExtensionController,
  activateWithApi,
  activate,
  deactivate
};
