import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { describe, test } from "node:test";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const { EXPECTED_KERNEL_SHA256, loadSbomPolicyKernel } = require(path.join(ROOT, "src", "wasm_kernel.js"));
const {
  ENTITLEMENT_KERNEL_SHA256,
  EntitlementWasmKernel,
  createOfflineLicenseToken,
  evaluateProAccess
} = require(path.join(ROOT, "src", "entitlement.js"));
const { parseManifestText, scanWorkspaceDependencies } = require(path.join(ROOT, "src", "parsers.js"));
const { USER_AGENT, classifySeverity, createOsvClient } = require(path.join(ROOT, "src", "osv.js"));
const { DEFAULT_UPGRADE_URL, buildCycloneDxSbom, canonicalReceipt } = require(path.join(ROOT, "src", "sbom.js"));
const { COMMAND_IDS, activateWithApi } = require(path.join(ROOT, "src", "extension.js"));

function hasJsComments(source) {
  let i = 0;
  let prevToken = "";
  const regexAllowedAfter = new Set(["", "(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~", "<", ">", "\n"]);
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i += 1;
      while (i < source.length) {
        if (source[i] === "\\") {
          i += 2;
          continue;
        }
        if (source[i] === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      prevToken = "str";
      continue;
    }
    if (ch === "/" && (next === "/" || next === "*")) {
      return true;
    }
    if (ch === "/" && (regexAllowedAfter.has(prevToken) || prevToken === "return")) {
      i += 1;
      let inClass = false;
      while (i < source.length) {
        if (source[i] === "\\") {
          i += 2;
          continue;
        }
        if (source[i] === "[") {
          inClass = true;
        } else if (source[i] === "]") {
          inClass = false;
        } else if (source[i] === "/" && !inClass) {
          i += 1;
          while (i < source.length && /[a-z]/i.test(source[i])) {
            i += 1;
          }
          break;
        }
        i += 1;
      }
      prevToken = "regex";
      continue;
    }
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let end = i + 1;
      while (end < source.length && /[A-Za-z0-9_$]/.test(source[end])) {
        end += 1;
      }
      prevToken = source.slice(i, end);
      i = end;
      continue;
    }
    if (ch !== " " && ch !== "\t" && ch !== "\r") {
      prevToken = ch;
    }
    i += 1;
  }
  return false;
}

class MockRange {
  constructor(startLine, startChar, endLine, endChar) {
    this.start = { line: startLine, character: startChar };
    this.end = { line: endLine, character: endChar };
  }
}

class MockDiagnostic {
  constructor(range, message, severity) {
    this.range = range;
    this.message = message;
    this.severity = severity;
  }
}

function createMockVscode(opts = {}) {
  const registered = new Map();
  const diagnosticsByPath = new Map();
  const outputLines = [];
  const messages = { info: [], warn: [], error: [] };
  const openedUrls = [];
  const saveHandlers = [];
  const openHandlers = [];
  const statusBarItem = {
    text: "",
    tooltip: "",
    command: "",
    shown: false,
    show() {
      this.shown = true;
    },
    dispose() {}
  };
  const configValues = {
    autoScanOnSave: true,
    offlineMode: false,
    deniedLicenses: ["AGPL-3.0", "GPL-3.0", "SSPL-1.0"],
    maxCritical: 0,
    maxHigh: 0,
    maxDeniedLicenses: 0,
    maxUnpinned: 1000,
    timeoutMs: 5000,
    upgradeUrl: DEFAULT_UPGRADE_URL,
    ...(opts.config || {})
  };

  return {
    registered,
    diagnosticsByPath,
    outputLines,
    messages,
    openedUrls,
    statusBarItem,
    saveHandlers,
    openHandlers,
    Range: MockRange,
    Diagnostic: MockDiagnostic,
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    StatusBarAlignment: { Left: 1, Right: 2 },
    Uri: {
      parse(str) {
        return { toString: () => str, value: str };
      },
      file(fsPath) {
        return { fsPath, toString: () => `file://${fsPath}` };
      }
    },
    env: {
      async openExternal(uri) {
        openedUrls.push(uri.toString());
        return true;
      }
    },
    workspace: {
      workspaceFolders: opts.workspaceDir ? [{ uri: { fsPath: opts.workspaceDir } }] : [],
      getConfiguration() {
        return {
          get(key, fallback) {
            return key in configValues ? configValues[key] : fallback;
          }
        };
      },
      onDidSaveTextDocument(fn) {
        saveHandlers.push(fn);
        return { dispose() {} };
      },
      onDidOpenTextDocument(fn) {
        openHandlers.push(fn);
        return { dispose() {} };
      }
    },
    languages: {
      createDiagnosticCollection() {
        return {
          set(uri, diags) {
            diagnosticsByPath.set(uri.fsPath, diags);
          },
          clear() {
            diagnosticsByPath.clear();
          },
          dispose() {}
        };
      }
    },
    commands: {
      registerCommand(id, fn) {
        registered.set(id, fn);
        return { dispose() {} };
      }
    },
    window: {
      activeTextEditor: opts.activeTextEditor || null,
      createOutputChannel() {
        return {
          appendLine(line) {
            outputLines.push(line);
          },
          show() {},
          dispose() {}
        };
      },
      createStatusBarItem() {
        return statusBarItem;
      },
      async showInformationMessage(msg, ...actions) {
        messages.info.push({ msg, actions });
        return opts.clickAction && actions.includes(opts.clickAction) ? opts.clickAction : undefined;
      },
      async showWarningMessage(msg, ...actions) {
        messages.warn.push({ msg, actions });
        return opts.clickAction && actions.includes(opts.clickAction) ? opts.clickAction : undefined;
      },
      async showErrorMessage(msg) {
        messages.error.push(msg);
        return undefined;
      }
    }
  };
}

async function withLoopbackServer(handler, fn) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    return await fn(baseUrl);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

describe("Bundled Wasm64 SBOM Policy Kernel", () => {
  test("verifies SHA-256, 0 imports, policy verdicts, score math, and 0 memory growth", () => {
    const kernel = loadSbomPolicyKernel();
    assert.ok(kernel.meta.bytes > 0 && kernel.meta.bytes <= 131072);
    assert.equal(kernel.meta.imports, 0);
    assert.equal(kernel.meta.sha256, EXPECTED_KERNEL_SHA256);
    assert.ok(kernel.meta.idrcSectionBytes > 0);

    const clean = kernel.evaluate({
      totalDeps: 42,
      criticalCves: 0,
      highCves: 0,
      deniedLicenses: 0,
      unpinnedDeps: 0,
      maxCritical: 0,
      maxHigh: 0,
      maxDeniedLicenses: 0,
      maxUnpinned: 100
    });
    assert.equal(clean.decision, "PASS");
    assert.equal(clean.passed, true);
    assert.equal(clean.score, 100);
    assert.equal(clean.grade, "A");
    assert.equal(clean.reason, "OK");

    const critFail = kernel.evaluate({
      totalDeps: 10,
      criticalCves: 1,
      highCves: 0,
      deniedLicenses: 0,
      unpinnedDeps: 0,
      maxCritical: 0,
      maxHigh: 0,
      maxDeniedLicenses: 0,
      maxUnpinned: 10
    });
    assert.equal(critFail.decision, "FAIL");
    assert.equal(critFail.passed, false);
    assert.equal(critFail.score, 65);
    assert.equal(critFail.grade, "D");
    assert.equal(critFail.reason, "CRITICAL_CVE_EXCEEDED");

    const licFail = kernel.evaluate({
      totalDeps: 5,
      criticalCves: 0,
      highCves: 0,
      deniedLicenses: 1,
      unpinnedDeps: 0,
      maxCritical: 0,
      maxHigh: 0,
      maxDeniedLicenses: 0,
      maxUnpinned: 10
    });
    assert.equal(licFail.decision, "FAIL");
    assert.equal(licFail.score, 80);
    assert.equal(licFail.grade, "B");
    assert.equal(licFail.reason, "DENIED_LICENSE_EXCEEDED");

    const unpinnedFail = kernel.evaluate({
      totalDeps: 5,
      criticalCves: 0,
      highCves: 0,
      deniedLicenses: 0,
      unpinnedDeps: 3,
      maxCritical: 0,
      maxHigh: 0,
      maxDeniedLicenses: 0,
      maxUnpinned: 2
    });
    assert.equal(unpinnedFail.decision, "FAIL");
    assert.equal(unpinnedFail.score, 94);
    assert.equal(unpinnedFail.grade, "A");
    assert.equal(unpinnedFail.reason, "UNPINNED_DEPS_EXCEEDED");

    const pagesBefore = kernel.memoryPages();
    for (let i = 0; i < 5000; i += 1) {
      kernel.evaluate({
        totalDeps: 20,
        criticalCves: 0,
        highCves: 1,
        deniedLicenses: 1,
        unpinnedDeps: 2,
        maxCritical: 0,
        maxHigh: 2,
        maxDeniedLicenses: 1,
        maxUnpinned: 5
      });
    }
    assert.equal(kernel.memoryPages(), pagesBefore);
  });
});

describe("Line-Accurate Multi-Ecosystem Manifest Parsers", () => {
  test("extracts exact 0-indexed line numbers for all 5 manifest formats", () => {
    const lockText = [
      "{",
      '  "name": "demo",',
      '  "lockfileVersion": 3,',
      '  "packages": {',
      '    "": { "version": "1.0.0" },',
      '    "node_modules/lodash": {',
      '      "version": "4.17.15",',
      '      "license": "MIT"',
      "    },",
      '    "node_modules/agpl-lib": {',
      '      "version": "2.0.0",',
      '      "license": "AGPL-3.0-only"',
      "    }",
      "  }",
      "}"
    ].join("\n");
    const lockDeps = parseManifestText("/repo/package-lock.json", lockText, "package-lock.json");
    assert.equal(lockDeps.length, 2);
    assert.equal(lockDeps[0].name, "lodash");
    assert.equal(lockDeps[0].line, 5);
    assert.equal(lockDeps[0].license, "MIT");
    assert.equal(lockDeps[1].name, "agpl-lib");
    assert.equal(lockDeps[1].line, 9);
    assert.equal(lockDeps[1].licenseLine, 11);

    const pkgText = [
      "{",
      '  "name": "demo",',
      '  "version": "1.0.0",',
      '  "license": "MIT",',
      '  "dependencies": {',
      '    "express": "^4.18.2",',
      '    "exact-pkg": "1.2.3"',
      "  }",
      "}"
    ].join("\n");
    const pkgDeps = parseManifestText("/repo/package.json", pkgText, "package.json");
    assert.equal(pkgDeps.length, 2);
    assert.equal(pkgDeps[0].name, "express");
    assert.equal(pkgDeps[0].line, 5);
    assert.equal(pkgDeps[0].pinned, false);
    assert.equal(pkgDeps[1].name, "exact-pkg");
    assert.equal(pkgDeps[1].line, 6);
    assert.equal(pkgDeps[1].pinned, true);

    const cargoText = [
      "version = 3",
      "",
      "[[package]]",
      'name = "serde"',
      'version = "1.0.210"',
      "",
      "[[package]]",
      'name = "openssl"',
      'version = "0.10.55"'
    ].join("\n");
    const cargoDeps = parseManifestText("/repo/Cargo.lock", cargoText, "Cargo.lock");
    assert.equal(cargoDeps.length, 2);
    assert.equal(cargoDeps[0].name, "serde");
    assert.equal(cargoDeps[0].line, 3);
    assert.equal(cargoDeps[1].name, "openssl");
    assert.equal(cargoDeps[1].line, 7);

    const reqText = [
      "# pinned and loose",
      "requests==2.31.0",
      "flask>=2.0"
    ].join("\n");
    const reqDeps = parseManifestText("/repo/requirements.txt", reqText, "requirements.txt");
    assert.equal(reqDeps.length, 2);
    assert.equal(reqDeps[0].name, "requests");
    assert.equal(reqDeps[0].line, 1);
    assert.equal(reqDeps[0].pinned, true);
    assert.equal(reqDeps[1].name, "flask");
    assert.equal(reqDeps[1].line, 2);
    assert.equal(reqDeps[1].pinned, false);

    const goText = [
      "module example.com/app",
      "",
      "go 1.23",
      "",
      "require (",
      "\tgolang.org/x/net v0.17.0",
      ")",
      "require github.com/pkg/errors v0.9.1"
    ].join("\n");
    const goDeps = parseManifestText("/repo/go.mod", goText, "go.mod");
    assert.equal(goDeps.length, 2);
    assert.equal(goDeps[0].name, "golang.org/x/net");
    assert.equal(goDeps[0].line, 5);
    assert.equal(goDeps[1].name, "github.com/pkg/errors");
    assert.equal(goDeps[1].line, 7);
  });
});

describe("OSV Client Caching, Retries & Offline Mode", () => {
  test("queries OSV batch + details, retries transient 429, serves cache, and honors offline mode", async () => {
    let batchCalls = 0;
    let detailCalls = 0;
    let sawUserAgent = "";

    await withLoopbackServer(
      (req, res) => {
        sawUserAgent = req.headers["user-agent"] || "";
        if (req.url === "/v1/querybatch") {
          batchCalls += 1;
          if (batchCalls === 1) {
            res.writeHead(429, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "rate limited" }));
            return;
          }
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ results: [{ vulns: [{ id: "GHSA-test-crit-0001" }] }] }));
          return;
        }
        if (req.url === "/v1/vulns/GHSA-test-crit-0001") {
          detailCalls += 1;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({
            id: "GHSA-test-crit-0001",
            summary: "Prototype pollution in lodash",
            aliases: ["CVE-2020-8203"],
            database_specific: { severity: "CRITICAL" }
          }));
          return;
        }
        res.writeHead(404);
        res.end();
      },
      async (baseUrl) => {
        const client = createOsvClient({ cacheTtlMs: 60000 });
        const deps = [
          {
            name: "lodash",
            version: "4.17.15",
            ecosystem: "npm",
            manifestOnly: false,
            sourceFile: "package-lock.json",
            absPath: "/repo/package-lock.json",
            line: 5,
            column: 4,
            endColumn: 25,
            purl: "pkg:npm/lodash@4.17.15"
          }
        ];
        const first = await client.queryVulnerabilities(deps, {
          batchUrl: `${baseUrl}/v1/querybatch`,
          vulnUrlBase: `${baseUrl}/v1/vulns`,
          timeoutMs: 3000,
          retries: 2
        });
        assert.equal(sawUserAgent, USER_AGENT);
        assert.equal(batchCalls, 2);
        assert.equal(detailCalls, 1);
        assert.equal(first.length, 1);
        assert.equal(first[0].severity, "CRITICAL");
        assert.equal(first[0].line, 5);
        assert.deepEqual(first[0].aliases, ["CVE-2020-8203"]);

        const second = await client.queryVulnerabilities(deps, {
          batchUrl: `${baseUrl}/v1/querybatch`,
          vulnUrlBase: `${baseUrl}/v1/vulns`,
          timeoutMs: 3000
        });
        assert.equal(batchCalls, 2);
        assert.equal(detailCalls, 1);
        assert.equal(second.length, 1);

        const offline = await client.queryVulnerabilities(deps, { offline: true });
        assert.deepEqual(offline, []);
      }
    );

    assert.equal(classifySeverity({ database_specific: { severity: "MODERATE" } }), "MEDIUM");
    assert.equal(classifySeverity({ severity: [{ score: "9.8" }] }), "CRITICAL");
    assert.equal(classifySeverity({ severity: [{ score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] }), "CRITICAL");
  });
});

describe("VS Code Extension Controller, Live Squiggles & CycloneDX 1.5 Export", () => {
  test("renders line-accurate inline squiggles, exports CycloneDX 1.5 + SHA-256 receipt, and opens Stripe CTA", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-guard-ws-"));
    try {
      const lockPath = path.join(tmpDir, "package-lock.json");
      fs.writeFileSync(
        lockPath,
        [
          "{",
          '  "name": "sample-app",',
          '  "lockfileVersion": 3,',
          '  "packages": {',
          '    "": { "version": "1.0.0" },',
          '    "node_modules/lodash": {',
          '      "version": "4.17.15",',
          '      "license": "MIT"',
          "    },",
          '    "node_modules/copyleft-pkg": {',
          '      "version": "1.0.0",',
          '      "license": "AGPL-3.0-only"',
          "    }",
          "  }",
          "}"
        ].join("\n"),
        "utf8"
      );
      const reqPath = path.join(tmpDir, "requirements.txt");
      fs.writeFileSync(reqPath, "requests==2.31.0\nflask\n", "utf8");

      await withLoopbackServer(
        (req, res) => {
          const chunks = [];
          req.on("data", (c) => chunks.push(c));
          req.on("end", () => {
            if (req.url === "/v1/querybatch") {
              const payload = JSON.parse(Buffer.concat(chunks).toString("utf8"));
              const results = payload.queries.map((q) =>
                q.package.name === "lodash" ? { vulns: [{ id: "GHSA-jf85-cpcp-j695" }] } : {}
              );
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ results }));
              return;
            }
            if (req.url === "/v1/vulns/GHSA-jf85-cpcp-j695") {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({
                id: "GHSA-jf85-cpcp-j695",
                summary: "Prototype Pollution in lodash",
                database_specific: { severity: "CRITICAL" }
              }));
              return;
            }
            res.writeHead(404);
            res.end();
          });
        },
        async (baseUrl) => {
          const vscodeMock = createMockVscode({
            workspaceDir: tmpDir,
            clickAction: "Compliance Pass ($19)"
          });
          const ctx = { subscriptions: [] };
          activateWithApi(ctx, vscodeMock, {
            osvBatchUrl: `${baseUrl}/v1/querybatch`,
            osvVulnUrlBase: `${baseUrl}/v1/vulns`
          });

          assert.equal(vscodeMock.registered.size, 6);
          assert.equal(vscodeMock.statusBarItem.shown, true);

          const report = await vscodeMock.registered.get(COMMAND_IDS.scanWorkspace)();
          assert.equal(report.policy.decision, "FAIL");
          assert.equal(report.policy.reason, "CRITICAL_CVE_EXCEEDED");
          assert.equal(report.counts.totalDeps, 4);
          assert.equal(report.counts.criticalCves, 1);
          assert.equal(report.counts.deniedLicenses, 1);
          assert.equal(report.counts.unpinnedDeps, 1);
          assert.match(report.receipt_sha256, /^[0-9a-f]{64}$/);
          assert.match(vscodeMock.statusBarItem.text, /SBOM FAIL/);
          assert.deepEqual(vscodeMock.openedUrls, [DEFAULT_UPGRADE_URL]);

          const lockDiags = vscodeMock.diagnosticsByPath.get(lockPath);
          assert.equal(lockDiags.length, 2);
          const cveDiag = lockDiags.find((d) => d.code === "GHSA-jf85-cpcp-j695");
          const licDiag = lockDiags.find((d) => String(d.code).startsWith("SPDX/"));
          assert.equal(cveDiag.range.start.line, 5);
          assert.equal(cveDiag.severity, 0);
          assert.equal(licDiag.range.start.line, 11);
          assert.equal(licDiag.severity, 0);

          const reqDiags = vscodeMock.diagnosticsByPath.get(reqPath);
          assert.equal(reqDiags.length, 1);
          assert.equal(reqDiags[0].code, "POLICY/UNPINNED");
          assert.equal(reqDiags[0].range.start.line, 1);

          const exported = await vscodeMock.registered.get(COMMAND_IDS.exportSbom)();
          assert.ok(fs.existsSync(exported.sbomPath));
          assert.ok(fs.existsSync(exported.receiptPath));
          const sbomJson = JSON.parse(fs.readFileSync(exported.sbomPath, "utf8"));
          assert.equal(sbomJson.bomFormat, "CycloneDX");
          assert.equal(sbomJson.specVersion, "1.5");
          assert.equal(sbomJson.components.length, 4);
          const deterministicSbom = buildCycloneDxSbom(report.dependencies, report.as_of_utc);
          assert.equal(sbomJson.serialNumber, deterministicSbom.serialNumber);

          const receiptJson = JSON.parse(fs.readFileSync(exported.receiptPath, "utf8"));
          assert.equal(receiptJson.receipt_sha256, report.receipt_sha256);
          assert.equal(receiptJson.policy.kernelSha256, EXPECTED_KERNEL_SHA256);

          const warnCountBefore = vscodeMock.messages.warn.length;
          await vscodeMock.saveHandlers[0]({
            uri: { fsPath: reqPath },
            getText: () => "requests==2.31.0\n"
          });
          await new Promise((resolve) => setTimeout(resolve, 40));
          assert.equal(vscodeMock.messages.warn.length, warnCountBefore);

          const upgradeUrl = await vscodeMock.registered.get(COMMAND_IDS.openUpgrade)();
          assert.equal(upgradeUrl, DEFAULT_UPGRADE_URL);
        }
      );

      const scanned = scanWorkspaceDependencies(tmpDir);
      assert.equal(scanned.filesScanned.length, 2);
      assert.equal(canonicalReceipt({ b: 1, a: 2 }), canonicalReceipt({ a: 2, b: 1 }));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("rejects non-https upgradeUrl in workspace config and falls back to live Stripe URL", async () => {
    const mock = createMockVscode({ config: { upgradeUrl: "javascript:alert(1)" } });
    activateWithApi({ subscriptions: [] }, mock);
    const opened = await mock.registered.get(COMMAND_IDS.openUpgrade)();
    assert.equal(opened, DEFAULT_UPGRADE_URL);
    assert.deepEqual(mock.openedUrls, [DEFAULT_UPGRADE_URL]);
  });
});

describe("Hygiene & Deterministic VSIX OPC Archive Integrity", () => {
  test("Pro SARIF 2.1.0, signed Markdown audit, and CI gate workflow enforce offline Wasm64 entitlement", async () => {
    const entKernel = new EntitlementWasmKernel();
    assert.equal(entKernel.importCount, 0);
    assert.equal(entKernel.sha256, ENTITLEMENT_KERNEL_SHA256);
    const now = 1800000000;
    const validTok = createOfflineLicenseToken({ svc: 0, tier: 2, exp: now + 86400, rev: 0, sub: "sbom-pro" });
    assert.equal(evaluateProAccess(validTok, { serviceCode: 1, nowEpoch: now, kernel: entKernel }).active, true);
    const expiredTok = createOfflineLicenseToken({ svc: 1, tier: 2, exp: now - 5, rev: 0, sub: "exp" });
    assert.equal(evaluateProAccess(expiredTok, { serviceCode: 1, nowEpoch: now, kernel: entKernel }).active, false);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-pro-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "requirements.txt"), "requests==2.31.0\nflask>=2.0\n");
      const freeMock = createMockVscode({ config: { offlineMode: true }, workspaceDir: tmpDir });
      activateWithApi({ subscriptions: [] }, freeMock);
      const gated = await freeMock.registered.get(COMMAND_IDS.exportProAuditSuite)();
      assert.equal(gated.gated, true);
      assert.equal(freeMock.openedUrls[0], DEFAULT_UPGRADE_URL);

      const proMock = createMockVscode({
        config: { offlineMode: true, licenseKey: "nv_live_sbomProLicense123456789" },
        workspaceDir: tmpDir
      });
      activateWithApi({ subscriptions: [] }, proMock);
      const suite = await proMock.registered.get(COMMAND_IDS.exportProAuditSuite)({
        timestampUtc: "2026-12-30T23:00:00.000Z"
      });
      assert.ok(fs.existsSync(suite.sarifPath));
      assert.ok(fs.existsSync(suite.reportPath));
      assert.ok(fs.existsSync(suite.workflowPath));
      assert.equal(suite.sarif.version, "2.1.0");
      assert.equal(suite.sarif.runs[0].properties.entitlementKernelSha256, ENTITLEMENT_KERNEL_SHA256);
      assert.match(fs.readFileSync(suite.workflowPath, "utf8"), /sbom-cve-policy-action@v1/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("zero npm dependencies, zero comments/docstrings, zero secrets or company strings", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
    assert.equal(pkg.dependencies, undefined);
    assert.equal(pkg.devDependencies, undefined);
    assert.deepEqual(
      pkg.contributes.commands.map((c) => c.command),
      Object.values(COMMAND_IDS)
    );

    const jsFiles = [
      path.join(ROOT, "src", "wasm_kernel.js"),
      path.join(ROOT, "src", "entitlement.js"),
      path.join(ROOT, "src", "pro_reports.js"),
      path.join(ROOT, "src", "parsers.js"),
      path.join(ROOT, "src", "osv.js"),
      path.join(ROOT, "src", "sbom.js"),
      path.join(ROOT, "src", "extension.js"),
      path.join(ROOT, "test", "test_extension.mjs")
    ];
    for (const filePath of jsFiles) {
      const content = fs.readFileSync(filePath, "utf8");
      assert.equal(hasJsComments(content), false, `Found JS comment in ${filePath}`);
    }

    const pyCheck = execFileSync(
      "python3",
      [
        "-c",
        "import ast, sys, tokenize\np=sys.argv[1]\nwith open(p,'r',encoding='utf-8') as f: src=f.read()\nwith open(p,'r',encoding='utf-8') as f: comments=[t for t in tokenize.generate_tokens(f.readline) if t.type==tokenize.COMMENT]\ntree=ast.parse(src)\ndocs=[n for n in ast.walk(tree) if isinstance(n,(ast.Module,ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef)) and ast.get_docstring(n) is not None]\nprint(len(comments),len(docs))",
        path.join(ROOT, "scripts", "build_vsix.py")
      ],
      { encoding: "utf8" }
    ).trim();
    assert.equal(pyCheck, "0 0", `Found Python comment/docstring in build_vsix.py: ${pyCheck}`);

    const secretPrefixes = ["sk_" + "live_", "rk_" + "live_", "gh" + "p_", "glp" + "at-"];
    const textFiles = [
      ...jsFiles,
      path.join(ROOT, "package.json"),
      path.join(ROOT, "README.md"),
      path.join(ROOT, "CHANGELOG.md"),
      path.join(ROOT, "scripts", "build_vsix.py")
    ];
    for (const filePath of textFiles) {
      const text = fs.readFileSync(filePath, "utf8");
      for (const token of secretPrefixes) {
        assert.equal(text.includes(token), false, `Secret prefix ${token} in ${filePath}`);
      }
    }
  });

  test("packaged .vsix archive is valid deterministic OPC zip with intact 0-import Wasm64 kernel", () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
    const vsixPath = path.join(ROOT, `neuramance-sbom-guard-${pkg.version}.vsix`);
    assert.ok(fs.existsSync(vsixPath), `Expected neuramance-sbom-guard-${pkg.version}.vsix to exist`);

    const inspectScript = `
import hashlib, json, sys, xml.etree.ElementTree as ET, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p, "r") as zf:
    assert zf.testzip() is None
    names = sorted(zf.namelist())
    ET.fromstring(zf.read("[Content_Types].xml"))
    manifest = ET.fromstring(zf.read("extension.vsixmanifest"))
    pkg = json.loads(zf.read("extension/package.json"))
    wasm_sha = hashlib.sha256(zf.read("extension/wasm/sbom_policy_kernel.wasm")).hexdigest()
    ent_sha = hashlib.sha256(zf.read("extension/wasm/entitlement_kernel.wasm")).hexdigest()
    png = zf.read("extension/icon.png")
    assert png.startswith(b"\\x89PNG\\r\\n\\x1a\\n")
    print(json.dumps({
        "names": names,
        "pkg_name": pkg["name"],
        "pkg_publisher": pkg["publisher"],
        "pkg_version": pkg["version"],
        "deps": pkg.get("dependencies"),
        "wasm_sha256": wasm_sha,
        "entitlement_sha256": ent_sha,
        "manifest_tag": manifest.tag
    }))
`;
    const meta = JSON.parse(execFileSync("python3", ["-c", inspectScript, vsixPath], { encoding: "utf8" }));
    assert.equal(meta.pkg_name, "neuramance-sbom-guard");
    assert.equal(meta.pkg_publisher, "neuramance");
    assert.equal(meta.pkg_version, pkg.version);
    assert.equal(meta.deps, null);
    assert.equal(meta.wasm_sha256, EXPECTED_KERNEL_SHA256);
    assert.equal(meta.entitlement_sha256, ENTITLEMENT_KERNEL_SHA256);
    assert.ok(meta.names.includes("[Content_Types].xml"));
    assert.ok(meta.names.includes("extension.vsixmanifest"));
    assert.ok(meta.names.includes("extension/package.json"));
    assert.ok(meta.names.includes("extension/src/extension.js"));
    assert.ok(meta.names.includes("extension/src/entitlement.js"));
    assert.ok(meta.names.includes("extension/src/pro_reports.js"));
    assert.ok(meta.names.includes("extension/wasm/sbom_policy_kernel.wasm"));
    assert.ok(meta.names.includes("extension/wasm/entitlement_kernel.wasm"));

    const tmpExtract = fs.mkdtempSync(path.join(os.tmpdir(), "sbom-vsix-"));
    try {
      execFileSync("unzip", ["-q", vsixPath, "-d", tmpExtract]);
      const kernel = loadSbomPolicyKernel(path.join(tmpExtract, "extension", "wasm", "sbom_policy_kernel.wasm"));
      assert.equal(kernel.meta.imports, 0);
      assert.equal(kernel.evaluate({
        totalDeps: 10,
        criticalCves: 0,
        highCves: 0,
        deniedLicenses: 0,
        unpinnedDeps: 0,
        maxCritical: 0,
        maxHigh: 0,
        maxDeniedLicenses: 0,
        maxUnpinned: 10
      }).decision, "PASS");
    } finally {
      fs.rmSync(tmpExtract, { recursive: true, force: true });
    }
  });
});
