"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const DEFAULT_WASM_PATH = path.resolve(__dirname, "..", "wasm", "sbom_policy_kernel.wasm");
const EXPECTED_KERNEL_SHA256 = "c7f0a6665855ab55b49ce352e9d14fda717c99aba5d9603361bba15067d2bc40";
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

function assertU32(value, label) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`${label} must be a uint32, got ${value}`);
  }
}

function loadSbomPolicyKernel(wasmPath = DEFAULT_WASM_PATH, expectedSha256 = EXPECTED_KERNEL_SHA256) {
  const bytes = fs.readFileSync(wasmPath);
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  if (expectedSha256 && sha256 !== expectedSha256) {
    throw new Error(`Wasm64 SHA-256 mismatch: expected ${expectedSha256}, got ${sha256}`);
  }
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`Expected 0 imports, found ${imports.length}`);
  }
  const sections = WebAssembly.Module.customSections(mod, "idris2ts");
  if (sections.length !== 1) {
    throw new Error(`Expected 1 idris2ts section, found ${sections.length}`);
  }
  const api = new WebAssembly.Instance(mod).exports;

  function evaluate(args) {
    const fields = [
      ["totalDeps", args.totalDeps],
      ["criticalCves", args.criticalCves],
      ["highCves", args.highCves],
      ["deniedLicenses", args.deniedLicenses],
      ["unpinnedDeps", args.unpinnedDeps],
      ["maxCritical", args.maxCritical],
      ["maxHigh", args.maxHigh],
      ["maxDeniedLicenses", args.maxDeniedLicenses],
      ["maxUnpinned", args.maxUnpinned]
    ];
    const buf = new ArrayBuffer(36);
    const view = new DataView(buf);
    for (let i = 0; i < fields.length; i += 1) {
      assertU32(fields[i][1], fields[i][0]);
      view.setUint32(i * 4, fields[i][1] >>> 0, true);
    }
    const payload = new Uint8Array(buf);
    const pagesBefore = Number(api.memory.grow(0n));
    const handle = api.begin(0, BigInt(payload.length));
    if (handle < 0) {
      throw new Error(`IDRC begin failed: ${handle}`);
    }
    let text;
    try {
      const inPtr = Number(api.input(handle));
      new Uint8Array(api.memory.buffer, inPtr, payload.length).set(payload);
      const status = api.run(handle);
      if (status !== 0) {
        throw new Error(`IDRC run failed: ${status}`);
      }
      const outPtr = Number(api.output(handle));
      const outLen = Number(api.length(handle));
      const raw = new Uint8Array(api.memory.buffer, outPtr, outLen).slice();
      const outView = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      const strLen = outView.getUint32(0, true);
      text = utf8Decoder.decode(raw.subarray(4, 4 + strLen));
    } finally {
      api.end(handle);
    }
    const pagesAfter = Number(api.memory.grow(0n));
    const parts = text.split("|");
    return {
      decision: parts[0],
      passed: parts[0] === "PASS",
      score: Number(parts[1]),
      grade: parts[2],
      reason: parts[3],
      memoryPagesBefore: pagesBefore,
      memoryPagesAfter: pagesAfter,
      kernelSha256: sha256
    };
  }

  return {
    meta: Object.freeze({
      bytes: bytes.length,
      sha256,
      imports: imports.length,
      idrcSectionBytes: sections[0].byteLength
    }),
    memoryPages() {
      return Number(api.memory.grow(0n));
    },
    evaluate
  };
}

module.exports = {
  DEFAULT_WASM_PATH,
  EXPECTED_KERNEL_SHA256,
  loadSbomPolicyKernel
};
