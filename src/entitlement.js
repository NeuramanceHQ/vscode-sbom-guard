"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const DEFAULT_ENTITLEMENT_WASM_PATH = path.resolve(__dirname, "..", "wasm", "entitlement_kernel.wasm");
const ENTITLEMENT_KERNEL_SHA256 = "fe75bbd74cd5b46e99ad92da2f6a7f2ee3ae1c306c61ae9904ffaa029c6b5cb9";
const SECRET_STORAGE_KEY = "neuramance.proLicenseKey";

const CHECKOUT_URLS = Object.freeze({
  allAccessStripe: "https://verify.neuramance.com/go/pass",
  allAccessWhop: "https://verify.neuramance.com/go/all-access",
  proMonthly: "https://verify.neuramance.com/go/pro",
  teamMonthly: "https://verify.neuramance.com/go/team",
  directAllAccessStripe: "https://buy.stripe.com/fZueVcgVJ0R78ms6SIeUU0h",
  pricing: "https://verify.neuramance.com/#pricing",
  claimBase: "https://verify.neuramance.com/api/checkout/claim"
});

const LIVE_KEY_PREFIXES = Object.freeze([
  { prefix: "nm_team_", tierCode: 3 },
  { prefix: "nv_live_", tierCode: 2 },
  { prefix: "nm_live_", tierCode: 2 },
  { prefix: "nm_pro_", tierCode: 2 },
  { prefix: "nm_pass_", tierCode: 2 },
  { prefix: "mem_", tierCode: 2 },
  { prefix: "key_", tierCode: 2 }
]);

const STRIPE_SESSION_RE = /^cs_(?:live|test)_[A-Za-z0-9_]{16,200}$/;
const TOKEN_BODY_RE = /^[A-Za-z0-9_-]{16,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const OFFLINE_TOKEN_PREFIX = "nm1.";
const OFFLINE_TOKEN_DOMAIN = "neuramance-entitlement-v1:";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function resolveSafeHttpsUrl(rawUrl, fallbackUrl) {
  const fallback = fallbackUrl || CHECKOUT_URLS.allAccessStripe;
  const candidate = String(rawUrl || "").trim();
  if (!candidate) {
    return fallback;
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === "https:") {
      return parsed.toString();
    }
  } catch {
    return fallback;
  }
  return fallback;
}

class EntitlementWasmKernel {
  constructor(wasmPath = DEFAULT_ENTITLEMENT_WASM_PATH, expectedSha256 = ENTITLEMENT_KERNEL_SHA256) {
    const bytes = fs.readFileSync(wasmPath);
    const actualSha256 = sha256Hex(bytes);
    if (expectedSha256 && actualSha256 !== expectedSha256) {
      throw new Error(`Entitlement Wasm64 SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha256}`);
    }
    const mod = new WebAssembly.Module(bytes);
    const imports = WebAssembly.Module.imports(mod);
    if (imports.length !== 0) {
      throw new Error(`Expected 0 imports in entitlement_kernel.wasm, got ${imports.length}`);
    }
    const sections = WebAssembly.Module.customSections(mod, "idris2ts");
    if (sections.length !== 1) {
      throw new Error(`Expected 1 idris2ts section in entitlement_kernel.wasm, got ${sections.length}`);
    }
    this.wasmPath = wasmPath;
    this.sha256 = actualSha256;
    this.sizeBytes = bytes.length;
    this.importCount = imports.length;
    this.idrcSectionBytes = sections[0].byteLength;
    this.exports = new WebAssembly.Instance(mod).exports;
  }

  invoke(methodId, payload) {
    const handle = this.exports.begin(methodId, BigInt(payload.length));
    if (handle < 0) {
      throw new Error(`Entitlement IDRC begin failed: ${handle}`);
    }
    try {
      const inPtr = Number(this.exports.input(handle));
      new Uint8Array(this.exports.memory.buffer, inPtr, payload.length).set(payload);
      const rc = this.exports.run(handle);
      if (rc !== 0) {
        throw new Error(`Entitlement IDRC run failed: ${rc}`);
      }
      const outPtr = Number(this.exports.output(handle));
      const outLen = Number(this.exports.length(handle));
      const raw = new Uint8Array(this.exports.memory.buffer, outPtr, outLen).slice();
      const strLen = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(0, true);
      return JSON.parse(utf8Decoder.decode(raw.subarray(4, 4 + strLen)));
    } finally {
      this.exports.end(handle);
    }
  }

  checkAccess(params) {
    const buf = new ArrayBuffer(32);
    const view = new DataView(buf);
    view.setUint8(0, (params.expectedService >>> 0) & 0xff);
    view.setUint8(1, (params.keyService >>> 0) & 0xff);
    view.setUint8(2, (params.tier >>> 0) & 0xff);
    view.setUint8(3, params.revoked ? 1 : 0);
    view.setBigInt64(4, BigInt(params.expiresAt || 0), true);
    view.setBigInt64(12, BigInt(params.nowEpoch || 1), true);
    view.setUint32(20, (params.rpmUsed || 0) >>> 0, true);
    view.setUint32(24, (params.batchSize || 1) >>> 0, true);
    view.setUint32(28, (params.pageCount || 1) >>> 0, true);
    return this.invoke(0, new Uint8Array(buf));
  }

  getTierQuota(tier) {
    return this.invoke(2, new Uint8Array([(tier >>> 0) & 0xff]));
  }

  memoryPages() {
    return Number(this.exports.memory.grow(0n));
  }

  metadata() {
    return Object.freeze({
      filename: path.basename(this.wasmPath),
      sha256: this.sha256,
      sizeBytes: this.sizeBytes,
      imports: this.importCount,
      idrcSectionBytes: this.idrcSectionBytes
    });
  }
}

let sharedEntitlementKernel = null;

function getSharedEntitlementKernel(wasmPath) {
  if (wasmPath) {
    return new EntitlementWasmKernel(wasmPath);
  }
  if (!sharedEntitlementKernel) {
    sharedEntitlementKernel = new EntitlementWasmKernel();
  }
  return sharedEntitlementKernel;
}

function createOfflineLicenseToken(payload) {
  const clean = {
    svc: Number.isInteger(payload.svc) ? payload.svc : 0,
    tier: Number.isInteger(payload.tier) ? payload.tier : 2,
    exp: Number.isInteger(payload.exp) ? payload.exp : 0,
    rev: payload.rev ? 1 : 0,
    sub: String(payload.sub || "neuramance-pro").slice(0, 64)
  };
  const b64 = Buffer.from(canonicalJson(clean), "utf8").toString("base64url");
  const digest = sha256Hex(OFFLINE_TOKEN_DOMAIN + b64);
  return `${OFFLINE_TOKEN_PREFIX}${b64}.${digest}`;
}

function parseLicenseKey(rawKey, expectedServiceCode = 1) {
  const key = String(rawKey || "").trim();
  if (!key || /\s/.test(key)) {
    return {
      valid: false,
      kind: "none",
      reason: "MISSING_LICENSE_KEY",
      keyServiceCode: expectedServiceCode,
      tierCode: 0,
      revoked: 0,
      expiresAt: 0,
      subject: ""
    };
  }
  if (key.startsWith(OFFLINE_TOKEN_PREFIX)) {
    const parts = key.split(".");
    if (parts.length !== 3 || !parts[1] || !SHA256_HEX_RE.test(parts[2])) {
      return {
        valid: false,
        kind: "offline_token",
        reason: "INVALID_OFFLINE_TOKEN_FORMAT",
        keyServiceCode: expectedServiceCode,
        tierCode: 0,
        revoked: 0,
        expiresAt: 0,
        subject: ""
      };
    }
    const expectedDigest = sha256Hex(OFFLINE_TOKEN_DOMAIN + parts[1]);
    if (!crypto.timingSafeEqual(Buffer.from(expectedDigest, "utf8"), Buffer.from(parts[2], "utf8"))) {
      return {
        valid: false,
        kind: "offline_token",
        reason: "INVALID_OFFLINE_TOKEN_CHECKSUM",
        keyServiceCode: expectedServiceCode,
        tierCode: 0,
        revoked: 0,
        expiresAt: 0,
        subject: ""
      };
    }
    let decoded;
    try {
      decoded = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    } catch {
      return {
        valid: false,
        kind: "offline_token",
        reason: "INVALID_OFFLINE_TOKEN_PAYLOAD",
        keyServiceCode: expectedServiceCode,
        tierCode: 0,
        revoked: 0,
        expiresAt: 0,
        subject: ""
      };
    }
    const svc = Number(decoded.svc);
    const tier = Number(decoded.tier);
    const exp = Number(decoded.exp || 0);
    const rev = decoded.rev ? 1 : 0;
    if (!Number.isInteger(svc) || svc < 0 || svc > 8 || !Number.isInteger(tier) || tier < 1 || tier > 4 || !Number.isInteger(exp) || exp < 0) {
      return {
        valid: false,
        kind: "offline_token",
        reason: "INVALID_OFFLINE_TOKEN_CLAIMS",
        keyServiceCode: expectedServiceCode,
        tierCode: 0,
        revoked: 0,
        expiresAt: 0,
        subject: ""
      };
    }
    return {
      valid: true,
      kind: "offline_token",
      reason: "PARSED",
      keyServiceCode: svc === 0 ? expectedServiceCode : svc,
      tierCode: tier,
      revoked: rev,
      expiresAt: exp,
      subject: String(decoded.sub || "").slice(0, 64)
    };
  }
  for (const spec of LIVE_KEY_PREFIXES) {
    if (key.startsWith(spec.prefix)) {
      const suffix = key.slice(spec.prefix.length);
      if (TOKEN_BODY_RE.test(suffix)) {
        return {
          valid: true,
          kind: "live_api_key",
          reason: "PARSED",
          keyServiceCode: expectedServiceCode,
          tierCode: spec.tierCode,
          revoked: 0,
          expiresAt: 0,
          subject: `${spec.prefix}***`
        };
      }
    }
  }
  return {
    valid: false,
    kind: "unknown",
    reason: "UNRECOGNIZED_LICENSE_FORMAT",
    keyServiceCode: expectedServiceCode,
    tierCode: 0,
    revoked: 0,
    expiresAt: 0,
    subject: ""
  };
}

function evaluateProAccess(rawKey, opts = {}) {
  const expectedServiceCode = Number.isInteger(opts.serviceCode) ? opts.serviceCode : 1;
  const nowEpoch = Number.isInteger(opts.nowEpoch) ? opts.nowEpoch : Math.max(1, Math.floor(Date.now() / 1000));
  const batchSize = Number.isInteger(opts.batchSize) && opts.batchSize > 0 ? opts.batchSize : 1;
  const pageCount = Number.isInteger(opts.pageCount) && opts.pageCount > 0 ? opts.pageCount : 1;
  const kernel = opts.kernel || getSharedEntitlementKernel(opts.wasmPath);
  const parsed = parseLicenseKey(rawKey, expectedServiceCode);
  const verdict = kernel.checkAccess({
    expectedService: expectedServiceCode,
    keyService: parsed.valid ? parsed.keyServiceCode : expectedServiceCode,
    tier: parsed.valid ? parsed.tierCode : 0,
    revoked: parsed.valid ? parsed.revoked : 0,
    expiresAt: parsed.valid ? parsed.expiresAt : 0,
    nowEpoch,
    rpmUsed: 0,
    batchSize: parsed.valid ? batchSize : 25,
    pageCount
  });
  const active = Boolean(
    parsed.valid &&
    parsed.tierCode >= 1 &&
    verdict &&
    verdict.admitted === true &&
    verdict.totality === "total" &&
    verdict.proof_erased === true
  );
  const meta = kernel.metadata();
  const reason = active ? "OK" : (parsed.valid ? String(verdict.reason || "ENTITLEMENT_DENIED") : parsed.reason);
  return {
    active,
    tier: active ? String(verdict.tier || "pro") : "free",
    reason,
    httpStatus: active ? 200 : Number(verdict.http_status || 402),
    verdict,
    parsed,
    kernelMeta: meta,
    receiptSha256: sha256Hex(canonicalJson({
      active,
      tier: active ? verdict.tier : "free",
      reason,
      key_hash: rawKey ? sha256Hex(String(rawKey).trim()) : "",
      entitlement_kernel_sha256: meta.sha256,
      totality: verdict.totality,
      proof_erased: verdict.proof_erased
    }))
  };
}

async function claimStripeSessionKey(sessionId, opts = {}) {
  const sid = String(sessionId || "").trim();
  if (!STRIPE_SESSION_RE.test(sid)) {
    return { ok: false, error: "Invalid Stripe checkout session ID format." };
  }
  const fetchFn = opts.fetchFn || globalThis.fetch;
  if (typeof fetchFn !== "function") {
    return { ok: false, error: "Fetch API unavailable to claim Stripe session." };
  }
  const claimBase = resolveSafeHttpsUrl(opts.claimBaseUrl, CHECKOUT_URLS.claimBase);
  const timeoutMs = Number.isInteger(opts.timeoutMs) && opts.timeoutMs >= 1000 ? opts.timeoutMs : 10000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(`${claimBase}?session_id=${encodeURIComponent(sid)}`, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: controller.signal
    });
    const body = await res.json().catch(() => ({}));
    if (res.ok && body && body.status === "active" && typeof body.api_key === "string" && body.api_key.trim()) {
      return { ok: true, apiKey: body.api_key.trim(), tier: String(body.tier || "pro") };
    }
    return { ok: false, error: String(body.error || body.status || `HTTP ${res.status}`) };
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err) };
  } finally {
    clearTimeout(timer);
  }
}

async function readStoredLicenseKey(context, fallbackConfigKey) {
  if (context && context.secrets && typeof context.secrets.get === "function") {
    try {
      const secretVal = await context.secrets.get(SECRET_STORAGE_KEY);
      if (secretVal && String(secretVal).trim()) {
        return String(secretVal).trim();
      }
    } catch {
    }
  }
  if (context && context.globalState && typeof context.globalState.get === "function") {
    const stateVal = context.globalState.get(SECRET_STORAGE_KEY, "");
    if (stateVal && String(stateVal).trim()) {
      return String(stateVal).trim();
    }
  }
  return String(fallbackConfigKey || "").trim();
}

async function storeLicenseKey(context, rawKey) {
  const clean = String(rawKey || "").trim();
  if (context && context.secrets && typeof context.secrets.store === "function") {
    try {
      if (clean) {
        await context.secrets.store(SECRET_STORAGE_KEY, clean);
      } else if (typeof context.secrets.delete === "function") {
        await context.secrets.delete(SECRET_STORAGE_KEY);
      }
    } catch {
    }
  }
  if (context && context.globalState && typeof context.globalState.update === "function") {
    await context.globalState.update(SECRET_STORAGE_KEY, clean);
  }
}

async function promptActivateLicense(vscodeApi, context, opts = {}) {
  const rawInput = await vscodeApi.window.showInputBox({
    prompt: "Paste your Neuramance Pro / All-Access license key (nv_live_..., nm1...., mem_...) or Stripe session ID (cs_live_...)",
    placeHolder: "nv_live_... or cs_live_...",
    password: true,
    ignoreFocusOut: true
  });
  if (rawInput === undefined) {
    return null;
  }
  let candidate = String(rawInput).trim();
  if (!candidate) {
    await storeLicenseKey(context, "");
    await vscodeApi.window.showInformationMessage("Cleared stored Neuramance Pro license key.");
    return evaluateProAccess("", opts);
  }
  if (STRIPE_SESSION_RE.test(candidate)) {
    const claimed = await claimStripeSessionKey(candidate, opts);
    if (!claimed.ok) {
      await vscodeApi.window.showErrorMessage(`Could not claim Stripe session: ${claimed.error}`);
      return null;
    }
    candidate = claimed.apiKey;
  }
  const status = evaluateProAccess(candidate, opts);
  if (!status.active) {
    const action = await vscodeApi.window.showWarningMessage(
      `License rejected by Wasm64 Entitlement Kernel (${status.reason}). Get a $19 All-Access Pass or Pro key to unlock.`,
      "Get $19 All-Access Pass",
      "Whop Checkout ($19)"
    );
    if (action === "Get $19 All-Access Pass") {
      await vscodeApi.env.openExternal(vscodeApi.Uri.parse(CHECKOUT_URLS.allAccessStripe));
    } else if (action === "Whop Checkout ($19)") {
      await vscodeApi.env.openExternal(vscodeApi.Uri.parse(CHECKOUT_URLS.allAccessWhop));
    }
    return status;
  }
  await storeLicenseKey(context, candidate);
  if (typeof opts.onActivated === "function") {
    await opts.onActivated(candidate, status);
  }
  await vscodeApi.window.showInformationMessage(
    `Neuramance ${status.tier.toUpperCase()} license activated offline (Wasm64 0-import proof ${status.kernelMeta.sha256.slice(0, 12)}).`
  );
  return status;
}

async function promptUpgradeOrActivate(vscodeApi, context, opts = {}) {
  const featureLabel = opts.featureLabel ? `${opts.featureLabel} requires Neuramance Pro or the $19 All-Access Pass` : "Unlock Neuramance Pro & Team Features";
  const primaryUrl = resolveSafeHttpsUrl(opts.upgradeUrl, CHECKOUT_URLS.allAccessStripe);
  const items = [
    {
      label: "$(sparkle) 30-Day All-Access Pass — $19 one-time (Stripe)",
      description: "Instant key · unlocks all 5 extensions + 7 live APIs · no recurring charge",
      action: "url",
      url: primaryUrl
    },
    {
      label: "$(credit-card) 30-Day All-Access Pass — $19 one-time (Whop)",
      description: "Instant Whop checkout · unlocks all Neuramance extensions & MCP APIs",
      action: "url",
      url: CHECKOUT_URLS.allAccessWhop
    },
    {
      label: "$(rocket) Neuramance Pro — $49/mo (Stripe)",
      description: "Unlimited Pro IDE workflows + 300 req/min API & MCP access",
      action: "url",
      url: CHECKOUT_URLS.proMonthly
    },
    {
      label: "$(organization) Neuramance Team — $199/mo (Stripe)",
      description: "Team seats, 1,200 req/min API & CI/CD compliance workflows",
      action: "url",
      url: CHECKOUT_URLS.teamMonthly
    },
    {
      label: "$(key) Activate Pro License Key / Stripe Session ID",
      description: "Offline verification via bundled 0-import Idris 2 Wasm64 kernel",
      action: "activate"
    }
  ];
  const picked = await vscodeApi.window.showQuickPick(items, {
    placeHolder: featureLabel,
    ignoreFocusOut: true
  });
  if (!picked) {
    return null;
  }
  if (picked.action === "activate") {
    return promptActivateLicense(vscodeApi, context, opts);
  }
  await vscodeApi.env.openExternal(vscodeApi.Uri.parse(picked.url));
  return { openedUrl: picked.url };
}

module.exports = {
  DEFAULT_ENTITLEMENT_WASM_PATH,
  ENTITLEMENT_KERNEL_SHA256,
  SECRET_STORAGE_KEY,
  CHECKOUT_URLS,
  EntitlementWasmKernel,
  getSharedEntitlementKernel,
  createOfflineLicenseToken,
  parseLicenseKey,
  evaluateProAccess,
  claimStripeSessionKey,
  readStoredLicenseKey,
  storeLicenseKey,
  promptActivateLicense,
  promptUpgradeOrActivate,
  resolveSafeHttpsUrl
};
