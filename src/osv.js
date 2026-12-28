"use strict";

const DEFAULT_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const DEFAULT_OSV_VULN_URL = "https://api.osv.dev/v1/vulns";
const USER_AGENT = "NeuramanceSbomGuardVSCode/1.0.0 (+https://verify.neuramance.com)";

function assertSafeEndpoint(rawUrl) {
  const parsed = new URL(rawUrl);
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "::1";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(`OSV endpoint must use https:// (got ${rawUrl})`);
  }
  return parsed.toString();
}

function classifySeverity(vuln) {
  const dbSev = String(vuln?.database_specific?.severity || "").toUpperCase();
  if (dbSev === "CRITICAL" || dbSev === "HIGH" || dbSev === "MODERATE" || dbSev === "MEDIUM" || dbSev === "LOW") {
    return dbSev === "MODERATE" ? "MEDIUM" : dbSev;
  }
  const sevList = Array.isArray(vuln?.severity) ? vuln.severity : [];
  for (const entry of sevList) {
    const score = Number(entry?.score);
    if (Number.isFinite(score)) {
      if (score >= 9.0) return "CRITICAL";
      if (score >= 7.0) return "HIGH";
      if (score >= 4.0) return "MEDIUM";
      return "LOW";
    }
    const vec = String(entry?.score || "");
    if (vec.includes("AV:N") && vec.includes("AC:L") && vec.includes("C:H") && vec.includes("I:H") && vec.includes("A:H")) {
      return "CRITICAL";
    }
    if (vec.includes("C:H") || vec.includes("I:H") || vec.includes("A:H")) {
      return "HIGH";
    }
  }
  return "HIGH";
}

function createTtlCache(ttlMs = 300000, maxEntries = 2000) {
  const store = new Map();
  return {
    get(key) {
      const entry = store.get(key);
      if (!entry) {
        return undefined;
      }
      if (Date.now() > entry.expiresAt) {
        store.delete(key);
        return undefined;
      }
      return entry.value;
    },
    set(key, value) {
      if (store.size >= maxEntries) {
        const firstKey = store.keys().next().value;
        if (firstKey !== undefined) {
          store.delete(firstKey);
        }
      }
      store.set(key, { value, expiresAt: Date.now() + ttlMs });
    },
    clear() {
      store.clear();
    },
    size() {
      return store.size;
    }
  };
}

async function fetchJsonWithRetry(url, options = {}, timeoutMs = 10000, retries = 2) {
  let lastErr;
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const resp = await fetch(url, { ...options, signal: ctrl.signal });
      if (resp.ok) {
        return await resp.json();
      }
      if ((resp.status === 429 || resp.status >= 500) && attempt < retries) {
        await new Promise((resolve) => setTimeout(resolve, 350 * (attempt + 1)));
        continue;
      }
      throw new Error(`OSV HTTP ${resp.status}`);
    } catch (err) {
      lastErr = err;
      if (attempt < retries) {
        await new Promise((resolve) => setTimeout(resolve, 350 * (attempt + 1)));
        continue;
      }
      throw lastErr;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastErr;
}

function createOsvClient(opts = {}) {
  const pkgCache = createTtlCache(opts.cacheTtlMs ?? 300000, opts.maxCacheEntries ?? 2000);
  const vulnCache = createTtlCache(opts.cacheTtlMs ?? 300000, opts.maxCacheEntries ?? 2000);

  async function queryVulnerabilities(dependencies, queryOpts = {}) {
    if (queryOpts.offline) {
      return [];
    }
    const batchUrl = assertSafeEndpoint(queryOpts.batchUrl || DEFAULT_OSV_BATCH_URL);
    const vulnUrlBase = assertSafeEndpoint(queryOpts.vulnUrlBase || DEFAULT_OSV_VULN_URL).replace(/\/+$/, "");
    const timeoutMs = Number.isInteger(queryOpts.timeoutMs) && queryOpts.timeoutMs >= 1000 ? queryOpts.timeoutMs : 10000;
    const retries = Number.isInteger(queryOpts.retries) && queryOpts.retries >= 0 ? queryOpts.retries : 2;
    const queryable = dependencies.filter((d) => d.version && !d.manifestOnly);
    if (queryable.length === 0) {
      return [];
    }

    const uncachedKeys = new Map();
    for (const dep of queryable) {
      const key = `${dep.ecosystem}::${dep.name}::${dep.version}`;
      if (pkgCache.get(key) === undefined && !uncachedKeys.has(key)) {
        uncachedKeys.set(key, dep);
      }
    }

    const toFetch = Array.from(uncachedKeys.entries());
    const chunkSize = 500;
    for (let i = 0; i < toFetch.length; i += chunkSize) {
      const chunk = toFetch.slice(i, i + chunkSize);
      const body = {
        queries: chunk.map(([, dep]) => ({
          version: dep.version,
          package: { name: dep.name, ecosystem: dep.ecosystem }
        }))
      };
      const res = await fetchJsonWithRetry(
        batchUrl,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", "User-Agent": USER_AGENT },
          body: JSON.stringify(body)
        },
        timeoutMs,
        retries
      );
      const results = Array.isArray(res?.results) ? res.results : [];
      for (let j = 0; j < chunk.length; j += 1) {
        const [key] = chunk[j];
        const vulns = Array.isArray(results[j]?.vulns) ? results[j].vulns.filter((v) => v && v.id) : [];
        pkgCache.set(key, vulns);
      }
    }

    const rawHits = [];
    const missingIds = new Set();
    for (const dep of queryable) {
      const key = `${dep.ecosystem}::${dep.name}::${dep.version}`;
      const vulns = pkgCache.get(key) || [];
      for (const stub of vulns) {
        rawHits.push({ dep, stub });
        if (vulnCache.get(stub.id) === undefined) {
          missingIds.add(stub.id);
        }
      }
    }

    const idsToFetch = Array.from(missingIds).slice(0, 60);
    const concurrency = 6;
    for (let i = 0; i < idsToFetch.length; i += concurrency) {
      const slice = idsToFetch.slice(i, i + concurrency);
      await Promise.all(
        slice.map(async (id) => {
          try {
            const full = await fetchJsonWithRetry(
              `${vulnUrlBase}/${encodeURIComponent(id)}`,
              { headers: { "User-Agent": USER_AGENT } },
              Math.min(timeoutMs, 8000),
              Math.min(retries, 1)
            );
            vulnCache.set(id, full);
          } catch {
            vulnCache.set(id, { id });
          }
        })
      );
    }

    const findings = [];
    for (const hit of rawHits) {
      const full = vulnCache.get(hit.stub.id) || hit.stub;
      const severity = classifySeverity(full);
      findings.push({
        id: hit.stub.id,
        severity,
        summary: String(full.summary || full.details || hit.stub.id).slice(0, 220),
        packageName: hit.dep.name,
        packageVersion: hit.dep.version,
        ecosystem: hit.dep.ecosystem,
        sourceFile: hit.dep.sourceFile,
        absPath: hit.dep.absPath,
        line: hit.dep.line,
        column: hit.dep.column,
        endColumn: hit.dep.endColumn,
        purl: hit.dep.purl,
        aliases: Array.isArray(full.aliases) ? full.aliases.slice(0, 5) : []
      });
    }
    findings.sort((a, b) =>
      `${a.severity}:${a.sourceFile}:${a.line}:${a.id}:${a.packageName}`.localeCompare(
        `${b.severity}:${b.sourceFile}:${b.line}:${b.id}:${b.packageName}`
      )
    );
    return findings;
  }

  return {
    queryVulnerabilities,
    clearCache() {
      pkgCache.clear();
      vulnCache.clear();
    },
    cacheSizes() {
      return { packages: pkgCache.size(), vulns: vulnCache.size() };
    }
  };
}

module.exports = {
  DEFAULT_OSV_BATCH_URL,
  DEFAULT_OSV_VULN_URL,
  USER_AGENT,
  classifySeverity,
  createOsvClient
};
