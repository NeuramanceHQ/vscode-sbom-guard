"use strict";

const fs = require("node:fs");
const path = require("node:path");

const DEFAULT_EXCLUDES = new Set([
  ".git",
  "node_modules",
  "vendor",
  "dist",
  "build",
  ".next",
  "target",
  ".venv",
  "__pycache__"
]);

const SUPPORTED_MANIFESTS = new Set([
  "package-lock.json",
  "package.json",
  "Cargo.lock",
  "requirements.txt",
  "go.mod"
]);

function isSupportedManifestName(filePath) {
  const base = path.basename(String(filePath || ""));
  return SUPPORTED_MANIFESTS.has(base);
}

function makePurl(ecosystem, name, version) {
  const ecoMap = {
    npm: "npm",
    "crates.io": "cargo",
    PyPI: "pypi",
    Go: "golang"
  };
  const prefix = ecoMap[ecosystem] || ecosystem.toLowerCase();
  const encodedName = name.startsWith("@") ? name.replace("@", "%40") : name;
  return version ? `pkg:${prefix}/${encodedName}@${version}` : `pkg:${prefix}/${encodedName}`;
}

function indexJsonKeyLines(text) {
  const lines = text.split(/\r?\n/);
  const keyPositions = new Map();
  const keyRe = /^\s*"((?:\\.|[^"\\])+)"\s*:/;
  for (let i = 0; i < lines.length; i += 1) {
    const match = keyRe.exec(lines[i]);
    if (!match) {
      continue;
    }
    const rawKey = match[1];
    let key = rawKey;
    if (rawKey.includes("\\")) {
      try {
        key = JSON.parse(`"${rawKey}"`);
      } catch {
        key = rawKey;
      }
    }
    const col = lines[i].indexOf(`"${rawKey}"`);
    const pos = {
      line: i,
      column: col >= 0 ? col : 0,
      endColumn: lines[i].length
    };
    if (!keyPositions.has(key)) {
      keyPositions.set(key, [pos]);
    } else {
      keyPositions.get(key).push(pos);
    }
  }
  return keyPositions;
}

function locateJsonKey(keyPositions, key, afterLine = -1) {
  const list = keyPositions.get(key);
  if (!list || list.length === 0) {
    return { line: 0, column: 0, endColumn: 1 };
  }
  if (afterLine >= 0) {
    for (const pos of list) {
      if (pos.line > afterLine) {
        return pos;
      }
    }
  }
  return list[0];
}

function parsePackageLockText(text, relPath, absPath) {
  const raw = JSON.parse(text);
  const keyPositions = indexJsonKeyLines(text);
  const deps = [];
  if (raw.packages && typeof raw.packages === "object") {
    for (const [pkgPath, meta] of Object.entries(raw.packages)) {
      if (!pkgPath || !meta || typeof meta !== "object" || !meta.version) {
        continue;
      }
      const parts = pkgPath.split("node_modules/");
      const name = meta.name || parts[parts.length - 1];
      if (!name) {
        continue;
      }
      const loc = locateJsonKey(keyPositions, pkgPath);
      const licLoc = typeof meta.license === "string" ? locateJsonKey(keyPositions, "license", loc.line) : loc;
      deps.push({
        name,
        version: String(meta.version),
        ecosystem: "npm",
        license: typeof meta.license === "string" ? meta.license : null,
        pinned: true,
        manifestOnly: false,
        sourceFile: relPath,
        absPath,
        line: loc.line,
        column: loc.column,
        endColumn: loc.endColumn,
        licenseLine: licLoc.line,
        licenseColumn: licLoc.column,
        licenseEndColumn: licLoc.endColumn,
        purl: makePurl("npm", name, String(meta.version))
      });
    }
  } else if (raw.dependencies && typeof raw.dependencies === "object") {
    const depSection = locateJsonKey(keyPositions, "dependencies");
    for (const [name, meta] of Object.entries(raw.dependencies)) {
      if (!meta || !meta.version) {
        continue;
      }
      const loc = locateJsonKey(keyPositions, name, depSection.line);
      deps.push({
        name,
        version: String(meta.version),
        ecosystem: "npm",
        license: null,
        pinned: true,
        manifestOnly: false,
        sourceFile: relPath,
        absPath,
        line: loc.line,
        column: loc.column,
        endColumn: loc.endColumn,
        licenseLine: loc.line,
        licenseColumn: loc.column,
        licenseEndColumn: loc.endColumn,
        purl: makePurl("npm", name, String(meta.version))
      });
    }
  }
  return deps;
}

function isPinnedNpmRange(spec) {
  const s = String(spec || "").trim();
  return /^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(s);
}

function parsePackageJsonText(text, relPath, absPath, lockedNpmKeys = new Set()) {
  const raw = JSON.parse(text);
  const keyPositions = indexJsonKeyLines(text);
  const deps = [];
  const dirKey = path.dirname(relPath);
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const section = raw[field];
    if (!section || typeof section !== "object") {
      continue;
    }
    const sectionLoc = locateJsonKey(keyPositions, field);
    for (const [name, spec] of Object.entries(section)) {
      const pinned = isPinnedNpmRange(spec);
      const cleanVer = String(spec).replace(/^[\^~>=<v\s]+/, "").split(/\s/)[0];
      const loc = locateJsonKey(keyPositions, name, sectionLoc.line);
      const locked = lockedNpmKeys.has(`${dirKey}::${name}`);
      if (locked && pinned) {
        continue;
      }
      deps.push({
        name,
        version: cleanVer || String(spec),
        ecosystem: "npm",
        license: null,
        pinned,
        manifestOnly: locked && !pinned,
        sourceFile: relPath,
        absPath,
        line: loc.line,
        column: loc.column,
        endColumn: loc.endColumn,
        licenseLine: loc.line,
        licenseColumn: loc.column,
        licenseEndColumn: loc.endColumn,
        purl: makePurl("npm", name, cleanVer || "")
      });
    }
  }
  return deps;
}

function parseCargoLockText(text, relPath, absPath) {
  const lines = text.split(/\r?\n/);
  const deps = [];
  let current = null;

  function flushCurrent() {
    if (!current || !current.name || !current.version) {
      return;
    }
    deps.push({
      name: current.name,
      version: current.version,
      ecosystem: "crates.io",
      license: null,
      pinned: true,
      manifestOnly: false,
      sourceFile: relPath,
      absPath,
      line: current.line,
      column: current.column,
      endColumn: current.endColumn,
      licenseLine: current.line,
      licenseColumn: current.column,
      licenseEndColumn: current.endColumn,
      purl: makePurl("crates.io", current.name, current.version)
    });
  }

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const line = rawLine.trim();
    if (line === "[[package]]") {
      flushCurrent();
      current = { line: i, column: 0, endColumn: rawLine.length };
      continue;
    }
    if (!current) {
      continue;
    }
    const mName = /^name\s*=\s*"([^"]+)"/.exec(line);
    if (mName) {
      current.name = mName[1];
      current.line = i;
      current.column = Math.max(0, rawLine.indexOf(mName[1]) - 1);
      current.endColumn = rawLine.length;
    }
    const mVer = /^version\s*=\s*"([^"]+)"/.exec(line);
    if (mVer) {
      current.version = mVer[1];
    }
  }
  flushCurrent();
  return deps;
}

function parseRequirementsTxtText(text, relPath, absPath) {
  const lines = text.split(/\r?\n/);
  const deps = [];
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const stripped = rawLine.split("#")[0].trim();
    if (!stripped || stripped.startsWith("-")) {
      continue;
    }
    const col = Math.max(0, rawLine.indexOf(stripped));
    const endColumn = col + stripped.length;
    const eq = /^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.+-]+)/.exec(stripped);
    if (eq) {
      deps.push({
        name: eq[1],
        version: eq[2],
        ecosystem: "PyPI",
        license: null,
        pinned: true,
        manifestOnly: false,
        sourceFile: relPath,
        absPath,
        line: i,
        column: col,
        endColumn,
        licenseLine: i,
        licenseColumn: col,
        licenseEndColumn: endColumn,
        purl: makePurl("PyPI", eq[1], eq[2])
      });
      continue;
    }
    const loose = /^([A-Za-z0-9_.-]+)/.exec(stripped);
    if (loose) {
      deps.push({
        name: loose[1],
        version: "",
        ecosystem: "PyPI",
        license: null,
        pinned: false,
        manifestOnly: false,
        sourceFile: relPath,
        absPath,
        line: i,
        column: col,
        endColumn,
        licenseLine: i,
        licenseColumn: col,
        licenseEndColumn: endColumn,
        purl: makePurl("PyPI", loose[1], "")
      });
    }
  }
  return deps;
}

function parseGoModText(text, relPath, absPath) {
  const lines = text.split(/\r?\n/);
  const deps = [];
  let inBlock = false;
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const line = rawLine.split("//")[0].trim();
    if (!line) {
      continue;
    }
    if (/^require\s*\($/.test(line)) {
      inBlock = true;
      continue;
    }
    if (inBlock && line === ")") {
      inBlock = false;
      continue;
    }
    const single = /^require\s+([^\s]+)\s+(v[^\s]+)/.exec(line);
    const block = inBlock ? /^([^\s]+)\s+(v[^\s]+)/.exec(line) : null;
    const match = single || block;
    if (match) {
      const col = Math.max(0, rawLine.indexOf(match[1]));
      deps.push({
        name: match[1],
        version: match[2],
        ecosystem: "Go",
        license: null,
        pinned: true,
        manifestOnly: false,
        sourceFile: relPath,
        absPath,
        line: i,
        column: col,
        endColumn: rawLine.length,
        licenseLine: i,
        licenseColumn: col,
        licenseEndColumn: rawLine.length,
        purl: makePurl("Go", match[1], match[2])
      });
    }
  }
  return deps;
}

function parseManifestText(filePath, text, relPath, lockedNpmKeys = new Set()) {
  const absPath = path.resolve(filePath);
  const base = path.basename(absPath);
  const normalizedRel = (relPath || base).replaceAll("\\", "/");
  if (base === "package-lock.json") {
    return parsePackageLockText(text, normalizedRel, absPath);
  }
  if (base === "package.json") {
    return parsePackageJsonText(text, normalizedRel, absPath, lockedNpmKeys);
  }
  if (base === "Cargo.lock") {
    return parseCargoLockText(text, normalizedRel, absPath);
  }
  if (base === "requirements.txt") {
    return parseRequirementsTxtText(text, normalizedRel, absPath);
  }
  if (base === "go.mod") {
    return parseGoModText(text, normalizedRel, absPath);
  }
  return [];
}

function walkManifestFiles(rootDir, extraExcludes = [], maxFiles = 500) {
  const excludes = new Set([...DEFAULT_EXCLUDES, ...extraExcludes]);
  const resolvedRoot = path.resolve(rootDir);
  const st = fs.statSync(resolvedRoot);
  if (st.isFile()) {
    return isSupportedManifestName(resolvedRoot) ? [resolvedRoot] : [];
  }
  const found = [];
  const stack = [resolvedRoot];
  while (stack.length > 0 && found.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    const subdirs = [];
    for (const ent of entries) {
      if (excludes.has(ent.name)) {
        continue;
      }
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        subdirs.push(full);
      } else if (ent.isFile() && SUPPORTED_MANIFESTS.has(ent.name)) {
        found.push(full);
        if (found.length >= maxFiles) {
          break;
        }
      }
    }
    for (let i = subdirs.length - 1; i >= 0; i -= 1) {
      stack.push(subdirs[i]);
    }
  }
  return found;
}

function dedupeAndSortDeps(allDeps) {
  const deduped = new Map();
  for (const dep of allDeps) {
    const key = `${dep.sourceFile}::${dep.ecosystem}::${dep.name}::${dep.version}::${dep.pinned ? "1" : "0"}::${dep.license || ""}`;
    if (!deduped.has(key)) {
      deduped.set(key, dep);
    }
  }
  return Array.from(deduped.values()).sort((a, b) =>
    `${a.sourceFile}:${a.line}:${a.ecosystem}:${a.name}:${a.version}`.localeCompare(
      `${b.sourceFile}:${b.line}:${b.ecosystem}:${b.name}:${b.version}`
    )
  );
}

function scanWorkspaceDependencies(rootPath, extraExcludes = []) {
  const resolvedRoot = path.resolve(rootPath);
  const files = walkManifestFiles(resolvedRoot, extraExcludes);
  const baseDir = fs.statSync(resolvedRoot).isFile() ? path.dirname(resolvedRoot) : resolvedRoot;
  const lockDeps = [];
  const lockedNpmKeys = new Set();
  const packageJsonQueue = [];
  const parseErrors = [];

  for (const filePath of files) {
    const base = path.basename(filePath);
    const relPath = path.relative(baseDir, filePath).replaceAll("\\", "/");
    let text;
    try {
      text = fs.readFileSync(filePath, "utf8");
    } catch (err) {
      parseErrors.push({ sourceFile: relPath, absPath: filePath, message: err.message });
      continue;
    }
    if (base === "package.json") {
      packageJsonQueue.push({ filePath, relPath, text });
      continue;
    }
    try {
      const parsed = parseManifestText(filePath, text, relPath);
      if (base === "package-lock.json") {
        for (const dep of parsed) {
          lockedNpmKeys.add(`${path.dirname(relPath)}::${dep.name}`);
        }
      }
      lockDeps.push(...parsed);
    } catch (err) {
      parseErrors.push({ sourceFile: relPath, absPath: filePath, message: err.message });
    }
  }

  for (const item of packageJsonQueue) {
    try {
      lockDeps.push(...parseManifestText(item.filePath, item.text, item.relPath, lockedNpmKeys));
    } catch (err) {
      parseErrors.push({ sourceFile: item.relPath, absPath: item.filePath, message: err.message });
    }
  }

  return {
    rootDir: baseDir,
    filesScanned: files.map((f) => path.relative(baseDir, f).replaceAll("\\", "/")),
    absFilesScanned: files,
    dependencies: dedupeAndSortDeps(lockDeps),
    parseErrors
  };
}

module.exports = {
  SUPPORTED_MANIFESTS,
  isSupportedManifestName,
  makePurl,
  parseManifestText,
  walkManifestFiles,
  scanWorkspaceDependencies
};
