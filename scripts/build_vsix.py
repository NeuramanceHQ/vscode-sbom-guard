import hashlib
import json
import struct
import xml.sax.saxutils as saxutils
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXED_DATE_TIME = (2026, 12, 28, 0, 0, 0)
EXPECTED_WASM_SHA256 = "13741398077516ef4f7bcce5b3f5b313104a39b47d0ee92ec236170cfa316406"
EXPECTED_ENTITLEMENT_SHA256 = "fe75bbd74cd5b46e99ad92da2f6a7f2ee3ae1c306c61ae9904ffaa029c6b5cb9"

PACKAGE_FILES = (
    "package.json",
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    "icon.png",
    "src/entitlement.js",
    "src/extension.js",
    "src/osv.js",
    "src/parsers.js",
    "src/pro_reports.js",
    "src/sbom.js",
    "src/wasm_kernel.js",
    "wasm/sbom_policy_kernel.wasm",
    "wasm/entitlement_kernel.wasm",
)


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    body = chunk_type + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def write_icon_png(path: Path, size: int = 128) -> None:
    rows = bytearray()
    cx = size / 2.0
    cy = size / 2.0
    for y in range(size):
        rows.append(0)
        for x in range(size):
            dx = x - cx
            dy = y - cy
            dist = (dx * dx + dy * dy) ** 0.5
            in_shield = (
                20 <= x <= size - 21
                and 16 <= y <= size - 18
                and abs(dx) * 1.12 + max(0.0, y - cy) * 0.70 < 48.0
            )
            on_ring = 47.0 <= dist <= 52.0
            in_lock_body = 46 <= x <= 82 and 60 <= y <= 88
            lock_arc = ((x - 64.0) ** 2 + (y - 60.0) ** 2) ** 0.5
            in_lock_shackle = y <= 60 and 11.0 <= lock_arc <= 16.0
            in_keyhole = ((x - 64.0) ** 2 + (y - 74.0) ** 2) <= 20.0
            if in_keyhole:
                r, g, b, a = 15, 23, 42, 255
            elif in_lock_body or in_lock_shackle:
                r, g, b, a = 34, 211, 238, 255
            elif on_ring:
                r, g, b, a = 16, 185, 129, 255
            elif in_shield:
                r, g, b, a = 15, 34, 54, 255
            else:
                r, g, b, a = 9, 14, 26, 255
            rows.extend((r, g, b, a))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(rows), level=9)
    png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
    path.write_bytes(png)


def build_content_types_xml() -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
        '  <Default Extension=".json" ContentType="application/json"/>\n'
        '  <Default Extension=".js" ContentType="application/javascript"/>\n'
        '  <Default Extension=".wasm" ContentType="application/wasm"/>\n'
        '  <Default Extension=".md" ContentType="text/markdown"/>\n'
        '  <Default Extension=".png" ContentType="image/png"/>\n'
        '  <Default Extension=".vsixmanifest" ContentType="text/xml"/>\n'
        '  <Override PartName="/extension/LICENSE" ContentType="text/plain"/>\n'
        '</Types>\n'
    ).encode("utf-8")


def build_vsix_manifest(pkg: dict) -> bytes:
    esc = saxutils.escape
    publisher = esc(pkg["publisher"])
    name = esc(pkg["name"])
    version = esc(pkg["version"])
    display_name = esc(pkg["displayName"])
    description = esc(pkg["description"])
    categories = esc(",".join(pkg.get("categories", [])))
    tags = esc(",".join(pkg.get("keywords", [])))
    engine = esc(pkg["engines"]["vscode"])
    repo_url = esc(pkg["repository"]["url"])
    homepage = esc(pkg["homepage"])
    bugs_url = esc(pkg["bugs"]["url"])

    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">\n'
        '  <Metadata>\n'
        f'    <Identity Language="en-US" Id="{name}" Version="{version}" Publisher="{publisher}"/>\n'
        f'    <DisplayName>{display_name}</DisplayName>\n'
        f'    <Description xml:space="preserve">{description}</Description>\n'
        f'    <Tags>{tags}</Tags>\n'
        f'    <Categories>{categories}</Categories>\n'
        '    <GalleryFlags>Public</GalleryFlags>\n'
        '    <Properties>\n'
        f'      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{engine}"/>\n'
        '      <Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value=""/>\n'
        '      <Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value=""/>\n'
        '      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="workspace"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="{repo_url}"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.Getstarted" Value="{homepage}"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.GitHub" Value="{repo_url}"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="{bugs_url}"/>\n'
        f'      <Property Id="Microsoft.VisualStudio.Services.Links.Learn" Value="{homepage}"/>\n'
        '    </Properties>\n'
        '    <License>extension/LICENSE</License>\n'
        '    <Icon>extension/icon.png</Icon>\n'
        '  </Metadata>\n'
        '  <Installation>\n'
        '    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>\n'
        '  </Installation>\n'
        '  <Dependencies/>\n'
        '  <Assets>\n'
        '    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>\n'
        '    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true"/>\n'
        '    <Asset Type="Microsoft.VisualStudio.Services.Content.Changelog" Path="extension/CHANGELOG.md" Addressable="true"/>\n'
        '    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE" Addressable="true"/>\n'
        '    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/icon.png" Addressable="true"/>\n'
        '  </Assets>\n'
        '</PackageManifest>\n'
    ).encode("utf-8")


def add_deterministic_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_DATE_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o644 << 16
    zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)


def main() -> None:
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    if pkg.get("dependencies") or pkg.get("devDependencies"):
        raise SystemExit("Expected zero npm dependencies in package.json")

    wasm_path = ROOT / "wasm" / "sbom_policy_kernel.wasm"
    wasm_sha = hashlib.sha256(wasm_path.read_bytes()).hexdigest()
    if wasm_sha != EXPECTED_WASM_SHA256:
        raise SystemExit(f"Wasm64 SHA-256 mismatch: {wasm_sha} != {EXPECTED_WASM_SHA256}")
    ent_path = ROOT / "wasm" / "entitlement_kernel.wasm"
    ent_sha = hashlib.sha256(ent_path.read_bytes()).hexdigest()
    if ent_sha != EXPECTED_ENTITLEMENT_SHA256:
        raise SystemExit(f"Entitlement Wasm64 SHA-256 mismatch: {ent_sha} != {EXPECTED_ENTITLEMENT_SHA256}")

    write_icon_png(ROOT / "icon.png")

    entries = [
        ("[Content_Types].xml", build_content_types_xml()),
        ("extension.vsixmanifest", build_vsix_manifest(pkg)),
    ]
    for rel in sorted(PACKAGE_FILES):
        src = ROOT / rel
        if not src.is_file():
            raise SystemExit(f"Missing required package file: {src}")
        entries.append((f"extension/{rel}", src.read_bytes()))

    out_path = ROOT / f"{pkg['name']}-{pkg['version']}.vsix"
    with zipfile.ZipFile(out_path, "w") as zf:
        for arcname, data in entries:
            add_deterministic_entry(zf, arcname, data)

    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    print(json.dumps({
        "vsix_path": str(out_path),
        "bytes": out_path.stat().st_size,
        "sha256": digest,
        "wasm_sha256": wasm_sha,
        "entry_count": len(entries),
        "entries": [name for name, _ in entries]
    }, indent=2))


if __name__ == "__main__":
    main()
