"""Assemble a single Claude marketplace from verified native stages; no downloads or execution.

The three OS commands are selected by MCPB, not by a local runtime/installer.
The macOS executable must be universal2 and contain both byte-identical thin inputs.
This validates packaging/format, NOT signatures, provenance, or actual host acceptance.
"""
import argparse
import hashlib
import io
import json
import re
import stat
import struct
import zipfile
from pathlib import Path

MAX_FILE = 100 * 1024 * 1024
MAX_BUNDLE = 90 * 1024 * 1024  # stay below GitHub's single-file limit
MAX_EXPANDED = 200 * 1024 * 1024
MAX_COMMON = 50 * 1024 * 1024
NAMES = {
    "windows-x64": "branchmint-windows-x64.exe",
    "linux-x64": "branchmint-linux-x64",
    "macos-x64": "branchmint-macos-x64",
    "macos-arm64": "branchmint-macos-arm64",
}
SKILLS = ("branchmint", *("branchmint-" + n for n in ("help", "dashboard", "setup", "scan", "report", "history", "plan", "notifications")))
REQUIRED = ("LICENSE", "THIRD-PARTY-NOTICES.md", "assets/branchmint-logo.png",
            *(f"skills/{n}/SKILL.md" for n in SKILLS), "apps/portal/dist/index.html")
OPTIONAL = ("NOTICE", "SECURITY.md")
PORTAL = "apps/portal/dist/assets"
ASSET_NAME = re.compile(r"[A-Za-z0-9_.-]{1,180}\.(?:js|css|svg|woff2)\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?\Z")
MAC_CPU = {"macos-x64": 0x01000007, "macos-arm64": 0x0100000C}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")


def root_dir(path):
    path = Path(path).absolute()
    require(path.is_dir() and path.resolve(strict=True) == path, "Input must be a real directory")
    return path


def read_file(root, relative, limit=MAX_FILE):
    file = root.joinpath(*relative.split("/"))
    require(file.is_file() and file.resolve(strict=True) == file and not file.is_symlink(),
            "Missing or linked input file: " + relative)
    size = file.stat().st_size
    require(0 < size <= limit, "Invalid input size: " + relative)
    data = file.read_bytes()
    require(len(data) == size, "Input changed while reading: " + relative)
    return data


def checksum(root, relative):
    data = read_file(root, relative)
    expected = read_file(root, relative + ".sha256", 1024).decode("ascii").strip()
    require(HEX.fullmatch(expected) and sha(data) == expected, "Input checksum mismatch: " + relative)
    return data


def basic_format(data, platform):
    if platform == "windows-x64":
        require(len(data) >= 64 and data[:2] == b"MZ", "Expected Windows PE x64")
        off = struct.unpack_from("<I", data, 60)[0]
        require(64 <= off <= len(data) - 26 and data[off:off+4] == b"PE\0\0", "Invalid PE header")
        machine, _, _, _, _, optional, flags = struct.unpack_from("<HHIIIHH", data, off+4)
        require(machine == 0x8664 and flags & 2 and optional >= 2 and off + 24 + optional <= len(data)
                and struct.unpack_from("<H", data, off+24)[0] == 0x20b, "Expected executable PE32+ x64")
    elif platform == "linux-x64":
        require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01", "Expected Linux ELF64 little endian")
        typ, machine = struct.unpack_from("<HH", data, 16)
        require(typ in (2, 3) and machine == 62, "Expected Linux ELF x64 executable")
    else:
        require(len(data) >= 32 and data[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"), "Expected thin 64-bit Mach-O")
        endian = "<" if data[:4] == b"\xcf\xfa\xed\xfe" else ">"
        cpu, _, filetype = struct.unpack_from(endian+"III", data, 4)
        require(cpu == MAC_CPU[platform] and filetype == 2, "Wrong Mach-O executable architecture: " + platform)


def check_universal(data, thin):
    require(len(data) > 8 and data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"),
            "Expected lipo-generated universal2 fat Mach-O")
    wide = data[:4] == b"\xca\xfe\xba\xbf"
    row = struct.Struct(">IIQQII" if wide else ">IIIII")
    count = struct.unpack_from(">I", data, 4)[0]
    header = 8 + count * row.size
    require(count == 2 and header <= len(data), "Universal2 must contain exactly two slices")
    seen = set()
    ranges = []
    by_cpu = {cpu: platform for platform, cpu in MAC_CPU.items()}
    for i in range(count):
        cpu, _, start, size, align, *rest = row.unpack_from(data, 8 + i * row.size)
        require(cpu in by_cpu and cpu not in seen and (not rest or rest[0] == 0), "Unexpected or duplicate fat slice")
        require(align <= 31 and start >= header and start % (1 << align) == 0 and size > 0 and start+size <= len(data),
                "Invalid fat slice bounds or alignment")
        require(all(start+size <= a or start >= b for a,b in ranges), "Overlapping fat slices")
        slice_bytes = data[start:start+size]
        platform = by_cpu[cpu]
        basic_format(slice_bytes, platform)
        require(slice_bytes == thin[platform], "Universal2 slice differs from verified " + platform)
        ranges.append((start, start+size)); seen.add(cpu)
    require(seen == set(by_cpu), "Missing universal2 architecture")


def stage(root, platform):
    info = json.loads(read_file(root, "PLATFORMS.json", 4096))
    require(info == {"platforms": [platform], "pilot": True}, "Expected one-platform verified stage: " + platform)
    m = json.loads(read_file(root, ".claude-plugin/plugin.json", 16384))
    require(m.get("name") == "branchmint" and VERSION.fullmatch(m.get("version", "")), "Invalid package manifest/version")
    name = NAMES[platform]
    binary = checksum(root, "bin/" + name)
    require(read_file(root, "SHA256SUMS", 4096).decode("ascii").strip() == sha(binary) + "  bin/" + name,
            "Stage SHA256SUMS mismatch: " + platform)
    basic_format(binary, platform)
    config = json.loads(read_file(root, ".mcp.json", 16384))
    require(config == {"mcpServers": {"branchmint": {"command": "${CLAUDE_PLUGIN_ROOT}/bin/" + name,
                                                      "args": ["host-mcp"]}}}, "Wrong native launcher in staged plugin")
    common = {}
    common_size = 0

    def add_common(n):
        nonlocal common_size
        data = read_file(root, n, min(MAX_FILE, MAX_COMMON-common_size))
        common[n] = data
        common_size += len(data)

    for n in REQUIRED:
        add_common(n)
    for n in OPTIONAL:
        if (root/n).exists() or (root/n).is_symlink():
            add_common(n)
    assets = root.joinpath(*PORTAL.split("/"))
    require(assets.is_dir() and assets.resolve(strict=True) == assets, "Invalid portal assets folder")
    names = sorted(p.name for p in assets.iterdir())
    require(0 < len(names) <= 100, "Invalid portal asset count")
    for n in names:
        require(ASSET_NAME.fullmatch(n) and ".." not in n, "Unexpected portal asset name")
        relative = PORTAL + "/" + n
        add_common(relative)
    require(any(n.endswith(".js") for n in names) and any(n.endswith(".css") for n in names), "Portal JS/CSS missing")
    return m["version"], binary, common


def zip_entry(z, name, data, mode=0o644):
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | mode) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(info, data, compresslevel=6)


def assemble(stages, universal_file, output, source_commit):
    require(re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", source_commit), "Expected exact Git source commit label (SHA-1 or SHA-256)")
    require(set(stages) == set(NAMES), "Exactly four platform stages required")
    output = Path(output).absolute()
    require(output.parent.is_dir() and output.parent.resolve(strict=True) == output.parent
            and not output.exists() and not output.is_symlink(), "Output must be a new child of an existing real directory")
    stages = {k: root_dir(v) for k, v in stages.items()}
    require(len(set(stages.values())) == 4, "Four distinct input stages required")
    require(not any(output.is_relative_to(stage_root) for stage_root in stages.values()), "Do not write into an input stage")
    all_bytes = {}; common = None; version = None; common_platform = None
    for platform, root in stages.items():
        v, binary, files = stage(root, platform)
        require(version is None or v == version, "Package versions differ")
        if common is not None and files != common:
            differing = sorted(name for name in files.keys() | common.keys()
                               if files.get(name) != common.get(name))
            raise ValueError("Portal, skills or legal content differ between stages: "
                             + common_platform + " vs " + platform + ": "
                             + ", ".join(differing))
        common = files; common_platform = platform; version = v; all_bytes[platform] = binary
    universal_file = Path(universal_file).absolute()
    require(universal_file.name == "branchmint-macos-universal2", "Unexpected universal2 input filename")
    universal = checksum(root_dir(universal_file.parent), universal_file.name)
    check_universal(universal, all_bytes)
    binaries = {
        "server/branchmint-windows-x64.exe": all_bytes["windows-x64"],
        "server/branchmint-linux-x64": all_bytes["linux-x64"],
        "server/branchmint-macos-universal2": universal,
    }
    base = "server/branchmint-linux-x64"
    commands = {os_name: {"command": "${__dirname}/"+entry, "args": ["host-mcp"]} for os_name, entry in
                {"win32": "server/branchmint-windows-x64.exe", "linux": base,
                 "darwin": "server/branchmint-macos-universal2"}.items()}
    manifest = {"manifest_version": "0.3", "name": "branchmint", "display_name": "BranchMint by CodeSmith",
                "version": version, "description": "Local-first branch-aware dependency maintenance.",
                "author": {"name": "CodeSmith"}, "license": "MIT", "icon": "icon.png",
                "repository": {"type": "git", "url": "https://github.com/codesmith-official/branchmint.git"},
                "server": {"type": "binary", "entry_point": base,
                           "mcp_config": {**commands["linux"], "platform_overrides": commands}},
                "compatibility": {"platforms": ["win32", "linux", "darwin"]}, "tools_generated": True}
    target_info = {"version": version, "source_commit_label": source_commit,
                   "supported_targets": list(NAMES), "native_sha256": {n: sha(b) for n,b in binaries.items()},
                   "macos_thin_sha256": {n: sha(all_bytes[n]) for n in MAC_CPU},
                   "verification": "Input checksums and native headers verified; not a publisher signature or CI attestation."}
    inner = {"manifest.json": json_bytes(manifest), "icon.png": common["assets/branchmint-logo.png"],
             "TARGETS.json": json_bytes(target_info),
             "SHA256SUMS": "".join(sha(b)+"  "+n+"\n" for n,b in binaries.items()).encode("ascii"),
             **binaries, **{n:b for n,b in common.items() if n.startswith("apps/") or n in ("LICENSE","THIRD-PARTY-NOTICES.md",*OPTIONAL)}}
    require(sum(map(len, inner.values())) <= MAX_EXPANDED, "Bundle expanded size exceeds safe cap")
    mem = io.BytesIO()
    with zipfile.ZipFile(mem, "w", allowZip64=False) as z:
        for n,b in sorted(inner.items()):
            zip_entry(z, n, b, 0o755 if n in binaries else 0o644)
    bundle = mem.getvalue()
    require(len(bundle) <= MAX_BUNDLE, "Bundle exceeds safe GitHub file-size cap")
    with zipfile.ZipFile(io.BytesIO(bundle)) as z:
        require(z.testzip() is None and set(z.namelist()) == set(inner), "Bundle validation failed")
        for n,b in inner.items():
            require(z.read(n) == b and (z.getinfo(n).external_attr >> 16) & 0o777 == (0o755 if n in binaries else 0o644),
                    "ZIP bytes or modes changed: " + n)
    plugin_manifest = {"name": "branchmint", "displayName": "BranchMint by CodeSmith", "version": version,
                       "description": "Local-first branch-aware dependency maintenance and human-approved workflows.",
                       "author": {"name": "CodeSmith"}, "license": "MIT", "icon": "./assets/branchmint-logo.png",
                       "repository": "https://github.com/codesmith-official/branchmint", "mcpServers": "./branchmint.mcpb"}
    marketplace = catalog("./plugins/branchmint", version)
    readme = f"""# BranchMint {version}\n\nAfter the verified release is promoted to the public default marketplace, use the following in Claude Code (do not use these for an unpublished staging folder):\n\n```text\n/plugin marketplace add codesmith-official/branchmint\n/plugin install branchmint@codesmith\n```\n\nOr, on Claude Code 2.1.275 and later:\n\n```text\n/plugin install branchmint --marketplace codesmith-official/branchmint\n```\n\nThe bundled MCP server selects the operating system automatically. Supported native targets are Windows x64, Linux x64 and Intel/Apple Silicon macOS. Windows/Linux ARM and other architectures are not supported by this package. No separate language runtime, shell selection, or manual MCP configuration is needed for the native scanner. Git and supported system libraries are still required. See the [project documentation](https://github.com/codesmith-official/branchmint) for exact prerequisites, provenance and tested capabilities. After installing, open a repository-scoped Claude Code session and invoke `/branchmint:branchmint-help` or say "Open BranchMint". Marketplace registration alone never installs a plugin. This staging output alone is not a signed or certified release.\n"""
    outer = {".claude-plugin/marketplace.json": json_bytes(marketplace),
             "plugins/branchmint/.claude-plugin/plugin.json": json_bytes(plugin_manifest),
             "plugins/branchmint/branchmint.mcpb": bundle,
             "plugins/branchmint/branchmint.mcpb.sha256": (sha(bundle)+"\n").encode("ascii"),
             "plugins/branchmint/TARGETS.json": json_bytes(target_info),
             "plugins/branchmint/README.md": readme.encode("utf-8"),
             "plugins/branchmint/.gitignore": b".mcpb-cache/\n",
             **{"plugins/branchmint/"+n:b for n,b in common.items() if not n.startswith("apps/")}}
    output.mkdir(exist_ok=False)
    for n,b in sorted(outer.items()):
        file = output.joinpath(*n.split("/")); file.parent.mkdir(parents=True, exist_ok=True)
        with file.open("xb") as f:
            f.write(b)
    return sha(bundle), len(bundle)


def catalog(source, version):
    require(VERSION.fullmatch(version), "Expected exact marketplace version")
    return {"name": "codesmith", "description": "CodeSmith developer tools", "owner": {"name": "CodeSmith"},
            "plugins": [{"name": "branchmint", "source": source, "version": version, "displayName": "BranchMint by CodeSmith",
                         "description": "Local-first branch-aware dependency maintenance"}]}


def pinned_catalog(ref, commit):
    require(re.fullmatch(r"distribution/claude-v[0-9A-Za-z.-]{1,80}", ref) and ".." not in ref
            and not ref.endswith(".") and not ref.endswith(".lock"), "Expected versioned distribution branch")
    version = ref.removeprefix("distribution/claude-v")
    require(VERSION.fullmatch(version), "Distribution branch must identify an exact release version")
    require(re.fullmatch(r"[a-f0-9]{40}", commit), "Expected exact public distribution commit SHA")
    return catalog({"source": "git-subdir", "url": "https://github.com/codesmith-official/branchmint.git",
                    "path": "plugins/branchmint", "ref": ref, "sha": commit}, version)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    build = commands.add_parser("assemble", help="Build a local verified-input distribution stage")
    for platform in NAMES:
        build.add_argument("--"+platform, required=True, type=Path)
    build.add_argument("--macos-universal2", required=True, type=Path)
    build.add_argument("--source-commit", required=True)
    build.add_argument("--output", required=True, type=Path)
    cat = commands.add_parser("catalog", help="Prepare pinned default-source catalog after distribution is verified")
    cat.add_argument("--distribution-ref", required=True)
    cat.add_argument("--distribution-commit", required=True)
    cat.add_argument("--output", required=True, type=Path)
    a = cli.parse_args()
    try:
        if a.action == "assemble":
            digest, size = assemble({n:getattr(a,n.replace("-","_")) for n in NAMES}, a.macos_universal2, a.output, a.source_commit)
            print(f"Unpublished Claude marketplace stage: {size} bytes MCPB, SHA-256 {digest}")
        else:
            data = json_bytes(pinned_catalog(a.distribution_ref, a.distribution_commit))
            out = a.output.absolute()
            require(out.name == "marketplace.json" and out.parent.is_dir() and out.parent.resolve(strict=True) == out.parent,
                    "Output must be new marketplace.json in an existing real directory")
            with out.open("xb") as f:
                f.write(data)
            print("Unpublished pinned catalog written; verify the real remote commit before promotion.")
    except (OSError, ValueError, TypeError, UnicodeError, struct.error, zipfile.BadZipFile) as e:
        cli.exit(1, str(e)+"\n")


if __name__ == "__main__":
    main()
