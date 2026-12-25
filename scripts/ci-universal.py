"""Assemble one review-only Claude distribution from this exact CI run's tested pilots.

No downloads, commits, registry writes, install, signing, or publication. GitHub
Actions downloads immutable same-run artifacts; all package digests are rechecked.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("universal", HERE / "package-claude-universal.py")
U = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(U)
MAX_ARCHIVE = 160 * 1024 * 1024
MAX_EXPANDED = 220 * 1024 * 1024
MAX_FILES = 5000
SHA = re.compile(r"[a-f0-9]{64}\Z")
COMMIT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})\Z")
NUMBER = re.compile(r"[1-9][0-9]{0,19}\Z")
ARTIFACT_NAMES = {
    "windows-x64": "branchmint-pilot-Windows-X64",
    "linux-x64": "branchmint-pilot-Linux-X64",
    "macos-x64": "branchmint-pilot-macOS-X64",
    "macos-arm64": "branchmint-pilot-macOS-ARM64",
}
NATIVE_NAMES = (
    "server/branchmint-windows-x64.exe",
    "server/branchmint-linux-x64",
    "server/branchmint-macos-universal2",
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path, limit=MAX_ARCHIVE):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.resolve() == path.absolute(),
            "Missing or linked artifact: " + path.name)
    size = path.stat().st_size
    require(0 < size <= limit, "Artifact size outside bound: " + path.name)
    h = hashlib.sha256()
    count = 0
    with path.open("rb") as f:
        while True:
            block = f.read(1024 * 1024)
            if not block:
                break
            count += len(block)
            require(count <= limit, "Artifact exceeded byte bound")
            h.update(block)
    require(count == size, "Artifact changed while hashing")
    return h.hexdigest()


def read_small(path, limit=128 * 1024):
    digest(path, limit)
    raw = Path(path).read_bytes()
    require(0 < len(raw) <= limit, "Metadata size outside bound")
    return raw


def context(commit, run_id, attempt, repository_id, version):
    require(COMMIT.fullmatch(commit) and all(NUMBER.fullmatch(v) for v in (run_id, attempt, repository_id)),
            "Expected exact GitHub source/run/attempt/repository identity")
    require(U.VERSION.fullmatch(version), "Invalid release candidate version")
    return {"source_commit": commit, "run_id": run_id, "run_attempt": attempt,
            "repository_id": repository_id, "version": version}


def public_attestation_context(ctx):
    # A private repository SHA-256 label is legitimate for private QA, but
    # cannot stand in for the distinct public SHA-1 source repository.
    require(ctx.get("repository_id") == "1509762258" and
            re.fullmatch(r"[a-f0-9]{40}", ctx.get("source_commit", "")),
            "Public attestation requires the canonical public repository ID and exact SHA-1 source commit; no SHA-256 conversion")


def artifact_label(version, platform):
    require(platform in ARTIFACT_NAMES, "Unsupported native platform")
    label = f"BranchMint-{version}-{platform}"
    package = label + (".zip" if platform == "windows-x64" else ".tar.gz")
    desktop = label + ".mcpb"
    return package, desktop


def sha_sidecar(path):
    expected = read_small(path.with_name(path.name + ".sha256"), 1024).decode("ascii").strip()
    require(SHA.fullmatch(expected) and digest(path) == expected,
            "Artifact checksum mismatch: " + path.name)
    return expected


def exact_children(directory, names):
    directory = U.root_dir(directory)
    require({p.name for p in directory.iterdir()} == set(names), "Unexpected artifact directory entries")
    return directory


def write_receipt(directory, expected_context, platform):
    package, desktop = artifact_label(expected_context["version"], platform)
    names = (package, package + ".sha256", desktop, desktop + ".sha256")
    directory = exact_children(directory, names)
    sha_sidecar(directory / package)
    sha_sidecar(directory / desktop)
    receipt = {"schema": 1, **expected_context, "platform": platform,
               "files": {name: digest(directory/name) for name in sorted(names)}}
    with (directory / "BUILD-RECEIPT.json").open("xb") as f:
        f.write(U.json_bytes(receipt))
    return receipt


def check_receipt(directory, expected_context, platform):
    package, desktop = artifact_label(expected_context["version"], platform)
    names = (package, package+".sha256", desktop, desktop+".sha256")
    directory = exact_children(directory, (*names, "BUILD-RECEIPT.json"))
    actual = json.loads(read_small(directory/"BUILD-RECEIPT.json"))
    expected = {"schema": 1, **expected_context, "platform": platform,
                "files": {name: digest(directory/name) for name in sorted(names)}}
    require(actual == expected, "Artifact receipt does not bind the exact current run/source/version")
    sha_sidecar(directory/package)
    sha_sidecar(directory/desktop)
    return directory/package, actual


def safe_name(name):
    require(isinstance(name, str) and len(name) <= 500 and not name.startswith("/")
            and "\\" not in name and ":" not in name and "\0" not in name,
            "Unsafe artifact member path")
    parts = name.split("/")
    require(all(p and p not in (".", "..") and not p.endswith((".", " "))
                and re.fullmatch(r"[A-Za-z0-9_. -]+", p) for p in parts),
            "Unsafe or unsupported member path")
    for part in parts:
        stem = part.split(".")[0].upper()
        require(stem not in ("CON", "NUL", "PRN", "AUX")
                and not re.fullmatch(r"(?:COM|LPT)[0-9]", stem), "Reserved artifact member path")
    return PurePosixPath(name)


def extract_archive(archive, destination, windows_zip, executable=None):
    digest(archive)
    destination = Path(destination).absolute()
    require(destination.parent.resolve() == destination.parent and not destination.exists()
            and not destination.is_symlink(), "Extraction requires a fresh real directory")
    destination.mkdir()
    seen = set()
    total = 0

    def copy(name, size, source):
        nonlocal total
        path = safe_name(name)
        key = name.lower()
        require(key not in seen and len(seen) < MAX_FILES, "Duplicate or excessive artifact entries")
        seen.add(key)
        require(0 <= size <= U.MAX_FILE and total + size <= MAX_EXPANDED,
                "Expanded artifact size bound exceeded")
        total += size
        target = destination.joinpath(*path.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        count = 0
        with target.open("xb") as output:
            while True:
                chunk = source.read(min(1024 * 1024, size + 1 - count))
                if not chunk:
                    break
                count += len(chunk)
                require(count <= size, "Artifact member exceeded declared size")
                output.write(chunk)
        require(count == size, "Artifact member length mismatch")
        if executable and name == executable:
            target.chmod(0o755)
        else:
            target.chmod(0o644)

    if windows_zip:
        with zipfile.ZipFile(archive) as z:
            require(0 < len(z.infolist()) <= MAX_FILES, "Invalid ZIP inventory")
            for e in z.infolist():
                mode = e.external_attr >> 16
                require(not e.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                        and not e.flag_bits & 1 and e.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                        "Unexpected linked, encrypted, directory or special ZIP member")
                with z.open(e) as data:
                    copy(e.filename, e.file_size, data)
    else:
        with tarfile.open(archive, "r:gz") as t:
            for e in t:
                require(e.isfile() and not e.issym() and not e.islnk() and not e.sparse,
                        "Unexpected linked or special TAR member")
                source = t.extractfile(e)
                require(source is not None, "Unreadable TAR member")
                with source:
                    copy(e.name, e.size, source)
    require(seen, "Empty artifact")
    return destination


def zip_stage(stage, output):
    stage = U.root_dir(stage)
    files = sorted(p for p in stage.rglob("*") if p.is_file())
    require(0 < len(files) <= MAX_FILES, "Invalid marketplace file inventory")
    total = 0
    with zipfile.ZipFile(output, "x", allowZip64=False) as z:
        for file in files:
            rel = file.relative_to(stage).as_posix()
            safe_name(rel)
            data = U.read_file(stage, rel)
            total += len(data)
            require(total <= MAX_EXPANDED, "Marketplace archive volume limit")
            U.zip_entry(z, rel, data)
    with zipfile.ZipFile(output) as z:
        require(z.testzip() is None and set(z.namelist()) == {p.relative_to(stage).as_posix() for p in files},
                "Marketplace archive readback failure")
        for file in files:
            require(z.read(file.relative_to(stage).as_posix()) == file.read_bytes(), "Marketplace bytes changed")
    return digest(output)


def assemble(artifact_root, scratch, output, expected_context):
    # All source/pilot artifacts were separately built and SDK/portal-smoked in
    # the same run. Never combine earlier versions or different commit/run IDs.
    artifact_names = {p: f"{name}-{expected_context['run_attempt']}" for p,name in ARTIFACT_NAMES.items()}
    artifact_root = exact_children(artifact_root, artifact_names.values())
    scratch = Path(scratch).absolute()
    output = Path(output).absolute()
    require(scratch.parent.resolve() == scratch.parent and not scratch.exists() and not scratch.is_symlink(),
            "Scratch directory must be fresh")
    require(output.parent.resolve() == output.parent and not output.exists() and not output.is_symlink(),
            "Output directory must be fresh")
    require(not scratch.is_relative_to(artifact_root) and not output.is_relative_to(artifact_root)
            and not output.is_relative_to(scratch) and not scratch.is_relative_to(output), "Overlapping assembly directories")
    scratch.mkdir()
    stages = {}
    pilot_receipts = {}
    for platform, name in artifact_names.items():
        archive, receipt = check_receipt(artifact_root/name, expected_context, platform)
        stages[platform] = extract_archive(archive, scratch/platform, platform=="windows-x64",
                                            "bin/"+U.NAMES[platform])
        version, _, _ = U.stage(stages[platform], platform)
        require(version == expected_context["version"], "Pilot internal version mismatch")
        pilot_receipts[platform] = receipt
    # Apple's built-in tool combines exact already-reviewed thin builds. The
    # assembler independently verifies that both slice bytes match.
    require(sys.platform == "darwin" and Path("/usr/bin/lipo").is_file(), "Universal assembly requires native macOS lipo")
    universal = scratch/"branchmint-macos-universal2"
    subprocess.run(["/usr/bin/lipo", "-create",
                    str(stages["macos-x64"]/ "bin"/U.NAMES["macos-x64"]),
                    str(stages["macos-arm64"]/ "bin"/U.NAMES["macos-arm64"]),
                    "-output", str(universal)], check=True)
    architectures = subprocess.check_output(["/usr/bin/lipo", "-archs", str(universal)], text=True).split()
    require(len(architectures)==2 and set(architectures)=={"x86_64","arm64"}, "Unexpected universal2 architectures")
    universal_hash = digest(universal, U.MAX_FILE)
    universal.with_name(universal.name+".sha256").write_text(universal_hash+"\n", encoding="ascii")
    stage = scratch/"combined"
    bundle_hash, bundle_size = U.assemble(stages, universal, stage, expected_context["source_commit"])
    output.mkdir()
    archive = output/f"BranchMint-{expected_context['version']}-claude-marketplace.zip"
    archive_hash = zip_stage(stage, archive)
    archive.with_name(archive.name+".sha256").write_text(archive_hash+"\n", encoding="ascii")
    receipt = {"schema":1, **expected_context, "archive":archive.name, "archive_sha256":archive_hash,
               "bundle_sha256":bundle_hash, "bundle_size":bundle_size, "universal2_sha256":universal_hash,
               "pilot_receipts":pilot_receipts,
               "verification":"CI same-run artifact digest, native pilot and assembly byte checks only; host installation and publisher/OS signing not verified."}
    (output/"BUILD-RECEIPT.json").write_bytes(U.json_bytes(receipt))
    print("Unpublished combined marketplace SHA-256", archive_hash)
    return receipt


def verify_final(directory, subjects, expected_context):
    # Separate optional public-only attestation job downloads this run's exact
    # assembly artifact and rechecks bytes before offering them as subjects.
    archive_name = f"BranchMint-{expected_context['version']}-claude-marketplace.zip"
    directory = exact_children(directory, (archive_name, archive_name+".sha256", "BUILD-RECEIPT.json"))
    receipt = json.loads(read_small(directory/"BUILD-RECEIPT.json"))
    require(receipt.get("schema")==1 and all(receipt.get(k)==v for k,v in expected_context.items())
            and receipt.get("archive")==archive_name and receipt.get("archive_sha256")==sha_sidecar(directory/archive_name),
            "Final assembly receipt mismatch")
    subjects = Path(subjects).absolute()
    require(subjects.parent.resolve()==subjects.parent and not subjects.exists() and not subjects.is_symlink()
            and not subjects.is_relative_to(directory), "Subjects directory must be fresh")
    subjects.mkdir()
    stage = extract_archive(directory/archive_name, subjects/"stage", True)
    plugin = stage/"plugins/branchmint"
    bundle = plugin/"branchmint.mcpb"
    require(sha_sidecar(bundle)==receipt.get("bundle_sha256") and bundle.stat().st_size==receipt.get("bundle_size"),
            "Final embedded MCPB digest mismatch")
    catalog = json.loads(read_small(stage/".claude-plugin/marketplace.json"))
    require(catalog==U.catalog("./plugins/branchmint", expected_context["version"]), "Final catalog mismatch")
    inner = extract_archive(bundle, subjects/"bundle", True)
    target_info = json.loads(read_small(inner/"TARGETS.json"))
    require(target_info.get("source_commit_label")==expected_context["source_commit"]
            and target_info.get("version")==expected_context["version"], "MCPB source/version mismatch")
    hashes = {name:digest(inner/name, U.MAX_FILE) for name in NATIVE_NAMES}
    require(target_info.get("native_sha256")==hashes
            and hashes["server/branchmint-macos-universal2"]==receipt.get("universal2_sha256")
            and read_small(inner/"SHA256SUMS").decode("ascii")=="".join(h+"  "+n+"\n" for n,h in hashes.items()),
            "MCPB native byte inventory mismatch")
    shutil.copyfile(directory/archive_name, subjects/archive_name)
    shutil.copyfile(bundle, subjects/"branchmint.mcpb")
    for name in NATIVE_NAMES:
        shutil.copyfile(inner/name, subjects/Path(name).name)
    require(digest(subjects/archive_name)==receipt["archive_sha256"] and digest(subjects/"branchmint.mcpb")==receipt["bundle_sha256"]
            and all(digest(subjects/Path(n).name,U.MAX_FILE)==h for n,h in hashes.items()), "Subject byte copy mismatch")
    print("Exact subject bytes verified; no attestation, publisher or OS signing claim")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    for action in ("receipt", "assemble", "verify-final"):
        p = sub.add_parser(action)
        for key in ("commit", "run-id", "attempt", "repository-id"):
            p.add_argument("--"+key, required=True)
        p.add_argument("--version", default=None, help="Defaults to reviewed source plugin manifest version")
        if action=="receipt":
            p.add_argument("--directory", required=True, type=Path)
            p.add_argument("--platform", required=True, choices=ARTIFACT_NAMES)
        elif action=="assemble":
            p.add_argument("--artifact-root", required=True, type=Path)
            p.add_argument("--scratch", required=True, type=Path)
            p.add_argument("--output", required=True, type=Path)
        else:
            p.add_argument("--directory", required=True, type=Path)
            p.add_argument("--subjects", required=True, type=Path)
    args = cli.parse_args()
    try:
        version = args.version or json.loads((HERE.parent/".claude-plugin/plugin.json").read_text(encoding="utf-8"))["version"]
        ctx=context(args.commit,args.run_id,args.attempt,args.repository_id,version)
        if args.action=="receipt":
            write_receipt(args.directory,ctx,args.platform)
        elif args.action=="assemble":
            assemble(args.artifact_root,args.scratch,args.output,ctx)
        else:
            public_attestation_context(ctx)
            verify_final(args.directory,args.subjects,ctx)
    except (ValueError,OSError,TypeError,KeyError,UnicodeError,RuntimeError,subprocess.CalledProcessError,tarfile.TarError,zipfile.BadZipFile) as exc:
        cli.exit(1,str(exc)+"\n")


if __name__=="__main__":
    main()
