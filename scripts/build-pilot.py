"""Create and exercise a native private pilot on the current runner."""
from pathlib import Path
import hashlib, json, os, shutil, subprocess, sys, tarfile, zipfile

root = Path(__file__).resolve().parents[1]
def run(*args):
    subprocess.run([str(a) for a in args], cwd=root, check=True)
def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()
def checksum(file):
    file.with_name(file.name + ".sha256").write_text(digest(file) + "\n", encoding="ascii")

platform = subprocess.check_output(["node", "-p", "({win32:'windows',darwin:'macos',linux:'linux'}[process.platform]||'unsupported')+'-'+process.arch"], text=True).strip()
if platform not in {"windows-x64", "windows-arm64", "macos-x64", "macos-arm64", "linux-x64", "linux-arm64"}:
    raise SystemExit("Unsupported native runner")
ext = ".exe" if platform.startswith("windows-") else ""
version = json.loads((root / ".claude-plugin/plugin.json").read_text())["version"]
manifests = ["package.json", "plugin.json", ".codex-plugin/plugin.json", "apps/portal/package.json"]
if any(version != json.loads((root / f).read_text())["version"] for f in manifests):
    raise SystemExit("Version mismatch")
# The source default catalog may independently point to a previously published
# distribution. package-release validates it and emits a self-contained catalog.

label = f"BranchMint-{version}-{platform}"
dist = root / "dist"
output, trusted, stage, extracted, desktop = [dist / n for n in ("ci-pilot","ci-native","ci-stage","ci-extracted","ci-desktop-extracted")]
intermediate = dist / (label + "-ci.mcpb")
for folder in (output, trusted, stage, extracted, desktop, intermediate):
    if folder.exists():
        raise SystemExit(f"Choose a fresh dist workspace: {folder.name} exists")
dist.mkdir(exist_ok=True)
if dist.resolve() != dist:
    raise SystemExit("Unexpected dist path")
output.mkdir()
trusted.mkdir()
binary = trusted / f"branchmint-{platform}{ext}"
shutil.copy2(root / "native/target/release" / f"branchmint-native{ext}", binary)
actual_version = subprocess.check_output([str(binary), "--version"], text=True).strip()
if actual_version != "BranchMint " + version:
    raise SystemExit("Native executable version mismatch; rebuild before packaging")
checksum(binary)
run("node", "scripts/package-release.mjs", trusted, stage, "--platform", platform)
catalog = json.loads((stage / ".claude-plugin/marketplace.json").read_text())
if (catalog.get("name") != "codesmith" or catalog.get("owner") != {"name": "CodeSmith"}
        or catalog.get("plugins") != [{"name": "branchmint", "source": "./",
            "description": "Local-first branch-aware dependency maintenance", "version": version}]):
    raise SystemExit("Staged archive marketplace must select its own exact native plugin")
archive = output / (label + (".zip" if ext else ".tar.gz"))
if ext:
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for file in sorted(stage.rglob("*")):
            if file.is_file():
                z.write(file, file.relative_to(stage))
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        z.extractall(extracted)
else:
    with tarfile.open(archive, "x:gz", compresslevel=6) as t:
        for file in sorted(stage.rglob("*")):
            if file.is_file():
                t.add(file, arcname=file.relative_to(stage).as_posix(), recursive=False)
    with tarfile.open(archive) as t:
        t.extractall(extracted, filter="data")
checksum(archive)
assert {str(f.relative_to(stage)): digest(f) for f in stage.rglob("*") if f.is_file()} == {str(f.relative_to(extracted)): digest(f) for f in extracted.rglob("*") if f.is_file()}
for legal in ("LICENSE", "THIRD-PARTY-NOTICES.md"):
    if not (root / legal).is_file() or (extracted / legal).read_bytes() != (root / legal).read_bytes():
        raise SystemExit("Missing or mismatched license/notice file: " + legal)
bash = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe" if ext else "bash"
run(bash, extracted / "scripts/branchmint-native.sh", "--version")
bundle = output / (label + ".mcpb")
run(sys.executable, "scripts/package-desktop.py", stage, intermediate, "--platform", platform)
shutil.copy2(intermediate, bundle)
checksum(bundle)
with zipfile.ZipFile(bundle) as z:
    assert z.testzip() is None
    z.extractall(desktop)
for legal in ("LICENSE", "THIRD-PARTY-NOTICES.md"):
    if (desktop / legal).read_bytes() != (root / legal).read_bytes():
        raise SystemExit("MCPB license/notice mismatch: " + legal)
if not ext:
    (desktop / "server/branchmint").chmod(0o755)
run("node", "native/pilot-smoke.mjs", extracted)
run("node", "native/pilot-smoke.mjs", extracted, desktop)
print("Verified packaged portal, launcher and Desktop MCP command on " + platform)
print("Private pilot files: " + str(output))
