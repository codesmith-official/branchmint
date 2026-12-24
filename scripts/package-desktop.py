"""Prepare a checksum-verified, unsigned native MCPB private pilot."""
from pathlib import Path
import hashlib, json, sys, zipfile
if len(sys.argv) not in (3,5) or (len(sys.argv)==5 and sys.argv[3]!="--platform"):
    raise SystemExit("Usage: python scripts/package-desktop.py VERIFIED_PLUGIN_DIR OUTPUT.mcpb [--platform PLATFORM]")
root=Path(sys.argv[1]).resolve(strict=True)
out=Path(sys.argv[2]).resolve()
if out.suffix!=".mcpb" or out.exists() or out.parent!=root.parent:
    raise SystemExit("Output must be a new .mcpb next to the verified package directory")
platform=sys.argv[4] if len(sys.argv)==5 else "windows-x64"
os_name=platform.split("-")[0]
if platform not in {"windows-x64","windows-arm64","macos-x64","macos-arm64","linux-x64","linux-arm64"}:
    raise SystemExit("Unsupported platform")
ext=".exe" if os_name=="windows" else ""
entry="server/branchmint"+ext
binary=root/"bin"/("branchmint-"+platform+ext)
digest=hashlib.sha256(binary.read_bytes()).hexdigest()
if digest!=(binary.parent/(binary.name+".sha256")).read_text().strip():
    raise SystemExit("Binary checksum mismatch")
platforms=json.loads((root/"PLATFORMS.json").read_text())
if platform not in platforms["platforms"]:
    raise SystemExit("Requested target not in verified release platform list")
version=json.loads((root/".claude-plugin"/"plugin.json").read_text())["version"]
manifest={
    "manifest_version":"0.3",
    "name":"branchmint",
    "icon":"icon.png",
    "display_name":"BranchMint by CodeSmith",
    "version":version,
    "description":"Local, branch-aware npm dependency reports and approval drafts ("+platform+" private pilot).",
    "author":{"name":"CodeSmith"},
    "repository":{"type":"git","url":"https://github.com/codesmith-official/branchmint-public.git"},
    "server":{"type":"binary","entry_point":entry,
              "mcp_config":{"command":"${__dirname}/"+entry,
                            "args":["mcp","--default","--workspace","${user_config.repo_path}","--project","${user_config.project_id}"]}},
    "compatibility":{"platforms":[{"windows":"win32","macos":"darwin","linux":"linux"}[os_name]]},
    "user_config":{
        "repo_path":{"type":"directory","title":"Local Git repository",
                     "description":"Select only the local repository you intend this extension to inspect.","required":True},
        "project_id":{"type":"string","title":"BranchMint project ID",
                      "description":"First register this exact repository and branch in the local portal. Enter its saved project ID.","required":True}},
    "tools_generated":True,
    "keywords":["dependencies","npm","git","local"]
}
with zipfile.ZipFile(out,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
    z.writestr("manifest.json",json.dumps(manifest,indent=2)+"\n")
    z.write(root/"assets/branchmint-logo.png", "icon.png")
    info=zipfile.ZipInfo(entry)
    info.create_system=3
    info.external_attr=0o100755 << 16
    z.writestr(info,binary.read_bytes(),compress_type=zipfile.ZIP_DEFLATED)
    z.writestr(entry+".sha256",digest+"\n")
    z.write(root/"docs"/"PILOT-INSTALL.md","PILOT-INSTALL.md")
    portal = root / "apps/portal/dist"
    index = portal / "index.html"
    z.write(index, "apps/portal/dist/index.html")
    for asset in sorted((portal / "assets").iterdir()):
        if not asset.is_file() or asset.is_symlink() or asset.suffix not in (".js", ".css", ".svg", ".woff2") or ".." in asset.name:
            raise SystemExit("Unexpected staged portal asset")
        z.write(asset, "apps/portal/dist/assets/" + asset.name)
    for notice in ("LICENSE","NOTICE","THIRD-PARTY-NOTICES.md","SECURITY.md"):
        if (root/notice).is_file():
            z.write(root/notice,notice)
with zipfile.ZipFile(out) as z:
    assert z.testzip() is None
    assert z.read("icon.png") == (root/"assets/branchmint-logo.png").read_bytes()
    assert hashlib.sha256(z.read(entry)).hexdigest()==digest
    for asset in [root / "apps/portal/dist/index.html", *(root / "apps/portal/dist/assets").iterdir()]:
        assert z.read(asset.relative_to(root).as_posix())==asset.read_bytes()
    for notice in ("LICENSE","NOTICE","THIRD-PARTY-NOTICES.md","SECURITY.md"):
        if (root/notice).is_file():
            assert z.read(notice)==(root/notice).read_bytes()
out.with_suffix(out.suffix+".sha256").write_text(hashlib.sha256(out.read_bytes()).hexdigest()+"\n",encoding="ascii")
print("Unsigned private MCPB:",out.name,out.stat().st_size,"bytes")
