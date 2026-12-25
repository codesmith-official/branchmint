"""Offline structural fixture tests. Synthetic PE/ELF/Mach headers cannot run."""
import importlib.util
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("universal", Path(__file__).resolve().parents[1]/"scripts/package-claude-universal.py")
U = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(U)
SOURCE = "a"*40


def synthetic_win():
    b=bytearray(512);b[:2]=b"MZ";struct.pack_into("<I",b,60,128);b[128:132]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",b,132,0x8664,1,0,0,0,240,2)
    struct.pack_into("<H",b,152,0x20b);return bytes(b)


def synthetic_linux():
    b=bytearray(128);b[:7]=b"\x7fELF\x02\x01\x01";struct.pack_into("<HH",b,16,3,62);return bytes(b)


def synthetic_mac(platform):
    b=bytearray(128);b[:4]=b"\xcf\xfa\xed\xfe";struct.pack_into("<III",b,4,U.MAC_CPU[platform],0,2)
    b[40:40+len(platform)]=platform.encode();return bytes(b)


def synthetic_fat(x64, arm):
    b=bytearray(1024);struct.pack_into(">II",b,0,0xcafebabe,2)
    struct.pack_into(">IIIII",b,8,U.MAC_CPU["macos-x64"],0,256,len(x64),8)
    struct.pack_into(">IIIII",b,28,U.MAC_CPU["macos-arm64"],0,512,len(arm),8)
    b[256:256+len(x64)]=x64;b[512:512+len(arm)]=arm;return bytes(b)


def write(root, name, data):
    f=root/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(data);return f


def set_binary(root, platform, data):
    name="bin/"+U.NAMES[platform];write(root,name,data)
    write(root,name+".sha256",(U.sha(data)+"\n").encode());write(root,"SHA256SUMS",(U.sha(data)+"  "+name+"\n").encode())


def set_universal(root, data):
    uni=write(root,"branchmint-macos-universal2",data)
    write(root,uni.name+".sha256",(U.sha(data)+"\n").encode());return uni


def fixture(root, win=None):
    # With an explicit tiny native Windows probe, this also supports one-session real host smoke.
    w=synthetic_win() if win is None else win
    binaries={"windows-x64":w,"linux-x64":synthetic_linux(),"macos-x64":synthetic_mac("macos-x64"),"macos-arm64":synthetic_mac("macos-arm64")}
    stages={p:root/p for p in U.NAMES}
    for p, s in stages.items():
        write(s,"PLATFORMS.json",U.json_bytes({"platforms":[p],"pilot":True}))
        write(s,".claude-plugin/plugin.json",U.json_bytes({"name":"branchmint","version":"0.0.1"}))
        write(s,".mcp.json",U.json_bytes({"mcpServers":{"branchmint":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/"+U.NAMES[p],"args":["host-mcp"]}}}))
        for n in U.REQUIRED:
            data=("synthetic fixture "+n).encode()
            if n.startswith("skills/"):
                skill=n.split("/")[1];data=(f"---\nname: {skill}\ndescription: Synthetic local smoke only\n---\n\nTest skill fixture, not production.\n").encode()
            write(s,n,data)
        write(s,"SECURITY.md",b"synthetic fixture, do not distribute")
        write(s,U.PORTAL+"/index-a1.js",b"// synthetic js")
        write(s,U.PORTAL+"/index-a1.css",b"/* synthetic css */")
        write(s,"private-fixture.txt",b"must not leak into combined package")
        set_binary(s,p,binaries[p])
    fat=synthetic_fat(binaries["macos-x64"],binaries["macos-arm64"])
    return stages,set_universal(root,fat),binaries


class Packaging(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="branchmint-universal-fixture-")
        self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name).resolve();self.stages,self.uni,self.bins=fixture(self.root);self.out=self.root/"marketplace"

    def build(self):
        return U.assemble(self.stages,self.uni,self.out,SOURCE)

    def test_success_exact_modes_no_shell_and_portal(self):
        h, size=self.build(); plugin=self.out/"plugins/branchmint"; bundle=plugin/"branchmint.mcpb"
        self.assertEqual(U.sha(bundle.read_bytes()),h);self.assertEqual(bundle.stat().st_size,size)
        outer=json.loads((self.out/".claude-plugin/marketplace.json").read_text());self.assertEqual(outer["plugins"][0]["source"],"./plugins/branchmint");self.assertEqual(outer["plugins"][0]["version"],"0.0.1")
        m=json.loads((plugin/".claude-plugin/plugin.json").read_text());self.assertEqual(m["mcpServers"],"./branchmint.mcpb");self.assertNotIn("userConfig",m)
        self.assertFalse((plugin/".mcp.json").exists());self.assertFalse((plugin/"private-fixture.txt").exists())
        for n in U.SKILLS:self.assertTrue((plugin/"skills"/n/"SKILL.md").is_file())
        with zipfile.ZipFile(bundle) as z:
            manifest=json.loads(z.read("manifest.json"));self.assertEqual(manifest["server"]["type"],"binary");self.assertNotIn("user_config",manifest)
            for os_name,n in (("win32","server/branchmint-windows-x64.exe"),("linux","server/branchmint-linux-x64"),("darwin","server/branchmint-macos-universal2")):
                self.assertEqual(manifest["server"]["mcp_config"]["platform_overrides"][os_name],{"command":"${__dirname}/"+n,"args":["host-mcp"]})
                self.assertEqual((z.getinfo(n).external_attr>>16)&0o777,0o755)
            self.assertEqual(z.read("server/branchmint-windows-x64.exe"),self.bins["windows-x64"])
            self.assertEqual(z.read("server/branchmint-linux-x64"),self.bins["linux-x64"])
            self.assertEqual(z.read("server/branchmint-macos-universal2"),self.uni.read_bytes())
            self.assertEqual(z.read(U.PORTAL+"/index-a1.js"),b"// synthetic js")
            self.assertNotIn("private-fixture.txt",z.namelist());self.assertIsNone(z.testzip())
        self.assertEqual(U.assemble(self.stages,self.uni,self.root/"second",SOURCE),(h,size))
        with self.assertRaises(ValueError):self.build()

    def test_private_sha256_source_label_is_not_public_pin(self):
        digest,size=U.assemble(self.stages,self.uni,self.out,"c"*64)
        self.assertTrue(size>0);self.assertEqual(U.sha((self.out/"plugins/branchmint/branchmint.mcpb").read_bytes()),digest)
        with self.assertRaises(ValueError):U.pinned_catalog("distribution/claude-v0.0.1","c"*64)

    def test_hash_mismatch(self):
        write(self.stages["linux-x64"],"bin/"+U.NAMES["linux-x64"]+".sha256",b"0"*64)
        with self.assertRaisesRegex(ValueError,"checksum mismatch"):self.build()
        self.assertFalse(self.out.exists())

    def test_wrong_native_cpu_even_with_valid_checksum(self):
        data=bytearray(self.bins["linux-x64"]);struct.pack_into("<H",data,18,183);set_binary(self.stages["linux-x64"],"linux-x64",data)
        with self.assertRaisesRegex(ValueError,"ELF x64"):self.build()
        self.assertFalse(self.out.exists())

    def test_universal_mismatch(self):
        bad=bytearray(self.uni.read_bytes());bad[512+70]^=1;set_universal(self.root,bad)
        with self.assertRaisesRegex(ValueError,"slice differs"):self.build()
        self.assertFalse(self.out.exists())

    def test_universal_overlap_or_missing_cpu(self):
        data=bytearray(self.uni.read_bytes());struct.pack_into(">I",data,36,256);set_universal(self.root,data)
        with self.assertRaisesRegex(ValueError,"Overlapping"):self.build()
        data=bytearray(synthetic_fat(self.bins["macos-x64"],self.bins["macos-arm64"]));struct.pack_into(">I",data,28,U.MAC_CPU["macos-x64"]);set_universal(self.root,data)
        with self.assertRaisesRegex(ValueError,"duplicate"):self.build()
        self.assertFalse(self.out.exists())

    def test_portal_index_crlf_mismatch_stays_fail_closed(self):
        name = "apps/portal/dist/index.html"
        for stage in self.stages.values():
            write(stage, name, b"<!doctype html>\n<html>\n")
        write(self.stages["windows-x64"], name, b"<!doctype html>\r\n<html>\r\n")
        with self.assertRaisesRegex(ValueError, r"windows-x64 vs linux-x64: apps/portal/dist/index\.html"):
            self.build()
        self.assertFalse(self.out.exists())

    def test_common_portal_must_match(self):
        write(self.stages["macos-arm64"],U.PORTAL+"/index-a1.js",b"different portal")
        with self.assertRaisesRegex(ValueError,"content differ"):self.build()
        self.assertFalse(self.out.exists())

    def test_mixed_version_or_wrong_manifest(self):
        write(self.stages["macos-arm64"],".claude-plugin/plugin.json",U.json_bytes({"name":"branchmint","version":"0.0.2"}))
        with self.assertRaisesRegex(ValueError,"versions differ"):self.build()
        write(self.stages["macos-arm64"],".claude-plugin/plugin.json",U.json_bytes({"name":"branchmint","version":"0.0.1"}))
        write(self.stages["macos-arm64"],".mcp.json",b'{}')
        with self.assertRaisesRegex(ValueError,"Wrong native launcher"):self.build()
        self.assertFalse(self.out.exists())

    def test_unknown_portal_file(self):
        write(self.stages["windows-x64"],U.PORTAL+"/secret.txt",b"fixture")
        with self.assertRaisesRegex(ValueError,"Unexpected portal asset"):self.build()
        self.assertFalse(self.out.exists())

    def test_no_writes_into_input_stage(self):
        inside=self.stages["windows-x64"]/"unexpected-output"
        with self.assertRaisesRegex(ValueError,"Do not write into an input stage"):
            U.assemble(self.stages,self.uni,inside,SOURCE)
        self.assertFalse(inside.exists())

    def test_pinned_catalog_shape(self):
        result=U.pinned_catalog("distribution/claude-v0.0.1","b"*40)
        self.assertEqual(result["plugins"][0]["version"],"0.0.1")
        self.assertEqual(result["plugins"][0]["source"],{"source":"git-subdir","url":"https://github.com/codesmith-official/branchmint.git","path":"plugins/branchmint","ref":"distribution/claude-v0.0.1","sha":"b"*40})
        for ref,commit in [("main","b"*40),("distribution/claude-v0..1","b"*40),("distribution/claude-v0.0.1","HEAD"),("distribution/claude-vnot-a-version","b"*40),("distribution/claude-v0.0.1","b"*64)]:
            with self.assertRaises(ValueError):U.pinned_catalog(ref,commit)


if __name__=="__main__":unittest.main()
