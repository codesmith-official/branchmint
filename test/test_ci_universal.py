"""Offline artifact pipeline tests. Fake binary headers are not host evidence."""
import importlib.util
import json
import tempfile
import unittest
import zipfile
import tarfile
import io
from pathlib import Path
import test_package_claude_universal as F

spec = importlib.util.spec_from_file_location("ci_universal", Path(__file__).resolve().parents[1]/"scripts/ci-universal.py")
CI = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CI)
U = CI.U

class Pipeline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="branchmint-ci-fixture-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.ctx = CI.context("a"*64, "123", "1", "456", "0.0.1")
        self.stages, self.uni, self.bins = F.fixture(self.root)

    def pilot(self, platform):
        d = self.root/"pilots"/(CI.ARTIFACT_NAMES[platform]+"-1")
        d.mkdir(parents=True)
        archive, bundle = CI.artifact_label("0.0.1",platform)
        source = self.stages[platform]
        files = [p for p in source.rglob("*") if p.is_file()]
        if platform=="windows-x64":
            with zipfile.ZipFile(d/archive,"x") as z:
                for p in files:
                    U.zip_entry(z,p.relative_to(source).as_posix(),p.read_bytes())
        else:
            with tarfile.open(d/archive,"x:gz") as t:
                for p in files:
                    t.add(p,p.relative_to(source).as_posix(),recursive=False)
        F.write(d,bundle,b"synthetic desktop fixture")
        for n in (archive,bundle):
            F.write(d,n+".sha256",(CI.digest(d/n)+"\n").encode())
        CI.write_receipt(d,self.ctx,platform)
        return d

    def test_public_attestation_rejects_private_and_sha256(self):
        public=CI.context("a"*40,"123","1","1509762258","0.0.1")
        CI.public_attestation_context(public)
        for ctx in (self.ctx,{**public,"source_commit":"a"*64},{**public,"repository_id":"456"}):
            with self.assertRaisesRegex(ValueError,"Public attestation requires"):
                CI.public_attestation_context(ctx)

    def test_receipt_binds_bytes_and_context(self):
        d = self.pilot("linux-x64")
        archive,_ = CI.check_receipt(d,self.ctx,"linux-x64")
        extracted = CI.extract_archive(archive,self.root/"extracted",False,"bin/"+U.NAMES["linux-x64"])
        self.assertEqual(U.stage(extracted,"linux-x64")[1],self.bins["linux-x64"])
        for key,val in (("run_attempt","2"),("run_id","124"),("repository_id","789"),("source_commit","b"*64)):
            with self.assertRaisesRegex(ValueError,"receipt"):
                CI.check_receipt(d,{**self.ctx,key:val},"linux-x64")
        with archive.open("ab") as f:
            f.write(b"tampered")
        with self.assertRaisesRegex(ValueError,"receipt"):
            CI.check_receipt(d,self.ctx,"linux-x64")

    def test_missing_platform_and_mixed_attempt_rejected(self):
        self.pilot("windows-x64")
        with self.assertRaisesRegex(ValueError,"directory entries"):
            CI.assemble(self.root/"pilots",self.root/"scratch",self.root/"output", self.ctx)
        for p in ("linux-x64","macos-x64","macos-arm64"):
            self.pilot(p)
        d = self.root/"pilots"/(CI.ARTIFACT_NAMES["macos-arm64"]+"-1")
        r = json.loads((d/"BUILD-RECEIPT.json").read_bytes())
        r["run_attempt"]="2"
        (d/"BUILD-RECEIPT.json").write_bytes(U.json_bytes(r))
        with self.assertRaisesRegex(ValueError,"receipt"):
            CI.assemble(self.root/"pilots",self.root/"scratch",self.root/"output", self.ctx)
        self.assertFalse((self.root/"output").exists())

    def test_archive_traversal_and_duplicates(self):
        for i,names in enumerate((("../escape",),("valid","VALID"),("CON.txt",))):
            archive=self.root/f"unsafe-{i}.zip"
            with zipfile.ZipFile(archive,"x") as z:
                for name in names:
                    U.zip_entry(z,name,b"fixture")
            with self.assertRaises(ValueError):
                CI.extract_archive(archive,self.root/f"extracted-{i}",True)
        with self.assertRaises(ValueError):
            CI.safe_name("a\\b")
        self.assertFalse((self.root/"escape").exists())

    def test_linked_archive_members(self):
        archive=self.root/"linked.tar.gz"
        with tarfile.open(archive,"x:gz") as t:
            member=tarfile.TarInfo("link")
            member.type=tarfile.SYMTYPE
            member.linkname="../escape"
            t.addfile(member)
        with self.assertRaisesRegex(ValueError,"linked"):
            CI.extract_archive(archive,self.root/"linked",False)
        archive=self.root/"linked.zip"
        with zipfile.ZipFile(archive,"x") as z:
            info=zipfile.ZipInfo("link")
            info.create_system=3
            info.external_attr=0o120777<<16
            z.writestr(info,b"../escape")
        with self.assertRaisesRegex(ValueError,"linked"):
            CI.extract_archive(archive,self.root/"linked-zip",True)

    def test_final_subjects_exact_bytes_and_receipt(self):
        stage=self.root/"stage"
        b_hash,b_size=U.assemble(self.stages,self.uni,stage,self.ctx["source_commit"])
        out=self.root/"output"
        out.mkdir()
        archive=out/"BranchMint-0.0.1-claude-marketplace.zip"
        a_hash=CI.zip_stage(stage,archive)
        F.write(out,archive.name+".sha256",(a_hash+"\n").encode())
        receipt={"schema":1,**self.ctx,"archive":archive.name,"archive_sha256":a_hash,"bundle_sha256":b_hash,
                 "bundle_size":b_size,"universal2_sha256":CI.digest(self.uni)}
        F.write(out,"BUILD-RECEIPT.json",U.json_bytes(receipt))
        subjects=self.root/"subjects"
        CI.verify_final(out,subjects,self.ctx)
        self.assertEqual(CI.digest(subjects/"branchmint.mcpb"),b_hash)
        self.assertEqual((subjects/"branchmint-windows-x64.exe").read_bytes(),self.bins["windows-x64"])
        self.assertEqual((subjects/"branchmint-linux-x64").read_bytes(),self.bins["linux-x64"])
        self.assertEqual((subjects/"branchmint-macos-universal2").read_bytes(),self.uni.read_bytes())
        self.assertEqual(CI.digest(subjects/archive.name),a_hash)
        receipt["bundle_sha256"]="0"*64
        (out/"BUILD-RECEIPT.json").write_bytes(U.json_bytes(receipt))
        with self.assertRaisesRegex(ValueError,"MCPB digest"):
            CI.verify_final(out,self.root/"bad-subjects",self.ctx)

if __name__=="__main__":
    unittest.main()
