#!/usr/bin/env python3
"""Static CI preflight for the exact independently authenticated Rust core.
No Rust process. No downloads. No environment-supplied trust pins.
"""
import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path, PurePosixPath

SHA = "302bc369f652662906c1ebd24559196de0a3a095a77770332c8c05c6bc56c740"
EXE_PINS = {
    "bin/cargo": "f5feea24962b670205ff7e8d9d465e4a2444f8e5b741beb063d3060d09c40f7f",
    "bin/rustc": "4b5fa0c9e8728ad557ac46724cfeee63b8e5849dd3c3e93f9f21ff32967730df",
}
TARGET = "x86_64-unknown-linux-gnu"
LOCAL_FS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "tmpfs", "erofs", "squashfs"}
HERE = Path(__file__).resolve().parent.parent
PIN_FILE = HERE / "native/tests/fixtures/cargo-native-2026-12-29/rust-1.100.1-linux-x64-core.json"


def demand(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        demand(key not in result, "Duplicate Rust inventory field")
        result[key] = value
    return result


def digest_file(path, expected_bytes):
    m = path.lstat()
    demand(stat.S_ISREG(m.st_mode) and not path.is_symlink() and m.st_size == expected_bytes, "Rust core file type or size differs")
    demand(0 < expected_bytes <= 512 * 1024 * 1024, "Rust core file size outside bound")
    h = hashlib.sha256()
    count = 0
    with path.open("rb") as f:
        while block := f.read(1024 * 1024):
            count += len(block)
            demand(count <= expected_bytes, "Rust core file expanded during read")
            h.update(block)
    demand(count == expected_bytes and path.lstat().st_size == expected_bytes, "Rust core file size changed")
    return h.hexdigest()


def mount_table():
    def decode(raw):
        table = {b"040": b" ", b"011": b"\t", b"012": b"\n", b"134": b"\\"}
        out = bytearray()
        i = 0
        while i < len(raw):
            if raw[i] == 92:
                code = raw[i + 1:i + 4]
                demand(code in table, "Invalid mount escape")
                out.extend(table[code])
                i += 4
            else:
                demand(raw[i] != 0, "Invalid mount path")
                out.append(raw[i])
                i += 1
        p = Path(os.fsdecode(bytes(out)))
        demand(p.is_absolute() and ".." not in p.parts, "Invalid mount path")
        return p
    with open("/proc/self/mountinfo", "rb") as f:
        b = f.read(2 * 1024 * 1024 + 1)
    demand(0 < len(b) <= 2 * 1024 * 1024, "Mount table bound")
    lines = b.splitlines()
    demand(0 < len(lines) <= 8192, "Mount table record bound")
    mounts = []
    for line in lines:
        left, sep, right = line.partition(b" - ")
        a, z = left.split(), right.split()
        demand(sep and len(a) >= 6 and len(z) >= 3, "Malformed mount table")
        mounts.append((decode(a[4]), z[0].decode("ascii")))
    return mounts


def core_path_ok(name):
    p = PurePosixPath(name)
    if p.is_absolute() or len(name) > 512 or "\\" in name or "\0" in name or any(x in ("", ".", "..") for x in name.split("/")):
        return False
    if name in ("bin/cargo", "bin/rustc", "bin/rustdoc"):
        return True
    if len(p.parts) == 2 and p.parts[0] == "lib" and ".so" in p.parts[1]:
        return True
    return any(name.startswith(p) for p in (f"lib/rustlib/{TARGET}/bin/", f"lib/rustlib/{TARGET}/lib/", "libexec/"))


def check(root):
    demand(root.is_absolute() and root == Path(os.path.normpath(root)), "Absolute normalized core root required")
    mounts = mount_table()

    def require_local(path):
        found = [(len(point.parts), fs) for point, fs in mounts if path == point or path.is_relative_to(point)]
        demand(bool(found), "Missing runtime mount")
        max_depth = max(depth for depth, _ in found)
        deepest = [fs for depth, fs in found if depth == max_depth]
        demand(len(deepest) == 1 and deepest[0] in LOCAL_FS, "Unqualified or ambiguous Linux runtime filesystem")

    # Check local mount and directory type component by component before hashes.
    current = Path("/")
    require_local(current)
    for part in root.parts[1:]:
        current = current / part
        require_local(current)
        demand(stat.S_ISDIR(current.lstat().st_mode) and not current.is_symlink(), "Redirected runtime directory")
    demand(not any(m != root and m.is_relative_to(root) for m, _ in mounts), "Nested mount inside Rust core")
    demand(PIN_FILE.stat().st_size <= 256 * 1024 and not PIN_FILE.is_symlink(), "Core manifest bound")
    raw = PIN_FILE.read_bytes()
    demand(len(raw) <= 256 * 1024 and hashlib.sha256(raw).hexdigest() == SHA, "Unreviewed Rust core inventory")
    pins = json.loads(raw, object_pairs_hook=unique_object)
    demand(isinstance(pins, list) and len(pins) == 77, "Expected exact 77-file inventory")
    want = set()
    total = 0
    for row in pins:
        demand(isinstance(row, dict) and set(row) == {"path", "bytes", "sha256"}, "Invalid core inventory row")
        name, length, sha = row["path"], row["bytes"], row["sha256"]
        demand(isinstance(name, str) and core_path_ok(name) and name not in want, "Unsafe or duplicate core path")
        demand(type(length) is int and isinstance(sha, str) and re.fullmatch(r"[a-f0-9]{64}", sha), "Malformed core digest")
        total += length
        demand(total <= 1024 * 1024 * 1024, "Rust core inventory size exceeds bound")
        path = root.joinpath(*PurePosixPath(name).parts)
        # Root is local; nested mounts forbidden. Reject all member aliases.
        member_parent = root
        for part in PurePosixPath(name).parts[:-1]:
            member_parent /= part
            demand(not member_parent.is_symlink() and stat.S_ISDIR(member_parent.lstat().st_mode), "Redirected Rust core member parent")
        demand(digest_file(path, length) == sha, "Rust core byte hash differs")
        if name in EXE_PINS:
            demand(sha == EXE_PINS[name], "Exact Rust executable pin differs")
        want.add(name)
    demand(total == 610_663_871, "Unexpected exact Rust core logical total")
    actual = {"bin/cargo", "bin/rustc", "bin/rustdoc"}
    for entry in (root / "lib").iterdir():
        if ".so" in entry.name:
            demand(not entry.is_symlink() and entry.is_file(), "Unreviewed dynamic Rust library")
            actual.add("lib/" + entry.name)
    nodes = 0
    for rel in (f"lib/rustlib/{TARGET}/bin", f"lib/rustlib/{TARGET}/lib", "libexec"):
        stack = [(root / rel, 0)]
        while stack:
            parent, depth = stack.pop()
            demand(depth <= 16 and parent.is_dir() and not parent.is_symlink(), "Unsafe Rust core directory")
            for entry in parent.iterdir():
                nodes += 1
                demand(nodes <= 1024 and not entry.is_symlink(), "Rust core tree bound or redirected member")
                if entry.is_dir():
                    stack.append((entry, depth + 1))
                else:
                    name = entry.relative_to(root).as_posix()
                    demand(stat.S_ISREG(entry.lstat().st_mode) and core_path_ok(name) and name not in actual, "Unknown Rust core member")
                    actual.add(name)
    demand(actual == want, "Exact installed Rust core file set differs")
    print("CARGO_DIRECT_INDEPENDENT_RUNTIME_CORE_OK", SHA)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    check(args.root)
