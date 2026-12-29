//! Linux runtime path qualification under a trusted local OS. Reject remote,
//! FUSE, unknown and unproven layered filesystems before path traversal.
//! This is not a sandbox, proof of physical block storage, or race-proof
//! filesystem access against a hostile same-user process or kernel.
use crate::Result;
use std::{
    collections::{BTreeSet, VecDeque},
    ffi::OsString,
    fs,
    io::Read,
    os::unix::ffi::OsStringExt,
    path::{Component, Path, PathBuf},
};

const MAX_MOUNTS: usize = 8192;
const MAX_MOUNTINFO: u64 = 2 * 1024 * 1024;
const MAX_COMPONENTS: usize = 1024;
const MAX_SYMLINKS: usize = 40;

#[derive(Debug)]
struct Mount {
    point: PathBuf,
    fs_type: String,
}
#[derive(Debug)]
pub struct LocalMounts {
    mounts: Vec<Mount>,
}
fn decode_mount_path(raw: &[u8]) -> Result<PathBuf> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\\' {
            if raw[i] == 0 {
                return Err("Invalid mountinfo path".into());
            }
            bytes.push(raw[i]);
            i += 1;
            continue;
        }
        let escaped = raw.get(i + 1..i + 4).ok_or("Truncated mountinfo escape")?;
        let value = match escaped {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => return Err("Unknown mountinfo path escape".into()),
        };
        bytes.push(value);
        i += 4;
    }
    let path = PathBuf::from(OsString::from_vec(bytes));
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Invalid absolute mountinfo path".into());
    }
    Ok(path)
}
fn local_type(kind: &str) -> bool {
    matches!(
        kind,
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "f2fs"
            | "zfs"
            | "tmpfs"
            | "erofs"
            | "squashfs"
    )
}
impl LocalMounts {
    /// Bounded kernel mount table. No subprocess, filesystem device probing,
    /// custom mount source, network, or dependency.
    pub fn load() -> Result<Self> {
        let mut bytes = Vec::new();
        fs::File::open("/proc/self/mountinfo")?
            .take(MAX_MOUNTINFO + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MOUNTINFO {
            return Err("Linux mount table exceeds qualification limit".into());
        }
        Self::parse(&bytes)
    }
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_MOUNTINFO {
            return Err("Linux mount table unavailable or oversized".into());
        }
        let mut mounts = Vec::new();
        let mut ids = BTreeSet::new();
        for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            if mounts.len() >= MAX_MOUNTS || line.len() > 256 * 1024 {
                return Err("Linux mount table entry limit".into());
            }
            let tokens: Vec<_> = line.split(|b| *b == b' ').collect();
            let delimiter = tokens
                .iter()
                .position(|v| *v == b"-")
                .ok_or("Invalid mountinfo separator")?;
            if delimiter < 6 || tokens.len() != delimiter + 4 || tokens.iter().any(|v| v.is_empty())
            {
                return Err("Invalid Linux mountinfo record".into());
            }
            let id = std::str::from_utf8(tokens[0])?.parse::<u64>()?;
            if !ids.insert(id)
                || std::str::from_utf8(tokens[1])?.parse::<u64>().is_err()
                || !tokens[2].contains(&b':')
            {
                return Err("Invalid Linux mountinfo identity".into());
            }
            // Validate escaped root too, but do not treat it as a host path.
            decode_mount_path(tokens[3])?;
            let point = decode_mount_path(tokens[4])?;
            let fs_type = std::str::from_utf8(tokens[delimiter + 1])?;
            if fs_type.is_empty() || fs_type.len() > 64 {
                return Err("Invalid Linux mount filesystem type".into());
            }
            mounts.push(Mount {
                point,
                fs_type: fs_type.into(),
            });
        }
        if !mounts.iter().any(|m| m.point == Path::new("/")) {
            return Err("Linux root mount unavailable".into());
        }
        // Longest component-aware prefix wins; duplicate mount targets are
        // checked only when encountered rather than rejecting unrelated paths.
        mounts.sort_by_key(|m| std::cmp::Reverse(m.point.components().count()));
        Ok(Self { mounts })
    }
    fn require_local(&self, path: &Path) -> Result<()> {
        let mut found = self.mounts.iter().filter(|m| path.starts_with(&m.point));
        let first = found.next().ok_or("No mount record for runtime path")?;
        if found.next().is_some_and(|m| m.point == first.point) {
            return Err("Ambiguous stacked runtime mount".into());
        }
        if !local_type(&first.fs_type) {
            if first.fs_type == "overlay" {
                return Err(
                    "Overlay runtime mount has no independently proven local backing layers".into(),
                );
            }
            return Err(
                "Runtime path is on an unsupported or potentially remote Linux filesystem".into(),
            );
        }
        Ok(())
    }
    /// Resolve each component without using canonicalize to cross an unchecked
    /// mount. Common local /bin or NVM symlinks are supported, but a link to a
    /// network/unknown mount is rejected before traversing that target.
    pub fn resolve_regular(&self, path: &Path) -> Result<PathBuf> {
        self.resolve(path, false)
    }
    /// Resolve a manager bundle root, rejecting nested mounts so the existing
    /// bounded fingerprint walk cannot enter another filesystem afterwards.
    pub fn resolve_bundle(&self, path: &Path) -> Result<PathBuf> {
        let root = self.resolve(path, true)?;
        if self
            .mounts
            .iter()
            .any(|m| m.point != root && m.point.starts_with(&root))
        {
            return Err("Nested mount inside installed manager bundle".into());
        }
        Ok(root)
    }
    fn resolve(&self, path: &Path, directory: bool) -> Result<PathBuf> {
        if !path.is_absolute() {
            return Err("Absolute local runtime path required".into());
        }
        let mut pending = parts(path)?;
        let mut current = PathBuf::from("/");
        let mut hops = 0;
        let mut processed = 0;
        self.require_local(&current)?;
        while let Some(part) = pending.pop_front() {
            processed += 1;
            if processed > MAX_COMPONENTS || pending.len() > MAX_COMPONENTS {
                return Err("Runtime path component limit".into());
            }
            match part {
                Part::Root => {
                    current = PathBuf::from("/");
                    self.require_local(&current)?;
                }
                Part::Parent => {
                    current.pop();
                    self.require_local(&current)?;
                }
                Part::Name(name) => {
                    let next = current.join(name);
                    self.require_local(&next)?;
                    let metadata = fs::symlink_metadata(&next)?;
                    if metadata.file_type().is_symlink() {
                        hops += 1;
                        if hops > MAX_SYMLINKS {
                            return Err("Runtime symlink traversal limit".into());
                        }
                        let target = parts(&fs::read_link(&next)?)?;
                        for component in target.into_iter().rev() {
                            pending.push_front(component);
                        }
                    } else {
                        if !pending.is_empty() && !metadata.is_dir() {
                            return Err("Non-directory runtime path component".into());
                        }
                        current = next;
                    }
                }
            }
        }
        self.require_local(&current)?;
        let m = fs::symlink_metadata(&current)?;
        if m.file_type().is_symlink() || if directory { !m.is_dir() } else { !m.is_file() } {
            return Err("Runtime path is not an exact regular file or bundle directory".into());
        }
        // The explicit walk resolves all components. Do not reopen the original
        // symlink path. The caller must use this returned path and requalify
        // before each existing hash/execute check.
        Ok(current)
    }
}
enum Part {
    Root,
    Parent,
    Name(OsString),
}
fn parts(path: &Path) -> Result<VecDeque<Part>> {
    let mut result = VecDeque::new();
    for part in path.components() {
        if result.len() >= MAX_COMPONENTS {
            return Err("Runtime path component limit".into());
        }
        match part {
            Component::RootDir => result.push_back(Part::Root),
            Component::CurDir => {}
            Component::ParentDir => result.push_back(Part::Parent),
            Component::Normal(name) => result.push_back(Part::Name(name.to_owned())),
            Component::Prefix(_) => return Err("Unsupported runtime path prefix".into()),
        }
    }
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    const TABLE: &[u8] = b"1 0 8:1 / / rw - ext4 /dev/sda rw\n2 1 0:2 / /home/remote rw - nfs server:/share rw\n3 1 8:2 / /home/local rw - xfs /dev/sdb rw\n4 1 0:3 / /home/with\\040space rw - tmpfs tmpfs rw\n5 1 0:4 / /layer rw - overlay overlay rw,lowerdir=/hidden\n";
    #[test]
    fn mountinfo_component_boundaries_unescape_and_remote_rejection() {
        let t = LocalMounts::parse(TABLE).unwrap();
        assert!(t.require_local(Path::new("/home/local/node")).is_ok());
        assert!(
            t.require_local(Path::new("/home/remote-other/node"))
                .is_ok()
        );
        assert!(t.require_local(Path::new("/home/with space/node")).is_ok());
        assert!(t.require_local(Path::new("/home/remote/node")).is_err());
        assert!(t.require_local(Path::new("/layer/bin/node")).is_err());
        let mut duplicate = TABLE.to_vec();
        duplicate.extend(b"6 1 0:5 / /home/local rw - fuse.sshfs host rw\n");
        let t = LocalMounts::parse(&duplicate).unwrap();
        assert!(t.require_local(Path::new("/home/local/bin/node")).is_err());
        assert!(LocalMounts::parse(b"1 0 8:1 / /bad\\200 rw - ext4 /dev/sda rw\n").is_err());
    }
    #[test]
    fn local_symlink_resolves_remote_target_never_traversed_nested_bundle_denied() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let local = root.join("node");
        fs::write(&local, b"fixture").unwrap();
        std::os::unix::fs::symlink("node", root.join("alias")).unwrap();
        std::os::unix::fs::symlink("/fake-remote/nonexistent", root.join("remote")).unwrap();
        let root_mount = format!(
            "1 0 8:1 / / rw - ext4 /dev/sda rw\n2 1 0:2 / /fake-remote rw - nfs server:/share rw\n3 1 0:3 / {}/nested rw - tmpfs tmpfs rw\n",
            root.display()
        );
        let table = LocalMounts::parse(root_mount.as_bytes()).unwrap();
        assert_eq!(table.resolve_regular(&root.join("alias")).unwrap(), local);
        assert!(
            table
                .resolve_regular(&root.join("remote"))
                .unwrap_err()
                .to_string()
                .contains("filesystem")
        );
        assert!(
            table
                .resolve_bundle(root)
                .unwrap_err()
                .to_string()
                .contains("Nested mount")
        );
        std::os::unix::fs::symlink("loop", root.join("loop")).unwrap();
        assert!(
            table
                .resolve_regular(&root.join("loop"))
                .unwrap_err()
                .to_string()
                .contains("symlink")
        );
    }
}
