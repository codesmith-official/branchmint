//! Strict read-only archive comparison for exact public synthetic qualification.
//! This module verifies bytes only. It cannot authenticate upstream metadata,
//! Git commits or installed runtime trust, create approvals, or extract files.
use crate::{Result, scan};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read},
};
use zip::{CompressionMethod, System, ZipArchive};

const BYTE_LIMIT: usize = 8 * 1024 * 1024;
const ENTRY_LIMIT: usize = 1000;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileProof {
    pub sha256: String,
    pub bytes: usize,
    pub executable: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArchiveManifest {
    pub files: BTreeMap<String, FileProof>,
    pub directories: BTreeSet<String>,
}
fn valid_path(raw: &[u8]) -> Result<&str> {
    let s = std::str::from_utf8(raw)?;
    let s = s.strip_suffix('/').unwrap_or(s);
    if s.is_empty()
        || s.len() > 1024
        || s.split('/').any(|p| {
            let upper = p.split('.').next().unwrap_or_default().to_ascii_uppercase();
            p.is_empty()
                || p == "."
                || p == ".."
                || p.len() > 255
                || p.ends_with(['.', ' '])
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._@+ -".contains(&b))
                || matches!(
                    upper.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                )
        })
    {
        return Err("Nonportable archive path".into());
    }
    Ok(s)
}
fn add_path(seen: &mut BTreeSet<String>, raw: &str) -> Result<()> {
    if !seen.insert(raw.to_ascii_lowercase()) {
        return Err("Duplicate or case-colliding archive entry".into());
    }
    Ok(())
}
impl ArchiveManifest {
    fn finish(mut self, implicit_dirs: bool) -> Result<Self> {
        if self.files.is_empty() {
            return Err("Empty package archive".into());
        }
        let mut aliases = BTreeMap::new();
        for path in self
            .files
            .keys()
            .cloned()
            .chain(self.directories.iter().cloned())
            .collect::<Vec<_>>()
        {
            for (i, _) in path
                .match_indices('/')
                .chain(std::iter::once((path.len(), "")))
            {
                let prefix = &path[..i];
                if aliases
                    .insert(prefix.to_ascii_lowercase(), prefix.to_owned())
                    .is_some_and(|old| old != prefix)
                {
                    return Err("Case-colliding archive ancestor".into());
                }
                if i < path.len() {
                    if self.files.contains_key(prefix) {
                        return Err("Archive file used as ancestor".into());
                    }
                    if implicit_dirs {
                        self.directories.insert(prefix.to_owned());
                    } else if !self.directories.contains(prefix) {
                        return Err("Missing explicit ZIP directory".into());
                    }
                }
            }
        }
        if self.files.keys().any(|p| self.directories.contains(p)) {
            return Err("File/directory archive conflict".into());
        }
        Ok(self)
    }
}
fn relative(path: &str, prefix: &str, dir: bool) -> Result<Option<String>> {
    if path == prefix
        || prefix
            .strip_prefix(path)
            .is_some_and(|s| s.starts_with('/'))
    {
        if dir {
            return Ok(None);
        }
        return Err("Archive root must be directory".into());
    }
    let rel = path
        .strip_prefix(prefix)
        .and_then(|s| s.strip_prefix('/'))
        .ok_or("Entry outside exact archive root")?;
    Ok(Some(rel.to_owned()))
}
fn file_proof(reader: impl Read, size: u64, mode: u32, total: &mut usize) -> Result<FileProof> {
    let size = usize::try_from(size)?;
    *total = total
        .checked_add(size)
        .ok_or("Archive expansion overflow")?;
    if *total > BYTE_LIMIT || mode & 0o7000 != 0 {
        return Err("Archive file mode/size limit".into());
    }
    let mut data = Vec::new();
    reader.take(size as u64 + 1).read_to_end(&mut data)?;
    if data.len() != size {
        return Err("Archive entry size mismatch".into());
    }
    Ok(FileProof {
        sha256: scan::hash(&data),
        bytes: size,
        executable: mode & 0o111 != 0,
    })
}
fn tar_manifest(data: &[u8]) -> Result<(ArchiveManifest, serde_json::Value)> {
    if data.len() > BYTE_LIMIT {
        return Err("Compressed archive exceeds limit".into());
    }
    let mut raw = Vec::new();
    flate2::read::MultiGzDecoder::new(data)
        .take(BYTE_LIMIT as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > BYTE_LIMIT
        || raw.len() < 1024
        || raw.len() % 512 != 0
        || !raw[raw.len() - 1024..].iter().all(|b| *b == 0)
    {
        return Err("Invalid/oversized TAR envelope".into());
    }
    let mut a = tar::Archive::new(Cursor::new(raw.as_slice()));
    let mut m = ArchiveManifest::default();
    let mut seen = BTreeSet::new();
    let mut total = 0;
    let mut package = None;
    for e in a.entries()?.raw(true) {
        let mut e = e?;
        let h = e.header();
        let u = h.as_ustar().ok_or("Only simple USTAR entries supported")?;
        // Read original unnormalized name fields; path_bytes may normalize backslashes.
        let hidden = |field: &[u8]| {
            field
                .iter()
                .position(|b| *b == 0)
                .is_some_and(|pos| field[pos..].iter().any(|b| *b != 0))
        };
        if u.name.contains(&b'\\')
            || u.prefix.contains(&b'\\')
            || hidden(&u.name)
            || hidden(&u.prefix)
            || u.linkname.iter().any(|b| *b != 0)
        {
            return Err("Unsafe TAR name/link metadata".into());
        }
        let dir = h.entry_type().is_dir();
        if !dir && !h.entry_type().is_file() {
            return Err("Unsupported TAR entry type".into());
        }
        let raw_path = h.path_bytes();
        if !dir && raw_path.ends_with(b"/") {
            return Err("Regular TAR entry has directory path".into());
        }
        let path = valid_path(raw_path.as_ref())?.to_owned();
        add_path(&mut seen, &path)?;
        if seen.len() > ENTRY_LIMIT {
            return Err("Archive entry limit".into());
        }
        let rel = relative(&path, "package", dir)?;
        let mode = h.mode()?;
        let size = e.size();
        if mode & 0o7000 != 0 {
            return Err("Privileged TAR mode".into());
        }
        if dir {
            if size != 0 {
                return Err("TAR directory contains data".into());
            }
            if let Some(rel) = rel {
                m.directories.insert(rel);
            }
        } else {
            let rel = rel.ok_or("Invalid archive file root")?;
            let f = if rel == "package.json" {
                if size > 64 * 1024 {
                    return Err("Package manifest exceeds limit".into());
                }
                let mut bytes = Vec::new();
                (&mut e).take(size + 1).read_to_end(&mut bytes)?;
                package = Some(crate::upgrade_pnpm::strict_json(&bytes)?);
                file_proof(bytes.as_slice(), size, mode, &mut total)?
            } else {
                file_proof(&mut e, size, mode, &mut total)?
            };
            m.files.insert(rel, f);
        }
    }
    let pos = usize::try_from(a.into_inner().position())?;
    if pos > raw.len() || raw[pos..].iter().any(|b| *b != 0) {
        return Err("Unexpected data after TAR archive end".into());
    }
    Ok((
        m.finish(true)?,
        package.ok_or("Missing exact archive package.json")?,
    ))
}
#[derive(Clone, Copy)]
enum ZipKind<'a> {
    Berry,
    Composer { commit: &'a str },
}
fn zip_manifest(data: &[u8], root: &str, kind: ZipKind<'_>) -> Result<ArchiveManifest> {
    if data.len() > BYTE_LIMIT {
        return Err("ZIP compressed limit".into());
    }
    valid_path(root.as_bytes())?;
    let mut z = ZipArchive::new(Cursor::new(data))?;
    let expected = match kind {
        ZipKind::Berry => &b""[..],
        ZipKind::Composer { commit } => commit.as_bytes(),
    };
    if z.offset() != 0
        || z.comment() != expected
        || z.len() > ENTRY_LIMIT + 2
        || z.has_duplicate_names()
    {
        return Err("Unsupported ZIP envelope or duplicate names".into());
    }
    // Bound end-of-central-directory record to the exact archive end. The
    // parser validates all actual header fields, paths, overlap and hidden local entries.
    let eocd = data
        .len()
        .checked_sub(22 + expected.len())
        .ok_or("Truncated ZIP")?;
    if data.get(eocd..eocd + 4) != Some(b"PK\x05\x06")
        || u16::from_le_bytes(data[eocd + 20..eocd + 22].try_into()?) as usize != expected.len()
    {
        return Err("Unexpected ZIP trailing data".into());
    }
    let cd_size = u32::from_le_bytes(data[eocd + 12..eocd + 16].try_into()?) as u64;
    let cd_pos = u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into()?) as u64;
    if cd_pos != z.central_directory_start() || cd_pos.checked_add(cd_size) != Some(eocd as u64) {
        return Err("Invalid ZIP central directory bounds".into());
    }
    z.validate_header_consistency()?;
    let mut m = ArchiveManifest::default();
    let mut seen = BTreeSet::new();
    let mut total = 0;
    let mut ranges = Vec::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        let dir = f.is_dir();
        if f.encrypted()
            || f.flags().is_using_data_descriptor()
            || f.is_symlink()
            || !f.comment_raw().is_empty()
            || f.name()?.as_bytes() != f.name_raw()
            || !matches!(
                f.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
        {
            return Err("Unsupported ZIP entry metadata".into());
        }
        let extra = f.extra_data();
        let mode = match kind {
            ZipKind::Berry => {
                if f.system() != System::Unix
                    || extra.is_some()
                    || f.extra_data_fields().next().is_some()
                {
                    return Err("Unsupported Berry cache ZIP metadata".into());
                }
                let mode = f.unix_mode().ok_or("Missing cache UNIX mode")?;
                if mode & 0o170000 != (if dir { 0o040000 } else { 0o100000 }) || mode & 0o7000 != 0
                {
                    return Err("ZIP nonregular/privileged entry".into());
                }
                mode
            }
            ZipKind::Composer { .. } => {
                let attr = if dir { 0x10 } else { 0 };
                let valid_time = extra
                    .as_ref()
                    .is_some_and(|x| x.len() == 9 && x[..5] == [0x55, 0x54, 5, 0, 1]);
                if f.system() != System::Dos
                    || f.external_attributes() != attr
                    || !valid_time
                    || f.extra_data_fields().count() != 1
                    || !f
                        .extra_data_fields()
                        .all(|x| matches!(x, zip::extra_fields::ExtraField::ExtendedTimestamp(_)))
                {
                    return Err("Unsupported Composer ZIP entry mode/metadata".into());
                }
                if dir { 0o755 } else { 0o644 }
            }
        };
        let name = valid_path(f.name_raw())?.to_owned();
        add_path(&mut seen, &name)?;
        let rel = relative(&name, root, dir)?;
        let start = f.header_start();
        let end = f
            .data_start()
            .ok_or("Missing ZIP entry data offset")?
            .checked_add(f.compressed_size())
            .ok_or("ZIP offset overflow")?;
        ranges.push((start, end));
        if dir {
            if f.size() != 0 || f.compressed_size() != 0 {
                return Err("ZIP directory contains data".into());
            }
            if let Some(rel) = rel {
                m.directories.insert(rel);
            }
        } else {
            if !f.is_file() {
                return Err("ZIP nonregular file".into());
            }
            let size = f.size();
            let proof = file_proof(&mut f, size, mode, &mut total)?;
            m.files.insert(rel.ok_or("Invalid ZIP file root")?, proof);
        }
    }
    // No unreviewed gaps between local entries or before the central directory.
    ranges.sort_unstable();
    let mut next = 0;
    for (start, end) in ranges {
        if start != next || end <= start {
            return Err("Hidden or overlapping ZIP bytes".into());
        }
        next = end;
    }
    if next != cd_pos
        || !seen.contains(&root.to_ascii_lowercase())
        || root
            .match_indices('/')
            .any(|(i, _)| !seen.contains(&root[..i].to_ascii_lowercase()))
    {
        return Err("Unreviewed ZIP local data or absent required root directory".into());
    }
    m.finish(false)
}
/// Validate source tarball identity, content and exact SHA512 before any Yarn
/// cache conversion. Caller must obtain independently authenticated metadata.
/// This is a byte-proof primitive, not an authorization or activation path.
pub fn verify_berry_tarball(
    name: &str,
    version: &str,
    sri: &str,
    tarball: &[u8],
) -> Result<ArchiveManifest> {
    if !crate::npm::package_name(name) || tarball.len() > BYTE_LIMIT {
        return Err("Invalid package/archive limit".into());
    }
    let expected = sri
        .strip_prefix("sha512-")
        .ok_or("Exact npm SHA512 SRI required")?;
    if STANDARD.decode(expected)? != Sha512::digest(tarball).as_slice() {
        return Err("Tarball SHA512 SRI mismatch".into());
    }
    let (manifest, package) = tar_manifest(tarball)?;
    // Tight first release: no unqualified transitive/optional/peer/vendor
    // graph, package lifecycle hooks, native builds or executable bin links.
    let exact = crate::npm::stable(version).is_some_and(|v| v.to_string() == version);
    if !exact
        || package.get("name").and_then(serde_json::Value::as_str) != Some(name)
        || package.get("version").and_then(serde_json::Value::as_str) != Some(version)
        || [
            "dependencies",
            "optionalDependencies",
            "peerDependencies",
            "peerDependenciesMeta",
            "bundleDependencies",
            "bundledDependencies",
            "bin",
            "os",
            "cpu",
            "libc",
        ]
        .iter()
        .any(|k| {
            package.get(*k).is_some_and(|v| match v {
                serde_json::Value::Object(o) => !o.is_empty(),
                serde_json::Value::Array(a) => !a.is_empty(),
                serde_json::Value::Null | serde_json::Value::Bool(false) => false,
                _ => true,
            })
        })
        || package.get("scripts").is_some_and(|s| {
            [
                "preinstall",
                "install",
                "postinstall",
                "prepare",
                "prepublish",
                "prepublishOnly",
            ]
            .iter()
            .any(|k| s.get(*k).is_some())
        })
        || manifest.files.keys().any(|p| {
            p.split('/')
                .any(|part| matches!(part, "node_modules" | "binding.gyp"))
        })
    {
        return Err("Package archive identity or unsupported graph/lifecycle content".into());
    }
    Ok(manifest)
}
/// Caller must obtain exact release SRI and exact cache checksum through the
/// existing independently authenticated/consented metadata and lock guards.
/// This comparison alone is not a runtime qualification or signature.
pub fn verify_berry_package(
    name: &str,
    version: &str,
    sri: &str,
    checksum: &str,
    tarball: &[u8],
    cache_zip: &[u8],
) -> Result<ArchiveManifest> {
    if cache_zip.len() > BYTE_LIMIT || checksum != format!("10c0/{:x}", Sha512::digest(cache_zip)) {
        return Err("Berry cache SHA512 mismatch".into());
    }
    let manifest = verify_berry_tarball(name, version, sri, tarball)?;
    if manifest != zip_manifest(cache_zip, &format!("node_modules/{name}"), ZipKind::Berry)? {
        return Err("Cache ZIP differs from independently verified npm tarball contents".into());
    }
    Ok(manifest)
}
/// Bounded archive shape/content read for explicitly trusted local cache.
/// This is NOT independent source/publisher authentication.
#[cfg(test)]
pub(crate) fn reviewed_local_composer_zip(
    commit: &str,
    root: &str,
    data: &[u8],
) -> Result<ArchiveManifest> {
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Exact commit required".into());
    }
    zip_manifest(data, root, ZipKind::Composer { commit })
}

/// Composer's official Git archive ZIP must match bytes independently obtained
/// from the exact verified Git commit/tree. The caller still owns that trust
/// proof (including export-ignore policy); a matching commit comment alone
/// is not authentication.
pub fn compare_composer_archives(
    commit: &str,
    official_root: &str,
    official: &[u8],
    independent: &[u8],
) -> Result<ArchiveManifest> {
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Exact lowercase Git commit required".into());
    }
    let kind = ZipKind::Composer { commit };
    let verified = zip_manifest(independent, "independently-verified", kind)?;
    if verified != zip_manifest(official, official_root, kind)? {
        return Err("Composer archive differs from independent Git-source bytes".into());
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Write,
        path::{Path, PathBuf},
    };
    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ap")
    }
    fn checksum(data: &[u8]) -> String {
        format!("10c0/{:x}", Sha512::digest(data))
    }
    #[test]
    fn actual_berry_zip_tar_lock_equivalence_and_tamper() {
        let root = fixtures().join("berry");
        let cases: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("evidence/verified-proof.json")).unwrap())
                .unwrap();
        for c in cases.as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let version = c["version"].as_str().unwrap();
            let phase = c["phase"].as_str().unwrap();
            let tar = fs::read(root.join(format!("tarballs/{name}-{version}.tgz"))).unwrap();
            let cache = root.join(phase).join("cache");
            let path = fs::read_dir(&cache)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .find(|p| {
                    p.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with(&format!("{name}-npm-{version}-"))
                })
                .unwrap();
            let zip = fs::read(path).unwrap();
            let expected = checksum(&zip);
            let sri = c["tar_sha512_sri"].as_str().unwrap();
            assert_eq!(scan::hash(&tar), c["tar_sha256"]);
            assert_eq!(
                expected,
                format!("10c0/{}", c["zip_sha512"].as_str().unwrap())
            );
            let lock = fs::read_to_string(root.join(phase).join("yarn.lock")).unwrap();
            assert!(lock.contains(&format!("  checksum: {expected}")));
            let found = verify_berry_package(name, version, sri, &expected, &tar, &zip).unwrap();
            assert_eq!(found.files.len(), c["files"].as_object().unwrap().len());
            for (name, v) in c["files"].as_object().unwrap() {
                let f = &found.files[name];
                assert_eq!(f.sha256, v["sha256"]);
                assert_eq!(f.bytes, v["bytes"].as_u64().unwrap() as usize);
                assert_eq!(f.executable, v["executable"].as_bool().unwrap());
            }
            let mut altered = zip.clone();
            let pos = altered.len() / 2;
            altered[pos] ^= 1;
            assert!(verify_berry_package(name, version, sri, &expected, &tar, &altered).is_err());
            // Recomputing the lock checksum cannot make changed ZIP bytes valid.
            assert!(
                verify_berry_package(name, version, sri, &checksum(&altered), &tar, &altered)
                    .is_err()
            );
            let mut trailing = zip.clone();
            trailing.push(0);
            assert!(
                verify_berry_package(name, version, sri, &checksum(&trailing), &tar, &trailing)
                    .is_err()
            );
            let needle = format!("node_modules/{name}/index.js");
            let mut smuggled = zip.clone();
            let pos = smuggled
                .windows(needle.len())
                .rposition(|w| w == needle.as_bytes())
                .unwrap()
                + needle.len()
                - 1;
            smuggled[pos] = b'x';
            assert!(
                verify_berry_package(name, version, sri, &checksum(&smuggled), &tar, &smuggled)
                    .is_err()
            );
        }
        let base = fs::read_dir(root.join("baseline/cache"))
            .unwrap()
            .map(|x| x.unwrap().path())
            .find(|x| {
                x.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("escape-string-regexp")
            })
            .unwrap();
        let candidate = root.join("candidate/cache").join(base.file_name().unwrap());
        assert_eq!(fs::read(base).unwrap(), fs::read(candidate).unwrap());
    }
    #[test]
    fn actual_berry_pair_binds_entire_exact_direct_graph_and_archive_proof() {
        use crate::alternative_node::upgrade::{
            self as alt, BerryArchive, BerryArchives, PublicProof, PublicProofs,
        };
        let root = fixtures().join("berry");
        let nr =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-node-2026-12-24");
        let metadata: crate::upgrade_pnpm::Catalog =
            serde_json::from_slice(&fs::read(nr.join("proofs.json")).unwrap()).unwrap();
        let proofs: PublicProofs = metadata
            .values()
            .map(|v| {
                let name = v["name"].as_str().unwrap();
                let version = v["version"].as_str().unwrap();
                (
                    (name.into(), version.into()),
                    PublicProof::from_exact_metadata(name, version, v).unwrap(),
                )
            })
            .collect();
        let mut owned = BTreeMap::new();
        for (name, version, phase) in [
            ("is-number", "6.0.0", "baseline"),
            ("is-number", "7.0.0", "candidate"),
            ("escape-string-regexp", "4.0.0", "baseline"),
        ] {
            let tar = fs::read(root.join(format!("tarballs/{name}-{version}.tgz"))).unwrap();
            let cache = fs::read_dir(root.join(phase).join("cache"))
                .unwrap()
                .map(|x| x.unwrap().path())
                .find(|x| {
                    x.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with(&format!("{name}-npm-{version}-"))
                })
                .unwrap();
            owned.insert(
                (name.to_owned(), version.to_owned()),
                (tar, fs::read(cache).unwrap()),
            );
        }
        let mut archives: BerryArchives<'_> = owned
            .iter()
            .map(|(k, (tar, cache))| {
                (
                    k.clone(),
                    BerryArchive {
                        tarball: tar,
                        cache_zip: cache,
                    },
                )
            })
            .collect();
        let m = fs::read(nr.join("yarn-berry/before-manifest.json")).unwrap();
        let nm = fs::read(nr.join("yarn-berry/after-manifest.json")).unwrap();
        let l = fs::read(root.join("baseline/yarn.lock")).unwrap();
        let nl = fs::read(root.join("candidate/yarn.lock")).unwrap();
        let change = crate::approval::Change {
            id: "dependencies:is-number".into(),
            category: "dependencies".into(),
            name: "is-number".into(),
            from: "6.0.0".into(),
            declared: "6.0.0".into(),
            target: "7.0.0".into(),
            update_type: "major".into(),
        };
        let delta = alt::verify_berry_archive_pair(
            (&m, &l),
            (&nm, &nl),
            std::slice::from_ref(&change),
            &proofs,
            &archives,
        )
        .unwrap();
        assert!(!delta.is_empty());
        let needle = String::from_utf8(nl.clone()).unwrap();
        let bogus = needle.replace("10c0/b4686d0d", "10c0/04686d0d");
        assert!(
            alt::verify_berry_archive_pair(
                (&m, &l),
                (&nm, bogus.as_bytes()),
                std::slice::from_ref(&change),
                &proofs,
                &archives
            )
            .is_err()
        );
        let key = ("escape-string-regexp".into(), "4.0.0".into());
        archives.remove(&key);
        assert!(
            alt::verify_berry_archive_pair(
                (&m, &l),
                (&nm, &nl),
                std::slice::from_ref(&change),
                &proofs,
                &archives
            )
            .is_err()
        );
        let (tar, zip) = owned.get(&key).unwrap();
        archives.insert(
            key.clone(),
            BerryArchive {
                tarball: tar,
                cache_zip: zip,
            },
        );
        let mut forged = proofs.clone();
        forged
            .get_mut(&key)
            .unwrap()
            .dependencies
            .insert("unapproved".into(), "1.0.0".into());
        assert!(
            alt::verify_berry_archive_pair(
                (&m, &l),
                (&nm, &nl),
                std::slice::from_ref(&change),
                &forged,
                &archives
            )
            .is_err()
        );
        // Old metadata-only verifier deliberately does not inherit archive authorization.
        assert!(
            alt::verify_pair(&m, &l, &nm, &nl, &[change], alt::Manager::Yarn, &proofs).is_err()
        );
    }
    #[test]
    fn actual_composer_official_zip_matches_independent_git_archive() {
        let root = fixtures().join("composer");
        let proof: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("proof/verified-archives.json")).unwrap())
                .unwrap();
        for (key, prefix) in [
            ("log-300", "php-fig-log-fe5ea30"),
            ("log-302", "php-fig-log-f16e1d5"),
            ("container-202", "php-fig-container-c71ecc5"),
        ] {
            let v = &proof[key];
            let commit = v["source_ref"].as_str().unwrap();
            let official =
                fs::read(root.join("archives").join(format!("{key}.official.zip"))).unwrap();
            let independent =
                fs::read(root.join("archives").join(format!("{key}.git-archive.zip"))).unwrap();
            assert_eq!(scan::hash(&official), v["verified_download_sha256"]);
            assert_eq!(
                scan::hash(&independent),
                v["independently_generated_archive_sha256"]
            );
            let m = compare_composer_archives(commit, prefix, &official, &independent).unwrap();
            assert_eq!(m.files.len(), v["files"].as_object().unwrap().len());
            for (name, proof) in v["files"].as_object().unwrap() {
                let f = &m.files[name];
                assert_eq!(f.sha256, proof["sha256"]);
                assert_eq!(f.bytes, proof["size"].as_u64().unwrap() as usize);
                assert!(!f.executable);
            }
            assert!(
                compare_composer_archives(&"0".repeat(40), prefix, &official, &independent)
                    .is_err()
            );
            assert!(
                compare_composer_archives(commit, "wrong-root", &official, &independent).is_err()
            );
        }
    }
    #[test]
    fn actual_composer_pair_binds_exact_approved_source_archives() {
        use crate::{
            composer::FixtureCatalog,
            composer_update::{self, ComposerArchive, ComposerArchives},
        };
        let root = fixtures().join("composer");
        let src =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/runtime-composer-2.11.4");
        let proof: FixtureCatalog =
            serde_json::from_slice(&fs::read(src.join("proofs.json")).unwrap()).unwrap();
        let mut owned = BTreeMap::new();
        for (key, name, v) in [
            ("log-300", "psr/log", "3.0.0"),
            ("log-302", "psr/log", "3.0.2"),
            ("container-202", "psr/container", "2.0.2"),
        ] {
            owned.insert(
                (name.to_owned(), v.to_owned()),
                (
                    fs::read(root.join("archives").join(format!("{key}.official.zip"))).unwrap(),
                    fs::read(root.join("archives").join(format!("{key}.git-archive.zip"))).unwrap(),
                ),
            );
        }
        let mut archives: ComposerArchives<'_> = owned
            .iter()
            .map(|(k, (a, b))| {
                (
                    k.clone(),
                    ComposerArchive {
                        official: a,
                        independent_git_archive: b,
                    },
                )
            })
            .collect();
        let m = fs::read(src.join("baseline-composer.json")).unwrap();
        let l = fs::read(src.join("baseline-composer.lock")).unwrap();
        let nm = fs::read(src.join("composer.json")).unwrap();
        let nl = fs::read(src.join("composer.lock")).unwrap();
        let changes = [crate::approval::Change {
            id: "composer:.:require:psr/log".into(),
            category: "require".into(),
            name: "psr/log".into(),
            from: "3.0.0".into(),
            declared: "3.0.0".into(),
            target: "3.0.2".into(),
            update_type: "patch".into(),
        }];
        let delta =
            composer_update::verify_archive_pair((&m, &l), (&nm, &nl), &changes, &proof, &archives)
                .unwrap();
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].after.as_deref(), Some("3.0.2"));
        let key = ("psr/container".into(), "2.0.2".into());
        archives.remove(&key);
        assert!(
            composer_update::verify_archive_pair((&m, &l), (&nm, &nl), &changes, &proof, &archives)
                .is_err()
        );
        let (wrong, other) = owned.get(&("psr/log".into(), "3.0.0".into())).unwrap();
        archives.insert(
            key,
            ComposerArchive {
                official: wrong,
                independent_git_archive: other,
            },
        );
        assert!(
            composer_update::verify_archive_pair((&m, &l), (&nm, &nl), &changes, &proof, &archives)
                .is_err()
        );
    }
    #[test]
    fn bounded_paths_and_archive_layout_refuse_aliases_and_links() {
        for raw in [
            "../evil",
            "a/../b",
            "/absolute",
            "a\\b",
            "CON.txt",
            "a/COM2",
            "a/.",
            "a/..",
            "a//b",
            "a/other:stream",
            "a/space ",
            "nul\0x",
        ] {
            assert!(valid_path(raw.as_bytes()).is_err(), "{raw}");
        }
        let mut seen = BTreeSet::new();
        add_path(&mut seen, "a/README.md").unwrap();
        assert!(add_path(&mut seen, "A/readme.md").is_err());
        let file = FileProof {
            sha256: "x".into(),
            bytes: 1,
            executable: false,
        };
        let m = ArchiveManifest {
            files: BTreeMap::from([("A/a".into(), file.clone()), ("a/b".into(), file.clone())]),
            directories: BTreeSet::new(),
        };
        assert!(m.finish(true).is_err());
        let m = ArchiveManifest {
            files: BTreeMap::from([("a".into(), file.clone()), ("a/b".into(), file)]),
            directories: BTreeSet::new(),
        };
        assert!(m.finish(true).is_err());
        for kind in [
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::GNUSparse,
        ] {
            let mut a = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_ustar();
            h.set_entry_type(kind);
            h.set_size(0);
            h.set_mode(0o644);
            h.set_path("package/unsafe").unwrap();
            h.set_cksum();
            a.append(&h, &[][..]).unwrap();
            let raw = a.into_inner().unwrap();
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(&raw).unwrap();
            let encoded = gz.finish().unwrap();
            assert!(tar_manifest(&encoded).is_err());
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&vec![0; BYTE_LIMIT + 1]).unwrap();
        assert!(tar_manifest(&gz.finish().unwrap()).is_err());
    }
}
