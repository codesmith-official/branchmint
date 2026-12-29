//! Dormant acquisition of an exact independently reviewed local Cargo sparse
//! cache. No network, registry query, resolver, archive extraction, or execution.
//! Only a trusted signed-intent consumer can supply reviewed pins. The cache is
//! not publisher certification; native Cargo and independent proof remain required.
use crate::{Result, npm, scan, upgrade_pnpm::strict_json};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

pub const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
const CACHE: &str = "index.crates.io-1949cf8c6b5b557f";
const LIMIT: usize = 8 * 1024 * 1024;
const TOTAL: usize = 64 * 1024 * 1024;
const EXPANDED: usize = 64 * 1024 * 1024;
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct ArchivePin {
    pub name: String,
    pub version: String,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct IndexPin {
    pub name: String,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub registry: String,
    pub config_sha256: String,
    pub archives: Vec<ArchivePin>,
    pub indexes: Vec<IndexPin>,
}
fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
fn sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn stable(v: &str) -> bool {
    v.len() <= 32 && npm::stable(v).is_some_and(|x| x.to_string() == v)
}
fn sparse_path(name: &str) -> Result<PathBuf> {
    if !valid_name(name) {
        return Err("Unsupported Cargo crate name".into());
    }
    let part = match name.len() {
        1 => format!("1/{name}"),
        2 => format!("2/{name}"),
        3 => format!("3/{}/{name}", &name[..1]),
        _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
    };
    Ok(Path::new(".cache").join(part))
}
type Scope = BTreeSet<(String, String)>;
impl Profile {
    /// Compare the exact before/after selected scope derived from authenticated
    /// intent, not a caller-supplied arbitrary path or wildcard.
    pub fn validate(&self, expected: &Scope) -> Result<()> {
        if self.registry != REGISTRY
            || !sha(&self.config_sha256)
            || self.archives.is_empty()
            || self.archives.len() > 40
            || self.indexes.len() > 20
        {
            return Err("Unqualified Cargo source profile".into());
        }
        let mut a = BTreeSet::new();
        let mut names = BTreeSet::new();
        for p in &self.archives {
            if !valid_name(&p.name)
                || !stable(&p.version)
                || !sha(&p.sha256)
                || !a.insert((p.name.clone(), p.version.clone()))
            {
                return Err("Unsafe or duplicate Cargo archive pin".into());
            }
            names.insert(p.name.clone());
        }
        let mut n = BTreeSet::new();
        for p in &self.indexes {
            if !valid_name(&p.name) || !sha(&p.sha256) || !n.insert(p.name.clone()) {
                return Err("Unsafe or duplicate Cargo sparse index pin".into());
            }
        }
        if a != *expected || n != names {
            return Err("Cargo source profile differs from signed exact selected scope".into());
        }
        Ok(())
    }
    /// Stable digest signed together with the reviewed local runtime and source pair.
    pub fn fingerprint(&self, expected: &Scope) -> Result<String> {
        self.validate(expected)?;
        let mut canonical = self.clone();
        canonical.archives.sort();
        canonical.indexes.sort();
        Ok(scan::hash(&serde_json::to_vec(&(
            "cargo-local-cache-v1",
            canonical,
        ))?))
    }
}
fn read_pin(p: &Path, pin: &str) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(p)?;
    if !p.is_absolute()
        || !m.is_file()
        || m.file_type().is_symlink()
        || m.len() > LIMIT as u64
        || dunce::canonicalize(p)? != p
    {
        return Err("Unsafe Cargo cache asset path".into());
    }
    let mut b = Vec::new();
    fs::File::open(p)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut b)?;
    if b.len() > LIMIT || scan::hash(&b) != pin {
        return Err("Cargo cache asset differs from reviewed digest".into());
    }
    Ok(b)
}
fn verify_config(raw: &[u8]) -> Result<()> {
    if strict_json(raw)?
        != json!({"dl":"https://static.crates.io/crates","api":"https://crates.io"})
    {
        return Err("Unreviewed Cargo sparse registry configuration".into());
    }
    Ok(())
}
fn verify_index(raw: &[u8], name: &str, expected: &BTreeMap<&str, &str>) -> Result<()> {
    if raw.len() < 7 || !raw.starts_with(&[3, 2, 0, 0, 0]) || raw.last() != Some(&0) {
        return Err("Unsupported Cargo sparse cache generation".into());
    }
    let fields = raw[5..raw.len() - 1].split(|b| *b == 0).collect::<Vec<_>>();
    if fields.len() < 3
        || fields.len() % 2 != 1
        || !fields[0].starts_with(b"etag: ")
        || fields.len() > 10001
    {
        return Err("Invalid Cargo sparse cache record framing".into());
    }
    let mut seen = BTreeSet::new();
    let mut found = BTreeSet::new();
    for pair in fields[1..].chunks_exact(2) {
        let ver = std::str::from_utf8(pair[0])?;
        if ver.is_empty() || ver.len() > 128 || !seen.insert(ver) {
            return Err("Duplicate or invalid Cargo sparse record".into());
        }
        let row = strict_json(pair[1])?;
        if row["name"].as_str() != Some(name) || row["vers"].as_str() != Some(ver) {
            return Err("Cargo sparse record identity differs".into());
        }
        if let Some(pin) = expected.get(ver) {
            if row["cksum"].as_str() != Some(*pin) || row["yanked"] != false {
                return Err("Cargo exact reviewed index checksum or availability differs".into());
            }
            found.insert(ver);
        }
    }
    if found != expected.keys().copied().collect() {
        return Err("Exact reviewed Cargo version absent from sparse index".into());
    }
    Ok(())
}
fn verify_archive(raw: &[u8], pin: &ArchivePin) -> Result<()> {
    // Archive remains compressed; never extract here. Reject unexpected entry
    // types/paths/duplicate names, cap logical expansion before native Cargo.
    let mut a = tar::Archive::new(flate2::read::GzDecoder::new(raw).take((EXPANDED + 1) as u64));
    let root = format!("{}-{}", pin.name, pin.version);
    let mut paths = BTreeSet::new();
    let mut total = 0usize;
    let mut manifest = false;
    for entry in a.entries()? {
        let mut e = entry?;
        let path = e.path()?.into_owned();
        let mut c = path.components();
        if c.next() != Some(Component::Normal(std::ffi::OsStr::new(&root)))
            || c.any(|p| !matches!(p, Component::Normal(_)))
            || path.to_str().is_none_or(|p| {
                p.contains('\\')
                    || p.len() > 512
                    || p.split('/').any(|x| x.is_empty() || x == "." || x == "..")
            })
            || !paths.insert(path.clone())
            || paths.len() > 2000
        {
            return Err("Unsafe Cargo archive member path".into());
        }
        let kind = e.header().entry_type();
        if !(kind.is_file() || kind.is_dir()) {
            return Err("Unsupported Cargo archive member type".into());
        }
        let size = usize::try_from(e.size())?;
        total = total
            .checked_add(size)
            .ok_or("Cargo archive size overflow")?;
        if total > EXPANDED || size > LIMIT {
            return Err("Cargo archive expansion exceeds reviewed bounds".into());
        }
        if path == Path::new(&root).join("Cargo.toml") && kind.is_file() {
            let mut b = Vec::new();
            e.read_to_end(&mut b)?;
            let d: toml_edit::DocumentMut = std::str::from_utf8(&b)?.parse()?;
            let p = d
                .get("package")
                .and_then(toml_edit::Item::as_table)
                .ok_or("Missing archived Cargo package")?;
            if p.get("name").and_then(toml_edit::Item::as_str) != Some(pin.name.as_str())
                || p.get("version").and_then(toml_edit::Item::as_str) != Some(pin.version.as_str())
            {
                return Err("Cargo archive manifest identity differs".into());
            }
            manifest = true;
        }
    }
    if !manifest {
        return Err("Cargo archive lacks exact package manifest".into());
    }
    Ok(())
}
/// Materialize only exact approved files in a fresh isolated Cargo home. No
/// symlinks, credentials, config overrides, extracted cache or arbitrary files.
/// A fail during copying leaves only the disposable caller-owned job; never
/// retry automatically on uncertain outcomes.
pub fn acquire(
    profile: &Profile,
    expected: &Scope,
    source: &Path,
    destination: &Path,
) -> Result<String> {
    let id = profile.fingerprint(expected)?;
    if !source.is_absolute()
        || dunce::canonicalize(source)? != source
        || !source.is_dir()
        || !destination.is_absolute()
        || destination.starts_with(source)
        || source.starts_with(destination)
        || fs::symlink_metadata(destination).is_ok()
    {
        return Err("Fresh isolated Cargo cache destination required".into());
    }
    let parent = destination
        .parent()
        .ok_or("Missing cache destination parent")?;
    if dunce::canonicalize(parent)? != parent || !parent.is_dir() {
        return Err("Unsafe cache destination parent".into());
    }
    let idx = Path::new("registry/index").join(CACHE);
    let arc = Path::new("registry/cache").join(CACHE);
    let mut files = Vec::new();
    let mut total = 0usize;
    let mut take = |suffix: PathBuf, pin: &str| -> Result<Vec<u8>> {
        let b = read_pin(&source.join(&suffix), pin)?;
        total = total
            .checked_add(b.len())
            .ok_or("Cargo cache size overflow")?;
        if total > TOTAL {
            return Err("Cargo cache exceeds reviewed bounds".into());
        }
        Ok(b)
    };
    let suffix = idx.join("config.json");
    let data = take(suffix.clone(), &profile.config_sha256)?;
    verify_config(&data)?;
    files.push((suffix, data));
    for p in &profile.indexes {
        let suffix = idx.join(sparse_path(&p.name)?);
        let b = take(suffix.clone(), &p.sha256)?;
        let want = profile
            .archives
            .iter()
            .filter(|a| a.name == p.name)
            .map(|a| (a.version.as_str(), a.sha256.as_str()))
            .collect();
        verify_index(&b, &p.name, &want)?;
        files.push((suffix, b));
    }
    for p in &profile.archives {
        let suffix = arc.join(format!("{}-{}.crate", p.name, p.version));
        let b = take(suffix.clone(), &p.sha256)?;
        verify_archive(&b, p)?;
        files.push((suffix, b));
    }
    fs::create_dir(destination)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(destination, fs::Permissions::from_mode(0o700))?;
    }
    for (suffix, data) in files {
        let out = destination.join(suffix);
        fs::create_dir_all(out.parent().ok_or("Missing cache output parent")?)?;
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&out)?;
        f.write_all(&data)?;
        f.sync_all()?;
        if read_pin(&out, &scan::hash(&data))? != data {
            return Err("Copied Cargo cache readback differs".into());
        }
    }
    Ok(id)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> (Profile, Scope) {
        let p = Profile {
            registry: REGISTRY.into(),
            config_sha256: "1".repeat(64),
            archives: vec![ArchivePin {
                name: "base64".into(),
                version: "0.22.1".into(),
                sha256: "2".repeat(64),
            }],
            indexes: vec![IndexPin {
                name: "base64".into(),
                sha256: "3".repeat(64),
            }],
        };
        (p, BTreeSet::from([("base64".into(), "0.22.1".into())]))
    }
    #[test]
    fn refuses_wrong_scope_duplicate_and_path() {
        let (mut p, s) = sample();
        assert!(p.validate(&s).is_ok());
        assert!(p.validate(&Scope::new()).is_err());
        p.archives.push(p.archives[0].clone());
        assert!(p.validate(&s).is_err());
        let (mut p, s) = sample();
        p.indexes[0].name = "../path".into();
        assert!(p.validate(&s).is_err());
    }
    #[test]
    fn archive_manifest_and_member_type_fail_closed() {
        let (p, _) = sample();
        let pin = &p.archives[0];
        fn fixture(manifest: &[u8], symlink: bool) -> Vec<u8> {
            let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            let mut tar = tar::Builder::new(gzip);
            let mut h = tar::Header::new_gnu();
            h.set_size(manifest.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, "base64-0.22.1/Cargo.toml", manifest)
                .unwrap();
            if symlink {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_size(0);
                h.set_mode(0o777);
                h.set_link_name("/unexpected").unwrap();
                h.set_cksum();
                tar.append_data(&mut h, "base64-0.22.1/redirect", std::io::empty())
                    .unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap()
        }
        let good = br#"[package]
name="base64"
version="0.22.1"
"#;
        assert!(verify_archive(&fixture(good, false), pin).is_ok());
        assert!(verify_archive(&fixture(good, true), pin).is_err());
        assert!(
            verify_archive(
                &fixture(
                    br#"[package]
name="wrong"
version="0.22.1"
"#,
                    false
                ),
                pin
            )
            .is_err()
        );
    }
    #[test]
    fn exact_index_checksum_and_identity() {
        let pin = "2".repeat(64);
        let wanted = BTreeMap::from([("0.22.1", pin.as_str())]);
        let mut raw = vec![3, 2, 0, 0, 0];
        raw.extend_from_slice(
            format!(
                "etag: x\0{}\0{}\0",
                "0.22.1",
                json!({"name":"base64","vers":"0.22.1","cksum":pin,"yanked":false})
            )
            .as_bytes(),
        );
        assert!(verify_index(&raw, "base64", &wanted).is_ok());
        assert!(verify_index(&[3, 2, 0, 0, 0], "base64", &wanted).is_err());
        assert!(verify_index(&raw, "other", &wanted).is_err());
        assert!(verify_index(&raw, "base64", &BTreeMap::from([("0.22.1", "bad")])).is_err());
        assert!(
            verify_config(br#"{"dl":"https://evil.invalid","api":"https://crates.io"}"#).is_err()
        );
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod direct_fixture;
