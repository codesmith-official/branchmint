//! Internal raw Berry archive proof storage and cache staging. Never accepts
//! browser-supplied proofs; production retrieval remains fail-closed.
use crate::{
    Result, alternative_node::upgrade as alt, approval::Change, repository, resolution::LockDelta,
    scan,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const RAW_LIMIT: usize = 4 * 1024 * 1024;
const CACHE_IGNORE: &[u8] = b"/.gitignore\n*.flock\n*.tmp\n";
#[derive(Clone)]
struct RawArchive {
    file: String,
    tar: Vec<u8>,
    zip: Vec<u8>,
}
#[derive(Clone)]
pub struct BerryBundle {
    metadata: alt::PublicProofs,
    archives: BTreeMap<(String, String), RawArchive>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredRow {
    name: String,
    version: String,
    proof: alt::PublicProof,
    file: String,
    tarball: String,
    cache_zip: String,
}
impl BerryBundle {
    fn verify_internal(&self) -> Result<()> {
        if self.metadata.is_empty()
            || self.metadata.len() > 40
            || self.metadata.keys().collect::<Vec<_>>() != self.archives.keys().collect::<Vec<_>>()
        {
            return Err("Berry proof keys differ from exact archive scope".into());
        }
        let mut total = 0usize;
        let mut files = BTreeSet::new();
        for (key, a) in &self.archives {
            total = total
                .checked_add(a.tar.len())
                .and_then(|n| n.checked_add(a.zip.len()))
                .ok_or("Berry raw proof size overflow")?;
            if total > RAW_LIMIT
                || a.file.len() > 240
                || !a.file.ends_with(".zip")
                || !a
                    .file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b))
                || !files.insert(a.file.to_ascii_lowercase())
            {
                return Err("Berry archive proof size/name limit".into());
            }
            let digest = format!("{:x}", Sha512::digest(&a.zip));
            if !a.file.ends_with(&format!("-{}.zip", &digest[..10])) {
                return Err("Berry cache filename does not bind verified ZIP checksum".into());
            }
            let p = &self.metadata[key];
            if p.unsupported_resolution_features || !p.dependencies.is_empty() {
                return Err("Unsupported Berry graph proof".into());
            }
            crate::archive_proof::verify_berry_package(
                &key.0,
                &key.1,
                &p.integrity,
                &format!("10c0/{digest}"),
                &a.tar,
                &a.zip,
            )?;
        }
        Ok(())
    }
    fn borrowed(&self) -> alt::BerryArchives<'_> {
        self.archives
            .iter()
            .map(|(k, a)| {
                (
                    k.clone(),
                    alt::BerryArchive {
                        tarball: &a.tar,
                        cache_zip: &a.zip,
                    },
                )
            })
            .collect()
    }
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        self.verify_internal()?;
        let rows = self
            .archives
            .iter()
            .map(|((n, v), a)| StoredRow {
                name: n.clone(),
                version: v.clone(),
                proof: self.metadata[&(n.clone(), v.clone())].clone(),
                file: a.file.clone(),
                tarball: STANDARD.encode(&a.tar),
                cache_zip: STANDARD.encode(&a.zip),
            })
            .collect::<Vec<_>>();
        let bytes = serde_json::to_vec(&rows)?;
        if bytes.len() > repository::LIMIT {
            return Err("Berry serialized proof exceeds signed artifact limit".into());
        }
        Ok(bytes)
    }
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > repository::LIMIT {
            return Err("Berry stored proof exceeds limit".into());
        }
        let rows: Vec<StoredRow> =
            serde_json::from_value(crate::upgrade_pnpm::strict_json(bytes)?)?;
        if rows.len() > 40 {
            return Err("Berry stored proof count limit".into());
        }
        let mut b = Self {
            metadata: BTreeMap::new(),
            archives: BTreeMap::new(),
        };
        for r in rows {
            let key = (r.name, r.version);
            let a = RawArchive {
                file: r.file,
                tar: STANDARD.decode(r.tarball)?,
                zip: STANDARD.decode(r.cache_zip)?,
            };
            if b.metadata.insert(key.clone(), r.proof).is_some()
                || b.archives.insert(key, a).is_some()
            {
                return Err("Duplicate Berry proof identity".into());
            }
        }
        b.verify_internal()?;
        Ok(b)
    }
    pub(super) fn len(&self) -> usize {
        self.metadata.len()
    }
    pub(super) fn prepare(&self, m: &[u8], l: &[u8], changes: &[Change]) -> Result<Vec<u8>> {
        alt::prepare_berry_archive_manifest(m, l, changes, &self.metadata, &self.borrowed())
    }
    pub(super) fn verify(
        &self,
        m: &[u8],
        l: &[u8],
        nm: &[u8],
        nl: &[u8],
        changes: &[Change],
    ) -> Result<Vec<LockDelta>> {
        self.verify_internal()?;
        alt::verify_berry_archive_pair((m, l), (nm, nl), changes, &self.metadata, &self.borrowed())
    }
    fn scope(&self, m: &[u8], l: &[u8]) -> Result<BTreeSet<(String, String)>> {
        alt::verify_berry_archive_root(m, l, &self.metadata, &self.borrowed())
    }
    pub(super) fn stage(&self, cwd: &Path, m: &[u8], l: &[u8]) -> Result<()> {
        let scope = self.scope(m, l)?;
        let cache = cwd.join(".yarn/cache");
        fs::create_dir(cwd.join(".yarn"))?;
        fs::create_dir(&cache)?;
        fs::write(cache.join(".gitignore"), CACHE_IGNORE)?;
        for key in scope {
            let a = &self.archives[&key];
            fs::write(cache.join(&a.file), &a.zip)?;
        }
        self.verify_cache(cwd, m, l)
    }
    pub(super) fn verify_cache(&self, cwd: &Path, m: &[u8], l: &[u8]) -> Result<()> {
        let scope = self.scope(m, l)?;
        let cache = cwd.join(".yarn/cache");
        if dunce::canonicalize(&cache)? != cache {
            return Err("Redirected Berry local cache".into());
        }
        let expected: BTreeMap<_, _> = scope
            .iter()
            .map(|k| {
                (
                    self.archives[k].file.clone(),
                    scan::hash(&self.archives[k].zip),
                )
            })
            .collect();
        let mut seen = BTreeSet::new();
        for item in fs::read_dir(&cache)? {
            let item = item?;
            let path = item.path();
            let name = item.file_name();
            let name = name.to_str().ok_or("Invalid cache filename")?;
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_file()
                || meta.file_type().is_symlink()
                || dunce::canonicalize(&path)? != path
                || meta.len() > RAW_LIMIT as u64
            {
                return Err("Unsafe Berry local cache artifact".into());
            }
            let bytes = fs::read(path)?;
            if name == ".gitignore" {
                if bytes != CACHE_IGNORE {
                    return Err("Unexpected Berry cache metadata".into());
                }
                continue;
            }
            let hash = expected
                .get(name)
                .ok_or("Unapproved Berry runtime cache entry")?;
            if scan::hash(&bytes) != *hash || !seen.insert(name.to_owned()) {
                return Err(
                    "Berry runtime cache bytes differ from authenticated archive proof".into(),
                );
            }
        }
        if seen.len() != expected.len() {
            return Err("Missing expected Berry runtime cache".into());
        }
        Ok(())
    }

    /// Bind newly produced Yarn cache ZIPs to independently acquired exact
    /// public source tarballs. Caller has validated the signed source scope.
    pub(super) fn live_phase(
        sources: &crate::registry::BerrySourceArchives,
        cwd: &Path,
        manifest: &[u8],
        lock: &[u8],
        keys: &BTreeSet<(String, String)>,
    ) -> Result<Self> {
        let cache = cwd.join(".yarn/cache");
        if dunce::canonicalize(&cache)? != cache {
            return Err("Redirected Berry fixture cache".into());
        }
        let mut b = Self {
            metadata: BTreeMap::new(),
            archives: BTreeMap::new(),
        };
        for (name, version) in keys {
            let key = (name.to_string(), version.to_string());
            let source = sources
                .get(&key)
                .ok_or("Missing independent exact Berry source")?;
            let prefix = format!("{name}-npm-{version}-");
            let mut candidate = None;
            for item in fs::read_dir(&cache)? {
                let item = item?;
                let file = item.file_name();
                let file = file.to_str().ok_or("Invalid Berry cache filename")?;
                if !file.starts_with(&prefix) {
                    continue;
                }
                let meta = fs::symlink_metadata(item.path())?;
                if candidate.is_some()
                    || !meta.is_file()
                    || meta.file_type().is_symlink()
                    || meta.len() > RAW_LIMIT as u64
                    || dunce::canonicalize(item.path())? != item.path()
                {
                    return Err("Unsafe or ambiguous Berry live cache ZIP".into());
                }
                let bytes = fs::read(item.path())?;
                if bytes.len() > RAW_LIMIT {
                    return Err("Oversized Berry live cache ZIP".into());
                }
                candidate = Some(RawArchive {
                    file: file.into(),
                    tar: source.tarball().to_vec(),
                    zip: bytes,
                });
            }
            let archive = candidate.ok_or("Missing actual Berry cache ZIP")?;
            if b.metadata
                .insert(key.clone(), source.proof().clone())
                .is_some()
                || b.archives.insert(key, archive).is_some()
            {
                return Err("Duplicate live Berry source identity".into());
            }
        }
        b.verify_internal()?;
        b.verify_cache(cwd, manifest, lock)?;
        Ok(b)
    }
    pub(super) fn combine_live(mut self, other: Self) -> Result<Self> {
        for (key, archive) in other.archives {
            let proof = other.metadata.get(&key).ok_or("Missing live Berry proof")?;
            if let Some(old) = self.archives.get(&key) {
                if old.file != archive.file
                    || old.tar != archive.tar
                    || old.zip != archive.zip
                    || self.metadata.get(&key) != Some(proof)
                {
                    return Err("Unselected Berry archive evidence changed".into());
                }
            } else {
                self.metadata.insert(key.clone(), proof.clone());
                self.archives.insert(key, archive);
            }
        }
        self.verify_internal()?;
        Ok(self)
    }
    #[cfg(test)]
    pub(super) fn captured(root: &Path, catalog: &crate::upgrade_pnpm::Catalog) -> Result<Self> {
        let mut b = Self {
            metadata: BTreeMap::new(),
            archives: BTreeMap::new(),
        };
        for (n, v, phase) in [
            ("is-number", "6.0.0", "baseline"),
            ("is-number", "7.0.0", "candidate"),
            ("escape-string-regexp", "4.0.0", "baseline"),
        ] {
            let proof = alt::PublicProof::from_exact_metadata(n, v, &catalog[&format!("{n}@{v}")])?;
            let tar = fs::read(root.join(format!("tarballs/{n}-{v}.tgz")))?;
            let mut files = fs::read_dir(root.join(phase).join("cache"))?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().is_some_and(|name| {
                        name.to_string_lossy().starts_with(&format!("{n}-npm-{v}-"))
                    })
                })
                .collect::<Vec<_>>();
            if files.len() != 1 {
                return Err("Unexpected captured Berry cache proof".into());
            }
            let path = files.pop().unwrap();
            let zip = fs::read(&path)?;
            let file = path.file_name().unwrap().to_str().unwrap().to_owned();
            let key = (n.to_owned(), v.to_owned());
            b.metadata.insert(key.clone(), proof);
            b.archives.insert(key, RawArchive { file, tar, zip });
        }
        b.verify_internal()?;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn berry_actual_cache_guard_rejects_extra_and_modified_zip() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let catalog: crate::upgrade_pnpm::Catalog = serde_json::from_slice(
            &fs::read(fixtures.join("runtime-node-2026-12-24/proofs.json")).unwrap(),
        )
        .unwrap();
        let bundle = BerryBundle::captured(
            &fixtures.join("archive-provenance-2026-12-24/berry"),
            &catalog,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cwd = dunce::canonicalize(dir.path()).unwrap();
        let root = fixtures.join("runtime-node-2026-12-24/yarn-berry");
        let m = fs::read(root.join("before-manifest.json")).unwrap();
        let l = fs::read(root.join("before-yarn.lock")).unwrap();
        bundle.stage(&cwd, &m, &l).unwrap();
        let cache = cwd.join(".yarn/cache");
        fs::write(cache.join("unapproved.zip"), b"foreign").unwrap();
        assert!(bundle.verify_cache(&cwd, &m, &l).is_err());
        fs::remove_file(cache.join("unapproved.zip")).unwrap();
        let zip = fs::read_dir(&cache)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("zip"))
            .unwrap();
        let mut bytes = fs::read(&zip).unwrap();
        bytes[0] ^= 1;
        fs::write(zip, bytes).unwrap();
        assert!(bundle.verify_cache(&cwd, &m, &l).is_err());
    }
    #[test]
    fn persisted_berry_archive_proof_roundtrip_and_tamper_rejected() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let catalog: crate::upgrade_pnpm::Catalog = serde_json::from_slice(
            &fs::read(fixtures.join("runtime-node-2026-12-24/proofs.json")).unwrap(),
        )
        .unwrap();
        let b = BerryBundle::captured(
            &fixtures.join("archive-provenance-2026-12-24/berry"),
            &catalog,
        )
        .unwrap();
        let bytes = b.encode().unwrap();
        assert_eq!(
            BerryBundle::decode(&bytes).unwrap().encode().unwrap(),
            bytes
        );
        let mut rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        rows[0]["file"] = "outside.zip".into();
        assert!(BerryBundle::decode(&serde_json::to_vec(&rows).unwrap()).is_err());
        let mut rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut zip = STANDARD
            .decode(rows[0]["cacheZip"].as_str().unwrap())
            .unwrap();
        zip[0] ^= 1;
        rows[0]["cacheZip"] = STANDARD.encode(zip).into();
        assert!(BerryBundle::decode(&serde_json::to_vec(&rows).unwrap()).is_err());
        let mut rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let first = rows[0].clone();
        rows.as_array_mut().unwrap().push(first);
        assert!(BerryBundle::decode(&serde_json::to_vec(&rows).unwrap()).is_err());
    }
}
