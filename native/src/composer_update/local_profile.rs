//! Dormant local Composer profile review. No tool execution or approval authority.
//! This descriptor is not strict archive provenance or a signed receipt.
use super::*;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewedFile {
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeProfile {
    pub php: ReviewedFile,
    pub phar: ReviewedFile,
    pub php_ini: Option<ReviewedFile>,
    pub php_version: String,
    pub composer_version: String,
    /// Digest of separately reviewed PHP configuration and extension inventory.
    pub runtime_inventory_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalProfile {
    pub source: Scope,
    pub source_digests: Digests,
    pub runtime: RuntimeProfile,
    pub changes: Vec<Change>,
    /// Names explicitly approved for public lookup (including unselected and
    /// potential transitive packages); not inferred from project contents.
    pub approved_public_names: BTreeSet<String>,
    pub registry: String,
}

fn sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn reviewed_file(f: &ReviewedFile) -> bool {
    f.path.is_absolute()
        && f.path.components().all(|c| {
            !matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
        && sha256(&f.sha256)
}
fn numeric_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.split('.').count() == 3
        && s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}
pub(super) fn profile_shape(p: &LocalProfile) -> Result<()> {
    if p.source.dirty
        || !p.source.repo.is_absolute()
        || p.source.checked_out.as_deref() != Some(&p.source.branch)
        || p.source.reference != format!("refs/heads/{}", p.source.branch)
        || p.source.branch.is_empty()
        || !matches!(p.source.commit.len(), 40 | 64)
        || !p
            .source
            .commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !sha256(&p.source_digests.manifest)
        || !p.source_digests.lock.as_deref().is_some_and(sha256)
        || p.registry != "https://repo.packagist.org/"
        || !reviewed_file(&p.runtime.php)
        || !reviewed_file(&p.runtime.phar)
        || p.runtime.php.path == p.runtime.phar.path
        || p.runtime.php.path.starts_with(&p.source.repo)
        || p.runtime.phar.path.starts_with(&p.source.repo)
        || p.runtime
            .php_ini
            .as_ref()
            .is_some_and(|f| !reviewed_file(f) || f.path.starts_with(&p.source.repo))
        || !numeric_version(&p.runtime.php_version)
        || p.runtime.composer_version != "2.11.4"
        || !sha256(&p.runtime.runtime_inventory_sha256)
        || p.approved_public_names.is_empty()
        || p.approved_public_names.len() > MAX_LOCK
        || !p
            .approved_public_names
            .iter()
            .all(|n| composer::package_name(n))
        || p.changes.len() != 1
    {
        return Err("Unsupported local Composer profile or source binding".into());
    }
    Ok(())
}
fn approved_catalog(p: &LocalProfile, proofs: &FixtureCatalog) -> Result<()> {
    if proofs
        .keys()
        .any(|name| !p.approved_public_names.contains(name))
    {
        return Err("Public Composer catalog includes an unapproved package name".into());
    }
    // Require exact metadata for all explicitly approved names. A large broad
    // metadata proof set isn't an invitation to look up extra names.
    if p.approved_public_names
        .iter()
        .any(|name| !proofs.contains_key(name))
    {
        return Err("Approved public Composer package lacks exact metadata".into());
    }
    Ok(())
}
fn approved_dependencies(p: &LocalProfile, index: &Index<'_>) -> Result<()> {
    for (name, entry) in index {
        if !p.approved_public_names.contains(name) {
            return Err("Local Composer scope includes an unapproved package".into());
        }
        for section in SECTIONS {
            for (dependency, _) in map(entry.meta, section)?.into_iter().flatten() {
                if !composer::upgrade_platform(dependency)
                    && !p.approved_public_names.contains(dependency)
                {
                    return Err("Local Composer metadata references an unapproved package".into());
                }
            }
        }
    }
    Ok(())
}
/// Pure, bounded review only. Caller must independently authenticate metadata
/// and consume separate consent before constructing the catalogue or invoking tools.
pub fn review(
    p: &LocalProfile,
    manifest: &[u8],
    lock: &[u8],
    proofs: &FixtureCatalog,
) -> Result<Vec<u8>> {
    profile_shape(p)?;
    if scan::hash(manifest) != p.source_digests.manifest
        || Some(scan::hash(lock)) != p.source_digests.lock
    {
        return Err("Local Composer snapshot changed".into());
    }
    approved_catalog(p, proofs)?;
    let m = object(manifest)?;
    let l = object(lock)?;
    let old = index(&l, proofs)?;
    approved_dependencies(p, &old)?;
    supported_manifest(&m)?;
    // The target may introduce a new transitive dependency. Its explicit name
    // must be approved before a future resolver is launched.
    let change = &p.changes[0];
    let target = proofs
        .get(&change.name)
        .and_then(|v| composer::upgrade_public_release(&change.name, &change.target, v))
        .ok_or("Missing exact independently authorized Composer target")?;
    for section in SECTIONS {
        for (dependency, _) in map(target, section)?.into_iter().flatten() {
            if !composer::upgrade_platform(dependency)
                && !p.approved_public_names.contains(dependency)
            {
                return Err(
                    "Approved Composer target introduces an unapproved dependency name".into(),
                );
            }
        }
    }
    prepare_manifest(manifest, lock, &p.changes, proofs)
}
/// The caller must not treat these semantic bytes as proof of network isolation,
/// runtime identity or publication provenance; this is only candidate review.
pub fn review_candidate(
    p: &LocalProfile,
    before: (&[u8], &[u8]),
    after: (&[u8], &[u8]),
    proofs: &FixtureCatalog,
) -> Result<Vec<LockDelta>> {
    review(p, before.0, before.1, proofs)?;
    let next = object(after.1)?;
    approved_dependencies(p, &index(&next, proofs)?)?;
    verify_pair(before.0, before.1, after.0, after.1, &p.changes, proofs)
}
/// One explicitly reviewed native local source. The archive hash pins the
/// user-reviewed local bytes, not independent publisher/source provenance.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalSource {
    pub name: String,
    pub version: String,
    pub source_url: String,
    pub dist_url: String,
    pub reference: String,
    pub cache_key: String,
    pub archive_sha256: String,
}

/// Narrow exact local catalog. A native Composer transport must only see
/// these explicit versions; full metadata documents remain verification inputs.
pub fn review_sources(
    p: &LocalProfile,
    proofs: &FixtureCatalog,
    sources: &[LocalSource],
    pair: (&[u8], &[u8]),
) -> Result<Vec<Value>> {
    review(p, pair.0, pair.1, proofs)?;
    if sources.is_empty() || sources.len() > MAX_LOCK {
        return Err("Invalid reviewed local source count".into());
    }
    let mut keys = BTreeSet::new();
    let mut cache_keys = BTreeSet::new();
    let names: BTreeSet<_> = sources.iter().map(|s| s.name.clone()).collect();
    if names != p.approved_public_names {
        return Err("Exact local source names differ from reviewed scope".into());
    }
    let mut releases = Vec::new();
    for s in sources {
        let version = composer::upgrade_public_release(
            &s.name,
            &s.version,
            proofs
                .get(&s.name)
                .ok_or("Unapproved local source package")?,
        )
        .ok_or("Unsupported local source release")?;
        let repo = s
            .source_url
            .strip_prefix("https://github.com/")
            .and_then(|p| p.strip_suffix(".git"))
            .ok_or("Canonical local public GitHub URL required")?;
        if s.reference.len() != 40
            || !s
                .reference
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || s.dist_url
                != format!(
                    "https://api.github.com/repos/{repo}/zipball/{}",
                    s.reference
                )
        {
            return Err("Canonical exact reviewed local source reference required".into());
        }
        if !keys.insert((s.name.clone(), s.version.clone()))
            || !cache_keys.insert((s.name.clone(), s.cache_key.clone()))
            || s.cache_key.len() != 40
            || !s
                .cache_key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !sha256(&s.archive_sha256)
            || version["source"]["url"] != s.source_url
            || version["dist"]["url"] != s.dist_url
            || version["source"]["reference"] != s.reference
            || version["dist"]["reference"] != s.reference
        {
            return Err("Source URL, release, cache key or local archive identity differs".into());
        }
        // Exact release metadata is already restricted to public stable GitHub
        // source/dist. All potential dependency names in this catalog must be
        // approved before exposing the native isolated resolver to it.
        for section in SECTIONS {
            for (dependency, _) in map(version, section)?.into_iter().flatten() {
                if !composer::upgrade_platform(dependency)
                    && !p.approved_public_names.contains(dependency)
                {
                    return Err("Reviewed local source references unapproved dependency".into());
                }
            }
        }
        // Project only the guard-reviewed lock fields for validation; retain
        // unmodified metadata for the native resolver (not a custom resolver).
        let mut projected = version.clone();
        projected
            .as_object_mut()
            .ok_or("Invalid local release")?
            .retain(|k, _| {
                matches!(
                    k.as_str(),
                    "name"
                        | "version"
                        | "source"
                        | "dist"
                        | "type"
                        | "require"
                        | "require-dev"
                        | "autoload"
                        | "autoload-dev"
                        | "replace"
                        | "provide"
                        | "conflict"
                        | "extra"
                        | "published-time"
                        | "bin"
                        | "scripts"
                        | "target-dir"
                        | "include-path"
                )
            });
        verified_package(&s.name, &projected, proofs)?;
        let mut native = version.clone();
        native
            .as_object_mut()
            .ok_or("Invalid local release")?
            .retain(|k, _| {
                matches!(
                    k.as_str(),
                    "name"
                        | "version"
                        | "version_normalized"
                        | "source"
                        | "dist"
                        | "type"
                        | "require"
                        | "require-dev"
                        | "suggest"
                        | "autoload"
                        | "autoload-dev"
                        | "notification-url"
                        | "license"
                        | "authors"
                        | "description"
                        | "homepage"
                        | "keywords"
                        | "support"
                        | "funding"
                        | "time"
                        | "published-time"
                        | "extra"
                        | "bin"
                        | "replace"
                        | "provide"
                        | "conflict"
                        | "target-dir"
                        | "include-path"
                        | "scripts"
                )
            });
        releases.push(native);
    }
    let l = object(pair.1)?;
    let old = index(&l, proofs)?;
    if old
        .iter()
        .any(|(n, e)| !keys.contains(&(n.clone(), e.version.to_owned())))
        || p.changes
            .iter()
            .any(|c| !keys.contains(&(c.name.clone(), c.target.clone())))
    {
        return Err("Original or selected release absent from exact local catalog".into());
    }
    Ok(releases)
}

pub fn review_candidate_sources(
    p: &LocalProfile,
    before: (&[u8], &[u8]),
    after: (&[u8], &[u8]),
    proofs: &FixtureCatalog,
    sources: &[LocalSource],
) -> Result<Vec<LockDelta>> {
    review_sources(p, proofs, sources, before)?;
    let delta = review_candidate(p, before, after, proofs)?;
    let l = object(after.1)?;
    if index(&l, proofs)?.iter().any(|(n, e)| {
        !sources
            .iter()
            .any(|s| &s.name == n && s.version == e.version)
    }) {
        return Err("Candidate includes an unreviewed local release".into());
    }
    Ok(delta)
}

/// Native Composer, not BranchMint, writes the exact selected declaration.
pub fn require_args(p: &LocalProfile) -> Result<Vec<String>> {
    let _ = update_args(p)?;
    let c = &p.changes[0];
    if !matches!(c.category.as_str(), "require" | "require-dev") {
        return Err("Unsupported selected direct category".into());
    }
    let mut args = vec![
        "require".into(),
        format!("{}:{}", c.name, c.target),
        "--no-update".into(),
        "--no-plugins".into(),
        "--no-scripts".into(),
        "--no-interaction".into(),
    ];
    if c.category == "require-dev" {
        args.push("--dev".into());
    }
    Ok(args)
}

/// Argument contract only. This does not spawn PHP or authorize execution.
/// Full process/network isolation and signed runtime/profile evidence are pending.
pub fn update_args(p: &LocalProfile) -> Result<Vec<String>> {
    profile_shape(p)?;
    let c = &p.changes[0];
    if !composer::package_name(&c.name)
        || !p.approved_public_names.contains(&c.name)
        || composer::upgrade_version(&c.target).is_none()
    {
        return Err("Invalid exact Composer update arguments".into());
    }
    Ok([
        "--no-interaction".into(),
        "--no-plugins".into(),
        "--no-scripts".into(),
        "update".into(),
        format!("{}:{}", c.name, c.target),
        "--with-dependencies".into(),
        "--minimal-changes".into(),
        "--no-install".into(),
        "--no-progress".into(),
    ]
    .to_vec())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fixture, raw};
    use super::*;
    fn profile(m: &[u8], l: &[u8], changes: Vec<Change>, proofs: &FixtureCatalog) -> LocalProfile {
        let outside = std::env::temp_dir();
        let file = |name: &str| ReviewedFile {
            path: outside.join(name),
            sha256: "a".repeat(64),
        };
        LocalProfile {
            source: Scope {
                repo: outside.join("composer-profile-fixture"),
                branch: "main".into(),
                reference: "refs/heads/main".into(),
                commit: "a".repeat(40),
                checked_out: Some("main".into()),
                dirty: false,
                upstream_remote: None,
            },
            source_digests: Digests {
                manifest: scan::hash(m),
                lock: Some(scan::hash(l)),
            },
            runtime: RuntimeProfile {
                php: file("fixture-php"),
                phar: file("fixture-composer.phar"),
                php_ini: Some(file("fixture-php.ini")),
                php_version: "8.4.1".into(),
                composer_version: "2.11.4".into(),
                runtime_inventory_sha256: "b".repeat(64),
            },
            changes,
            approved_public_names: proofs.keys().cloned().collect(),
            registry: "https://repo.packagist.org/".into(),
        }
    }
    #[test]
    fn exact_snapshot_target_and_candidate() {
        let (m, l, next, changes, proofs) = fixture();
        let (m, l, next) = (raw(&m), raw(&l), raw(&next));
        let p = profile(&m, &l, changes, &proofs);
        let prepared = review(&p, &m, &l, &proofs).unwrap();
        let delta = review_candidate(&p, (&m, &l), (&prepared, &next), &proofs).unwrap();
        assert_eq!(delta.len(), 3);
        assert_eq!(update_args(&p).unwrap()[4], "fixture/a:1.1.0");
    }
    #[test]
    fn refuse_unapproved_names_unsafe_configs_and_stale_source() {
        let (m, l, next, changes, proofs) = fixture();
        let (mut m, l, next) = (m, raw(&l), raw(&next));
        let mut p = profile(&raw(&m), &l, changes, &proofs);
        let prepared = review(&p, &raw(&m), &l, &proofs).unwrap();
        let mut bad = object(&next).unwrap();
        bad["packages"][0]["source"]["url"] = serde_json::json!("https://unexpected.invalid/a.git");
        assert!(review_candidate(&p, (&raw(&m), &l), (&prepared, &raw(&bad)), &proofs).is_err());
        p.approved_public_names.remove("fixture/new");
        assert!(review(&p, &raw(&m), &l, &proofs).is_err());
        let mut limited = proofs.clone();
        limited.remove("fixture/new");
        assert!(review(&p, &raw(&m), &l, &limited).is_err());
        p.approved_public_names.insert("fixture/new".into());
        m["repositories"] =
            serde_json::json!([{"type":"vcs","url":"https://unexpected.invalid/a"}]);
        assert!(review(&p, &raw(&m), &l, &proofs).is_err());
        p.source_digests.manifest = scan::hash(&raw(&m));
        assert!(review(&p, &raw(&m), &l, &proofs).is_err());
        p.runtime.php.path = p.source.repo.join("php");
        assert!(update_args(&p).is_err());
    }
}
