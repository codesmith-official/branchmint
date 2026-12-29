//! Isolated committed-source copy for the approved update validator.
//! A snapshot is not an OS security sandbox; executing project scripts is
//! separately consent-gated in the future runner entrypoint.
use crate::{
    Result,
    repository::{self, LIMIT, Scope},
};
use std::{collections::BTreeSet, fs, io::Write, path::Path};

const MAX_FILES: usize = 5000;
const MAX_TOTAL: usize = 80 * 1024 * 1024;

pub fn safe_relative(p: &str) -> bool {
    if p.is_empty() || p.len() > 500 || p.starts_with('/') || p.contains(['\\', ':', '\0']) {
        return false;
    }
    p.split('/').all(|part| {
        let lower = part.to_ascii_lowercase();
        let base = lower.split('.').next().unwrap_or("");
        let reserved = matches!(base, "con" | "prn" | "aux" | "nul")
            || ((base.starts_with("com") || base.starts_with("lpt"))
                && base.len() == 4
                && matches!(base.as_bytes()[3], b'1'..=b'9'));
        !part.is_empty()
            && part != "."
            && part != ".."
            && lower != ".git"
            && !reserved
            && !part.ends_with(['.', ' '])
            && !part
                .chars()
                .any(|c| c.is_control() || "<>:\"|?*".contains(c))
    })
}
#[derive(Debug)]
struct Entry {
    path: String,
    oid: String,
    executable: bool,
}
fn entries(scope: &Scope, local_config: bool) -> Result<Vec<Entry>> {
    let tree = repository::git(
        &scope.repo,
        &["ls-tree", "-r", "-z", "--full-tree", &scope.commit],
    )?;
    let tree = String::from_utf8(tree)?;
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for row in tree.split_terminator('\0') {
        if rows.len() >= MAX_FILES {
            return Err("Validation snapshot exceeds file-count limit".into());
        }
        let (meta, path) = row.split_once('\t').ok_or("Invalid Git tree entry")?;
        let mut bits = meta.split(' ');
        let mode = bits.next().ok_or("Missing tree mode")?;
        let kind = bits.next().ok_or("Missing tree kind")?;
        let oid = bits.next().ok_or("Missing blob id")?;
        if bits.next().is_some()
            || !matches!(mode, "100644" | "100755")
            || kind != "blob"
            || !matches!(oid.len(), 40 | 64)
            || !oid
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(
                "Validation copy contains a submodule, symlink or unsupported entry".into(),
            );
        }
        if !safe_relative(path) || !seen.insert(path.to_lowercase()) {
            return Err("Unsafe or ambiguous validation file path".into());
        }
        // Local-registry validation stages separately reviewed root config.
        if local_config && path == ".npmrc" {
            continue;
        }
        if path
            .split('/')
            .any(|p| p.eq_ignore_ascii_case("node_modules") || p.eq_ignore_ascii_case(".npmrc"))
        {
            return Err("Tracked node_modules or npm configuration prevents validation".into());
        }
        rows.push(Entry {
            path: path.into(),
            oid: oid.into(),
            executable: mode == "100755",
        });
    }
    Ok(rows)
}
pub fn copy(scope: &Scope, dest: &Path) -> Result<usize> {
    copy_mode(scope, dest, false)
}
pub(crate) fn copy_for_local_npm(scope: &Scope, dest: &Path) -> Result<usize> {
    copy_mode(scope, dest, true)
}
fn copy_mode(scope: &Scope, dest: &Path, local_config: bool) -> Result<usize> {
    let current = repository::scope(&scope.repo, &scope.branch)?;
    if current.commit != scope.commit || current.reference != scope.reference {
        return Err("Selected branch moved or snapshot scope invalid".into());
    }
    let meta = fs::symlink_metadata(dest)?;
    if !meta.is_dir() || meta.file_type().is_symlink() || fs::read_dir(dest)?.next().is_some() {
        return Err("Validation destination must be a new empty real directory".into());
    }
    let dest = dunce::canonicalize(dest)?;
    let repo = dunce::canonicalize(&scope.repo)?;
    if dest.starts_with(&repo) {
        return Err("Validation destination cannot be inside source repository".into());
    }
    // Reject unsupported paths and collisions before writing any files.
    let rows = entries(scope, local_config)?;
    let mut total = 0usize;
    for row in &rows {
        let size = String::from_utf8(repository::git(&scope.repo, &["cat-file", "-s", &row.oid])?)?
            .trim()
            .parse::<usize>()?;
        total = total.checked_add(size).ok_or("Snapshot size overflow")?;
        if size > LIMIT || total > MAX_TOTAL {
            return Err("Validation snapshot file limit exceeded".into());
        }
        let bytes = repository::git(&scope.repo, &["cat-file", "blob", &row.oid])?;
        if bytes.len() != size {
            return Err("Git blob size mismatch".into());
        }
        let file = dest.join(&row.path);
        let parent = file.parent().ok_or("Invalid validation path")?;
        fs::create_dir_all(parent)?;
        if dunce::canonicalize(parent)? != parent {
            return Err("Unsafe validation directory".into());
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if row.executable { 0o700 } else { 0o600 });
        }
        #[cfg(not(unix))]
        {
            let _ = row.executable;
        }
        let mut output = options.open(file)?;
        output.write_all(&bytes)?;
    }
    Ok(rows.len())
}

/// Paths from the checked immutable source commit, using the same safety limits
/// as the isolated copy operation.
pub(crate) fn tracked_paths(scope: &Scope) -> Result<Vec<String>> {
    let current = repository::scope(&scope.repo, &scope.branch)?;
    if current.commit != scope.commit || current.reference != scope.reference {
        return Err("Selected branch moved".into());
    }
    Ok(entries(scope, false)?.into_iter().map(|e| e.path).collect())
}
pub(crate) fn source_bytes(scope: &Scope, path: &str) -> Result<Vec<u8>> {
    if !crate::impact::source_path(path) {
        return Err("Unsupported source path".into());
    }
    let current = repository::scope(&scope.repo, &scope.branch)?;
    if current.commit != scope.commit || current.reference != scope.reference {
        return Err("Selected branch moved".into());
    }
    let row = entries(scope, false)?
        .into_iter()
        .find(|e| e.path == path)
        .ok_or("Existing tracked source file required")?;
    let size = String::from_utf8(repository::git(&scope.repo, &["cat-file", "-s", &row.oid])?)?
        .trim()
        .parse::<usize>()?;
    if size > 131072 {
        return Err("Source file exceeds repair limit".into());
    }
    let bytes = repository::git(&scope.repo, &["cat-file", "blob", &row.oid])?;
    if bytes.len() != size || std::str::from_utf8(&bytes).is_err() || bytes.contains(&0) {
        return Err("Invalid source text".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unsafe_names() {
        for name in [
            "../x",
            "/tmp/x",
            "x/../../y",
            "C:/x",
            "x\\y",
            "a/.git/config",
            "a/CON.txt",
            "a/lpt1",
            "a/trailing.",
            "a/trailing ",
            "a/a?b",
            "a/\0b",
            "a//b",
        ] {
            assert!(!safe_relative(name), "{name}");
        }
        for name in [
            "src/index.js",
            "package-lock.json",
            "docs/readme.md",
            "a/normal.txt",
        ] {
            assert!(safe_relative(name), "{name}");
        }
    }
}
