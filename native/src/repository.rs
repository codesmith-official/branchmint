use crate::Result;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use wait_timeout::ChildExt;

pub const LIMIT: usize = 8 * 1024 * 1024;

pub(crate) fn bounded<R: Read>(mut stream: R, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut block = [0; 8192];
    let mut oversized = false;
    loop {
        let n = stream.read(&mut block)?;
        if n == 0 {
            break;
        }
        if !oversized && data.len() + n <= limit {
            data.extend_from_slice(&block[..n]);
        } else {
            oversized = true;
        }
    }
    if oversized {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "Git output exceeded limit",
        ));
    }
    Ok(data)
}

fn git_internal(repo: &Path, args: &[&str], accept_no_match: bool) -> Result<Vec<u8>> {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
        ])
        .args(args);
    for (k, _) in env::vars_os() {
        let key = k.to_string_lossy().to_ascii_uppercase();
        if key.starts_with("GIT_") || key == "NODE_OPTIONS" {
            cmd.env_remove(k);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take().ok_or("missing stdout")?;
    let stderr = child.stderr.take().ok_or("missing stderr")?;
    let out_reader = thread::spawn(move || bounded(stdout, LIMIT));
    let err_reader = thread::spawn(move || bounded(stderr, 64 * 1024));
    let status = match child.wait_timeout(Duration::from_secs(30))? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Git command timed out".into());
        }
    };
    let out = out_reader
        .join()
        .map_err(|_| "Git output reader failed")??;
    let _err = err_reader.join().map_err(|_| "Git error reader failed")??;
    if !status.success() && !(accept_no_match && status.code() == Some(1) && out.is_empty()) {
        return Err(format!(
            "Git {} failed ({status})",
            args.first().unwrap_or(&"command")
        )
        .into());
    }
    Ok(out)
}

pub fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    git_internal(repo, args, false)
}
pub(crate) fn git_grep(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    if args.first() != Some(&"grep") {
        return Err("Expected Git grep command".into());
    }
    git_internal(repo, args, true)
}
fn git_text(repo: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(git(repo, args)?)?.trim().to_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scope {
    pub repo: PathBuf,
    pub branch: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub commit: String,
    pub checked_out: Option<String>,
    pub dirty: bool,
    pub upstream_remote: Option<String>,
}

pub fn scope(repo: &Path, branch: &str) -> Result<Scope> {
    if branch.is_empty()
        || branch.len() > 240
        || branch.starts_with('-')
        || branch.starts_with("refs/")
        || branch.contains('\0')
    {
        return Err("Choose an exact local branch".into());
    }
    let root = dunce::canonicalize(repo)?;
    let top = dunce::canonicalize(git_text(&root, &["rev-parse", "--show-toplevel"])?)?;
    if root != top {
        return Err("Choose the repository root".into());
    }
    let reference = format!("refs/heads/{branch}");
    git(&root, &["check-ref-format", &reference])?;
    let commit = git_text(
        &root,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{reference}^{{commit}}"),
        ],
    )?;
    if !matches!(commit.len(), 40 | 64)
        || !commit
            .bytes()
            .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase())
    {
        return Err("Invalid resolved commit".into());
    }
    let checked_out = git_text(&root, &["symbolic-ref", "--quiet", "--short", "HEAD"])
        .ok()
        .filter(|s| !s.is_empty());
    let dirty = !git_text(
        &root,
        &["status", "--porcelain", "--untracked-files=normal"],
    )?
    .is_empty();
    let upstream_remote = git_text(
        &root,
        &["config", "--get", &format!("branch.{branch}.remote")],
    )
    .ok()
    .filter(|s| !s.is_empty());
    Ok(Scope {
        repo: root,
        branch: branch.into(),
        reference,
        commit,
        checked_out,
        dirty,
        upstream_remote,
    })
}

pub fn branches(repo: &Path) -> Result<Vec<String>> {
    let root = dunce::canonicalize(repo)?;
    let top = dunce::canonicalize(git_text(&root, &["rev-parse", "--show-toplevel"])?)?;
    if root != top {
        return Err("Choose the repository root".into());
    }
    Ok(git_text(
        &root,
        &[
            "for-each-ref",
            "--format=%(refname:lstrip=2)",
            "refs/heads/",
        ],
    )?
    .lines()
    .map(str::to_owned)
    .collect())
}

const ROOT_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "bun.lock",
    "bun.lockb",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    "bunfig.toml",
    "Cargo.toml",
    "Cargo.lock",
];
fn check_filename(name: &str) -> Result<()> {
    if !ROOT_FILES.contains(&name) {
        return Err("Unsupported snapshot filename".into());
    }
    Ok(())
}

pub fn snapshot_has(scope: &Scope, name: &str, working: bool) -> Result<bool> {
    check_filename(name)?;
    if working {
        if scope.checked_out.as_deref() != Some(&scope.branch) {
            return Err("Working-tree mode requires the selected checked-out branch".into());
        }
        match fs::symlink_metadata(scope.repo.join(name)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    } else {
        // ls-tree succeeds with empty output for a missing path; errors fail closed.
        Ok(!git(&scope.repo, &["ls-tree", "-z", &scope.commit, "--", name])?.is_empty())
    }
}

pub fn snapshot_file(scope: &Scope, name: &str, working: bool) -> Result<Option<Vec<u8>>> {
    check_filename(name)?;
    if !snapshot_has(scope, name, working)? {
        return Ok(None);
    }
    if working {
        let file = scope.repo.join(name);
        let meta = fs::symlink_metadata(&file)?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() > LIMIT as u64
            || dunce::canonicalize(&file)? != file
        {
            return Err("Unsafe snapshot file".into());
        }
        let mut bytes = Vec::new();
        fs::File::open(file)?
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > LIMIT {
            return Err("Oversized snapshot file".into());
        }
        return Ok(Some(bytes));
    }
    let spec = format!("{}:{name}", scope.commit);
    let tree = git_text(&scope.repo, &["ls-tree", &scope.commit, "--", name])?;
    if !tree.starts_with("100644 blob ") && !tree.starts_with("100755 blob ") {
        return Err("Snapshot path is not a regular Git blob".into());
    }
    let size: usize = git_text(&scope.repo, &["cat-file", "-s", &spec])?.parse()?;
    if size > LIMIT {
        return Err("Oversized Git file".into());
    }
    let bytes = git(&scope.repo, &["cat-file", "blob", &spec])?;
    if bytes.len() != size {
        return Err("Git blob size mismatch".into());
    }
    Ok(Some(bytes))
}

/// Local committed availability is fresh only when every checkout of the
/// selected branch is clean and at the same commit, including linked worktrees.
pub fn notification_fresh(expected: &Scope) -> bool {
    fn check(expected: &Scope) -> Result<bool> {
        let current = scope(&expected.repo, &expected.branch)?;
        if current.commit != expected.commit {
            return Ok(false);
        }
        let raw = String::from_utf8(git(
            &current.repo,
            &["worktree", "list", "--porcelain", "-z"],
        )?)?;
        let mut found = vec![];
        let mut worktree = None;
        for field in raw.split('\0') {
            if let Some(path) = field.strip_prefix("worktree ") {
                worktree = Some(PathBuf::from(path));
            } else if field == format!("branch {}", current.reference) {
                found.push(worktree.clone().ok_or("Missing worktree path")?);
            } else if field.is_empty() {
                worktree = None;
            }
        }
        if current.checked_out.as_deref() == Some(&current.branch) && found.is_empty() {
            return Ok(false);
        }
        let common = |repo: &Path| -> Result<PathBuf> {
            Ok(dunce::canonicalize(git_text(
                repo,
                &["rev-parse", "--path-format=absolute", "--git-common-dir"],
            )?)?)
        };
        let root = common(&current.repo)?;
        for dir in found {
            let active = scope(&dir, &expected.branch)?;
            if active.checked_out.as_deref() != Some(expected.branch.as_str())
                || active.commit != expected.commit
                || active.dirty
                || common(&active.repo)? != root
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
    check(expected).unwrap_or(false)
}

/// Resolve "this repo / this branch" from a host-provided working directory.
/// A client must explicitly provide its workspace context; the server's own
/// installation directory is not assumed to be the user's selected project.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CurrentWorkspace {
    pub repo: PathBuf,
    pub branch: Option<String>,
    pub detached: bool,
    pub branches: Vec<String>,
}
pub fn current_workspace(working_dir: &Path) -> Result<CurrentWorkspace> {
    let working = dunce::canonicalize(working_dir)?;
    if !working.is_dir() {
        return Err("Workspace must be an actual directory".into());
    }
    let root = dunce::canonicalize(git_text(&working, &["rev-parse", "--show-toplevel"])?)?;
    let branch = git_text(&root, &["symbolic-ref", "--quiet", "--short", "HEAD"])
        .ok()
        .filter(|s| !s.is_empty());
    let branches = branches(&root)?;
    if let Some(b) = &branch
        && !branches.contains(b)
    {
        return Err("Current branch is not an existing local branch".into());
    }
    Ok(CurrentWorkspace {
        repo: root,
        detached: branch.is_none(),
        branch,
        branches,
    })
}

// Bounded, shared manifest inventory for nested ecosystem reports. Paths are
// derived from the selected commit, not an unbounded filesystem recursion.
pub(crate) const MANIFEST_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_MANIFEST_ROOTS: usize = 16;
const MAX_MANIFEST_DEPTH: usize = 8;
const MANIFEST_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    "bunfig.toml",
    "pnpm-workspace.yaml",
    "composer.json",
    "composer.lock",
    "packages.lock.json",
    "packages.config",
    "nuget.config",
    "Directory.Packages.props",
    "Directory.Build.props",
    "Directory.Build.targets",
];
fn excluded_directory(s: &str) -> bool {
    s.starts_with('.')
        || ["vendor", "node_modules", "dist", "build", "coverage"]
            .iter()
            .any(|name| s.eq_ignore_ascii_case(name))
}
fn dotnet_project(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [".csproj", ".fsproj", ".vbproj"]
        .iter()
        .any(|suffix| n.ends_with(suffix))
}
fn manifest_file(name: &str) -> bool {
    MANIFEST_FILES.contains(&name)
        || [
            "nuget.config",
            "Directory.Packages.props",
            "Directory.Build.props",
            "Directory.Build.targets",
            "packages.config",
        ]
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name))
        || dotnet_project(name)
        || (name.starts_with("packages.") && name.ends_with(".lock.json"))
}
fn reserved_windows_name(s: &str) -> bool {
    let base = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM", "LPT"].iter().any(|prefix| {
            base.strip_prefix(prefix)
                .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
        })
}
fn manifest_path_valid(path: &str) -> bool {
    if path.is_empty() || path.len() > 500 || path.contains(['\\', ':', '\0']) {
        return false;
    }
    let segments: Vec<_> = path.split('/').collect();
    if segments.len() > MAX_MANIFEST_DEPTH + 1
        || !segments.last().is_some_and(|s| {
            manifest_file(s)
                && !reserved_windows_name(s)
                && !s.ends_with(['.', ' '])
                && s.chars().all(|c| c.is_alphanumeric() || " ._-".contains(c))
        })
    {
        return false;
    }
    segments[..segments.len() - 1].iter().all(|s| {
        !s.is_empty()
            && !excluded_directory(s)
            && !reserved_windows_name(s)
            && !s.ends_with(['.', ' '])
            && s.chars().all(|c| c.is_alphanumeric() || " ._-".contains(c))
    })
}
pub(crate) fn manifest_path(root: &str, name: &str) -> String {
    if root == "." {
        name.to_owned()
    } else {
        format!("{root}/{name}")
    }
}
pub(crate) struct ManifestTree {
    files: std::collections::BTreeMap<String, bool>,
    pub npm_roots: Vec<String>,
    pub composer_roots: Vec<String>,
    pub nuget_projects: Vec<String>,
    pub warnings: Vec<String>,
}
impl ManifestTree {
    pub(crate) fn discover(scope: &Scope, working: bool) -> Result<Self> {
        use std::collections::{BTreeMap, BTreeSet};
        if working && scope.checked_out.as_deref() != Some(&scope.branch) {
            return Err("Working-tree mode requires the selected checked-out branch".into());
        }
        let mut warnings = Vec::new();
        let raw = match git(&scope.repo, &["ls-tree", "-r", "-z", &scope.commit]) {
            Ok(raw) => raw,
            Err(_) => {
                warnings.push("Nested manifest discovery could not complete within Git safety bounds; only root manifests were considered.".into());
                let mut args = vec!["ls-tree", "-z", &scope.commit, "--"];
                args.extend_from_slice(MANIFEST_FILES);
                git(&scope.repo, &args)?
            }
        };
        let mut files = BTreeMap::new();
        let mut npm = BTreeSet::new();
        let mut composer = BTreeSet::new();
        let mut nuget = BTreeSet::new();
        let mut skipped = false;
        for record in raw.split(|b| *b == 0).filter(|b| !b.is_empty()) {
            let Some(split) = record.iter().position(|b| *b == b'\t') else {
                return Err("Invalid Git tree record".into());
            };
            let Ok(path) = std::str::from_utf8(&record[split + 1..]) else {
                skipped = true;
                continue;
            };
            let base = path.rsplit('/').next().unwrap_or("");
            if !manifest_file(base) {
                continue;
            }
            // Generated/vendor paths are intentionally not project roots.
            if path
                .rsplit_once('/')
                .is_some_and(|(dir, _)| dir.split('/').any(excluded_directory))
            {
                continue;
            }
            if !manifest_path_valid(path) {
                skipped = true;
                continue;
            }
            let header = &record[..split];
            files.insert(
                path.to_owned(),
                header.starts_with(b"100644 blob ") || header.starts_with(b"100755 blob "),
            );
            let root = path
                .rsplit_once('/')
                .map(|(r, _)| r)
                .unwrap_or(".")
                .to_owned();
            if base == "package.json" {
                npm.insert(root);
            } else if base == "composer.json" {
                composer.insert(root);
            } else if dotnet_project(base) {
                nuget.insert(path.to_owned());
            }
        }
        if working {
            // Newly created root manifests are discoverable; nested roots remain
            // limited to the selected commit, never untracked directory crawls.
            for (name, set) in [("package.json", &mut npm), ("composer.json", &mut composer)] {
                if fs::symlink_metadata(scope.repo.join(name)).is_ok() {
                    set.insert(".".into());
                }
            }
        }
        if skipped {
            warnings.push(
                "Some manifest paths could not be safely discovered; coverage is incomplete."
                    .into(),
            );
        }
        let mut bounded = |set: BTreeSet<String>, label: &str| {
            if set.len() > MAX_MANIFEST_ROOTS {
                warnings.push(format!("More than {MAX_MANIFEST_ROOTS} {label} roots found; extra roots were not scanned."));
            }
            set.into_iter().take(MAX_MANIFEST_ROOTS).collect()
        };
        let npm_roots = bounded(npm, "Node");
        let composer_roots = bounded(composer, "Composer");
        let nuget_projects = bounded(nuget, "NuGet");
        Ok(Self {
            files,
            npm_roots,
            composer_roots,
            nuget_projects,
            warnings,
        })
    }
    pub(crate) fn nuget_sibling_count(&self, dir: &str) -> usize {
        self.files
            .keys()
            .filter(|p| {
                let (d, base) = p.rsplit_once('/').unwrap_or((".", p));
                d.eq_ignore_ascii_case(dir) && dotnet_project(base)
            })
            .count()
    }
    pub(crate) fn nuget_config_present(&self) -> bool {
        self.files.keys().any(|p| {
            let name = p.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
            matches!(
                name.as_str(),
                "nuget.config"
                    | "directory.packages.props"
                    | "directory.build.props"
                    | "directory.build.targets"
                    | "packages.config"
            )
        })
    }
    pub(crate) fn has(&self, scope: &Scope, path: &str, working: bool) -> Result<bool> {
        if !manifest_path_valid(path) {
            return Err("Unsafe manifest path".into());
        }
        if working {
            if scope.checked_out.as_deref() != Some(&scope.branch) {
                return Err("Working-tree branch mismatch".into());
            }
            match fs::symlink_metadata(scope.repo.join(path)) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e.into()),
            }
        } else {
            Ok(self.files.contains_key(path))
        }
    }
    pub(crate) fn read(
        &self,
        scope: &Scope,
        path: &str,
        working: bool,
        remaining: &mut usize,
    ) -> Result<Option<Vec<u8>>> {
        if !self.has(scope, path, working)? {
            return Ok(None);
        }
        if working {
            let file = scope.repo.join(path);
            let info = fs::symlink_metadata(&file)?;
            if !info.is_file()
                || info.file_type().is_symlink()
                || dunce::canonicalize(&file)? != file
                || info.len() > LIMIT as u64
                || info.len() > *remaining as u64
            {
                return Err("Unsafe or oversized manifest snapshot file".into());
            }
            let mut prefix = scope.repo.clone();
            let mut parts = path.split('/').peekable();
            while let Some(part) = parts.next() {
                prefix.push(part);
                if parts.peek().is_some() {
                    let info = fs::symlink_metadata(&prefix)?;
                    if !info.is_dir() || info.file_type().is_symlink() {
                        return Err("Unsafe manifest directory".into());
                    }
                }
            }
            let mut bytes = Vec::new();
            fs::File::open(file)?
                .take((LIMIT.min(*remaining) + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > LIMIT || bytes.len() > *remaining {
                return Err("Manifest scan byte limit exceeded".into());
            }
            *remaining -= bytes.len();
            return Ok(Some(bytes));
        }
        if self.files.get(path) != Some(&true) {
            return Err("Manifest path is not a regular Git blob".into());
        }
        let spec = format!("{}:{path}", scope.commit);
        let size: usize = git_text(&scope.repo, &["cat-file", "-s", &spec])?.parse()?;
        if size > LIMIT || size > *remaining {
            return Err("Manifest scan byte limit exceeded".into());
        }
        let bytes = git(&scope.repo, &["cat-file", "blob", &spec])?;
        if bytes.len() != size {
            return Err("Git blob size mismatch".into());
        }
        *remaining -= size;
        Ok(Some(bytes))
    }
    /// Registry config at any matching ancestor is relevant, including root.
    /// Only existence is inspected.
    pub(crate) fn ancestor_has(
        &self,
        scope: &Scope,
        root: &str,
        name: &str,
        working: bool,
    ) -> Result<bool> {
        if self.has(scope, name, working)? {
            return Ok(true);
        }
        if root == "." {
            return Ok(false);
        }
        let mut prefix = String::new();
        for segment in root.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(segment);
            if self.has(scope, &manifest_path(&prefix, name), working)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
