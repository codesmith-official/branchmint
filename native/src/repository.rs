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
    "bun.lock",
    "bun.lockb",
    ".npmrc",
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
