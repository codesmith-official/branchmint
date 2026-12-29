//! Reconstructed dormant narrow Composer source proof; must be independently retested.
use crate::{
    Result,
    archive_proof::{ArchiveManifest, FileProof},
    composer, scan,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use wait_timeout::ChildExt;
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_OBJECTS: usize = 1000;
const VERIFY_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceIdentity {
    owner: String,
    repository: String,
    commit: String,
}
fn lowercase_sha(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && !matches!(s, "." | "..")
        && !s.ends_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}
impl SourceIdentity {
    /// Full exact package document from the independently authenticated fixed-origin Packagist client.
    pub fn from_packagist(name: &str, version: &str, metadata: &Value) -> Result<Self> {
        let release = composer::upgrade_public_release(name, version, metadata)
            .ok_or("Exact stable Packagist release missing")?;
        let source = release["source"]["url"]
            .as_str()
            .ok_or("Missing source URL")?;
        let commit = release["source"]["reference"]
            .as_str()
            .ok_or("Missing Git reference")?;
        let repo = source
            .strip_prefix("https://github.com/")
            .and_then(|s| s.strip_suffix(".git"))
            .ok_or("Noncanonical public GitHub source")?;
        let (owner, repository) = repo.split_once('/').ok_or("Invalid GitHub source")?;
        if !component(owner)
            || !component(repository)
            || !lowercase_sha(commit)
            || release["dist"]["reference"] != commit
            || release["dist"]["url"]
                != format!("https://api.github.com/repos/{owner}/{repository}/zipball/{commit}")
            || release["dist"]["shasum"] != ""
        {
            return Err(
                "Unsupported Composer source/dist identity; no alternate URL accepted".into(),
            );
        }
        Ok(Self {
            owner: owner.into(),
            repository: repository.into(),
            commit: commit.into(),
        })
    }
    pub fn git_url(&self) -> String {
        format!("https://github.com/{}/{}.git", self.owner, self.repository)
    }
    /// Derived official codeload endpoint; do not follow arbitrary API redirects.
    pub fn archive_url(&self) -> String {
        format!(
            "https://codeload.github.com/{}/{}/legacy.zip/{}",
            self.owner, self.repository, self.commit
        )
    }
    fn archive_root(&self) -> String {
        format!("{}-{}-{}", self.owner, self.repository, &self.commit[..7])
    }
}
fn strict_path_component(s: &str) -> bool {
    component(s) && !s.eq_ignore_ascii_case(".git") && {
        let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
        !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !["COM", "LPT"].iter().any(|prefix| {
                stem.strip_prefix(prefix)
                    .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
            })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectKind {
    Commit,
    Tree,
    Blob,
}
impl ObjectKind {
    fn text(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
        }
    }
}
pub struct RawObjects {
    pub objects: BTreeMap<(ObjectKind, String), Vec<u8>>,
}
fn check_git(git: &Path, expected_git_sha256: &str) -> Result<()> {
    if !git.is_absolute()
        || git.canonicalize()? != git
        || !git.is_file()
        || git.metadata()?.len() > 64 * 1024 * 1024
        || scan::hash(&std::fs::read(git)?) != expected_git_sha256
    {
        return Err("Explicit trusted Git executable identity changed".into());
    }
    Ok(())
}
fn hash_git_command(git: &Path, repo: &Path) -> Command {
    let mut cmd = Command::new(git);
    cmd.current_dir(repo)
        .env_clear()
        .env("HOME", repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_DEFAULT_HASH", "sha1");
    cmd
}
/// Git Windows 2.56.1 strict tree hashing can crash outside any repository
/// on ordinary trees containing .gitattributes. Use an empty, no-template
/// SHA1 repository for strict object validation, never --literally or -w.
fn hash_repository(git: &Path, expected_git_sha256: &str) -> Result<tempfile::TempDir> {
    check_git(git, expected_git_sha256)?;
    let repo = tempfile::tempdir()?;
    let mut child = hash_git_command(git, repo.path())
        .args([
            "init",
            "--bare",
            "--object-format=sha1",
            "--template=",
            "-q",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let status = match child.wait_timeout(Duration::from_secs(10))? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Git hash context creation timeout".into());
        }
    };
    if !status.success() {
        return Err("Git hash context creation failed".into());
    }
    check_git(git, expected_git_sha256)?;
    Ok(repo)
}
fn git_hash(
    git: &Path,
    expected_git_sha256: &str,
    repo: &Path,
    kind: ObjectKind,
    raw: &[u8],
) -> Result<String> {
    check_git(git, expected_git_sha256)?;
    let mut child = hash_git_command(git, repo)
        .args(["hash-object", "-t", kind.text(), "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("Git hash stdin unavailable")?;
    let bytes = raw.to_vec();
    let writer = thread::spawn(move || stdin.write_all(&bytes));
    let out = child.stdout.take().ok_or("Git hash stdout unavailable")?;
    let reader = thread::spawn(move || crate::repository::bounded(out, 128));
    let status = match child.wait_timeout(Duration::from_secs(10))? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Git hash timeout".into());
        }
    };
    writer.join().map_err(|_| "Git object input failed")??;
    let result = String::from_utf8(
        reader
            .join()
            .map_err(|_| "Git object hash output failed")??,
    )?
    .trim()
    .to_owned();
    if !status.success()
        || !lowercase_sha(&result)
        || scan::hash(&std::fs::read(git)?) != expected_git_sha256
    {
        return Err("Git object hash failed".into());
    }
    Ok(result)
}
struct Verifier<'a> {
    git: &'a Path,
    git_sha: &'a str,
    hash_repo: &'a Path,
    objects: &'a RawObjects,
    deadline: Instant,
    used: BTreeSet<(ObjectKind, String)>,
    bytes: usize,
    entries: usize,
    files: BTreeMap<String, FileProof>,
    dirs: BTreeSet<String>,
    aliases: BTreeSet<String>,
    ignored: BTreeSet<String>,
}
impl Verifier<'_> {
    fn get(&mut self, kind: ObjectKind, id: &str) -> Result<Vec<u8>> {
        if Instant::now() >= self.deadline {
            return Err("Raw Git object verification deadline".into());
        }
        if !lowercase_sha(id) {
            return Err("Invalid Git object identity".into());
        }
        let key = (kind, id.to_owned());
        let raw = self
            .objects
            .objects
            .get(&key)
            .ok_or("Missing raw Git object")?;
        self.bytes = self
            .bytes
            .checked_add(raw.len())
            .ok_or("Object bytes overflow")?;
        if self.bytes > MAX_BYTES {
            return Err("Git object verification bytes exceed cap".into());
        }
        if git_hash(self.git, self.git_sha, self.hash_repo, kind, raw)? != id {
            return Err("Raw Git object hash mismatch".into());
        }
        self.used.insert(key);
        Ok(raw.clone())
    }
    fn walk(&mut self, tree: &str, prefix: &str, depth: usize) -> Result<()> {
        if depth > 24 {
            return Err("Git tree exceeds depth cap".into());
        }
        let raw = self.get(ObjectKind::Tree, tree)?;
        let mut at = 0usize;
        while at < raw.len() {
            self.entries += 1;
            if self.entries > MAX_OBJECTS {
                return Err("Git tree entry cap".into());
            }
            let end = raw[at..]
                .iter()
                .position(|&b| b == 0)
                .ok_or("Malformed raw tree entry")?
                + at;
            let head = std::str::from_utf8(&raw[at..end])?;
            let (mode, name) = head.split_once(' ').ok_or("Malformed raw Git mode/name")?;
            if !strict_path_component(name)
                || name.eq_ignore_ascii_case(".gitmodules")
                || name.eq_ignore_ascii_case(".gitattributes") && name != ".gitattributes"
            {
                return Err("Unsupported Git tree path".into());
            }
            let path = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            if path.len() > 500 || !self.aliases.insert(path.to_ascii_lowercase()) {
                return Err("Unsafe/colliding Git path".into());
            }
            let hash = raw
                .get(end + 1..end + 21)
                .ok_or("Truncated Git object hash")?;
            let id = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
            at = end + 21;
            match mode {
                "40000" => {
                    self.dirs.insert(path.clone());
                    self.walk(&id, &path, depth + 1)?;
                }
                "100644" => {
                    let blob = self.get(ObjectKind::Blob, &id)?;
                    if name == ".gitattributes" {
                        if !prefix.is_empty() {
                            return Err("Nested Git attributes unsupported".into());
                        }
                        for line in std::str::from_utf8(&blob)?.lines() {
                            let (target, rule) =
                                line.split_once(' ').ok_or("Unsupported export attribute")?;
                            if !matches!(target, ".gitattributes" | ".gitignore")
                                || rule != "export-ignore"
                                || !self.ignored.insert(target.to_owned())
                            {
                                return Err("Unsupported Git export rule".into());
                            }
                        }
                    }
                    self.files.insert(
                        path,
                        FileProof {
                            sha256: scan::hash(&blob),
                            bytes: blob.len(),
                            executable: false,
                        },
                    );
                }
                _ => {
                    return Err(
                        "Git executable, symlink, submodule or unknown mode unsupported".into(),
                    );
                }
            }
        }
        Ok(())
    }
}
pub fn verify_archive(
    identity: &SourceIdentity,
    git: &Path,
    git_sha256: &str,
    raw: &RawObjects,
    official: &[u8],
    independent: &[u8],
) -> Result<ArchiveManifest> {
    if raw.objects.is_empty()
        || raw.objects.len() > MAX_OBJECTS
        || raw
            .objects
            .values()
            .try_fold(0usize, |n, b| n.checked_add(b.len()))
            .is_none_or(|n| n > MAX_BYTES)
    {
        return Err("Raw object catalogue exceeds bounds".into());
    }
    let hash_repo = hash_repository(git, git_sha256)?;
    let mut v = Verifier {
        git,
        git_sha: git_sha256,
        hash_repo: hash_repo.path(),
        objects: raw,
        deadline: Instant::now() + VERIFY_TIMEOUT,
        used: BTreeSet::new(),
        bytes: 0,
        entries: 0,
        files: BTreeMap::new(),
        dirs: BTreeSet::new(),
        aliases: BTreeSet::new(),
        ignored: BTreeSet::new(),
    };
    let commit = v.get(ObjectKind::Commit, &identity.commit)?;
    let first = commit
        .split(|b| *b == b'\n')
        .next()
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or("Invalid raw commit header")?;
    let tree = first.strip_prefix("tree ").ok_or("Missing commit tree")?;
    v.walk(tree, "", 0)?;
    if v.used.len() != raw.objects.len() {
        return Err("Unreferenced object supplied".into());
    }
    for name in &v.ignored {
        if v.files.remove(name).is_none() {
            return Err("Missing export-ignore target".into());
        }
    }
    if v.files.is_empty() {
        return Err("Empty verified source archive".into());
    }
    let verified = crate::archive_proof::compare_composer_archives(
        &identity.commit,
        &identity.archive_root(),
        official,
        independent,
    )?;
    if v.files != verified.files || v.dirs != verified.directories {
        return Err("Composer archive differs from exact raw Git tree".into());
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn metadata(commit: &str) -> Value {
        json!({"package":{"name":"fixture/pkg","versions":{"1.0.0":{"name":"fixture/pkg","version":"1.0.0","version_normalized":"1.0.0.0","source":{"type":"git","url":"https://github.com/fixture/pkg.git","reference":commit},"dist":{"type":"zip","url":format!("https://api.github.com/repos/fixture/pkg/zipball/{commit}"),"reference":commit,"shasum":""}}}}})
    }
    #[test]
    fn exact_urls_and_source_binding() {
        let c = "1234567890abcdef1234567890abcdef12345678";
        let good = metadata(c);
        let id = SourceIdentity::from_packagist("fixture/pkg", "1.0.0", &good).unwrap();
        assert_eq!(id.git_url(), "https://github.com/fixture/pkg.git");
        assert_eq!(
            id.archive_url(),
            format!("https://codeload.github.com/fixture/pkg/legacy.zip/{c}")
        );
        for (field, value) in [
            ("url", "https://evil.invalid/fixture/pkg.git"),
            ("url", "https://user@github.com/fixture/pkg.git"),
            ("reference", "ABCDEF1234567890ABCDEF1234567890ABCDEF12"),
        ] {
            let mut bad = good.clone();
            bad["package"]["versions"]["1.0.0"]["source"][field] = json!(value);
            assert!(SourceIdentity::from_packagist("fixture/pkg", "1.0.0", &bad).is_err());
        }
        let mut bad = good.clone();
        bad["package"]["versions"]["1.0.0"]["dist"]["url"] = json!(format!(
            "https://api.github.com/repos/fixture/pkg/zipball/{c}?redirect=evil"
        ));
        assert!(SourceIdentity::from_packagist("fixture/pkg", "1.0.0", &bad).is_err());
    }
    #[test]
    fn real_raw_git_commit_tree_blob_and_archive_tamper() {
        if !cfg!(any(target_os = "linux", target_os = "windows")) {
            return;
        }
        let git = std::fs::canonicalize(if cfg!(windows) {
            r"C:\Program Files\Git\ucrt64\bin\git.exe"
        } else {
            "/usr/bin/git"
        })
        .unwrap();
        let hash = scan::hash(&std::fs::read(&git).unwrap());
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        let exec = |args: &[&str]| -> Vec<u8> {
            let out = Command::new(&git)
                .args(args)
                .env_clear()
                .env("HOME", repo)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env(
                    "GIT_CONFIG_GLOBAL",
                    if cfg!(windows) { "NUL" } else { "/dev/null" },
                )
                .env("GIT_DEFAULT_HASH", "sha1")
                .current_dir(repo)
                .output()
                .unwrap();
            assert!(out.status.success(), "{:?}", args);
            out.stdout
        };
        exec(&["init", "--object-format=sha1", "-b", "main"]);
        exec(&["config", "user.name", "Fixture"]);
        exec(&["config", "user.email", "fixture@example.invalid"]);
        std::fs::write(repo.join("file.txt"), b"fixture\n").unwrap();
        exec(&["add", "file.txt"]);
        exec(&["commit", "-m", "fixture"]);
        let commit = String::from_utf8(exec(&["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();
        let tree = String::from_utf8(exec(&["rev-parse", "HEAD^{tree}"]))
            .unwrap()
            .trim()
            .to_owned();
        let blob = String::from_utf8(exec(&["rev-parse", "HEAD:file.txt"]))
            .unwrap()
            .trim()
            .to_owned();
        let identity =
            SourceIdentity::from_packagist("fixture/pkg", "1.0.0", &metadata(&commit)).unwrap();
        let archive = exec(&[
            "archive",
            "--format=zip",
            &format!("--prefix={}/", identity.archive_root()),
            "HEAD",
        ]);
        let independent = exec(&[
            "archive",
            "--format=zip",
            "--prefix=independently-verified/",
            "HEAD",
        ]);
        let mut raw = RawObjects {
            objects: BTreeMap::from([
                (
                    (ObjectKind::Commit, commit.clone()),
                    exec(&["cat-file", "commit", &commit]),
                ),
                (
                    (ObjectKind::Tree, tree.clone()),
                    exec(&["cat-file", "tree", &tree]),
                ),
                (
                    (ObjectKind::Blob, blob.clone()),
                    exec(&["cat-file", "blob", &blob]),
                ),
            ]),
        };
        assert_eq!(
            verify_archive(&identity, &git, &hash, &raw, &archive, &independent)
                .unwrap()
                .files["file.txt"]
                .bytes,
            8
        );
        assert!(
            verify_archive(
                &identity,
                &git,
                &"0".repeat(64),
                &raw,
                &archive,
                &independent
            )
            .is_err()
        );
        let mut changed = archive.clone();
        changed[20] ^= 1;
        assert!(verify_archive(&identity, &git, &hash, &raw, &changed, &independent).is_err());
        let extra = (ObjectKind::Blob, "0".repeat(40));
        raw.objects.insert(extra.clone(), vec![0]);
        assert!(verify_archive(&identity, &git, &hash, &raw, &archive, &independent).is_err());
        raw.objects.remove(&extra);
        let original = raw.objects[&(ObjectKind::Tree, tree.clone())].clone();
        raw.objects
            .get_mut(&(ObjectKind::Tree, tree.clone()))
            .unwrap()[0] ^= 1;
        assert!(verify_archive(&identity, &git, &hash, &raw, &archive, &independent).is_err());
        raw.objects.insert((ObjectKind::Tree, tree), original);
        raw.objects.get_mut(&(ObjectKind::Blob, blob)).unwrap()[0] ^= 1;
        assert!(verify_archive(&identity, &git, &hash, &raw, &archive, &independent).is_err());
    }
}
