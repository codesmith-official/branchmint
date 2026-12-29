//! Approved multi-file transaction shared by dependency updates and reviewed
//! compatibility repairs. Every original/updated byte pair is persisted before
//! any checkout write; recovery refuses all unrelated edits.
use crate::{
    Result,
    approval::Plan,
    compatibility, impact,
    repository::{self, LIMIT},
    resolution::{self, PreparedRun},
    scan, snapshot,
    state::{FileLease, Store},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Target {
    repo: PathBuf,
    branch: String,
    commit: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pair {
    before: String,
    after: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SourcePair {
    path: String,
    pair: Pair,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Journal {
    run_id: String,
    plan_id: String,
    repair_id: Option<String>,
    target: Target,
    nonce: String,
    manifest: Pair,
    lock: Pair,
    sources: Vec<SourcePair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dirty_modes: Option<[u32; 2]>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DirtyStage {
    journal_id: String,
    run_id: String,
    before: [crate::approval::DirtyFileIdentity; 2],
    after: [crate::approval::DirtyFileIdentity; 2],
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DirtyRecoveryStage {
    journal_id: String,
    run_id: String,
    key: String,
    from: crate::approval::DirtyFileIdentity,
    to: crate::approval::DirtyFileIdentity,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Outcome {
    run_id: String,
    journal_id: String,
    status: String,
    completed_at_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Applied {
    pub status: String,
    pub run_id: String,
    pub repo: PathBuf,
    pub branch: String,
    pub base_commit: String,
    pub changed_files: Vec<String>,
    pub source_edits: usize,
    pub committed: bool,
    pub pushed: bool,
}

fn valid_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn now_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
fn nonce() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| "Secure random generator failed")?;
    Ok(bytes.iter().map(|v| format!("{v:02x}")).collect())
}
fn common_dir(repo: &Path) -> Result<PathBuf> {
    let s = String::from_utf8(repository::git(
        repo,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?)?;
    Ok(dunce::canonicalize(s.trim())?)
}
pub(crate) fn read_regular(p: &Path) -> Result<Vec<u8>> {
    let m = fs::symlink_metadata(p)?;
    if !m.is_file()
        || m.file_type().is_symlink()
        || m.len() > LIMIT as u64
        || dunce::canonicalize(p)? != p
    {
        return Err("Unsafe transaction target file".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(p)?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT {
        return Err("Transaction target exceeds file size limit".into());
    }
    Ok(bytes)
}
fn normalized(bytes: &[u8]) -> Result<Vec<u8>> {
    Ok(std::str::from_utf8(bytes)?
        .replace("\r\n", "\n")
        .into_bytes())
}
fn same_tracked(a: &[u8], b: &[u8]) -> Result<bool> {
    Ok(a == b || normalized(a)? == normalized(b)?)
}
fn retain_eol(prepared: &[u8], original: &[u8]) -> Result<Vec<u8>> {
    let s = std::str::from_utf8(original)?;
    let n = String::from_utf8(normalized(prepared)?)?;
    Ok(
        if s.contains("\r\n") && !s.replace("\r\n", "").contains('\n') {
            n.replace('\n', "\r\n").into_bytes()
        } else {
            n.into_bytes()
        },
    )
}
pub(crate) fn stage(path: &Path, bytes: &[u8], original: &Path) -> Result<()> {
    if path.try_exists()? {
        if read_regular(path)? == bytes {
            return Ok(());
        }
        return Err("Unexpected staged file contents".into());
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(fs::metadata(original)?.permissions().mode() & 0o777);
    }
    #[cfg(not(unix))]
    {
        let _ = original;
    }
    let mut f = options.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
pub(crate) fn replace(from: &Path, to: &Path) -> Result<()> {
    // A same-size replacement with the original whole-second mtime can look
    // clean to Git's stat cache on Windows. Distinguish the staged file before
    // renaming it, without mutating the index.
    let old = fs::metadata(to)?.modified()?;
    let file = fs::OpenOptions::new().read(true).write(true).open(from)?;
    let staged = file.metadata()?.modified()?;
    let seconds = |time: SystemTime| time.duration_since(UNIX_EPOCH).map(|d| d.as_secs());
    if seconds(old)? == seconds(staged)? {
        let modified = staged
            .checked_sub(std::time::Duration::from_secs(2))
            .ok_or("Invalid staged modification time")?;
        file.set_modified(modified)?;
        if seconds(file.metadata()?.modified()?)? == seconds(old)? {
            return Err("Could not distinguish staged file timestamp".into());
        }
        file.sync_all()?;
    }
    drop(file);
    fs::rename(from, to)?;
    #[cfg(unix)]
    fs::File::open(to.parent().ok_or("Missing transaction parent")?)?.sync_all()?;
    Ok(())
}
pub(crate) fn lock_journal(store: &Store, token: &str) -> Result<FileLease> {
    let path = store.journal_dir(token, false)?.join("lease");
    let m = fs::symlink_metadata(&path)?;
    if !m.is_file() || m.file_type().is_symlink() || dunce::canonicalize(&path)? != path {
        return Err("Invalid recovery lease".into());
    }
    let f = fs::OpenOptions::new().read(true).write(true).open(path)?;
    FileLease::acquire(f, "Apply or another recovery process still active")
}
/// Share one write lease across every manager and duplicate project registration.
pub(crate) fn lock_worktree(store: &Store, worktree: &Path) -> Result<FileLease> {
    let canonical = dunce::canonicalize(worktree)?;
    store.operation_lease(
        "upgrade-transactions",
        &scan::hash(&serde_json::to_vec(&canonical)?),
    )
}
/// Check signed journals for the exact target independent of project registration.
pub(crate) fn ensure_worktree_clear(store: &Store, worktree: &Path) -> Result<()> {
    // Signed journal targets and the shared write lease use canonical identity.
    // A caller's equivalent alias (for example macOS /var vs /private/var)
    // must not make an unfinished recovery invisible to either journal reader.
    let worktree = dunce::canonicalize(worktree)?;
    let pending = "Pending or unreadable recovery journal. Recover before another apply.";
    let mut tokens: BTreeSet<String> = store.journal_tokens()?.into_iter().collect();
    if tokens.is_empty() {
        return Ok(());
    }
    for run_id in store.artifact_ids(crate::state::RUNS)? {
        let run: PreparedRun = store.get(crate::state::RUNS, &run_id)?;
        if !tokens.remove(&run.artifact_token) {
            continue;
        }
        let (journal_id, journal) = store
            .open_journal::<Journal>(&run.artifact_token, "journal")?
            .ok_or(pending)?;
        if journal.run_id != run_id || journal.plan_id != run.plan_id {
            return Err(pending.into());
        }
        if journal.target.repo == worktree
            && check_outcome(store, &run, &journal_id, &run_id)?.is_none()
        {
            return Err(pending.into());
        }
    }
    crate::upgrade::transaction::ensure_worktree_clear(store, &worktree, &mut tokens)?;
    if !tokens.is_empty() {
        return Err(pending.into());
    }
    Ok(())
}
fn target_for(plan: &Plan, worktree: &Path, clean: bool) -> Result<Target> {
    let s = repository::scope(worktree, &plan.scope.branch)?;
    if s.checked_out.as_deref() != Some(plan.scope.branch.as_str())
        || s.commit != plan.scope.commit
        || s.reference != plan.scope.reference
        || common_dir(&s.repo)? != common_dir(&plan.scope.repo)?
        || clean && s.dirty && !plan.local_npm_allow_unrelated_dirty
        || (plan.local_npm_allow_unrelated_dirty
            && (!crate::approval::dirty_apply_supported()
                || plan.local_npm.is_none()
                || plan.local_npm_preview_only
                || s.repo != plan.scope.repo))
    {
        return Err(
            "Target must be a clean exact selected branch worktree in the same repository".into(),
        );
    }
    Ok(Target {
        repo: s.repo,
        branch: s.branch,
        commit: s.commit,
    })
}
fn keys(j: &Journal) -> Vec<String> {
    ["pkg".into(), "lock".into()]
        .into_iter()
        .chain((0..j.sources.len()).map(|i| format!("src{i}")))
        .collect()
}
fn source_index(key: &str) -> Option<usize> {
    key.strip_prefix("src")?
        .parse::<usize>()
        .ok()
        .filter(|n| *n < 5)
}
fn relative<'a>(j: &'a Journal, key: &str) -> Result<&'a str> {
    match key {
        "pkg" => Ok("package.json"),
        "lock" => Ok("package-lock.json"),
        _ => source_index(key)
            .and_then(|i| j.sources.get(i))
            .map(|s| s.path.as_str())
            .ok_or_else(|| "Invalid transaction file key".into()),
    }
}
fn path_for(j: &Journal, key: &str) -> PathBuf {
    j.target
        .repo
        .join(relative(j, key).expect("Validated internal file key"))
}
fn pair<'a>(j: &'a Journal, key: &str) -> Result<&'a Pair> {
    match key {
        "pkg" => Ok(&j.manifest),
        "lock" => Ok(&j.lock),
        _ => source_index(key)
            .and_then(|i| j.sources.get(i))
            .map(|s| &s.pair)
            .ok_or_else(|| "Invalid transaction digest key".into()),
    }
}
fn tmpname(j: &Journal, key: &str, recover: bool) -> String {
    format!(
        ".branchmint-{}-{}{}",
        j.nonce,
        if recover { "recover-" } else { "" },
        key
    )
}
fn is_temp(j: &Journal, name: &str) -> bool {
    keys(j)
        .iter()
        .any(|k| name == tmpname(j, k, false) || name == tmpname(j, k, true))
}
fn assert_target(plan: &Plan, j: &Journal) -> Result<()> {
    if target_for(plan, &j.target.repo, false)? != j.target {
        return Err("Recovery requires exact original worktree and commit".into());
    }
    if plan.local_npm_allow_unrelated_dirty {
        if !j.sources.is_empty() || j.repair_id.is_some() || j.dirty_modes != dirty_modes(plan)? {
            return Err("Invalid dirty application journal scope".into());
        }
        crate::approval::check_dirty_target_index(&j.target.repo)?;
        let modes = crate::approval::dirty_pair_identity(&j.target.repo)?.map(|i| i.mode);
        if Some(modes) != j.dirty_modes {
            return Err("Package file permissions changed; preserve recovery journal".into());
        }
        return Ok(());
    }
    let bytes = repository::git(
        &j.target.repo,
        &["status", "--porcelain", "-z", "--untracked-files=all"],
    )?;
    let status = String::from_utf8(bytes)?;
    let allowed = keys(j)
        .iter()
        .map(|key| relative(j, key))
        .collect::<Result<BTreeSet<_>>>()?;
    for entry in status.split_terminator('\0') {
        if entry
            .strip_prefix(" M ")
            .is_some_and(|p| allowed.contains(p))
        {
            continue;
        }
        if entry
            .strip_prefix("?? ")
            .is_some_and(|name| is_temp(j, name))
        {
            continue;
        }
        return Err("Recovery target has staged or unrelated changes".into());
    }
    Ok(())
}
fn backup_name(key: &str, after: bool) -> String {
    let name = match key {
        "pkg" => "manifest".into(),
        "lock" => "lock".into(),
        _ => format!(
            "source-{}",
            source_index(key).expect("Validated source key")
        ),
    };
    format!("{name}.{}", if after { "after" } else { "before" })
}
fn read_backup(
    store: &Store,
    run: &PreparedRun,
    j: &Journal,
    key: &str,
    after: bool,
) -> Result<Vec<u8>> {
    let bytes = store.read_journal_file(&run.artifact_token, &backup_name(key, after))?;
    let p = pair(j, key)?;
    let expected = if after { &p.after } else { &p.before };
    if scan::hash(&bytes) != *expected {
        return Err("Recovery backup integrity mismatch".into());
    }
    Ok(bytes)
}
fn known(j: &Journal, key: &str) -> Result<String> {
    let p = pair(j, key)?;
    let hash = scan::hash(&read_regular(&path_for(j, key))?);
    if hash != p.before && hash != p.after {
        return Err("Recovery refused: target contains unrelated changes".into());
    }
    Ok(hash)
}

fn dirty_modes(plan: &Plan) -> Result<Option<[u32; 2]>> {
    if plan.local_npm_allow_unrelated_dirty {
        if !crate::approval::dirty_apply_supported()
            || plan.local_npm.is_none()
            || plan.local_npm_preview_only
        {
            return Err("Invalid dirty application mode".into());
        }
        let identity = plan
            .local_npm_dirty_pair_identity
            .as_ref()
            .ok_or("Missing signed dirty pair identity")?;
        Ok(Some([identity[0].mode, identity[1].mode]))
    } else if plan.local_npm_dirty_pair_identity.is_some() {
        Err("Unexpected dirty pair identity".into())
    } else {
        Ok(None)
    }
}
fn dirty_index_hash(repo: &Path) -> Result<String> {
    let raw = String::from_utf8(repository::git(
        repo,
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
    )?)?;
    let path = PathBuf::from(raw.trim());
    if !path.is_absolute() {
        return Err("Unsafe Git index identity".into());
    }
    Ok(scan::hash(&read_regular(&path)?))
}

fn dirty_key_index(key: &str) -> Result<usize> {
    match key {
        "pkg" => Ok(0),
        "lock" => Ok(1),
        _ => Err("Invalid dirty target key".into()),
    }
}
fn dirty_recovery_kind(key: &str) -> Result<&'static str> {
    match key {
        "pkg" => Ok("dirty-recover-pkg"),
        "lock" => Ok("dirty-recover-lock"),
        _ => Err("Invalid dirty target key".into()),
    }
}
fn load_dirty_stage(
    store: &Store,
    run: &PreparedRun,
    plan: &Plan,
    j: &Journal,
    journal_id: &str,
) -> Result<Option<DirtyStage>> {
    let stage = store
        .open_journal::<DirtyStage>(&run.artifact_token, "dirty-stage")?
        .map(|(_, s)| s);
    if let Some(s) = &stage {
        let before = plan
            .local_npm_dirty_pair_identity
            .as_ref()
            .ok_or("Missing signed dirty pair identity")?;
        if !plan.local_npm_allow_unrelated_dirty
            || s.journal_id != journal_id
            || s.run_id != j.run_id
            || &s.before != before
            || Some(s.after.clone().map(|i| i.mode)) != j.dirty_modes
        {
            return Err("Signed dirty stage identity mismatch".into());
        }
    }
    Ok(stage)
}
fn load_dirty_recovery_stage(
    store: &Store,
    run: &PreparedRun,
    j: &Journal,
    journal_id: &str,
    key: &str,
    stage: &DirtyStage,
) -> Result<Option<DirtyRecoveryStage>> {
    let row = store
        .open_journal::<DirtyRecoveryStage>(&run.artifact_token, dirty_recovery_kind(key)?)?
        .map(|(_, s)| s);
    if let Some(r) = &row {
        let n = dirty_key_index(key)?;
        if r.journal_id != journal_id
            || r.run_id != j.run_id
            || r.key != key
            || r.from != stage.after[n]
            || r.to.mode != stage.before[n].mode
        {
            return Err("Signed dirty recovery stage identity mismatch".into());
        }
    }
    Ok(row)
}
fn seal_dirty_stage(
    store: &Store,
    run: &PreparedRun,
    plan: &Plan,
    j: &Journal,
    journal_id: &str,
    after: [crate::approval::DirtyFileIdentity; 2],
) -> Result<()> {
    let row = DirtyStage {
        journal_id: journal_id.into(),
        run_id: j.run_id.clone(),
        before: plan
            .local_npm_dirty_pair_identity
            .clone()
            .ok_or("Missing signed dirty pair identity")?,
        after,
    };
    if Some(row.after.clone().map(|i| i.mode)) != j.dirty_modes
        || crate::approval::dirty_pair_identity(&j.target.repo)? != row.before
        || row.after[0] == row.after[1]
        || row.after.iter().any(|a| {
            row.before
                .iter()
                .any(|b| a.device == b.device && a.inode == b.inode)
        })
    {
        return Err("Dirty staged file identity or permission differs before sealing".into());
    }
    store.seal_journal(&run.artifact_token, "dirty-stage", &row)?;
    if load_dirty_stage(store, run, plan, j, journal_id)? != Some(row) {
        return Err("Dirty stage readback mismatch".into());
    }
    Ok(())
}
fn known_recovery(
    store: &Store,
    run: &PreparedRun,
    plan: &Plan,
    j: &Journal,
    journal_id: &str,
    key: &str,
) -> Result<String> {
    let hash = known(j, key)?;
    if !plan.local_npm_allow_unrelated_dirty {
        return Ok(hash);
    }
    let n = dirty_key_index(key)?;
    let p = pair(j, key)?;
    let actual = crate::approval::dirty_file_identity(&path_for(j, key))?;
    let before = plan
        .local_npm_dirty_pair_identity
        .as_ref()
        .ok_or("Missing signed dirty pair identity")?;
    let stage = load_dirty_stage(store, run, plan, j, journal_id)?;
    // Missing stage seal proves no replacement may have happened. Only exact
    // signed original inode/bytes are recognized. No target overwrite.
    if hash == p.before && actual == before[n] {
        return Ok(hash);
    }
    let stage = stage.ok_or("Dirty stage seal absent; preserve unknown target")?;
    if hash == p.after && actual == stage.after[n] {
        return Ok(hash);
    }
    if hash == p.before
        && load_dirty_recovery_stage(store, run, j, journal_id, key, &stage)?
            .is_some_and(|r| r.to == actual)
    {
        return Ok(hash);
    }
    Err("Dirty recovery target has unknown file identity; preserve journal and inspect".into())
}
fn verify_journal(
    store: &Store,
    run: &PreparedRun,
    plan: &Plan,
    run_id: &str,
    repair_id: Option<&str>,
    source_paths: &[String],
) -> Result<(String, Journal)> {
    let (id, j): (String, Journal) = store
        .open_journal(&run.artifact_token, "journal")?
        .ok_or("No complete recovery journal")?;
    if j.run_id != run_id
        || j.plan_id != run.plan_id
        || j.repair_id.as_deref() != repair_id
        || j.target.branch != plan.scope.branch
        || j.target.commit != plan.scope.commit
        || !valid_hex(&j.nonce, 16)
        || j.sources.len() > 5
        || j.sources.iter().map(|s| s.path.clone()).collect::<Vec<_>>() != source_paths
        || j.sources.iter().any(|s| !impact::source_path(&s.path))
        || j.dirty_modes != dirty_modes(plan)?
        || (plan.local_npm_allow_unrelated_dirty
            && (j.target.repo != plan.scope.repo || j.repair_id.is_some() || !j.sources.is_empty()))
    {
        return Err("Invalid recovery journal binding".into());
    }
    for key in keys(&j) {
        let p = pair(&j, &key)?;
        if !valid_hex(&p.before, 64) || !valid_hex(&p.after, 64) {
            return Err("Invalid recovery digest".into());
        }
        read_backup(store, run, &j, &key, false)?;
        read_backup(store, run, &j, &key, true)?;
    }
    Ok((id, j))
}
fn check_outcome(
    store: &Store,
    run: &PreparedRun,
    journal_id: &str,
    run_id: &str,
) -> Result<Option<Outcome>> {
    let Some((_, o)) = store.open_journal::<Outcome>(&run.artifact_token, "outcome")? else {
        return Ok(None);
    };
    if o.run_id != run_id
        || o.journal_id != journal_id
        || !matches!(o.status.as_str(), "applied" | "rolled_back")
        || o.completed_at_ms > now_ms()?
    {
        return Err("Invalid recovery outcome".into());
    }
    Ok(Some(o))
}
/// A missing/incomplete journal is not safe to orphan. No checkout files are
/// inspected or changed here; only signed local run/plan/journal records.
pub(crate) fn ensure_removable(store: &Store, project_id: &str) -> Result<()> {
    let pending =
        "Pending or unreadable recovery journal. Complete recovery before removing the project.";
    let mut tokens: BTreeSet<String> = store.journal_tokens()?.into_iter().collect();
    if tokens.is_empty() {
        return Ok(());
    }
    for run_id in store.artifact_ids(crate::state::RUNS)? {
        let run: PreparedRun = store.get(crate::state::RUNS, &run_id)?;
        if !tokens.remove(&run.artifact_token) {
            continue;
        }
        let plan: Plan = store.get(crate::state::PLANS, &run.plan_id)?;
        // Other identifiable projects keep their own recovery lifecycle.
        if !plan.project.as_ref().is_some_and(|p| p.id == project_id) {
            continue;
        }
        let (journal_id, journal) = store
            .open_journal::<Journal>(&run.artifact_token, "journal")?
            .ok_or(pending)?;
        if journal.run_id != run_id
            || journal.plan_id != run.plan_id
            || check_outcome(store, &run, &journal_id, &run_id)?.is_none()
        {
            return Err(pending.into());
        }
    }
    crate::upgrade::transaction::ensure_removable(store, project_id, &mut tokens)?;
    if !tokens.is_empty() {
        return Err(pending.into());
    }
    Ok(())
}
fn finish(
    store: &Store,
    run: &PreparedRun,
    journal_id: &str,
    run_id: &str,
    status: &str,
) -> Result<()> {
    if !matches!(status, "applied" | "rolled_back")
        || check_outcome(store, run, journal_id, run_id)?.is_some()
    {
        return Err("Recovery transaction already finalized or invalid".into());
    }
    let o = Outcome {
        run_id: run_id.into(),
        journal_id: journal_id.into(),
        status: status.into(),
        completed_at_ms: now_ms()?,
    };
    store.seal_journal(&run.artifact_token, "outcome", &o)?;
    if check_outcome(store, run, journal_id, run_id)? != Some(o) {
        return Err("Recovery outcome readback failed".into());
    }
    Ok(())
}
fn restore(
    store: &Store,
    run: &PreparedRun,
    plan: &Plan,
    j: &Journal,
    journal_id: &str,
) -> Result<()> {
    let keys = keys(j);
    assert_target(plan, j)?;
    for key in &keys {
        known_recovery(store, run, plan, j, journal_id, key)?;
    }
    for key in &keys {
        assert_target(plan, j)?;
        let p = pair(j, key)?;
        let current = known_recovery(store, run, plan, j, journal_id, key)?;
        if current == p.before {
            continue;
        }
        let original = read_backup(store, run, j, key, false)?;
        let dest = path_for(j, key);
        let temporary = j.target.repo.join(tmpname(j, key, true));
        let before_identity = if plan.local_npm_allow_unrelated_dirty {
            Some(crate::approval::dirty_file_identity(&dest)?)
        } else {
            None
        };
        if plan.local_npm_allow_unrelated_dirty {
            let stage = load_dirty_stage(store, run, plan, j, journal_id)?
                .ok_or("Missing signed dirty stage")?;
            if let Some(row) = load_dirty_recovery_stage(store, run, j, journal_id, key, &stage)?
                && (crate::approval::dirty_file_identity(&temporary)? != row.to
                    || scan::hash(&read_regular(&temporary)?) != p.before)
            {
                return Err("Signed recovery temporary identity changed; preserve journal".into());
            }
        }
        stage(&temporary, &original, &dest)?;
        let staged_identity = if plan.local_npm_allow_unrelated_dirty {
            Some(crate::approval::dirty_file_identity(&temporary)?)
        } else {
            None
        };
        if plan.local_npm_allow_unrelated_dirty {
            let stage = load_dirty_stage(store, run, plan, j, journal_id)?
                .ok_or("Missing signed dirty stage")?;
            let row = DirtyRecoveryStage {
                journal_id: journal_id.into(),
                run_id: j.run_id.clone(),
                key: key.clone(),
                from: before_identity
                    .clone()
                    .ok_or("Missing recovery input identity")?,
                to: staged_identity
                    .clone()
                    .ok_or("Missing recovery staged identity")?,
            };
            match load_dirty_recovery_stage(store, run, j, journal_id, key, &stage)? {
                Some(old) if old != row => {
                    return Err("Signed recovery stage changed; preserve journal".into());
                }
                Some(_) => {}
                None => {
                    store.seal_journal(&run.artifact_token, dirty_recovery_kind(key)?, &row)?;
                }
            }
            if load_dirty_recovery_stage(store, run, j, journal_id, key, &stage)? != Some(row) {
                return Err("Recovery stage readback mismatch".into());
            }
        }
        assert_target(plan, j)?;
        for k in &keys {
            known_recovery(store, run, plan, j, journal_id, k)?;
        }
        if known_recovery(store, run, plan, j, journal_id, key)? != p.after {
            return Err("Recovery target changed concurrently".into());
        }
        if let Some(expected) = before_identity {
            let staged = staged_identity
                .as_ref()
                .ok_or("Missing recovery staged identity")?;
            if crate::approval::dirty_file_identity(&dest)? != expected
                || crate::approval::dirty_file_identity(&temporary)? != *staged
                || staged.mode != expected.mode
            {
                return Err("Recovery target file identity changed; preserve journal".into());
            }
        }
        replace(&temporary, &dest)?;
        if let Some(staged) = staged_identity
            && crate::approval::dirty_file_identity(&dest)? != staged
        {
            return Err("Recovery target identity changed".into());
        }
        if known_recovery(store, run, plan, j, journal_id, key)? != p.before {
            return Err("Recovery readback failed".into());
        }
    }
    assert_target(plan, j)?;
    for key in &keys {
        let p = pair(j, key)?;
        if known_recovery(store, run, plan, j, journal_id, key)? != p.before {
            return Err("Recovery incomplete".into());
        }
        for recover in [false, true] {
            let name = j.target.repo.join(tmpname(j, key, recover));
            if name.try_exists()? {
                let expected = if recover { &p.before } else { &p.after };
                if scan::hash(&read_regular(&name)?) != *expected {
                    return Err(
                        "Unrecognized recovery temporary file; preserved for inspection".into(),
                    );
                }
                if plan.local_npm_allow_unrelated_dirty
                    && let Some(stage) = load_dirty_stage(store, run, plan, j, journal_id)?
                {
                    let id = crate::approval::dirty_file_identity(&name)?;
                    let n = dirty_key_index(key)?;
                    if recover {
                        if let Some(row) =
                            load_dirty_recovery_stage(store, run, j, journal_id, key, &stage)?
                            && id != row.to
                        {
                            return Err(
                                "Unknown recovery temporary identity; preserve journal".into()
                            );
                        }
                    } else if id != stage.after[n] {
                        return Err("Unknown dirty staged identity; preserve journal".into());
                    }
                }
                fs::remove_file(name)?;
            }
        }
    }
    Ok(())
}
fn result(j: &Journal, status: &str) -> Applied {
    Applied {
        status: status.into(),
        run_id: j.run_id.clone(),
        repo: j.target.repo.clone(),
        branch: j.target.branch.clone(),
        base_commit: j.target.commit.clone(),
        changed_files: keys(j)
            .iter()
            .map(|k| relative(j, k).expect("Verified path").into())
            .collect(),
        source_edits: j.sources.len(),
        committed: false,
        pushed: false,
    }
}
struct Input {
    path: String,
    original: Vec<u8>,
    updated: Vec<u8>,
}
struct Bytes {
    before: Vec<u8>,
    after: Vec<u8>,
}
fn package_inputs(plan: &Plan, m: Vec<u8>, l: Vec<u8>) -> Result<Vec<Input>> {
    Ok(vec![
        Input {
            path: "package.json".into(),
            original: repository::snapshot_file(&plan.scope, "package.json", false)?
                .ok_or("Missing committed manifest")?,
            updated: m,
        },
        Input {
            path: "package-lock.json".into(),
            original: repository::snapshot_file(&plan.scope, "package-lock.json", false)?
                .ok_or("Missing committed lock")?,
            updated: l,
        },
    ])
}
struct Transaction<'a> {
    store: &'a Store,
    plan: &'a Plan,
    run: &'a PreparedRun,
    run_id: &'a str,
    repair_id: Option<&'a str>,
}
impl Transaction<'_> {
    fn apply(&self, worktree: &Path, inputs: Vec<Input>) -> Result<Applied> {
        let Self {
            store,
            plan,
            run,
            run_id,
            repair_id,
        } = *self;
        if plan.local_npm_preview_only {
            return Err(
                "Committed npm preview can never be applied or recovered; create a new clean plan"
                    .into(),
            );
        }
        let _project = plan
            .project
            .as_ref()
            .map(|p| store.operation_lease("projects", &p.id))
            .transpose()?;
        crate::project::verify_binding(
            store,
            plan.project.as_ref(),
            &plan.scope.repo,
            &plan.scope.branch,
            &plan.registry,
            &plan.allowed_scopes,
        )?;
        if plan.local_npm.is_some() && dunce::canonicalize(worktree)? != plan.scope.repo {
            return Err("Local npm update requires the exact original reviewed worktree".into());
        }
        crate::approval::require_local_plan_after_preview(store, plan)?;
        let target = target_for(plan, worktree, true)?;
        let _worktree = lock_worktree(store, &target.repo)?;
        if target_for(plan, worktree, true)? != target {
            return Err("Selected worktree changed while acquiring write lease".into());
        }
        ensure_worktree_clear(store, &target.repo)?;
        let dirty = plan.local_npm_allow_unrelated_dirty;
        let mut expected_identity = if dirty {
            if repair_id.is_some() || inputs.len() != 2 {
                return Err("Dirty application permits exact package pair only".into());
            }
            crate::approval::check_local_before_prepare(plan)?;
            Some(crate::approval::dirty_pair_identity(&target.repo)?)
        } else {
            None
        };
        let index_hash = if dirty {
            Some(dirty_index_hash(&target.repo)?)
        } else {
            None
        };
        if inputs.len() < 2
            || inputs.len() > 7
            || inputs[0].path != "package.json"
            || inputs[1].path != "package-lock.json"
            || inputs.iter().skip(2).any(|i| !impact::source_path(&i.path))
            || inputs
                .iter()
                .map(|i| i.path.to_lowercase())
                .collect::<BTreeSet<_>>()
                .len()
                != inputs.len()
        {
            return Err("Invalid reviewed transaction file set".into());
        }
        let mut bytes = Vec::new();
        for input in &inputs {
            let old = read_regular(&target.repo.join(&input.path))?;
            if !same_tracked(&old, &input.original)? {
                return Err(
                    "Working file differs from reviewed commit beyond Git line endings".into(),
                );
            }
            let after = retain_eol(&input.updated, &old)?;
            bytes.push(Bytes { before: old, after });
        }
        let digests = |n: usize| Pair {
            before: scan::hash(&bytes[n].before),
            after: scan::hash(&bytes[n].after),
        };
        let sources = inputs
            .iter()
            .enumerate()
            .skip(2)
            .map(|(i, f)| SourcePair {
                path: f.path.clone(),
                pair: digests(i),
            })
            .collect::<Vec<_>>();
        let source_paths = sources.iter().map(|s| s.path.clone()).collect::<Vec<_>>();
        let j = Journal {
            run_id: run_id.into(),
            plan_id: run.plan_id.clone(),
            repair_id: repair_id.map(str::to_owned),
            target,
            nonce: nonce()?,
            manifest: digests(0),
            lock: digests(1),
            sources,
            dirty_modes: dirty_modes(plan)?,
        };
        store.journal_dir(&run.artifact_token, true)?;
        store.write_journal_file(&run.artifact_token, "lease", b"")?;
        let _lease = lock_journal(store, &run.artifact_token)?;
        let keys = keys(&j);
        for (key, b) in keys.iter().zip(&bytes) {
            store.write_journal_file(&run.artifact_token, &backup_name(key, false), &b.before)?;
            store.write_journal_file(&run.artifact_token, &backup_name(key, true), &b.after)?;
        }
        let id = store.seal_journal(&run.artifact_token, "journal", &j)?;
        let (readback, j) = verify_journal(store, run, plan, run_id, repair_id, &source_paths)?;
        if id != readback {
            return Err("Recovery journal readback mismatch".into());
        }
        let operation = (|| -> Result<()> {
            let mut staged_identities = Vec::new();
            for (key, b) in keys.iter().zip(&bytes) {
                let dest = path_for(&j, key);
                stage(
                    &j.target.repo.join(tmpname(&j, key, false)),
                    &b.after,
                    &dest,
                )?;
                if dirty {
                    staged_identities.push(crate::approval::dirty_file_identity(
                        &j.target.repo.join(tmpname(&j, key, false)),
                    )?);
                }
            }
            if dirty {
                let identities: [crate::approval::DirtyFileIdentity; 2] = staged_identities
                    .clone()
                    .try_into()
                    .map_err(|_| "Missing staged package identities")?;
                seal_dirty_stage(store, run, plan, &j, &id, identities)?;
            }
            for (index, key) in keys.iter().enumerate() {
                assert_target(plan, &j)?;
                if dirty {
                    crate::approval::check_dirty_config(plan)?;
                    if expected_identity.as_ref()
                        != Some(&crate::approval::dirty_pair_identity(&j.target.repo)?)
                        || index_hash.as_ref() != Some(&dirty_index_hash(&j.target.repo)?)
                    {
                        return Err("Package identity or Git index changed before replacement; preserve unrelated files".into());
                    }
                }
                for (i, k) in keys.iter().enumerate() {
                    let p = pair(&j, k)?;
                    let expected = if i < index { &p.after } else { &p.before };
                    if known(&j, k)? != *expected {
                        return Err("Target changed before replacement".into());
                    }
                }
                let staged = j.target.repo.join(tmpname(&j, key, false));
                if scan::hash(&read_regular(&staged)?) != pair(&j, key)?.after {
                    return Err("Prepared temporary file modified".into());
                }
                if dirty {
                    let expected = expected_identity
                        .as_ref()
                        .ok_or("Missing signed dirty identities")?;
                    if crate::approval::dirty_file_identity(&path_for(&j, key))? != expected[index]
                        || crate::approval::dirty_file_identity(&staged)?
                            != staged_identities[index]
                        || staged_identities[index].mode != expected[index].mode
                    {
                        return Err(
                            "Package or temporary file identity changed before replacement".into(),
                        );
                    }
                }
                replace(&staged, &path_for(&j, key))?;
                if dirty {
                    if crate::approval::dirty_file_identity(&path_for(&j, key))?
                        != staged_identities[index]
                    {
                        return Err("Package replacement identity mismatch".into());
                    }
                    expected_identity
                        .as_mut()
                        .ok_or("Missing dirty identities")?[index] =
                        staged_identities[index].clone();
                }
            }
            assert_target(plan, &j)?;
            if dirty
                && (expected_identity.as_ref()
                    != Some(&crate::approval::dirty_pair_identity(&j.target.repo)?)
                    || index_hash.as_ref() != Some(&dirty_index_hash(&j.target.repo)?))
            {
                return Err("Package or Git index changed during application".into());
            }
            for key in &keys {
                if known(&j, key)? != pair(&j, key)?.after {
                    return Err("Apply readback mismatch".into());
                }
            }
            Ok(())
        })();
        if let Err(error) = operation {
            if restore(store, run, plan, &j, &id)
                .and_then(|_| finish(store, run, &id, run_id, "rolled_back"))
                .is_err()
            {
                return Err("Apply interrupted; recovery could not be fully verified. Preserve journal and inspect target".into());
            }
            return Err(error);
        }
        finish(store, run, &id, run_id, "applied")?;
        Ok(result(&j, "applied_local"))
    }
    fn recover(&self, worktree: &Path, source_paths: &[String]) -> Result<Applied> {
        let Self {
            store,
            plan,
            run,
            run_id,
            repair_id,
        } = *self;
        if plan.local_npm_preview_only {
            return Err(
                "Committed npm preview can never be applied or recovered; create a new clean plan"
                    .into(),
            );
        }
        let _project = plan
            .project
            .as_ref()
            .map(|p| store.operation_lease("projects", &p.id))
            .transpose()?;
        let _worktree = lock_worktree(store, worktree)?;
        let _lease = lock_journal(store, &run.artifact_token)?;
        let (id, j) = verify_journal(store, run, plan, run_id, repair_id, source_paths)?;
        if check_outcome(store, run, &id, run_id)?.is_some() {
            return Err("Recovery transaction already finalized".into());
        }
        if dunce::canonicalize(worktree)? != j.target.repo {
            return Err("Recovery requires exact original worktree".into());
        }
        restore(store, run, plan, &j, &id)?;
        finish(store, run, &id, run_id, "rolled_back")?;
        Ok(result(&j, "recovered_local"))
    }
}
pub fn apply(
    store: &Store,
    plan_id: &str,
    run_id: &str,
    worktree: &Path,
    confirmation: &str,
) -> Result<Applied> {
    let (plan, run) = resolution::verified_run(store, plan_id, run_id)?;
    if plan.local_npm_preview_only {
        return Err(
            "Committed npm preview can never be applied or recovered; create a new clean plan"
                .into(),
        );
    }

    let prefix = if plan.local_npm_allow_unrelated_dirty {
        "APPLY COMMITTED NPM "
    } else if run.validation.state == "passed" {
        "APPLY "
    } else {
        "APPLY UNVERIFIED "
    };
    if confirmation != format!("{prefix}{}", &run_id[..12]) {
        return Err("Application confirmation mismatch".into());
    }
    let (m, l) = resolution::verified_prepared_files(store, plan_id, run_id)?;
    let inputs = package_inputs(&plan, m, l)?;
    Transaction {
        store,
        plan: &plan,
        run: &run,
        run_id,
        repair_id: None,
    }
    .apply(worktree, inputs)
}
/// Local-registry run status is read-only; unresolved or partial journals
/// fail closed. The same durable journal and worktree lock used by apply
/// protect inspection from reporting a concurrent apply as interrupted.
pub(crate) fn local_npm_status(
    store: &Store,
    plan: &Plan,
    run: &PreparedRun,
    run_id: &str,
) -> Result<(&'static str, bool)> {
    if plan.local_npm.is_none() {
        return Err("Not a local npm plan".into());
    }
    let _project = plan
        .project
        .as_ref()
        .map(|p| store.operation_lease("projects", &p.id))
        .transpose()?;
    let worktree = dunce::canonicalize(&plan.scope.repo)?;
    let _worktree = lock_worktree(store, &worktree)?;
    let journal_exists = store
        .journal_tokens()?
        .iter()
        .any(|t| t == &run.artifact_token);
    if run.status == "blocked" {
        let signed_plan: Plan = store.get(crate::state::PLANS, &run.plan_id)?;
        let signed_run: PreparedRun = store.get(crate::state::RUNS, run_id)?;
        let receipt: crate::approval::Receipt =
            store.get(crate::state::RECEIPTS, &run.receipt_id)?;
        if journal_exists
            || &signed_plan != plan
            || &signed_run != run
            || run.artifacts.is_some()
            || !run.lock_delta.is_empty()
            || !run.impact.is_empty()
            || run.source_edits != 0
            || receipt.plan_id != run.plan_id
            || receipt.branch != plan.scope.branch
            || receipt.commit != plan.scope.commit
            || run.started_at_ms < receipt.issued_at_ms
            || run.started_at_ms >= receipt.expires_at_ms
        {
            return Err("Blocked local npm run has inconsistent application evidence".into());
        }
        store.verify_consumed(&run.receipt_id)?;
        ensure_worktree_clear(store, &worktree)?;
        return Ok(("blocked", false));
    }
    let (verified_plan, verified_run) = resolution::verified_run(store, &run.plan_id, run_id)?;
    if &verified_plan != plan || &verified_run != run {
        return Err("Local npm run identity mismatch".into());
    }
    resolution::verified_prepared_files(store, &run.plan_id, run_id)?;
    if plan.local_npm_preview_only {
        if journal_exists || run.status != "preview_prepared" || run.validation.state != "passed" {
            return Err("Committed preview has inconsistent transaction evidence".into());
        }
        return Ok(("preview_prepared", false));
    }
    if !journal_exists {
        ensure_worktree_clear(store, &worktree)?;
        if run.status != "prepared" || run.validation.state != "passed" {
            return Err("No verified prepared local npm candidate".into());
        }
        return Ok(("prepared", false));
    }
    let _lease = lock_journal(store, &run.artifact_token)?;
    let (id, j) = verify_journal(store, run, plan, run_id, None, &[])?;
    if j.target.repo != worktree {
        return Err("Recovery requires original exact worktree".into());
    }
    if let Some(o) = check_outcome(store, run, &id, run_id)? {
        return Ok((
            if o.status == "applied" {
                "applied_local"
            } else {
                "rolled_back"
            },
            false,
        ));
    }
    assert_target(plan, &j)?;
    for key in keys(&j) {
        known_recovery(store, run, plan, &j, &id, &key)?;
    }
    Ok(("recovery_required", true))
}
pub fn recover(
    store: &Store,
    plan_id: &str,
    run_id: &str,
    worktree: &Path,
    confirmation: &str,
) -> Result<Applied> {
    let (plan, run) = resolution::verified_run(store, plan_id, run_id)?;
    if plan.local_npm_preview_only {
        return Err(
            "Committed npm preview can never be applied or recovered; create a new clean plan"
                .into(),
        );
    }

    let recover_prefix = if plan.local_npm_allow_unrelated_dirty {
        "RECOVER COMMITTED NPM "
    } else {
        "RECOVER "
    };
    if confirmation != format!("{recover_prefix}{}", &run_id[..12]) {
        return Err("Recovery confirmation mismatch".into());
    }
    Transaction {
        store,
        plan: &plan,
        run: &run,
        run_id,
        repair_id: None,
    }
    .recover(worktree, &[])
}
pub fn apply_repair(
    store: &Store,
    repair_id: &str,
    worktree: &Path,
    confirmation: &str,
) -> Result<Applied> {
    let (candidate, plan, run, m, l) = compatibility::checked_result(store, repair_id)?;
    if confirmation != format!("APPLY REPAIR {}", &repair_id[..12]) {
        return Err("Repair application confirmation mismatch".into());
    }
    let mut inputs = package_inputs(&plan, m, l)?;
    for edit in &candidate.edits {
        let original = snapshot::source_bytes(&plan.scope, &edit.path)?;
        if scan::hash(&original) != edit.before_hash
            || scan::hash(edit.replacement.as_bytes()) != edit.after_hash
        {
            return Err("Reviewed source digest changed".into());
        }
        inputs.push(Input {
            path: edit.path.clone(),
            original,
            updated: edit.replacement.as_bytes().to_vec(),
        });
    }
    Transaction {
        store,
        plan: &plan,
        run: &run,
        run_id: &candidate.run_id,
        repair_id: Some(repair_id),
    }
    .apply(worktree, inputs)
}
pub fn recover_repair(
    store: &Store,
    repair_id: &str,
    worktree: &Path,
    confirmation: &str,
) -> Result<Applied> {
    let (candidate, plan, run, _, _) = compatibility::checked_result(store, repair_id)?;
    if confirmation != format!("RECOVER REPAIR {}", &repair_id[..12]) {
        return Err("Repair recovery confirmation mismatch".into());
    }
    let paths = candidate
        .edits
        .iter()
        .map(|e| e.path.clone())
        .collect::<Vec<_>>();
    Transaction {
        store,
        plan: &plan,
        run: &run,
        run_id: &candidate.run_id,
        repair_id: Some(repair_id),
    }
    .recover(worktree, &paths)
}

pub(crate) fn applied_evidence(
    store: &Store,
    plan: &Plan,
    run: &PreparedRun,
    run_id: &str,
    repair_id: Option<&str>,
    paths: &[String],
) -> Result<u64> {
    let (journal_id, _) = verify_journal(store, run, plan, run_id, repair_id, paths)?;
    let outcome = check_outcome(store, run, &journal_id, run_id)?
        .ok_or("No verified successful apply outcome")?;
    if outcome.status != "applied" {
        return Err("Run was not applied".into());
    }
    Ok(outcome.completed_at_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        approval::{self, Selection},
        resolution::{LockDelta, Suite, Validation},
        scan::{self, Digests, Lookup, Metadata},
        state::RUNS,
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    struct Fixture {
        _dir: tempfile::TempDir,
        repo: PathBuf,
        store: Store,
        plan_id: String,
        run_id: String,
        plan: Plan,
        run: PreparedRun,
        before_m: Vec<u8>,
        before_l: Vec<u8>,
        after_m: Vec<u8>,
        after_l: Vec<u8>,
    }
    fn git(repo: &Path, args: &[&str]) -> String {
        String::from_utf8(repository::git(repo, args).unwrap())
            .unwrap()
            .trim()
            .into()
    }
    fn files(version: &str) -> (Value, Value) {
        let m = json!({"name":"fixture","version":"1.0.0","private":true,"dependencies":{"is-number":version}});
        let lock = json!({"lockfileVersion":3,"packages":{"":{"dependencies":m["dependencies"]},"node_modules/is-number":{"version":version,"resolved":format!("https://registry.npmjs.org/is-number/-/is-number-{version}.tgz"),"integrity":format!("sha512-{}",STANDARD.encode([0u8;64]))}}});
        (m, lock)
    }
    fn fixture() -> Fixture {
        fixture_impl(false)
    }
    fn fixture_impl(include_source: bool) -> Fixture {
        let d = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(d.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "fixture@example.invalid"]);
        git(&repo, &["config", "core.autocrlf", "true"]);
        let (m, l) = files("6.0.0");
        let before_m = serde_json::to_string_pretty(&m)
            .unwrap()
            .replace("\n", "\r\n")
            .into_bytes();
        let before_l = serde_json::to_string_pretty(&l)
            .unwrap()
            .replace("\n", "\r\n")
            .into_bytes();
        fs::write(repo.join("package.json"), &before_m).unwrap();
        fs::write(repo.join("package-lock.json"), &before_l).unwrap();
        fs::write(repo.join("test.cjs"), b"// untouched\r\n").unwrap();
        if include_source {
            fs::create_dir(repo.join("src")).unwrap();
            fs::write(repo.join("src/adapter.cjs"),b"const isNumber=require('is-number');\r\nmodule.exports=v=>require('is-number/package.json').version.startsWith('6.')&&isNumber(v);\r\n").unwrap();
        }
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "fixture"]);
        let store = Store::new(&root.join("state")).unwrap();
        let lookup = |_: &str| {
            Ok(Metadata {
                versions: vec!["6.0.0".into(), "7.0.0".into()],
                latest: Some("7.0.0".into()),
                source: None,
            })
        };
        let (scan_id, _) = approval::scan_and_store(
            &store,
            &repo,
            "main",
            false,
            Lookup::Public {
                allowed_scopes: &[],
                fetch: &lookup,
            },
        )
        .unwrap();
        let (plan_id, plan) = approval::create_plan(
            &store,
            &scan_id,
            &[Selection {
                id: "dependencies:is-number".into(),
                target: Some("7.0.0".into()),
            }],
        )
        .unwrap();
        let (receipt_id, receipt) =
            approval::approve(&store, &plan_id, &format!("APPROVE {}", &plan_id[..12])).unwrap();
        store.consume_receipt(&receipt_id).unwrap();
        let (token, _) = store.create_run_directory().unwrap();
        let (m, l) = files("7.0.0");
        let prepared_m = serde_json::to_vec_pretty(&m).unwrap();
        let prepared_l = serde_json::to_vec_pretty(&l).unwrap();
        store
            .write_run_artifact(&token, "package.json", &prepared_m)
            .unwrap();
        store
            .write_run_artifact(&token, "package-lock.json", &prepared_l)
            .unwrap();
        let input = scan::preparation_input(&plan).unwrap();
        let delta = scan::verify_resolved_lock(&input, &m, &m, &l, &plan.changes).unwrap();
        let run = PreparedRun {
            plan_id: plan_id.clone(),
            receipt_id,
            started_at_ms: receipt.issued_at_ms,
            artifact_token: token,
            status: "prepared".into(),
            validation: Validation {
                state: "not_run".into(),
                baseline: Suite {
                    state: "not_run".into(),
                    checks: vec![],
                },
                updated: Suite {
                    state: "not_run".into(),
                    checks: vec![],
                },
            },
            artifacts: Some(Digests {
                manifest: scan::hash(&prepared_m),
                lock: Some(scan::hash(&prepared_l)),
            }),
            lock_delta: delta,
            note: None,
            source_edits: 0,
            impact: crate::impact::inspect(&plan).unwrap(),
        };
        let run_id = store.put(RUNS, &run).unwrap();
        let after_m = retain_eol(&prepared_m, &before_m).unwrap();
        let after_l = retain_eol(&prepared_l, &before_l).unwrap();
        Fixture {
            _dir: d,
            repo,
            store,
            plan_id,
            run_id,
            plan,
            run,
            before_m,
            before_l,
            after_m,
            after_l,
        }
    }
    #[test]
    fn committed_preview_can_never_enter_apply_or_recovery() {
        let mut f = fixture();
        f.plan.local_npm_preview_only = true;
        assert!(!repository::scope(&f.repo, "main").unwrap().dirty);
        let transaction = Transaction {
            store: &f.store,
            plan: &f.plan,
            run: &f.run,
            run_id: &f.run_id,
            repair_id: None,
        };
        assert!(
            transaction
                .apply(&f.repo, vec![])
                .unwrap_err()
                .to_string()
                .contains("can never be applied")
        );
        assert!(
            transaction
                .recover(&f.repo, &[])
                .unwrap_err()
                .to_string()
                .contains("can never be applied")
        );
        assert_eq!(fs::read(f.repo.join("package.json")).unwrap(), f.before_m);
        assert_eq!(
            fs::read(f.repo.join("package-lock.json")).unwrap(),
            f.before_l
        );
        assert!(!f.store.journal_exists(&f.run.artifact_token).unwrap());
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn dirty_committed_signed_recovery_preserves_index_and_unrelated_bytes() {
        let (_t, repo, store) = crate::approval::committed_preview_tests::fixture();
        let source = repo.join("test.js");
        fs::write(&source, b"staged unrelated\n").unwrap();
        git(&repo, &["add", "test.js"]);
        fs::write(&source, b"unstaged unrelated\n").unwrap();
        let sentinel = repo.join("untracked.txt");
        fs::write(&sentinel, b"untracked\n").unwrap();
        let latest = crate::project::local_npm_committed_scan(&store, "fixture", "main").unwrap();
        let r = &latest.stored.report;
        let profile = crate::local_npm_config::Profile {
            default_registry: "https://registry.npmjs.org/".into(),
            scoped_registries: Default::default(),
            credential_registries: vec![],
            credential_environment: vec![],
            fingerprint: "fixture".into(),
            runtime_node: "fixture".into(),
            runtime_cli: "fixture".into(),
            runtime_fingerprint: "fixture".into(),
            additional_ca: None,
        };
        let plan = approval::Plan {
            created_at_ms: approval::now_ms().unwrap(),
            scan_id: latest.scan_id.clone(),
            scope: r.scope.clone(),
            source_digests: r.source_digests.clone(),
            registry: r.registry.clone(),
            allowed_scopes: r.allowed_scopes.clone(),
            project: r.project.clone(),
            changes: vec![approval::Change {
                id: "dependencies:is-number".into(),
                category: "dependencies".into(),
                name: "is-number".into(),
                from: "6.0.0".into(),
                declared: "6.0.0".into(),
                target: "7.0.0".into(),
                update_type: "major".into(),
            }],
            local_npm: Some(profile.clone()),
            local_npm_preview_only: false,
            local_npm_allow_unrelated_dirty: true,
            local_npm_dirty_pair_identity: Some(
                crate::approval::dirty_pair_identity(&repo).unwrap(),
            ),
        };
        let plan_id = store.put(crate::state::PLANS, &plan).unwrap();
        let (m, l) = approval::local_source(&plan).unwrap();
        let mut nm: Value = serde_json::from_slice(&m).unwrap();
        let mut nl: Value = serde_json::from_slice(&l).unwrap();
        nm["dependencies"]["is-number"] = json!("7.0.0");
        nl["packages"][""]["dependencies"]["is-number"] = json!("7.0.0");
        nl["packages"]["node_modules/is-number"]["version"] = json!("7.0.0");
        nl["packages"]["node_modules/is-number"]["resolved"] =
            json!("https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz");
        let nm = serde_json::to_vec_pretty(&nm).unwrap();
        let nl = serde_json::to_vec_pretty(&nl).unwrap();
        let delta = crate::local_npm_verify::verify_pair(
            &m,
            &l,
            &nm,
            &nl,
            &plan.changes,
            &profile.origins().unwrap(),
        )
        .unwrap();
        let now = approval::now_ms().unwrap();
        let receipt = approval::Receipt {
            plan_id: plan_id.clone(),
            branch: "main".into(),
            commit: plan.scope.commit.clone(),
            issued_at_ms: now,
            expires_at_ms: now + 30 * 60 * 1000,
            nonce: "1".repeat(32),
        };
        let receipt_id = store.put(crate::state::RECEIPTS, &receipt).unwrap();
        store.consume_receipt(&receipt_id).unwrap();
        let (token, _) = store.create_run_directory().unwrap();
        store
            .write_run_artifact(&token, "package.json", &nm)
            .unwrap();
        store
            .write_run_artifact(&token, "package-lock.json", &nl)
            .unwrap();
        let passed = Suite {
            state: "passed".into(),
            checks: vec![
                resolution::Check {
                    name: "synthetic frozen".into(),
                    status: "passed".into(),
                    exit_code: Some(0),
                },
                resolution::Check {
                    name: "synthetic app".into(),
                    status: "passed".into(),
                    exit_code: Some(0),
                },
            ],
        };
        let run = PreparedRun {
            plan_id: plan_id.clone(),
            receipt_id,
            started_at_ms: now,
            artifact_token: token.clone(),
            status: "prepared".into(),
            validation: Validation {
                state: "passed".into(),
                baseline: passed.clone(),
                updated: passed,
            },
            artifacts: Some(Digests {
                manifest: scan::hash(&nm),
                lock: Some(scan::hash(&nl)),
            }),
            lock_delta: delta,
            note: None,
            source_edits: 0,
            impact: vec![],
        };
        let run_id = store.put(RUNS, &run).unwrap();
        let j = Journal {
            run_id: run_id.clone(),
            plan_id: plan_id.clone(),
            repair_id: None,
            target: target_for(&plan, &repo, true).unwrap(),
            nonce: nonce().unwrap(),
            manifest: Pair {
                before: scan::hash(&m),
                after: scan::hash(&nm),
            },
            lock: Pair {
                before: scan::hash(&l),
                after: scan::hash(&nl),
            },
            sources: vec![],
            dirty_modes: dirty_modes(&plan).unwrap(),
        };
        store.journal_dir(&token, true).unwrap();
        store.write_journal_file(&token, "lease", b"").unwrap();
        for (name, b) in [
            ("manifest.before", &m),
            ("manifest.after", &nm),
            ("lock.before", &l),
            ("lock.after", &nl),
        ] {
            store.write_journal_file(&token, name, b).unwrap();
        }
        let journal_id = store.seal_journal(&token, "journal", &j).unwrap();
        let tmp = repo.join(tmpname(&j, "pkg", false));
        let lock_tmp = repo.join(tmpname(&j, "lock", false));
        stage(&tmp, &nm, &repo.join("package.json")).unwrap();
        stage(&lock_tmp, &nl, &repo.join("package-lock.json")).unwrap();
        seal_dirty_stage(
            &store,
            &run,
            &plan,
            &j,
            &journal_id,
            [
                crate::approval::dirty_file_identity(&tmp).unwrap(),
                crate::approval::dirty_file_identity(&lock_tmp).unwrap(),
            ],
        )
        .unwrap();
        replace(&tmp, &repo.join("package.json")).unwrap();
        // Config drift must not prevent exact signed journal recovery.
        fs::write(repo.join(".npmrc"), b"# unrelated after interruption\n").unwrap();
        assert_eq!(
            local_npm_status(&store, &plan, &run, &run_id).unwrap(),
            ("recovery_required", true)
        );
        assert!(
            recover(
                &store,
                &plan_id,
                &run_id,
                &repo,
                &format!("RECOVER {}", &run_id[..12])
            )
            .is_err()
        );
        let phrase = format!("RECOVER COMMITTED NPM {}", &run_id[..12]);
        let lease = lock_worktree(&store, &repo).unwrap();
        assert!(recover(&store, &plan_id, &run_id, &repo, &phrase).is_err());
        drop(lease);
        let saved = repo.join("synthetic-original-inode");
        fs::rename(repo.join("package.json"), &saved).unwrap();
        fs::write(repo.join("package.json"), &nm).unwrap();
        assert!(recover(&store, &plan_id, &run_id, &repo, &phrase).is_err());
        fs::remove_file(repo.join("package.json")).unwrap();
        fs::rename(saved, repo.join("package.json")).unwrap();

        fs::write(repo.join("package.json"), b"unrelated target tamper").unwrap();
        assert!(recover(&store, &plan_id, &run_id, &repo, &phrase).is_err());
        assert_eq!(
            fs::read(repo.join("package.json")).unwrap(),
            b"unrelated target tamper"
        );
        fs::write(repo.join("package.json"), &nm).unwrap();
        git(&repo, &["add", "package.json"]);
        assert!(recover(&store, &plan_id, &run_id, &repo, &phrase).is_err());
        git(&repo, &["reset", "HEAD", "--", "package.json"]);
        let idx = dirty_index_hash(&repo).unwrap();
        let staged = repository::git(&repo, &["show", ":test.js"]).unwrap();
        let repaired = recover(&store, &plan_id, &run_id, &repo, &phrase).unwrap();
        assert_eq!(repaired.status, "recovered_local");
        assert_eq!(fs::read(repo.join("package.json")).unwrap(), m);
        assert_eq!(fs::read(repo.join("package-lock.json")).unwrap(), l);
        assert_eq!(fs::read(&source).unwrap(), b"unstaged unrelated\n");
        assert_eq!(
            repository::git(&repo, &["show", ":test.js"]).unwrap(),
            staged
        );
        assert_eq!(fs::read(&sentinel).unwrap(), b"untracked\n");
        assert_eq!(dirty_index_hash(&repo).unwrap(), idx);
        assert_eq!(
            fs::read(repo.join(".npmrc")).unwrap(),
            b"# unrelated after interruption\n"
        );
        assert!(recover(&store, &plan_id, &run_id, &repo, &phrase).is_err());
    }
    fn interrupted(f: &Fixture) -> Journal {
        let target = target_for(&f.plan, &f.repo, true).unwrap();
        let j = Journal {
            run_id: f.run_id.clone(),
            plan_id: f.plan_id.clone(),
            repair_id: None,
            sources: vec![],
            dirty_modes: None,
            target,
            nonce: nonce().unwrap(),
            manifest: Pair {
                before: scan::hash(&f.before_m),
                after: scan::hash(&f.after_m),
            },
            lock: Pair {
                before: scan::hash(&f.before_l),
                after: scan::hash(&f.after_l),
            },
        };
        f.store.journal_dir(&f.run.artifact_token, true).unwrap();
        f.store
            .write_journal_file(&f.run.artifact_token, "lease", b"")
            .unwrap();
        for (n, b) in [
            ("manifest.before", &f.before_m),
            ("manifest.after", &f.after_m),
            ("lock.before", &f.before_l),
            ("lock.after", &f.after_l),
        ] {
            f.store
                .write_journal_file(&f.run.artifact_token, n, b)
                .unwrap();
        }
        f.store
            .seal_journal(&f.run.artifact_token, "journal", &j)
            .unwrap();
        fs::write(f.repo.join("package.json"), &f.after_m).unwrap();
        j
    }
    #[test]
    fn project_removal_refuses_unfinished_and_orphaned_recovery_journals() {
        let mut f = fixture();
        // Bind the synthetic run to a project; no actual project state or user
        // repository is accessed in this journal-only gate test.
        f.plan.project = Some(crate::project::Binding {
            id: "sample".into(),
            digest: "fixture".into(),
        });
        f.plan_id = f.store.put(crate::state::PLANS, &f.plan).unwrap();
        f.run.plan_id = f.plan_id.clone();
        // Existing fixture run has another token. Build a separate token so the
        // signed project run has a unique journal token.
        let (token, _) = f.store.create_run_directory().unwrap();
        f.run.artifact_token = token;
        f.run_id = f.store.put(RUNS, &f.run).unwrap();
        assert!(ensure_removable(&f.store, "sample").is_ok());
        let journal = interrupted(&f);
        assert!(ensure_worktree_clear(&f.store, &journal.target.repo).is_err());
        let alias = f.repo.join("..").join(f.repo.file_name().unwrap());
        assert_ne!(alias, journal.target.repo);
        assert_eq!(dunce::canonicalize(&alias).unwrap(), journal.target.repo);
        assert!(ensure_worktree_clear(&f.store, &alias).is_err());
        let worktree_lease = lock_worktree(&f.store, &journal.target.repo).unwrap();
        assert!(lock_worktree(&f.store, &journal.target.repo).is_err());
        drop(worktree_lease);
        assert!(lock_worktree(&f.store, &journal.target.repo).is_ok());
        assert!(ensure_removable(&f.store, "sample").is_err());
        assert!(ensure_removable(&f.store, "unrelated").is_ok());
        let (journal_id, _) = f
            .store
            .open_journal::<Journal>(&f.run.artifact_token, "journal")
            .unwrap()
            .unwrap();
        finish(
            &f.store,
            &f.run,
            &journal_id,
            &journal.run_id,
            "rolled_back",
        )
        .unwrap();
        assert!(ensure_removable(&f.store, "sample").is_ok());
        assert!(ensure_worktree_clear(&f.store, &journal.target.repo).is_ok());
        assert!(ensure_worktree_clear(&f.store, &alias).is_ok());
        let (orphan, _) = f.store.create_run_directory().unwrap();
        f.store.journal_dir(&orphan, true).unwrap();
        assert!(ensure_removable(&f.store, "sample").is_err());
    }
    #[test]
    fn same_second_atomic_replace_remains_visible_to_git() {
        let dir = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(dir.path()).unwrap();
        let target = root.join("package.json");
        let staged = root.join("staged.tmp");
        repository::git(&root, &["init", "-b", "main"]).unwrap();
        repository::git(&root, &["config", "user.name", "Fixture"]).unwrap();
        repository::git(&root, &["config", "user.email", "fixture@example.invalid"]).unwrap();
        fs::write(&target, b"old\n").unwrap();
        repository::git(&root, &["add", "package.json"]).unwrap();
        repository::git(&root, &["commit", "-m", "fixture"]).unwrap();
        assert!(
            repository::git(&root, &["diff", "--name-only"])
                .unwrap()
                .is_empty()
        );
        let old_time = fs::metadata(&target).unwrap().modified().unwrap();
        fs::write(&staged, b"new\n").unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&staged)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        replace(&staged, &target).unwrap();
        assert_ne!(
            old_time.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            fs::metadata(&target)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        );
        assert_eq!(fs::read(&target).unwrap(), b"new\n");
        assert_eq!(
            String::from_utf8(repository::git(&root, &["diff", "--name-only"]).unwrap())
                .unwrap()
                .trim(),
            "package.json"
        );
    }

    #[test]
    fn apply_exact_two_files_preserves_crlf_and_rejects_replay() {
        let f = fixture();
        assert!(
            apply(
                &f.store,
                &f.plan_id,
                &f.run_id,
                &f.repo,
                &format!("APPLY {}   ", &f.run_id[..12])
            )
            .is_err()
        );
        let out = apply(
            &f.store,
            &f.plan_id,
            &f.run_id,
            &f.repo,
            &format!("APPLY UNVERIFIED {}", &f.run_id[..12]),
        )
        .unwrap();
        assert_eq!(out.status, "applied_local");
        assert!(!out.committed && !out.pushed);
        assert_eq!(fs::read(f.repo.join("package.json")).unwrap(), f.after_m);
        assert_eq!(
            fs::read(f.repo.join("package-lock.json")).unwrap(),
            f.after_l
        );
        assert_eq!(
            fs::read(f.repo.join("test.cjs")).unwrap(),
            b"// untouched\r\n"
        );
        assert_eq!(
            git(&f.repo, &["diff", "--name-only"]),
            "package-lock.json\npackage.json"
        );
        assert!(
            recover(
                &f.store,
                &f.plan_id,
                &f.run_id,
                &f.repo,
                &format!("RECOVER {}", &f.run_id[..12])
            )
            .is_err()
        );
    }
    #[test]
    fn interrupted_transaction_recovers_exact_original_bytes() {
        let f = fixture();
        let j = interrupted(&f);
        let active = lock_journal(&f.store, &f.run.artifact_token).unwrap();
        assert!(
            recover(
                &f.store,
                &f.plan_id,
                &f.run_id,
                &f.repo,
                &format!("RECOVER {}", &f.run_id[..12])
            )
            .is_err()
        );
        drop(active);
        let res = recover(
            &f.store,
            &f.plan_id,
            &f.run_id,
            &f.repo,
            &format!("RECOVER {}", &f.run_id[..12]),
        )
        .unwrap();
        assert_eq!(res.status, "recovered_local");
        assert_eq!(fs::read(path_for(&j, "pkg")).unwrap(), f.before_m);
        assert_eq!(fs::read(path_for(&j, "lock")).unwrap(), f.before_l);
        assert!(git(&f.repo, &["status", "--porcelain"]).is_empty());
    }
    #[test]
    fn recovery_refuses_unknown_file_bytes_and_tampered_backups() {
        let f = fixture();
        let j = interrupted(&f);
        fs::write(path_for(&j, "lock"), b"unrelated lock change").unwrap();
        assert!(
            recover(
                &f.store,
                &f.plan_id,
                &f.run_id,
                &f.repo,
                &format!("RECOVER {}", &f.run_id[..12])
            )
            .is_err()
        );
        assert_eq!(fs::read(path_for(&j, "pkg")).unwrap(), f.after_m);
        assert_eq!(
            fs::read(path_for(&j, "lock")).unwrap(),
            b"unrelated lock change"
        );
        fs::write(path_for(&j, "lock"), &f.before_l).unwrap();
        fs::write(
            f.store
                .journal_dir(&f.run.artifact_token, false)
                .unwrap()
                .join("manifest.before"),
            b"corrupt",
        )
        .unwrap();
        assert!(
            recover(
                &f.store,
                &f.plan_id,
                &f.run_id,
                &f.repo,
                &format!("RECOVER {}", &f.run_id[..12])
            )
            .is_err()
        );
        assert_eq!(fs::read(path_for(&j, "pkg")).unwrap(), f.after_m);
    }
    #[test]
    fn forged_validation_and_unrelated_lock_change_rejected() {
        let f = fixture();
        let mut forged = f.run.clone();
        forged.validation.state = "passed".into();
        let forged_id = f.store.put(RUNS, &forged).unwrap();
        assert!(resolution::verified_prepared_files(&f.store, &f.plan_id, &forged_id).is_err());
        let mut bad = f.run.clone();
        bad.lock_delta = vec![LockDelta {
            path: "node_modules/other".into(),
            before: None,
            after: Some("1.0.0".into()),
            metadata_changed: false,
        }];
        let id = f.store.put(RUNS, &bad).unwrap();
        assert!(resolution::verified_prepared_files(&f.store, &f.plan_id, &id).is_err());
        assert!(git(&f.repo, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn interrupted_reviewed_source_repair_recovers_all_three_files() {
        use crate::{
            compatibility::{self, EditRequest, RepairResult},
            resolution::Check,
            state::REPAIRS,
        };
        let f = fixture_impl(true);
        let mut failed = f.run.clone();
        let passing = Suite {
            state: "passed".into(),
            checks: vec![
                Check {
                    name: "npm ci (scripts disabled)".into(),
                    status: "passed".into(),
                    exit_code: Some(0),
                },
                Check {
                    name: "test".into(),
                    status: "passed".into(),
                    exit_code: Some(0),
                },
            ],
        };
        let mut updated = passing.clone();
        updated.state = "failed".into();
        updated.checks[1].status = "failed".into();
        updated.checks[1].exit_code = Some(1);
        failed.status = "compatibility_review_required".into();
        failed.validation = Validation {
            state: "failed".into(),
            baseline: passing.clone(),
            updated,
        };
        let failed_id = f.store.put(RUNS, &failed).unwrap();
        let context = compatibility::context(&f.store, &failed_id).unwrap();
        assert!(context.repair_eligible);
        let src = context.source_candidates.first().unwrap();
        let edit = EditRequest {
            path: src.path.clone(),
            package: src.package.clone(),
            before_hash: src.before_hash.clone(),
            replacement: "const isNumber=require('is-number');\nmodule.exports=v=>isNumber(v);\n"
                .into(),
            reason: "Remove obsolete synthetic version dependency".into(),
        };
        let (candidate_id, candidate) =
            compatibility::create_candidate(&f.store, &failed_id, &[edit]).unwrap();
        let repair = RepairResult {
            candidate_id,
            run_id: failed_id.clone(),
            plan_id: f.plan_id.clone(),
            source_paths: candidate.edits.iter().map(|e| e.path.clone()).collect(),
            created_at_ms: now_ms().unwrap(),
            status: "validated".into(),
            validation: Validation {
                state: "passed".into(),
                baseline: passing.clone(),
                updated: passing,
            },
            note: None,
        };
        let repair_id = f.store.put(REPAIRS, &repair).unwrap();
        let source_path = f.repo.join(&candidate.edits[0].path);
        let before = fs::read(&source_path).unwrap();
        let after = retain_eol(candidate.edits[0].replacement.as_bytes(), &before).unwrap();
        let target = target_for(&f.plan, &f.repo, true).unwrap();
        let j = Journal {
            run_id: failed_id,
            plan_id: f.plan_id.clone(),
            repair_id: Some(repair_id.clone()),
            target,
            nonce: nonce().unwrap(),
            manifest: Pair {
                before: scan::hash(&f.before_m),
                after: scan::hash(&f.after_m),
            },
            lock: Pair {
                before: scan::hash(&f.before_l),
                after: scan::hash(&f.after_l),
            },
            dirty_modes: None,
            sources: vec![SourcePair {
                path: candidate.edits[0].path.clone(),
                pair: Pair {
                    before: scan::hash(&before),
                    after: scan::hash(&after),
                },
            }],
        };
        let token = &failed.artifact_token;
        f.store.journal_dir(token, true).unwrap();
        f.store.write_journal_file(token, "lease", b"").unwrap();
        for (name, bytes) in [
            ("manifest.before", &f.before_m),
            ("manifest.after", &f.after_m),
            ("lock.before", &f.before_l),
            ("lock.after", &f.after_l),
            ("source-0.before", &before),
            ("source-0.after", &after),
        ] {
            f.store.write_journal_file(token, name, bytes).unwrap();
        }
        f.store.seal_journal(token, "journal", &j).unwrap();
        fs::write(f.repo.join("package.json"), &f.after_m).unwrap();
        fs::write(&source_path, b"unrelated source bytes").unwrap();
        assert!(
            recover_repair(
                &f.store,
                &repair_id,
                &f.repo,
                &format!("RECOVER REPAIR {}", &repair_id[..12])
            )
            .is_err()
        );
        assert_eq!(fs::read(f.repo.join("package.json")).unwrap(), f.after_m);
        fs::write(&source_path, &after).unwrap();
        let result = recover_repair(
            &f.store,
            &repair_id,
            &f.repo,
            &format!("RECOVER REPAIR {}", &repair_id[..12]),
        )
        .unwrap();
        assert_eq!(result.status, "recovered_local");
        assert_eq!(result.changed_files.len(), 3);
        assert_eq!(fs::read(f.repo.join("package.json")).unwrap(), f.before_m);
        assert_eq!(
            fs::read(f.repo.join("package-lock.json")).unwrap(),
            f.before_l
        );
        assert_eq!(fs::read(&source_path).unwrap(), before);
        assert!(git(&f.repo, &["status", "--porcelain"]).is_empty());
    }
}
