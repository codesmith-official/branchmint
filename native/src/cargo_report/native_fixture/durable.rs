//! Exact synthetic local trust journal harness. Production Receipt/Validation
//! types and runtime qualification remain untouched.
use super::*;
use crate::transaction::{lock_journal, lock_worktree, read_regular, replace, stage};
const MODE: &str = "cargo-local-fixture-v1";
const FILES: [&str; 2] = ["Cargo.toml", "Cargo.lock"];
const BACKUPS: [[&str; 2]; 2] = [
    ["manifest.before", "lock.before"],
    ["manifest.after", "lock.after"],
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Receipt {
    mode: String,
    candidate_id: String,
    token: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct LocalJournal {
    mode: String,
    receipt_id: String,
    receipt: Receipt,
    candidate: Candidate,
    scope: repository::Scope,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Outcome {
    mode: String,
    receipt_id: String,
    journal_id: String,
    status: String,
}
pub(super) fn approve(store: &Store, cid: &str, phrase: &str) -> Result<String> {
    let candidate: Candidate = store.get(CARGO_LOCAL_FIXTURE, cid)?;
    if candidate.mode != MODE || phrase != format!("APPROVE LOCAL CANDIDATE {}", &cid[..12]) {
        return Err("Separate local fixture candidate approval required".into());
    }
    let (token, _) = store.create_run_directory()?;
    store.put(
        CARGO_LOCAL_FIXTURE,
        &Receipt {
            mode: MODE.into(),
            candidate_id: cid.into(),
            token,
        },
    )
}
fn expected(store: &Store, rid: &str) -> Result<LocalJournal> {
    let receipt: Receipt = store.get(CARGO_LOCAL_FIXTURE, rid)?;
    let candidate: Candidate = store.get(CARGO_LOCAL_FIXTURE, &receipt.candidate_id)?;
    let binding: Binding = store.get(CARGO_LOCAL_FIXTURE, &candidate.binding)?;
    if receipt.mode != MODE
        || candidate.mode != MODE
        || binding.mode != MODE
        || binding.source_digests != candidate.before
        || candidate.checks != ["metadata_locked", "cargo_test"]
    {
        return Err("Wrong distinct local qualification".into());
    }
    Ok(LocalJournal {
        mode: MODE.into(),
        receipt_id: rid.into(),
        receipt,
        candidate,
        scope: binding.source,
    })
}
fn pair_read(repo: &Path) -> Result<[Vec<u8>; 2]> {
    Ok([
        read_regular(&repo.join(FILES[0]))?,
        read_regular(&repo.join(FILES[1]))?,
    ])
}
fn scope_and_known(j: &LocalJournal) -> Result<[Vec<u8>; 2]> {
    let cur = repository::scope(&j.scope.repo, &j.scope.branch)?;
    if cur.repo != j.scope.repo
        || cur.commit != j.scope.commit
        || cur.reference != j.scope.reference
        || cur.checked_out != j.scope.checked_out
    {
        return Err("Local recovery checkout changed".into());
    }
    if scan::hash(&read_regular(&cur.repo.join("src/lib.rs"))?) != LIB_SHA {
        return Err("Reviewed fixture test source changed; preserve and stop".into());
    }
    let current = pair_read(&cur.repo)?;
    let old = [
        j.candidate.before.manifest.as_str(),
        j.candidate
            .before
            .lock
            .as_deref()
            .ok_or("Missing original lock")?,
    ];
    let new = [
        j.candidate.after.manifest.as_str(),
        j.candidate
            .after
            .lock
            .as_deref()
            .ok_or("Missing candidate lock")?,
    ];
    for n in 0..2 {
        let h = scan::hash(&current[n]);
        if h != old[n] && h != new[n] {
            return Err("Unrelated target bytes preserved".into());
        }
    }
    // All fixture worktree writes must be exactly the tracked pair; no unknown,
    // staged or unrelated modifications, including untracked files.
    let status = String::from_utf8(repository::git(
        &cur.repo,
        &["status", "--porcelain", "-z", "--untracked-files=all"],
    )?)?;
    for item in status.split_terminator('\0') {
        if !item.strip_prefix(" M ").is_some_and(|p| FILES.contains(&p)) {
            return Err("Unrelated local fixture change preserved".into());
        }
    }
    Ok(current)
}
fn verified_backups(store: &Store, j: &LocalJournal) -> Result<[[Vec<u8>; 2]; 2]> {
    let token = &j.receipt.token;
    let old = [
        store.read_journal_file(token, BACKUPS[0][0])?,
        store.read_journal_file(token, BACKUPS[0][1])?,
    ];
    let new = [
        store.read_journal_file(token, BACKUPS[1][0])?,
        store.read_journal_file(token, BACKUPS[1][1])?,
    ];
    if digest(&old[0], &old[1]) != j.candidate.before
        || digest(&new[0], &new[1]) != j.candidate.after
    {
        return Err("Signed local fixture backup digest mismatch".into());
    }
    Ok([old, new])
}
fn open(store: &Store, j: &LocalJournal) -> Result<String> {
    let (id, actual): (String, LocalJournal) = store
        .open_journal(&j.receipt.token, "journal")?
        .ok_or("Missing local fixture journal")?;
    if *j != actual
        || store
            .open_journal::<Outcome>(&j.receipt.token, "outcome")?
            .is_some()
    {
        return Err("Local fixture journal mismatch or finalized".into());
    }
    verified_backups(store, j)?;
    Ok(id)
}
fn write_one(j: &LocalJournal, n: usize, bytes: &[u8]) -> Result<()> {
    let dest = j.scope.repo.join(FILES[n]);
    let temp = j.scope.repo.join(format!(
        ".branchmint-local-fixture-{}-{n}",
        &j.receipt.token[..12]
    ));
    stage(&temp, bytes, &dest)?;
    replace(&temp, &dest)?;
    if read_regular(&dest)? != bytes {
        return Err("Local fixture replacement readback mismatch".into());
    }
    Ok(())
}
fn finish(store: &Store, j: &LocalJournal, id: &str, status: &str) -> Result<()> {
    let out = Outcome {
        mode: MODE.into(),
        receipt_id: j.receipt_id.clone(),
        journal_id: id.into(),
        status: status.into(),
    };
    store.seal_journal(&j.receipt.token, "outcome", &out)?;
    if store
        .open_journal::<Outcome>(&j.receipt.token, "outcome")?
        .map(|(_, v)| v)
        != Some(out)
    {
        return Err("Local fixture outcome readback mismatch".into());
    }
    Ok(())
}
pub(super) fn apply(
    store: &Store,
    rid: &str,
    phrase: &str,
    new: [&[u8]; 2],
    interrupt: bool,
) -> Result<()> {
    if phrase != format!("APPLY LOCAL CANDIDATE {}", &rid[..12]) {
        return Err("Exact local apply phrase required".into());
    }
    let j = expected(store, rid)?;
    let _repo = lock_worktree(store, &j.scope.repo)?;
    if store.journal_exists(&j.receipt.token)? {
        return Err("Local apply receipt already used".into());
    }
    let old = scope_and_known(&j)?;
    if digest(&old[0], &old[1]) != j.candidate.before || digest(new[0], new[1]) != j.candidate.after
    {
        return Err("Exact local fixture pair mismatch".into());
    }
    // Exclusive durable journal directory is this fixture's one-time marker.
    store.journal_dir(&j.receipt.token, true)?;
    store.write_journal_file(&j.receipt.token, "lease", b"cargo-local-fixture-v1\n")?;
    let _journal = lock_journal(store, &j.receipt.token)?;
    for n in 0..2 {
        store.write_journal_file(&j.receipt.token, BACKUPS[0][n], &old[n])?;
        store.write_journal_file(&j.receipt.token, BACKUPS[1][n], new[n])?;
    }
    store.seal_journal(&j.receipt.token, "journal", &j)?;
    let id = open(store, &j)?;
    for (n, bytes) in new.iter().enumerate() {
        if scope_and_known(&j)?[n] != old[n] {
            return Err("Local fixture source drifted before write".into());
        }
        write_one(&j, n, bytes)?;
        if interrupt && n == 0 {
            return Err("Synthetic interruption after first durable replacement".into());
        }
    }
    let final_pair = scope_and_known(&j)?;
    if digest(&final_pair[0], &final_pair[1]) != j.candidate.after {
        return Err("Apply incomplete".into());
    }
    finish(store, &j, &id, "applied")
}
pub(super) fn recover(store: &Store, rid: &str, phrase: &str) -> Result<()> {
    if phrase != format!("RECOVER LOCAL CANDIDATE {}", &rid[..12]) {
        return Err("Exact local recovery phrase required".into());
    }
    let j = expected(store, rid)?;
    let _repo = lock_worktree(store, &j.scope.repo)?;
    let _journal = lock_journal(store, &j.receipt.token)?;
    let id = open(store, &j)?;
    let [old, _] = verified_backups(store, &j)?;
    for (n, bytes) in old.iter().enumerate() {
        if scope_and_known(&j)?[n] != *bytes {
            write_one(&j, n, bytes)?;
        }
    }
    let final_pair = scope_and_known(&j)?;
    if digest(&final_pair[0], &final_pair[1]) != j.candidate.before {
        return Err("Recovery incomplete".into());
    }
    finish(store, &j, &id, "rolled_back")
}

pub(super) fn exercise(
    store: &Store,
    state_path: &Path,
    repo: &Path,
    cid: &str,
    old: [&[u8]; 2],
    new: [&[u8]; 2],
) -> Result<()> {
    assert!(approve(store, cid, "YES").is_err());
    let rid = approve(
        store,
        cid,
        &format!("APPROVE LOCAL CANDIDATE {}", &cid[..12]),
    )?;
    let phrase = format!("APPLY LOCAL CANDIDATE {}", &rid[..12]);
    let recovery = format!("RECOVER LOCAL CANDIDATE {}", &rid[..12]);
    assert!(apply(store, &rid, "YES", new, true).is_err());
    assert!(apply(store, &rid, &phrase, [old[0], new[1]], true).is_err());
    assert!(!store.journal_exists(&expected(store, &rid)?.receipt.token)?);
    assert!(
        apply(store, &rid, &phrase, new, true)
            .unwrap_err()
            .to_string()
            .contains("Synthetic interruption")
    );
    assert_eq!(pair_read(repo)?, [new[0].to_vec(), old[1].to_vec()]);
    assert!(apply(store, &rid, &phrase, new, false).is_err());
    // Fresh Store reopens the durable signed records, not in-memory proof.
    let reopened = Store::new(state_path)?;
    let j = expected(&reopened, &rid)?;
    let dir = reopened.journal_dir(&j.receipt.token, false)?;
    let manifest_backup = dir.join("manifest.before");
    fs::write(&manifest_backup, b"tamper")?;
    assert!(recover(&reopened, &rid, &recovery).is_err());
    assert_eq!(pair_read(repo)?, [new[0].to_vec(), old[1].to_vec()]);
    fs::write(&manifest_backup, old[0])?;
    let record = dir.join("journal.json");
    let original = fs::read(&record)?;
    let mut tamper: Value = serde_json::from_slice(&original)?;
    tamper["signature"] = json!("0".repeat(64));
    fs::write(&record, serde_json::to_vec(&tamper)?)?;
    assert!(recover(&reopened, &rid, &recovery).is_err());
    fs::write(&record, original)?;
    fs::write(repo.join(FILES[0]), b"unrelated user bytes")?;
    assert!(recover(&reopened, &rid, &recovery).is_err());
    assert_eq!(fs::read(repo.join(FILES[0]))?, b"unrelated user bytes");
    fs::write(repo.join(FILES[0]), new[0])?;
    assert!(recover(&reopened, &rid, "YES").is_err());
    recover(&reopened, &rid, &recovery)?;
    assert_eq!(pair_read(repo)?, [old[0].to_vec(), old[1].to_vec()]);
    assert!(recover(&reopened, &rid, &recovery).is_err());
    assert!(apply(&reopened, &rid, &phrase, new, false).is_err());
    let second = approve(
        &reopened,
        cid,
        &format!("APPROVE LOCAL CANDIDATE {}", &cid[..12]),
    )?;
    apply(
        &reopened,
        &second,
        &format!("APPLY LOCAL CANDIDATE {}", &second[..12]),
        new,
        false,
    )?;
    assert_eq!(pair_read(repo)?, [new[0].to_vec(), new[1].to_vec()]);
    assert!(
        apply(
            &reopened,
            &second,
            &format!("APPLY LOCAL CANDIDATE {}", &second[..12]),
            new,
            false
        )
        .is_err()
    );
    Ok(())
}

pub(super) fn status(store: &Store, rid: &str) -> Result<String> {
    let j = expected(store, rid)?;
    if !store.journal_exists(&j.receipt.token)? {
        return Ok("approved".into());
    }
    let (id, actual) = store
        .open_journal::<LocalJournal>(&j.receipt.token, "journal")?
        .ok_or("Missing fixture journal")?;
    if actual != j {
        return Err("Unexpected fixture journal".into());
    }
    verified_backups(store, &j)?;
    match store.open_journal::<Outcome>(&j.receipt.token, "outcome")? {
        None => Ok("recovery_required".into()),
        Some((_, o))
            if o.mode == MODE
                && o.receipt_id == rid
                && o.journal_id == id
                && matches!(o.status.as_str(), "applied" | "rolled_back") =>
        {
            Ok(o.status)
        }
        _ => Err("Unexpected fixture outcome".into()),
    }
}
