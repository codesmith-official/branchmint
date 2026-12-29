//! Exact approved synthetic HTTP fixture only. Never compiled into release.
use super::*;
use crate::{
    approval, project,
    state::{UPGRADE_PREPARE_RECEIPTS, UPGRADE_PREPARED, UPGRADE_RECEIPTS},
    transaction::{lock_worktree, read_regular},
};
use crate::cargo_local_source::direct_fixture::{self as direct, DirectQualification, VerifiedCore};
/// Distinct typed fixture routes; direct can never select captured acquisition.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Mode { Captured, Direct }
impl Mode {
 pub(crate) fn domain(self)->&'static str {match self{Self::Captured=>"cargo-http-fixture-v1",Self::Direct=>"cargo-direct-http-fixture-v1"}}
 pub(crate) fn action(self)->&'static str {match self{Self::Captured=>"cargo_fixture",Self::Direct=>"cargo_direct_fixture"}}
 pub(crate) fn project(self)->&'static str {match self{Self::Captured=>"cargofixture",Self::Direct=>"cargodirectfixture"}}
 pub(crate) fn review(self)->&'static str {match self{Self::Captured=>"REVIEW CARGO CACHED FIXTURE",Self::Direct=>"REVIEW CARGO DIRECT FIXTURE"}}
 pub(crate) fn prepare(self)->&'static str {match self{Self::Captured=>"RUN CARGO CACHED FIXTURE",Self::Direct=>"RUN CARGO DIRECT FIXTURE"}}
 pub(crate) fn checks(self)->&'static str {match self{Self::Captured=>"RUN TRUSTED CARGO FIXTURE CHECKS",Self::Direct=>"RUN TRUSTED CARGO DIRECT FIXTURE CHECKS"}}
 pub(crate) fn approve(self)->&'static str {match self{Self::Captured=>"APPROVE CARGO FIXTURE",Self::Direct=>"APPROVE CARGO DIRECT FIXTURE"}}
 pub(crate) fn apply(self)->&'static str {match self{Self::Captured=>"APPLY CARGO FIXTURE",Self::Direct=>"APPLY CARGO DIRECT FIXTURE"}}
 pub(crate) fn recover(self)->&'static str {match self{Self::Captured=>"RECOVER CARGO FIXTURE",Self::Direct=>"RECOVER CARGO DIRECT FIXTURE"}}
 pub(crate) fn label(self)->&'static str {match self{Self::Captured=>"captured",Self::Direct=>"direct"}}
 fn core(self)->Result<Option<VerifiedCore>>{
   match self{
      Self::Captured=>Ok(None),
      Self::Direct=>{
        require(std::env::var("BRANCHMINT_APPROVED_DIRECT_CARGO_TEST").as_deref()==Ok("1"))?;
        let root=PathBuf::from(std::env::var_os("BRANCHMINT_CARGO_DIRECT_TOOLCHAIN").ok_or("Missing exact preinstalled Rust root")?);
        Ok(Some(VerifiedCore::reviewed(&root)?))
      }
   }
 }
 fn expected_core(self)->Result<Option<String>>{
   match self{Self::Captured=>Ok(None),Self::Direct=>Ok(Some(direct::reviewed_core_digest()?.to_owned()))}
 }
}
#[derive(Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Review {
        selected: String,
        from: String,
        target: String,
        confirmation: String,
    },
    Prepare {
        intent_id: String,
        confirmation: String,
        runtime_confirmation: String,
        trusted_checks_confirmation: String,
    },
    Approve {
        candidate_id: String,
        confirmation: String,
    },
    Apply {
        receipt_id: String,
        confirmation: String,
        interrupt: bool,
    },
    Recover {
        receipt_id: String,
        confirmation: String,
    },
    Status {
        receipt_id: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Intent {
    domain: String,
    project: project::Binding,
    source: Scope,
    expires: u64,
    binding: Binding,
    #[serde(default,skip_serializing_if="Option::is_none")]
    direct_core_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Prepared {
    domain: String,
    intent_id: String,
    intent: Intent,
    inner_id: String,
    after: [Vec<u8>; 2],
    baseline_report_sha256: String,
    candidate_metadata_sha256: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    direct_qualification: Option<DirectQualification>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Receipt {
    domain: String,
    candidate_id: String,
    prepared: Prepared,
    inner_id: String,
}
fn require(b: bool) -> Result<()> {
    if b {
        Ok(())
    } else {
        Err("Wrong exact Cargo synthetic fixture scope".into())
    }
}
fn phrase(actual: &str, prefix: &str, id: &str) -> Result<()> {
    require(id.len() == 64 && actual == format!("{prefix} {}", &id[..12]))
}
pub(crate) fn fixture(mode:Mode) -> Result<PathBuf> {
 let path=match mode{
  Mode::Captured=>{
   require(std::env::var("BRANCHMINT_APPROVED_SYNTHETIC_CARGO_TEST").as_deref()==Ok("1")&&std::env::var("BM_CARGO_APPROVED_HTTP_FIXTURE").as_deref()==Ok("1"))?;
   std::env::var("BRANCHMINT_CARGO_FIXTURE_ROOT")?
  }
  Mode::Direct=>{
   require(std::env::var("BRANCHMINT_APPROVED_DIRECT_CARGO_TEST").as_deref()==Ok("1"))?;
   std::env::var("BRANCHMINT_CARGO_DIRECT_FIXTURE_ROOT")?
  }
 };
 Ok(dunce::canonicalize(path)?)
}
pub(crate) fn source_bytes(mode:Mode)->Result<[Vec<u8>;3]>{
 let b=match mode {
  Mode::Captured=>{let f=fixture(mode)?;[pinned_bytes(&f.join("before-Cargo.toml"),M_SHA,LIMIT)?,pinned_bytes(&f.join("before-Cargo.lock"),L_SHA,LIMIT)?,pinned_bytes(&f.join("project/src/lib.rs"),LIB_SHA,LIMIT)?]}
  Mode::Direct=>direct::exact_source_bytes(),
 };
 require(scan::hash(&b[0])==M_SHA&&scan::hash(&b[1])==L_SHA&&scan::hash(&b[2])==LIB_SHA)?;
 Ok(b)
}
pub(crate) fn captured_after() -> [Vec<u8>; 2] {
    [
        include_bytes!("../../../tests/fixtures/cargo-native-2026-12-29/after-Cargo.toml").to_vec(),
        include_bytes!("../../../tests/fixtures/cargo-native-2026-12-29/after-Cargo.lock").to_vec(),
    ]
}
fn scope(mode:Mode,store: &Store, id: &str, branch: &str, clean: bool) -> Result<(project::Binding, Scope)> {
    require(id == mode.project() && branch == "main")?;
    let (p, c) = project::get(store, id)?;
    let parent = store.root().parent().ok_or("Unexpected fixture state")?;
    require(parent.parent() == Some(fixture(mode)?.as_path()) && c.repo == parent.join("repo"))?;
    let s = repository::scope(&c.repo, branch)?;
    require(s.checked_out.as_deref() == Some(branch) && (!clean || !s.dirty))?;
    Ok((p, s))
}
fn exact_source(mode:Mode,s: &Scope) -> Result<[Vec<u8>; 3]> {
    let b = source_bytes(mode)?;
    for (i, name) in ["Cargo.toml", "Cargo.lock", "src/lib.rs"]
        .iter()
        .enumerate()
    {
        // The normal root snapshot API deliberately rejects arbitrary nested paths.
        // The one exact synthetic source path is separately verified as a regular
        // committed blob, not added to the production root filename allowlist.
        let committed = if i == 2 {
            let tree = repository::git(&s.repo, &["ls-tree", &s.commit, "--", name])?;
            require(tree.starts_with(b"100644 blob "))?;
            repository::git(
                &s.repo,
                &["cat-file", "blob", &format!("{}:{name}", s.commit)],
            )?
        } else {
            repository::snapshot_file(s, name, false)?.ok_or("Missing exact fixture root file")?
        };
        require(committed == b[i] && read_regular(&s.repo.join(name))? == b[i])?;
    }
    Ok(b)
}
fn binding(mode:Mode,s: &Scope, b: &[Vec<u8>; 3]) -> Result<Binding> {
    let bin=match mode{
      Mode::Captured=>dunce::canonicalize(std::env::var("BRANCHMINT_CARGO_FIXTURE_TOOLCHAIN")?)?,
      // Caller has independently verified the exact real root before using it.
      Mode::Direct=>PathBuf::from(std::env::var_os("BRANCHMINT_CARGO_DIRECT_TOOLCHAIN").ok_or("Missing exact preinstalled Rust root")?).join("bin"),
    };
    let cargo = bin.join("cargo");
    let rustc = bin.join("rustc");
    pinned_bytes(&cargo, CARGO_SHA, 64 * 1024 * 1024)?;
    pinned_bytes(&rustc, RUSTC_SHA, 64 * 1024 * 1024)?;
    let profile = Binding {
        mode: MODE.into(),
        source: s.clone(),
        source_digests: digest(&b[0], &b[1]),
        source_lib_sha256: LIB_SHA.into(),
        cargo,
        cargo_sha256: CARGO_SHA.into(),
        rustc,
        rustc_sha256: RUSTC_SHA.into(),
        registry: SOURCE.into(),
        selected: "base64".into(),
        from: "0.22.1".into(),
        target: "0.23.1".into(),
        approved: ARCHIVES
            .map(|(n, v, c)| (n.into(), v.into(), c.into()))
            .to_vec(),
        index_pins: if mode==Mode::Captured {INDEX.map(|(n,c)|(n.into(),c.into())).to_vec()}else{vec![]},
        review_phrase: String::new(),
    };
    let token = scan::hash(&serde_json::to_vec(&profile)?);
    profile.sign(&format!("TRUST LOCAL CARGO {}", &token[..12]))
}
fn verify_binding(mode:Mode,i:&Binding,s:&Scope,b:&[Vec<u8>;3])->Result<()>{
 match mode{
  Mode::Captured=>i.verify(s,&b[0],&b[1],&b[2])?,
  Mode::Direct=>{
    // No captured sparse index pin or proof can ever be used by direct.
    require(i.index_pins.is_empty())?;
    let old=manifest(&b[0])?;lock(&b[1],&old,&catalog())?;
    require(old.direct.get("base64").map(String::as_str)==Some("0.22.1"))?;
  }
 }
 require(binding(mode,s,b)?==*i)
}
fn check_intent(mode:Mode,store:&Store,id:&str,branch:&str,i:&Intent,clean:bool)->Result<Scope>{
 let (p,s)=scope(mode,store,id,branch,clean)?;
 require(i.domain==mode.domain()&&i.direct_core_sha256==mode.expected_core()?&&p==i.project&&s.repo==i.source.repo&&s.commit==i.source.commit&&s.reference==i.source.reference&&s.branch==i.source.branch)?;
 // Recovery/status can operate without a runtime (only sealed exact journal
 // bytes), but all preparatory/application checks require current core proof.
 if clean{
   require(approval::now_ms()?<=i.expires)?;
   let core=mode.core()?;
   require(core.as_ref().map(|c|c.fingerprint().to_owned())==i.direct_core_sha256)?;
   let b=exact_source(mode,&s)?;
   verify_binding(mode,&i.binding,&s,&b)?;
 }
 Ok(s)
}
fn check_prepared(
    mode:Mode,
    store: &Store,
    id: &str,
    branch: &str,
    p: &Prepared,
    clean: bool,
) -> Result<Scope> {
    let sha = |v: &str| {
        v.len() == 64
            && v.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    require(
        p.domain == mode.domain()
            && p.after == captured_after()
            && sha(&p.baseline_report_sha256)
            && sha(&p.candidate_metadata_sha256),
    )?;
    match (mode,&p.direct_qualification) {
       (Mode::Captured,None)=>{},
       (Mode::Direct,Some(q))=>q.verify()?,
       _=>return Err("Wrong direct/captured Cargo proof domain".into())
    }
    let s = check_intent(mode,store, id, branch, &p.intent, clean)?;
    require(store.get::<Intent>(UPGRADE_PREPARE_RECEIPTS, &p.intent_id)? == p.intent)?;
    store.verify_upgrade_prepare_consumed(&p.intent_id)?;
    let c = store.get::<Candidate>(CARGO_LOCAL_FIXTURE, &p.inner_id)?;
    require(
        c.mode == MODE
            && c.before == p.intent.binding.source_digests
            && c.after == digest(&p.after[0], &p.after[1])
            && c.checks == ["metadata_locked", "cargo_test"]
            && store.get::<Binding>(CARGO_LOCAL_FIXTURE, &c.binding)? == p.intent.binding,
    )?;
    Ok(s)
}
fn read_receipt(mode:Mode,store: &Store, id: &str, branch: &str, rid: &str, clean: bool) -> Result<Receipt> {
    let r = store.get::<Receipt>(UPGRADE_RECEIPTS, rid)?;
    require(
        r.domain == mode.domain()
            && store.get::<Prepared>(UPGRADE_PREPARED, &r.candidate_id)? == r.prepared,
    )?;
    check_prepared(mode,store, id, branch, &r.prepared, clean)?;
    Ok(r)
}
pub(crate) fn perform(mode:Mode,store: &Store, id: &str, branch: &str, request: Request) -> Result<Value> {
    match request {
        Request::Review {
            selected,
            from,
            target,
            confirmation,
        } => {
            require(
                confirmation == mode.review()
                    && selected == "base64"
                    && from == "0.22.1"
                    && target == "0.23.1",
            )?;
            let (p, s) = scope(mode,store, id, branch, true)?;
            let b = exact_source(mode,&s)?;
            let Detection::Root(_) = inspect_committed(&s)? else {
                return Err("Missing fixture root".into());
            };
            // Review performs only local static runtime/source checks; no network or manager process.
            let core=mode.core()?;
            let core_sha=core.as_ref().map(|c|c.fingerprint().to_owned());
            require(core_sha==mode.expected_core()?)?;
            let binding = binding(mode,&s, &b)?;
            verify_binding(mode,&binding,&s,&b)?;
            let i = Intent {
                domain: mode.domain().into(),
                project: p,
                source: s,
                expires: approval::now_ms()? + if mode==Mode::Direct{900_000}else{300_000},
                binding,
                direct_core_sha256:core_sha,
            };
            let iid = store.put(UPGRADE_PREPARE_RECEIPTS, &i)?;
            Ok(
                json!({"intentId":iid,"approvedArchives":i.binding.approved,"registry":i.binding.registry,"runtimeConfirmation":i.binding.review_phrase,"confirmation":format!("{} {}",mode.prepare(),&iid[..12]),"trustedChecksConfirmation":format!("{} {}",mode.checks(),&iid[..12]),"fixtureProofOnly":true,"sourceMode":mode.label(),"coreInventory":i.direct_core_sha256}),
            )
        }
        Request::Prepare {
            intent_id,
            confirmation,
            runtime_confirmation,
            trusted_checks_confirmation,
        } => {
            let i = store.get::<Intent>(UPGRADE_PREPARE_RECEIPTS, &intent_id)?;
            phrase(&confirmation,mode.prepare(),&intent_id)?;
            require(runtime_confirmation == i.binding.review_phrase)?;
            phrase(
                &trusted_checks_confirmation,
                mode.checks(),
                &intent_id,
            )?;
            let s = check_intent(mode,store, id, branch, &i, true)?;
            let _lease = lock_worktree(store, &s.repo)?;
            check_intent(mode,store, id, branch, &i, true)?;
            store.consume_upgrade_prepare(&intent_id)?;
            let b = exact_source(mode,&s)?;
            let tmp = tempfile::tempdir_in(fixture(mode)?)?;
            let job = tmp.path();
            let cwd = job.join("snapshot");
            fs::create_dir_all(cwd.join("src"))?;
            for (idx, name) in ["Cargo.toml", "Cargo.lock", "src/lib.rs"]
                .iter()
                .enumerate()
            {
                fs::write(cwd.join(name), &b[idx])?;
            }
            // Explicit Direct branch is the sole direct acquisition. The
            // signed one-use intent was consumed before any public request.
            let direct_core=mode.core()?;
            let direct_qualification=match (mode,direct_core.as_ref()){
               (Mode::Direct,Some(core))=>{
                 direct::require_no_ancestor_config(&cwd)?;
                 let seed=job.join("direct-seed");fs::create_dir(&seed)?;
                 let evidence=direct::fetch_exact_fixture(core,&direct::exact_source_scope())?;
                 let q=evidence.seed_native_cache(core,&seed,&job.join("cargo-home"))?;
                 q.verify()?;
                 println!("DIRECT_CARGO_HTTP_SOURCE_PROOF_OK {}",q.digest());
                 Some(q)
               }
               (Mode::Captured,None)=>{
                 copy_cache(&i.binding,&fixture(mode)?,&job.join("cargo-home"),&b[0])?;
                 None
               }
               _=>return Err("No exact direct Cargo runtime/source qualification".into())
            };
            let g = command(
                &i.binding,
                &cwd,
                job,
                &["metadata", "--locked", "--offline", "--format-version=1"],
            )?;
            let Detection::Root(src) = inspect_committed(&s)? else {
                return Err("Missing committed fixture root".into());
            };
            let evidence = Evidence {
                manifest: &b[0],
                lock: &b[1],
                metadata: &g,
                snapshot: &cwd,
                cache: &job.join("cargo-home"),
                target: &job.join("target"),
                runtime_sha256: &i.binding.cargo_sha256,
            };
            let rpt = verify_native_report(&src, &evidence, &catalog())?;
            require(!rpt.update_lookup_performed && !rpt.upgrade_eligible && rpt.rows.len() == 2)?;
            let out = command(&i.binding, &cwd, job, &["test", "--locked", "--offline"])?;
            require(
                String::from_utf8_lossy(&out).contains("1 passed")
                    && fs::read(cwd.join("Cargo.toml"))? == b[0]
                    && fs::read(cwd.join("Cargo.lock"))? == b[1],
            )?;
            command(
                &i.binding,
                &cwd,
                job,
                &["add", "base64@=0.23.1", "--offline"],
            )?;
            let a = [
                fs::read(cwd.join("Cargo.toml"))?,
                fs::read(cwd.join("Cargo.lock"))?,
            ];
            let ng = command(
                &i.binding,
                &cwd,
                job,
                &["metadata", "--locked", "--offline", "--format-version=1"],
            )?;
            require(
                selected_pair(
                    (&b[0], &b[1], &g),
                    (&a[0], &a[1], &ng),
                    "base64",
                    "0.23.1",
                    &catalog(),
                )? == ["add", "base64@=0.23.1", "--offline"],
            )?;
            let out = command(&i.binding, &cwd, job, &["test", "--locked", "--offline"])?;
            require(
                String::from_utf8_lossy(&out).contains("1 passed")
                    && fs::read(cwd.join("Cargo.toml"))? == a[0]
                    && fs::read(cwd.join("Cargo.lock"))? == a[1]
                    && fs::read(cwd.join("src/lib.rs"))? == b[2]
                    && a == captured_after(),
            )?;
            if let Some(core)=direct_core.as_ref(){core.recheck()?;}
            let bid = store.put(CARGO_LOCAL_FIXTURE, &i.binding)?;
            let inner = Candidate {
                mode: MODE.into(),
                binding: bid,
                before: digest(&b[0], &b[1]),
                after: digest(&a[0], &a[1]),
                checks: vec!["metadata_locked".into(), "cargo_test".into()],
            };
            let inner_id = store.put(CARGO_LOCAL_FIXTURE, &inner)?;
            let p = Prepared {
                domain: mode.domain().into(),
                intent_id,
                intent: i,
                inner_id,
                after: a,
                baseline_report_sha256: rpt.native_evidence_sha256.clone(),
                candidate_metadata_sha256: scan::hash(&ng),
                direct_qualification,
            };
            check_prepared(mode,store, id, branch, &p, true)?;
            let cid = store.put(UPGRADE_PREPARED, &p)?;
            Ok(
                json!({"candidateId":cid,"status":"fixture_validated","fixtureProofOnly":true,"nativeReport":rpt.rows.len(),"sourceMode":mode.label(),"directProof":p.direct_qualification.as_ref().map(|q|q.digest())}),
            )
        }
        Request::Approve {
            candidate_id,
            confirmation,
        } => {
            let p = store.get::<Prepared>(UPGRADE_PREPARED, &candidate_id)?;
            phrase(&confirmation,mode.approve(),&candidate_id)?;
            let s = check_prepared(mode,store, id, branch, &p, true)?;
            let _lease = lock_worktree(store, &s.repo)?;
            check_prepared(mode,store, id, branch, &p, true)?;
            // Deterministic signed no-repeat marker before creating inner receipt.
            store.put(
                CARGO_LOCAL_FIXTURE,
                &(mode.domain(), "candidate-approval",&candidate_id),
            )?;
            let inner_id = durable::approve(
                store,
                &p.inner_id,
                &format!("APPROVE LOCAL CANDIDATE {}", &p.inner_id[..12]),
            )?;
            let r = Receipt {
                domain: mode.domain().into(),
                candidate_id,
                prepared: p,
                inner_id,
            };
            let rid = store.put(UPGRADE_RECEIPTS, &r)?;
            Ok(json!({"receiptId":rid}))
        }
        Request::Apply {
            receipt_id,
            confirmation,
            interrupt,
        } => {
            phrase(&confirmation,mode.apply(),&receipt_id)?;
            let r = read_receipt(mode,store, id, branch, &receipt_id, true)?;
            store.consume_upgrade_receipt(&receipt_id)?;
            let a = &r.prepared.after;
            let result = durable::apply(
                store,
                &r.inner_id,
                &format!("APPLY LOCAL CANDIDATE {}", &r.inner_id[..12]),
                [&a[0], &a[1]],
                interrupt,
            );
            if interrupt {
                require(
                    result
                        .err()
                        .is_some_and(|e| e.to_string().contains("Synthetic interruption")),
                )?;
            } else {
                result?;
            }
            Ok(json!({"status":if interrupt{"recovery_required"}else{"applied"}}))
        }
        Request::Recover {
            receipt_id,
            confirmation,
        } => {
            phrase(&confirmation,mode.recover(),&receipt_id)?;
            let r = read_receipt(mode,store, id, branch, &receipt_id, false)?;
            store.verify_upgrade_consumed(&receipt_id)?;
            durable::recover(
                store,
                &r.inner_id,
                &format!("RECOVER LOCAL CANDIDATE {}", &r.inner_id[..12]),
            )?;
            Ok(json!({"status":"rolled_back"}))
        }
        Request::Status { receipt_id } => {
            let r = read_receipt(mode,store, id, branch, &receipt_id, false)?;
            let status = durable::status(store, &r.inner_id)?;
            Ok(json!({"status":status,"fixtureProofOnly":true,"sourceMode":mode.label(),"directProof":r.prepared.direct_qualification.as_ref().map(|q|q.digest())}))
        }
    }
}
