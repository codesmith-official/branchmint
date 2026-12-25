//! Minimal compatibility candidate generation and isolated validation. Only
//! directly related existing source files are eligible. No automatic repair.
use crate::{
    Result,
    approval::{self, Plan},
    impact::{self, Impact},
    resolution::{self, PreparedRun, Suite, Validation},
    scan::hash,
    snapshot,
    state::{REPAIR_CANDIDATES, REPAIRS, RUNS, Store},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_SOURCE: usize = 131072;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EditRequest {
    pub path: String,
    pub package: String,
    pub before_hash: String,
    pub replacement: String,
    pub reason: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Edit {
    pub path: String,
    pub package: String,
    pub before_hash: String,
    pub after_hash: String,
    pub replacement: String,
    pub reason: String,
    pub changed_lines: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Candidate {
    pub run_id: String,
    pub plan_id: String,
    pub created_at_ms: u64,
    pub edits: Vec<Edit>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceCandidate {
    pub path: String,
    pub package: String,
    pub before_hash: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Context {
    pub run_id: String,
    pub plan_id: String,
    pub branch: String,
    pub commit: String,
    pub repair_eligible: bool,
    pub validation: String,
    pub failed_checks: Vec<resolution::Check>,
    pub packages: Vec<Impact>,
    pub source_candidates: Vec<SourceCandidate>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Span {
    pub start: usize,
    pub removed: Vec<String>,
    pub added: Vec<String>,
    pub changed_lines: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewedChange {
    pub path: String,
    pub package: String,
    pub reason: String,
    pub before_hash: String,
    pub after_hash: String,
    pub diff: Span,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RepairResult {
    pub candidate_id: String,
    pub run_id: String,
    pub plan_id: String,
    pub source_paths: Vec<String>,
    pub created_at_ms: u64,
    pub status: String,
    pub validation: Validation,
    pub note: Option<String>,
}
fn related(text: &str, pkg: &str) -> bool {
    [
        format!("'{pkg}'"),
        format!("\"{pkg}\""),
        format!("'{pkg}/"),
        format!("\"{pkg}/"),
        format!("\x60{pkg}\x60"),
    ]
    .iter()
    .any(|p| text.contains(p))
}
pub fn span(before: &str, after: &str) -> Span {
    let b = before.replace("\r\n", "\n");
    let a = after.replace("\r\n", "\n");
    let b: Vec<_> = b.split('\n').collect();
    let a: Vec<_> = a.split('\n').collect();
    let mut prefix = 0;
    let mut suffix = 0;
    while prefix < b.len() && prefix < a.len() && b[prefix] == a[prefix] {
        prefix += 1;
    }
    while suffix < b.len() - prefix
        && suffix < a.len() - prefix
        && b[b.len() - 1 - suffix] == a[a.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let removed = b[prefix..b.len() - suffix]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    let added = a[prefix..a.len() - suffix]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    Span {
        start: prefix + 1,
        changed_lines: removed.len() + added.len(),
        removed,
        added,
    }
}
fn dangerous_increase(before: &str, after: &str) -> bool {
    // Conservative textual boundary, not a proof of semantic safety.
    let compact = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let b = compact(before);
    let a = compact(after);
    [
        "eval(",
        "newFunction(",
        "child_process",
        "process.env",
        "process[",
        "fetch(",
        "dangerouslySetInnerHTML",
        "exec(",
        "execFile(",
        "execSync(",
        "http.request(",
        "https.request(",
    ]
    .iter()
    .any(|p| a.matches(p).count() > b.matches(p).count())
}
fn validate_edits(plan: &Plan, requests: &[EditRequest]) -> Result<Vec<Edit>> {
    if requests.is_empty() || requests.len() > 5 {
        return Err("Choose 1–5 minimal existing related source files".into());
    }
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for e in requests {
        if !impact::source_path(&e.path)
            || !seen.insert(e.path.to_lowercase())
            || !plan.changes.iter().any(|c| c.name == e.package)
            || e.reason.trim().is_empty()
            || e.reason.chars().count() > 400
        {
            return Err("Invalid, duplicate or unapproved source edit".into());
        }
        let original = snapshot::source_bytes(&plan.scope, &e.path)?;
        if hash(&original) != e.before_hash {
            return Err("Source digest changed; re-inspect exact branch".into());
        }
        let original = std::str::from_utf8(&original)?;
        if !related(original, &e.package) {
            return Err("Source file lacks direct reference to approved package".into());
        }
        if e.replacement.is_empty()
            || e.replacement.len() > MAX_SOURCE
            || e.replacement.contains('\0')
            || dangerous_increase(original, &e.replacement)
        {
            return Err("Candidate outside minimal safe source limits".into());
        }
        let changed_lines = span(original, &e.replacement).changed_lines;
        if changed_lines == 0 || changed_lines > 80 {
            return Err(
                "Candidate exceeds minimal changed-line budget or no substantive source change"
                    .into(),
            );
        }
        result.push(Edit {
            path: e.path.clone(),
            package: e.package.clone(),
            before_hash: e.before_hash.clone(),
            after_hash: hash(e.replacement.as_bytes()),
            replacement: e.replacement.clone(),
            reason: e.reason.clone(),
            changed_lines,
        });
    }
    if result.iter().map(|e| e.changed_lines).sum::<usize>() > 120 {
        return Err("Total source change budget exceeded".into());
    }
    result.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(result)
}
pub fn context(store: &Store, run_id: &str) -> Result<Context> {
    let (plan, run, eligible) = match resolution::verified_repair_run(store, run_id) {
        Ok((p, r, _, _)) => (p, r, true),
        Err(_) => {
            let r: PreparedRun = store.get(RUNS, run_id)?;
            let (p, r) = resolution::verified_run(store, &r.plan_id, run_id)?;
            (p, r, false)
        }
    };
    let packages = impact::inspect(&plan)?;
    let mut source_candidates = Vec::new();
    for usage in &packages {
        for name in usage.paths.iter().take(10) {
            if source_candidates.len() >= 100 {
                break;
            }
            if let Ok(original) = snapshot::source_bytes(&plan.scope, name)
                && std::str::from_utf8(&original).is_ok_and(|s| related(s, &usage.package))
            {
                source_candidates.push(SourceCandidate {
                    path: name.clone(),
                    package: usage.package.clone(),
                    before_hash: hash(&original),
                });
            }
        }
    }
    Ok(Context {
        run_id: run_id.into(),
        plan_id: run.plan_id,
        branch: plan.scope.branch,
        commit: plan.scope.commit,
        repair_eligible: eligible,
        validation: run.validation.state,
        failed_checks: run
            .validation
            .updated
            .checks
            .into_iter()
            .filter(|c| c.status == "failed")
            .collect(),
        packages,
        source_candidates,
    })
}
pub fn create_candidate(
    store: &Store,
    run_id: &str,
    edits: &[EditRequest],
) -> Result<(String, Candidate)> {
    let (plan, run, _, _) = resolution::verified_repair_run(store, run_id)?;
    let edits = validate_edits(&plan, edits)?;
    let candidate = Candidate {
        run_id: run_id.into(),
        plan_id: run.plan_id,
        created_at_ms: approval::now_ms()?,
        edits,
    };
    let id = store.put(REPAIR_CANDIDATES, &candidate)?;
    Ok((id, candidate))
}
type Reviewed = (Candidate, Plan, PreparedRun, Vec<u8>, Vec<u8>);
pub(crate) fn reviewed(store: &Store, id: &str) -> Result<Reviewed> {
    let c: Candidate = store.get(REPAIR_CANDIDATES, id)?;
    let (p, r, m, l) = resolution::verified_repair_run(store, &c.run_id)?;
    let requests = c
        .edits
        .iter()
        .map(|e| EditRequest {
            path: e.path.clone(),
            package: e.package.clone(),
            before_hash: e.before_hash.clone(),
            replacement: e.replacement.clone(),
            reason: e.reason.clone(),
        })
        .collect::<Vec<_>>();
    if c.plan_id != r.plan_id || validate_edits(&p, &requests)? != c.edits {
        return Err("Repair candidate is no longer current".into());
    }
    Ok((c, p, r, m, l))
}
pub fn diff(store: &Store, id: &str) -> Result<Vec<ReviewedChange>> {
    let (c, p, _, _, _) = reviewed(store, id)?;
    c.edits
        .into_iter()
        .map(|e| {
            let before = snapshot::source_bytes(&p.scope, &e.path)?;
            let diff = span(std::str::from_utf8(&before)?, &e.replacement);
            Ok(ReviewedChange {
                path: e.path,
                package: e.package,
                reason: e.reason,
                before_hash: e.before_hash,
                after_hash: e.after_hash,
                diff,
            })
        })
        .collect()
}
pub fn validate(store: &Store, id: &str, confirmation: &str) -> Result<(String, RepairResult)> {
    let (c, p, run, m, l) = reviewed(store, id)?;
    let _project = p
        .project
        .as_ref()
        .map(|binding| store.operation_lease("projects", &binding.id))
        .transpose()?;
    approval::check_fresh(store, &p)?;
    if confirmation != format!("VALIDATE REPAIR {}", &id[..12]) {
        return Err(
            "Repair validation requires explicit reviewed diff and trusted-check confirmation"
                .into(),
        );
    }
    let inputs = c
        .edits
        .iter()
        .map(|e| (e.path.clone(), e.before_hash.clone(), e.replacement.clone()))
        .collect::<Vec<_>>();
    let check = resolution::validate_repair_snapshot(&p, &m, &l, &inputs);
    let (status, updated, note) = match check {
        Ok(updated) if updated.state == "passed" => (String::from("validated"), updated, None),
        Ok(updated) => (
            String::from("blocked"),
            updated,
            Some(String::from("Compatibility checks did not pass")),
        ),
        Err(_) => (
            String::from("blocked"),
            Suite {
                state: "not_run".into(),
                checks: vec![],
            },
            Some(String::from(
                "Validation did not establish a safe compatible result",
            )),
        ),
    };
    approval::check_fresh(store, &p)?;
    let repair = RepairResult {
        candidate_id: id.into(),
        run_id: c.run_id,
        plan_id: c.plan_id,
        source_paths: c.edits.iter().map(|e| e.path.clone()).collect(),
        created_at_ms: approval::now_ms()?,
        status: status.clone(),
        validation: Validation {
            state: if status == "validated" {
                "passed"
            } else {
                "failed"
            }
            .into(),
            baseline: run.validation.baseline,
            updated,
        },
        note,
    };
    let result_id = store.put(REPAIRS, &repair)?;
    Ok((result_id, repair))
}

pub(crate) fn checked_result(store: &Store, id: &str) -> Result<Reviewed> {
    let repair: RepairResult = store.get(REPAIRS, id)?;
    let (candidate, plan, run, m, l) = reviewed(store, &repair.candidate_id)?;
    let passed = |s: &Suite| {
        s.state == "passed"
            && s.checks.len() >= 2
            && s.checks
                .iter()
                .all(|c| c.status == "passed" && c.exit_code == Some(0))
    };
    if repair.status != "validated"
        || repair.validation.state != "passed"
        || repair.plan_id != candidate.plan_id
        || repair.run_id != candidate.run_id
        || repair.source_paths
            != candidate
                .edits
                .iter()
                .map(|e| e.path.clone())
                .collect::<Vec<_>>()
        || repair.validation.baseline != run.validation.baseline
        || !passed(&repair.validation.baseline)
        || !passed(&repair.validation.updated)
    {
        return Err("Repair result is not eligible to apply".into());
    }
    Ok((candidate, plan, run, m, l))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn minimal_change_span_and_dangerous_edits() {
        assert_eq!(span("a\r\nb\r\nc", "a\nbb\nc").changed_lines, 2);
        assert_eq!(span("a\nb", "a\nb").changed_lines, 0);
        assert!(related("require('is-number')", "is-number"));
        assert!(!related("const unrelated='is-number-extra';", "is-number"));
        for text in [
            "eval ('x')",
            "new Function ('x')",
            "require('child_process')",
            "process . env",
            "fetch ('x')",
            "execFile('x')",
            "https.request('x')",
        ] {
            assert!(dangerous_increase("const x=1;", text), "{text}");
        }
        assert!(!dangerous_increase("fetch('x');", "fetch('y');"));
    }
}
