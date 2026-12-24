//! Conservative direct package usage evidence on the exact approved commit.
//! No source content is included in reports; paths only, bounded per package.
use crate::{Result, approval::Plan, npm, repository, snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Impact {
    pub package: String,
    pub category: String,
    pub from: String,
    pub target: String,
    pub update_type: String,
    pub paths: Vec<String>,
    pub status: String,
    pub truncated: bool,
}

pub fn source_path(path: &str) -> bool {
    if !snapshot::safe_relative(path)
        || path.starts_with('-')
        || path.split('/').any(|p| p.starts_with('.'))
    {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    let excluded = [
        "node_modules",
        "dist",
        "build",
        "coverage",
        "vendor",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "fixtures",
        "scripts",
        "config",
    ];
    if lower.split('/').any(|p| excluded.contains(&p)) {
        return false;
    }
    let ext = lower.rsplit('.').next().unwrap_or("");
    if ![
        "js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "vue", "svelte",
    ]
    .contains(&ext)
    {
        return false;
    }
    !lower
        .split(['.', '/', '_', '-'])
        .any(|part| ["test", "spec", "config", "setup", "mock"].contains(&part))
}
pub fn inspect(plan: &Plan) -> Result<Vec<Impact>> {
    let scope = repository::scope(&plan.scope.repo, &plan.scope.branch)?;
    if scope.commit != plan.scope.commit || scope.reference != plan.scope.reference {
        return Err("Selected branch moved since plan".into());
    }
    if plan.changes.is_empty() || plan.changes.len() > 100 {
        return Err("Invalid impact plan size".into());
    }
    let prefix = format!("{}:", scope.commit);
    let mut results = Vec::new();
    for c in &plan.changes {
        if !npm::package_name(&c.name) {
            return Err("Invalid approved package".into());
        }
        let mut item = Impact {
            package: c.name.clone(),
            category: c.category.clone(),
            from: c.from.clone(),
            target: c.target.clone(),
            update_type: c.update_type.clone(),
            paths: vec![],
            status: "incomplete".into(),
            truncated: false,
        };
        let args = [
            "grep",
            "-I",
            "-l",
            "-z",
            "-F",
            "-e",
            &c.name,
            &scope.commit,
            "--",
        ];
        if let Ok(bytes) = repository::git_grep(&scope.repo, &args)
            && let Ok(text) = String::from_utf8(bytes)
        {
            let paths: BTreeSet<_> = text
                .split_terminator('\0')
                .filter_map(|s| s.strip_prefix(&prefix))
                .filter(|p| source_path(p))
                .map(str::to_owned)
                .collect();
            item.truncated = paths.len() > 50;
            item.paths = paths.into_iter().take(50).collect();
            item.status = if item.paths.is_empty() {
                "no_direct_matches"
            } else {
                "matched"
            }
            .into();
        }
        results.push(item);
    }
    Ok(results)
}
pub(crate) fn matches_plan(entries: &[Impact], plan: &Plan) -> bool {
    entries.len() == plan.changes.len()
        && entries.iter().zip(&plan.changes).all(|(i, c)| {
            i.package == c.name
                && i.category == c.category
                && i.from == c.from
                && i.target == c.target
                && i.update_type == c.update_type
                && i.paths.len() <= 50
                && i.paths.iter().all(|p| source_path(p))
                && i.paths.iter().collect::<BTreeSet<_>>().len() == i.paths.len()
                && match i.status.as_str() {
                    "matched" => !i.paths.is_empty(),
                    "no_direct_matches" | "incomplete" => i.paths.is_empty() && !i.truncated,
                    _ => false,
                }
        })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_source_paths() {
        for p in ["src/main.ts", "src/adapter.cjs", "pages/Home.vue"] {
            assert!(source_path(p), "{p}");
        }
        for p in [
            "src/adapter.test.ts",
            "tests/main.ts",
            "node_modules/foo/index.js",
            ".git/config",
            "src/config.js",
            "src/__tests__/x.ts",
            "package.json",
            "src/../x.js",
            "src/.hidden.ts",
            "-foo.js",
        ] {
            assert!(!source_path(p), "{p}");
        }
    }
}
