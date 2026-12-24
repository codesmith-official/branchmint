//! Read-only pnpm v9 root-importer resolution. Never install/execute pnpm.
use crate::{Result, npm};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub struct Lock {
    root: Value,
    packages: Value,
    snapshots: Value,
    pub evidence: BTreeMap<String, &'static str>,
}
impl Lock {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Value = serde_yaml_ng::from_slice(bytes)?;
        if value.get("lockfileVersion").and_then(Value::as_str) != Some("9.0") {
            return Err("Only pnpm lockfile v9 is supported for read-only reporting".into());
        }
        let root = value
            .get("importers")
            .and_then(|v| v.get("."))
            .filter(|v| v.is_object())
            .ok_or("Missing pnpm root importer")?
            .clone();
        let packages = value
            .get("packages")
            .filter(|v| v.is_object())
            .ok_or("Missing pnpm packages")?
            .clone();
        let snapshots = value
            .get("snapshots")
            .filter(|v| v.is_object())
            .ok_or("Missing pnpm snapshots")?
            .clone();
        let mut evidence = BTreeMap::new();
        for (key, meta) in packages.as_object().ok_or("Missing pnpm packages")? {
            let Some((name, version)) = key.rsplit_once('@') else {
                continue;
            };
            if !npm::package_name(name) || npm::strict_version(version).is_none() {
                continue;
            }
            let resolution = meta.get("resolution").unwrap_or(&Value::Null);
            let integrity = resolution
                .get("integrity")
                .and_then(Value::as_str)
                .filter(|s| npm::strong_integrity(s));
            let source = if let Some(url) = resolution.get("tarball") {
                npm::evidence(
                    &json!({"version":version,"resolved":url,"integrity":integrity}),
                    name,
                )
            } else if resolution.as_object().is_some_and(|m| m.len() == 1) && integrity.is_some() {
                // A pnpm integrity-only entry omits its registry URL. A user must
                // explicitly allow this name/scope before a public query.
                "implicit_pnpm"
            } else {
                "unknown"
            };
            evidence
                .entry(name.to_owned())
                .and_modify(|e| {
                    if *e != source {
                        *e = "mixed"
                    }
                })
                .or_insert(source);
        }
        Ok(Self {
            root,
            packages,
            snapshots,
            evidence,
        })
    }
    pub fn direct(&self, category: &str, name: &str, declared: &Value) -> Option<String> {
        let row = self.root.get(category)?.get(name)?;
        if row.get("specifier")? != declared {
            return None;
        }
        let reference = row.get("version")?.as_str()?;
        let version = reference.split('(').next()?;
        npm::strict_version(version)?;
        if !self.packages.get(format!("{name}@{version}"))?.is_object()
            || !self
                .snapshots
                .get(format!("{name}@{reference}"))?
                .is_object()
        {
            return None;
        }
        Some(version.to_owned())
    }
}
