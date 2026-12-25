//! Read-only Yarn Classic/Berry and Bun text lock adapters. No package-manager execution.
use crate::{Result, npm};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 50_000;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub version: String,
    pub evidence: &'static str,
}
#[derive(Debug)]
pub struct Lock {
    entries: BTreeMap<String, Option<Entry>>,
    pub evidence: BTreeMap<String, &'static str>,
    bun_root: Option<Value>,
    pub kind: &'static str,
}
impl Lock {
    fn new(kind: &'static str) -> Self {
        Self {
            entries: BTreeMap::new(),
            evidence: BTreeMap::new(),
            bun_root: None,
            kind,
        }
    }
    fn record(&mut self, descriptor: String, name: &str, entry: Option<Entry>) -> Result<()> {
        if self.entries.len() >= MAX_ENTRIES {
            return Err("Lock entry safety limit exceeded".into());
        }
        if npm::package_name(name) {
            let proof = entry.as_ref().map_or("unknown", |e| e.evidence);
            self.evidence
                .entry(name.into())
                .and_modify(|e| {
                    if *e != proof {
                        *e = "mixed"
                    }
                })
                .or_insert(proof);
        }
        self.entries
            .entry(descriptor)
            .and_modify(|e| *e = None)
            .or_insert(entry);
        Ok(())
    }
    pub fn yarn(bytes: &[u8]) -> Result<Self> {
        let raw = checked(bytes)?;
        if raw.lines().any(|l| l.trim() == "# yarn lockfile v1") {
            classic(raw)
        } else {
            berry(raw)
        }
    }
    pub fn bun(bytes: &[u8]) -> Result<Self> {
        let raw = checked(bytes)?;
        let val: Value = serde_json::from_str(&jsonc(raw)?)?;
        let kind = match val.get("lockfileVersion").and_then(Value::as_u64) {
            Some(1) => "bun-text-v1",
            Some(2) if val.get("configVersion").and_then(Value::as_u64) == Some(1) => "bun-text-v2",
            _ => return Err("Unsupported Bun text lock version/config".into()),
        };
        let workspaces = val
            .get("workspaces")
            .and_then(Value::as_object)
            .ok_or("Missing Bun workspaces")?;
        if workspaces.len() != 1 {
            return Err("Bun shared workspace resolution not supported".into());
        }
        let mut lock = Self::new(kind);
        lock.bun_root = Some(
            workspaces
                .get("")
                .filter(|v| v.is_object())
                .ok_or("Missing Bun root workspace")?
                .clone(),
        );
        let packages = val
            .get("packages")
            .and_then(Value::as_object)
            .ok_or("Missing Bun packages object")?;
        if packages.len() > MAX_ENTRIES {
            return Err("Lock entry safety limit exceeded".into());
        }
        for (key, row) in packages {
            // Root package keys are literal names; nested occurrences must also
            // contribute provenance, but cannot supply direct versions.
            let Some(resolution) = row.get(0).and_then(Value::as_str) else {
                continue;
            };
            let Some((name, version)) = resolution.rsplit_once('@') else {
                continue;
            };
            let root_key = npm::package_name(key);
            let entry = if npm::package_name(name)
                && npm::stable(version).is_some()
                && row.as_array().is_some_and(|a| a.len() == 4)
                && row.get(2).is_some_and(Value::is_object)
            {
                let registry = row.get(1).and_then(Value::as_str);
                let integrity = row.get(3).and_then(Value::as_str);
                let proof = match registry {
                    Some("") if integrity.is_some_and(npm::strong_integrity) => "implicit_bun",
                    Some(url) => public_url(name, version, Some(url), integrity, false),
                    _ => "unknown",
                };
                Some(Entry {
                    version: version.into(),
                    evidence: proof,
                })
            } else {
                None
            };
            let direct = if root_key && key == name {
                entry.clone()
            } else {
                None
            };
            lock.record(key.clone(), name, if root_key { direct } else { entry })?;
            // A root alias is never a trustworthy provenance for its key.
            if root_key && key != name {
                lock.evidence.insert(key.clone(), "mixed");
            }
        }
        Ok(lock)
    }
    pub fn direct(&self, category: &str, name: &str, declared: &Value) -> Option<Entry> {
        let range = declared.as_str()?;
        if !npm::package_name(name) || !npm::WRITABLE.contains(&category) {
            return None;
        }
        let parsed = npm::range(range)?;
        let key = if let Some(root) = &self.bun_root {
            if root.get(category)?.get(name)? != declared {
                return None;
            }
            name.into()
        } else if self.kind == "yarn-classic-v1" {
            format!("{name}@{range}")
        } else {
            format!("{name}@npm:{range}")
        };
        let mut result = self.entries.get(&key)?.clone()?;
        if !parsed.satisfies(&npm::stable(&result.version)?) {
            return None;
        }
        if self.evidence.get(name).copied() != Some(result.evidence) {
            result.evidence = "mixed";
        }
        Some(result)
    }
}
fn checked(bytes: &[u8]) -> Result<&str> {
    if bytes.len() > MAX_BYTES {
        return Err("Lock exceeds byte safety limit".into());
    }
    Ok(std::str::from_utf8(bytes)?)
}
fn descriptor_name(s: &str) -> Option<&str> {
    let (name, _) = if let Some(stripped) = s.strip_prefix('@') {
        let i = stripped.find('@')? + 1;
        s.split_at(i)
    } else {
        s.split_once('@')?
    };
    npm::package_name(name).then_some(name)
}
fn public_url(
    name: &str,
    version: &str,
    resolved: Option<&str>,
    integrity: Option<&str>,
    classic: bool,
) -> &'static str {
    let Some(raw) = resolved else {
        return "unknown";
    };
    let mut url = match url::Url::parse(raw) {
        Ok(u) => u,
        Err(_) => return "non_public",
    };
    if classic {
        if let Some(fragment) = url.fragment() {
            if fragment.len() != 40 || !fragment.bytes().all(|b| b.is_ascii_hexdigit()) {
                return "non_public";
            }
            url.set_fragment(None);
        }
        // Yarn's official public mirror uses exactly the npm tarball path.
        if url.host_str() == Some("registry.yarnpkg.com")
            && url.set_host(Some("registry.npmjs.org")).is_err()
        {
            return "non_public";
        }
    }
    npm::evidence(
        &json!({"version":version,"resolved":url.as_str(),"integrity":integrity}),
        name,
    )
}
fn scalar(s: &str) -> Option<String> {
    let s = s.trim();
    if s.starts_with('"') {
        serde_json::from_str::<String>(s).ok()
    } else if !s.is_empty() && !s.contains(['"', '\r', '\n']) {
        Some(s.into())
    } else {
        None
    }
}
fn descriptors(raw: &str) -> Result<Vec<String>> {
    let mut result = Vec::new();
    let (mut quote, mut escape, mut start) = (false, false, 0);
    for (i, c) in raw.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if quote && c == '\\' {
            escape = true;
            continue;
        }
        if c == '"' {
            quote = !quote;
        }
        if c == ',' && !quote {
            result.push(scalar(&raw[start..i]).ok_or("Invalid Yarn descriptor")?);
            start = i + 1;
        }
    }
    if quote || escape {
        return Err("Invalid Yarn descriptor quoting".into());
    }
    result.push(scalar(&raw[start..]).ok_or("Invalid Yarn descriptor")?);
    Ok(result)
}
fn classic(raw: &str) -> Result<Lock> {
    let mut lock = Lock::new("yarn-classic-v1");
    let mut keys = Vec::<String>::new();
    let mut fields = BTreeMap::<String, String>::new();
    let flush = |lock: &mut Lock,
                 keys: &mut Vec<String>,
                 fields: &mut BTreeMap<String, String>|
     -> Result<()> {
        for key in keys.drain(..) {
            let Some(name) = descriptor_name(&key).map(str::to_owned) else {
                continue;
            };
            let entry = fields
                .get("version")
                .filter(|v| npm::stable(v).is_some())
                .map(|v| Entry {
                    version: v.clone(),
                    evidence: public_url(
                        &name,
                        v,
                        fields.get("resolved").map(String::as_str),
                        fields.get("integrity").map(String::as_str),
                        true,
                    ),
                });
            lock.record(key, &name, entry)?;
        }
        fields.clear();
        Ok(())
    };
    for line in raw.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            flush(&mut lock, &mut keys, &mut fields)?;
            keys = descriptors(
                line.strip_suffix(':')
                    .ok_or("Malformed Yarn Classic lock entry")?,
            )?;
        } else if let Some(rest) = line.strip_prefix("  ").filter(|s| !s.starts_with(' '))
            && let Some((key, v)) = rest.split_once(' ')
            && ["version", "resolved", "integrity"].contains(&key)
            && fields
                .insert(
                    key.into(),
                    scalar(v).ok_or("Malformed Yarn Classic scalar")?,
                )
                .is_some()
        {
            return Err("Duplicate Yarn Classic field".into());
        }
    }
    flush(&mut lock, &mut keys, &mut fields)?;
    Ok(lock)
}
fn berry(raw: &str) -> Result<Lock> {
    let v: Value = serde_yaml_ng::from_str(raw)?;
    let obj = v.as_object().ok_or("Malformed Yarn Berry lock")?;
    if !matches!(
        v.get("__metadata")
            .and_then(|m| m.get("version"))
            .and_then(Value::as_u64),
        Some(4 | 6 | 8 | 10)
    ) {
        return Err("Unsupported Yarn Berry lock version".into());
    }
    if obj.len() > MAX_ENTRIES {
        return Err("Lock entry safety limit exceeded".into());
    }
    let mut lock = Lock::new("yarn-berry");
    for (descs, row) in obj {
        if descs == "__metadata" {
            continue;
        }
        for key in descs.split(", ") {
            let Some(name) = descriptor_name(key) else {
                continue;
            };
            let entry = row
                .get("version")
                .and_then(Value::as_str)
                .filter(|v| npm::stable(v).is_some())
                .and_then(|v| {
                    if row.get("resolution").and_then(Value::as_str)
                        != Some(format!("{name}@npm:{v}").as_str())
                    {
                        return None;
                    }
                    // Berry serializes npm locators rather than registry URLs. A
                    // checksum + exact-name consent is required; never infer public scope.
                    let checksum = row
                        .get("checksum")
                        .and_then(Value::as_str)
                        .is_some_and(|s| {
                            let hex = s.rsplit('/').next().unwrap_or("");
                            hex.len() == 128 && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        });
                    Some(Entry {
                        version: v.into(),
                        evidence: if checksum { "implicit_yarn" } else { "unknown" },
                    })
                });
            lock.record(key.into(), name, entry)?;
        }
    }
    Ok(lock)
}
// A bounded JSONC lexical pass: strip comments and trailing commas only outside strings.
fn jsonc(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut string = false;
    while i < bytes.len() {
        let c = bytes[i];
        if string {
            out.push(c);
            i += 1;
            if c == b'\\' {
                out.push(*bytes.get(i).ok_or("Invalid JSONC escape")?);
                i += 1;
            } else if c == b'"' {
                string = false;
            }
            continue;
        }
        if c == b'"' {
            string = true;
            out.push(c);
            i += 1;
            continue;
        }
        if bytes.get(i..i + 2) == Some(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(b' ');
            continue;
        }
        if bytes.get(i..i + 2) == Some(b"/*") {
            i += 2;
            while i + 1 < bytes.len() && bytes.get(i..i + 2) != Some(b"*/") {
                i += 1;
            }
            if i + 1 >= bytes.len() {
                return Err("Unterminated JSONC comment".into());
            }
            i += 2;
            out.push(b' ');
            continue;
        }
        out.push(c);
        i += 1;
    }
    let mut cleaned = Vec::with_capacity(out.len());
    let mut i = 0;
    let mut string = false;
    while i < out.len() {
        let c = out[i];
        if string {
            cleaned.push(c);
            i += 1;
            if c == b'\\' {
                cleaned.push(*out.get(i).ok_or("Invalid JSONC escape")?);
                i += 1;
            } else if c == b'"' {
                string = false;
            }
            continue;
        }
        if c == b'"' {
            string = true;
        }
        if c == b','
            && out[i + 1..]
                .iter()
                .copied()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|b| b == b'}' || b == b']')
        {
            i += 1;
            continue;
        }
        cleaned.push(c);
        i += 1;
    }
    Ok(String::from_utf8(cleaned)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        composer, repository,
        scan::{self, Lookup, Metadata},
    };
    use std::{cell::Cell, fs};
    const SRI: &str = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    fn classic_fixture(version: &str) -> String {
        format!(
            "# yarn lockfile v1\n\n\"is-number@^6.0.0\", is-number@~6.0.0:\n  version \"{version}\"\n  resolved \"https://registry.yarnpkg.com/is-number/-/is-number-{version}.tgz#{}\"\n  integrity {SRI}\n",
            "a".repeat(40)
        )
    }
    #[test]
    fn classic_exact_descriptor_and_provenance() {
        let raw = classic_fixture("6.0.0");
        let l = Lock::yarn(raw.as_bytes()).unwrap();
        let e = l
            .direct("dependencies", "is-number", &json!("^6.0.0"))
            .unwrap();
        assert_eq!(e.version, "6.0.0");
        assert_eq!(e.evidence, "public_npm");
        assert!(
            l.direct("devDependencies", "is-number", &json!("~6.0.0"))
                .is_some()
        );
        assert!(
            l.direct("dependencies", "is-number", &json!("^5.0.0"))
                .is_none()
        );
        let l = Lock::yarn(format!("{raw}\n{raw}").as_bytes()).unwrap();
        assert!(
            l.direct("dependencies", "is-number", &json!("^6.0.0"))
                .is_none()
        );
    }
    #[test]
    fn berry_and_bun_exact_resolution() {
        let berry = format!(
            "__metadata:\n  version: 8\n  cacheKey: 10c0\n\"@types/node@npm:^18.0.0, @types/node@npm:~18.0.0\":\n  version: 18.0.0\n  resolution: \"@types/node@npm:18.0.0\"\n  checksum: 10c0/{}\n",
            "a".repeat(128)
        );
        let l = Lock::yarn(berry.as_bytes()).unwrap();
        assert_eq!(
            l.direct("devDependencies", "@types/node", &json!("^18.0.0"))
                .unwrap()
                .evidence,
            "implicit_yarn"
        );
        assert!(
            l.direct("peerDependencies", "@types/node", &json!("^18.0.0"))
                .is_none()
        );
        let bun = format!(
            r#"{{ // fixture comment
          "lockfileVersion":1,"workspaces":{{"":{{"optionalDependencies":{{"is-number":"^6.0.0"}}}}}},
          "packages":{{"is-number":["is-number@6.0.0","",{{}},"{SRI}",],}},
        }}"#
        );
        let l = Lock::bun(bun.as_bytes()).unwrap();
        assert_eq!(
            l.direct("optionalDependencies", "is-number", &json!("^6.0.0"))
                .unwrap()
                .evidence,
            "implicit_bun"
        );
        assert!(
            l.direct("dependencies", "is-number", &json!("^6.0.0"))
                .is_none()
        );
        assert!(
            l.direct("optionalDependencies", "is-number", &json!("~6.0.0"))
                .is_none()
        );
        assert!(Lock::bun(b"{\"lockfileVersion\":2}").is_err());
        assert!(Lock::bun(b"{/*unterminated").is_err());
        assert!(Lock::yarn(&vec![b'a'; MAX_BYTES + 1]).is_err());
    }
    #[test]
    fn exact_branch_separate_name_consent_and_dirty_config() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        let git = |args: &[&str]| repository::git(repo, args).unwrap();
        git(&["init", "-b", "main"]);
        git(&["config", "user.name", "Fixture"]);
        git(&["config", "user.email", "fixture@example.invalid"]);
        fs::write(
            repo.join("package.json"),
            br#"{"dependencies":{"is-number":"^6.0.0"},"packageManager":"yarn@1.22.22"}"#,
        )
        .unwrap();
        fs::write(repo.join("yarn.lock"), classic_fixture("6.0.0")).unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "Main fixture"]);
        git(&["checkout", "-b", "feature"]);
        fs::write(repo.join("yarn.lock"), classic_fixture("6.1.0")).unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "Feature fixture"]);
        let calls = Cell::new(0);
        let fetch = |name: &str| {
            assert_eq!(name, "is-number");
            calls.set(calls.get() + 1);
            Ok(Metadata {
                versions: vec![
                    "6.0.0".into(),
                    "6.1.0".into(),
                    "6.2.0".into(),
                    "7.0.0".into(),
                ],
                latest: Some("7.0.0".into()),
                source: None,
            })
        };
        let denied = scan::scan(
            repo,
            "main",
            false,
            Lookup::Public {
                allowed_scopes: &["is-number".into()],
                fetch: &fetch,
            },
        )
        .unwrap();
        assert_eq!(calls.get(), 0);
        assert_eq!(denied.rows[0].locked.as_deref(), Some("6.0.0"));
        assert!(denied.rows[0].latest.is_none());
        let allowed = ["is-number".into()];
        let scan = |working| {
            scan::scan_mixed_with_alternate(
                repo,
                "feature",
                working,
                Lookup::None,
                composer::Lookup::None,
                Lookup::None,
                Lookup::Public {
                    allowed_scopes: &allowed,
                    fetch: &fetch,
                },
            )
            .unwrap()
        };
        let report = scan(false);
        assert_eq!(calls.get(), 1);
        let r = &report.rows[0];
        assert_eq!(r.locked.as_deref(), Some("6.1.0"));
        assert_eq!(r.wanted.as_deref(), Some("6.2.0"));
        assert_eq!(r.latest.as_deref(), Some("7.0.0"));
        assert_eq!(r.status, "update_available");
        assert!(!r.actionable);
        assert!(r.allowed_targets.is_none());
        fs::write(repo.join(".yarnrc"), "registry https://fixture.invalid").unwrap();
        let dirty = scan(true);
        assert_eq!(calls.get(), 1);
        assert!(dirty.rows[0].latest.is_none());
    }
}

/// Pure, narrow upgrade contract; no package-manager execution.
pub mod upgrade;
