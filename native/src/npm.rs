use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use node_semver::{Range, Version};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

pub const DIRECT: [&str; 4] = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];
pub const WRITABLE: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];

pub fn package_name(s: &str) -> bool {
    fn part(s: &str) -> bool {
        let mut b = s.bytes();
        b.next().is_some_and(|x| x.is_ascii_alphanumeric())
            && b.all(|x| x.is_ascii_alphanumeric() || b"._~-".contains(&x))
    }
    if s.len() > 214 {
        return false;
    }
    if let Some(scope) = s.strip_prefix('@') {
        scope
            .split_once('/')
            .is_some_and(|(a, b)| part(a) && part(b))
    } else {
        part(s)
    }
}
pub fn lock_name(path: &str) -> Option<String> {
    if path.contains('\\') {
        return None;
    }
    let mut p = path.split('/');
    let mut last = None;
    while let Some(first) = p.next() {
        if first != "node_modules" {
            return None;
        }
        let name = p.next()?;
        let name = if name.starts_with('@') {
            format!("{}/{}", name, p.next()?)
        } else {
            name.to_owned()
        };
        if !package_name(&name) {
            return None;
        }
        last = Some(name);
    }
    last
}
pub fn strong_integrity(s: &str) -> bool {
    if s.len() > 4096 {
        return false;
    }
    s.split_ascii_whitespace().any(|part| {
        let Some((algo, data)) = part.split_once('-') else {
            return false;
        };
        let len = match algo {
            "sha256" => 32,
            "sha384" => 48,
            "sha512" => 64,
            _ => return false,
        };
        let bytes = STANDARD
            .decode(data)
            .or_else(|_| STANDARD_NO_PAD.decode(data));
        bytes.is_ok_and(|b| {
            b.len() == len && STANDARD_NO_PAD.encode(&b) == data.trim_end_matches('=')
        })
    })
}
pub fn evidence(meta: &Value, name: &str) -> &'static str {
    if !meta.is_object() || !package_name(name) {
        return "unknown";
    }
    if meta.get("link").is_some_and(|v| v != &Value::Bool(false)) {
        return "non_public";
    }
    let Some(resolved) = meta
        .get("resolved")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return "unknown";
    };
    let Ok(url) = Url::parse(resolved) else {
        return "non_public";
    };
    if url.scheme() != "https"
        || url.host_str() != Some("registry.npmjs.org")
        || url.port_or_known_default() != Some(443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return "non_public";
    }
    let Ok(path) = percent_decode_str(url.path()).decode_utf8() else {
        return "unknown";
    };
    let Some(v) = meta
        .get("version")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && v.len() <= 100)
    else {
        return "unknown";
    };
    let base = name.rsplit('/').next().unwrap_or(name);
    if path != format!("/{name}/-/{base}-{v}.tgz")
        || v.contains(['/', '\\'])
        || !meta
            .get("integrity")
            .and_then(Value::as_str)
            .is_some_and(strong_integrity)
    {
        return "unknown";
    }
    "public_npm"
}
pub fn index(lock: &Value) -> BTreeMap<String, &'static str> {
    let mut result = BTreeMap::new();
    if let Some(packages) = lock.get("packages").and_then(Value::as_object) {
        for (key, meta) in packages {
            if let Some(name) = lock_name(key) {
                let current = evidence(meta, &name);
                result
                    .entry(name)
                    .and_modify(|e| {
                        if *e != current {
                            *e = "mixed";
                        }
                    })
                    .or_insert(current);
            }
        }
    }
    result
}
pub fn strict_version(s: &str) -> Option<Version> {
    if s.len() > 100 || s.is_empty() || s.trim() != s {
        return None;
    }
    let s0 = s.strip_prefix('v').unwrap_or(s);
    let v: Version = s0.parse().ok()?;
    if v.to_string() == s0 { Some(v) } else { None }
}
pub fn stable(s: &str) -> Option<Version> {
    strict_version(s).filter(|v| !v.is_prerelease())
}
pub fn range(s: &str) -> Option<Range> {
    if s.len() > 160 || s.contains([':', '/', '\\', '@', '$']) {
        return None;
    }
    s.parse().ok()
}
pub fn locked(lock: &Value, name: &str) -> Option<String> {
    let s = lock
        .get("packages")?
        .get(format!("node_modules/{name}"))?
        .get("version")?
        .as_str()?;
    strict_version(s)?;
    Some(s.to_owned())
}
pub fn locked_occurrences(lock: &Value, name: &str) -> Vec<String> {
    let mut versions = BTreeSet::new();
    if let Some(packages) = lock.get("packages").and_then(Value::as_object) {
        for (path, meta) in packages {
            if lock_name(path).as_deref() == Some(name)
                && let Some(s) = meta
                    .get("version")
                    .and_then(Value::as_str)
                    .filter(|s| strict_version(s).is_some())
            {
                versions.insert(s.to_owned());
            }
        }
    }
    let mut result: Vec<_> = versions.into_iter().collect();
    result.sort_by_key(|s| strict_version(s));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn npm_range_semantics() {
        for (spec, yes, no) in [
            ("^5.0.0", "5.1.0", "6.0.0"),
            ("~1.2.3", "1.2.9", "1.3.0"),
            ("^0.2.3", "0.2.9", "0.3.0"),
            ("1.2.x || 3.x", "3.1.0", "2.0.0"),
            ("1.0.0 - 2.0.0", "2.0.0", "2.0.1"),
        ] {
            let r = range(spec).unwrap();
            assert!(r.satisfies(&stable(yes).unwrap()), "{spec}");
            assert!(!r.satisfies(&stable(no).unwrap()), "{spec}");
        }
        for invalid in [
            "workspace:*",
            "file:../x",
            "npm:foo@1",
            "git+https://x",
            "$foo",
        ] {
            assert!(range(invalid).is_none());
        }
    }
    #[test]
    fn registry_provenance() {
        let integrity = format!("sha512-{}", STANDARD.encode([0u8; 64]));
        let good = json!({"version":"1.0.0","resolved":"https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz","integrity":integrity});
        assert_eq!(evidence(&good, "pkg"), "public_npm");
        for url in [
            "https://registry.npmjs.org.evil.invalid/pkg/-/pkg-1.0.0.tgz",
            "https://user@registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
            "https://registry.npmjs.org/pkg/-/wrong-1.0.0.tgz",
            "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz?x=1",
        ] {
            let mut bad = good.clone();
            bad["resolved"] = json!(url);
            assert_ne!(evidence(&bad, "pkg"), "public_npm");
        }
        let mut bad = good.clone();
        bad["integrity"] = json!("sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert_ne!(evidence(&bad, "pkg"), "public_npm");
        let lock =
            json!({"packages":{"node_modules/pkg":good,"node_modules/other/node_modules/pkg":bad}});
        assert_eq!(index(&lock).get("pkg"), Some(&"mixed"));
        assert_eq!(
            lock_name("node_modules/foo/node_modules/@x/bar").as_deref(),
            Some("@x/bar")
        );
        assert!(lock_name("local/node_modules/foo").is_none());
    }
}
