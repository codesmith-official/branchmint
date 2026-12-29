use crate::{Result, approval::Change, npm, resolution::LockDelta, upgrade_pnpm::strict_json};
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

fn obj(v: &Value) -> Result<&Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| "Expected JSON object in npm project".into())
}
fn packages(l: &Value) -> Result<&Map<String, Value>> {
    obj(l.get("packages").ok_or("Missing npm lock packages")?)
}
fn empty(v: Option<&Value>) -> bool {
    v.is_none_or(|v| {
        v == &Value::Bool(false)
            || v.is_null()
            || v.as_object().is_some_and(Map::is_empty)
            || v.as_array().is_some_and(Vec::is_empty)
    })
}
fn safe_url(text: &str, test_http: bool) -> Result<Url> {
    if text.len() > 2048
        || text.chars().any(|c| c.is_control() || c.is_whitespace())
        || text.contains('\\')
    {
        return Err("Unsafe registry URL encoding".into());
    }
    let authority = text
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
        .ok_or("Invalid registry URL authority")?;
    if authority.contains('@') {
        return Err("Registry URL must not contain user information".into());
    }
    let u = Url::parse(text).map_err(|_| "Invalid registry URL")?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.host_str().is_none()
        || !(u.scheme() == "https"
            || test_http
                && u.scheme() == "http"
                && matches!(u.host_str(), Some("127.0.0.1" | "[::1]")))
    {
        return Err(
            "Registry URL must use approved HTTPS origin without credentials, query or fragment"
                .into(),
        );
    }
    let path = percent_decode_str(u.path())
        .decode_utf8()
        .map_err(|_| "Invalid source URL path")?;
    if path.chars().any(|c| c.is_control() || c.is_whitespace())
        || path.contains(['\\', '?', '#', '%'])
        || path.split('/').any(|s| s == ".." || s == ".")
    {
        return Err("Unsafe registry source path".into());
    }
    Ok(u)
}
fn origins(values: &[String], test_http: bool) -> Result<BTreeSet<String>> {
    if values.is_empty() || values.len() > 20 {
        return Err("Approve 1–20 exact registry origins".into());
    }
    let mut result = BTreeSet::new();
    for v in values {
        let u = safe_url(v, test_http)?;
        let origin = u.origin().ascii_serialization();
        if u.path() != "/"
            || !matches!(v.as_str(),s if s==origin || s==format!("{origin}/"))
            || !result.insert(origin)
        {
            return Err("Registry allowlist must contain unique canonical origins".into());
        }
    }
    Ok(result)
}
fn allowed_source(
    meta: &Value,
    name: &str,
    v: &str,
    allow: &BTreeSet<String>,
    test_http: bool,
) -> Result<()> {
    if meta.get("link").is_some_and(|v| v != &Value::Bool(false))
        || meta.get("inBundle").is_some()
        || meta.get("hasShrinkwrap").is_some()
        || meta.get("name").is_some_and(|x| x.as_str() != Some(name))
    {
        return Err(
            "Local npm mode does not support aliases, bundles, links, or shrinkwrapped packages"
                .into(),
        );
    }
    let u = safe_url(
        meta.get("resolved")
            .and_then(Value::as_str)
            .ok_or("Registry tarball source missing")?,
        test_http,
    )?;
    if !allow.contains(&u.origin().ascii_serialization()) {
        return Err("Lock entry has source outside approved registry origins".into());
    }
    // Registry tarball paths may be scoped or have repository prefixes. Require
    // an exact conventional package/version basename to exclude arbitrary URLs.
    let path = percent_decode_str(u.path())
        .decode_utf8()
        .map_err(|_| "Invalid registry tarball path")?;
    let base = name.rsplit('/').next().ok_or("Invalid registry package")?;
    if !path.ends_with(&format!("/{name}/-/{base}-{v}.tgz")) {
        return Err("Lock source is not the exact package/version registry tarball".into());
    }
    let integrity = meta
        .get("integrity")
        .and_then(Value::as_str)
        .ok_or("Strong tarball integrity required")?;
    if !npm::strong_integrity(integrity)
        || integrity
            .split_ascii_whitespace()
            .any(|part| !npm::strong_integrity(part))
    {
        return Err("Strong tarball integrity required for every registry record".into());
    }
    Ok(())
}
fn dep_map(v: &Value, key: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    if let Some(map) = v.get(key) {
        for (name, range) in obj(map)? {
            let range = range
                .as_str()
                .filter(|r| npm::range(r).is_some())
                .ok_or("Non-semver or unsafe npm declaration")?;
            if !npm::package_name(name) {
                return Err("Invalid npm package name".into());
            }
            out.insert(name.clone(), range.to_owned());
        }
    }
    Ok(out)
}
fn direct(m: &Value) -> Result<BTreeMap<String, (String, String)>> {
    obj(m)?;
    if [
        "workspaces",
        "overrides",
        "bundleDependencies",
        "bundledDependencies",
        "resolutions",
        "pnpm",
        "publishConfig",
    ]
    .iter()
    .any(|k| !empty(m.get(k)))
    {
        return Err(
            "Workspace, override, bundle or project registry override layouts unsupported".into(),
        );
    }
    let mut all = BTreeMap::new();
    for key in npm::DIRECT {
        for (name, range) in dep_map(m, key)? {
            if all.insert(name, (key.into(), range)).is_some() {
                return Err("Ambiguous duplicate direct declaration".into());
            }
        }
    }
    Ok(all)
}
fn version(meta: &Value) -> Result<&str> {
    meta.get("version")
        .and_then(Value::as_str)
        .filter(|v| npm::strict_version(v).is_some_and(|p| p.to_string() == *v))
        .ok_or_else(|| "Invalid exact lock version".into())
}
fn parent(path: &str) -> Option<&str> {
    if path.is_empty() {
        None
    } else {
        Some(
            path.rsplit_once("/node_modules/")
                .map(|(prefix, _)| prefix)
                .unwrap_or(""),
        )
    }
}
fn resolve<'a>(
    pkgs: &'a Map<String, Value>,
    from: &str,
    name: &str,
    peer: bool,
) -> Option<&'a Value> {
    let mut owner = if peer { parent(from)? } else { from };
    loop {
        let path = if owner.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{owner}/node_modules/{name}")
        };
        if let Some(value) = pkgs.get(&path) {
            return Some(value);
        }
        owner = parent(owner)?;
    }
}
fn check_edges(pkgs: &Map<String, Value>, path: &str, meta: &Value) -> Result<()> {
    let dependencies = dep_map(meta, "dependencies")?;
    let optional = dep_map(meta, "optionalDependencies")?;
    let peers = dep_map(meta, "peerDependencies")?;
    if !empty(meta.get("devDependencies")) {
        return Err("Unexpected nested dev dependency graph".into());
    }
    let optional_peers = if let Some(v) = meta.get("peerDependenciesMeta") {
        let mut set = BTreeSet::new();
        for (n, p) in obj(v)? {
            if !peers.contains_key(n)
                || obj(p)?.keys().any(|k| k != "optional")
                || !p.get("optional").is_some_and(Value::is_boolean)
            {
                return Err("Unsupported peer package metadata".into());
            }
            if p.get("optional") == Some(&Value::Bool(true)) {
                set.insert(n.clone());
            }
        }
        set
    } else {
        BTreeSet::new()
    };
    for (name, range) in dependencies
        .iter()
        .filter(|(n, _)| !optional.contains_key(*n))
        .chain(optional.iter())
        .chain(peers.iter())
    {
        let is_peer = peers.contains_key(name)
            && !dependencies.contains_key(name)
            && !optional.contains_key(name);
        if peers.contains_key(name) && !is_peer {
            return Err("Ambiguous overlapping peer declaration".into());
        }
        let can_missing = optional.contains_key(name) || optional_peers.contains(name);
        match resolve(pkgs, path, name, is_peer) {
            None if can_missing => {}
            None => return Err("Dependency graph has unresolved required package".into()),
            Some(target)
                if !npm::range(range)
                    .zip(npm::strict_version(version(target)?))
                    .is_some_and(|(r, v)| r.satisfies(&v)) =>
            {
                return Err("Dependency graph has incompatible resolved version".into());
            }
            Some(_) => {}
        }
    }
    Ok(())
}
fn verify_registry_lock_inner(
    lock: &Value,
    allow: &BTreeSet<String>,
    test_http: bool,
) -> Result<()> {
    if lock.get("lockfileVersion").and_then(Value::as_u64) != Some(3)
        || obj(lock)?.keys().any(|k| {
            !["name", "version", "lockfileVersion", "requires", "packages"].contains(&k.as_str())
        })
    {
        return Err("Only canonical npm v3 lockfile format is supported".into());
    }
    let pkgs = packages(lock)?;
    if pkgs.len() > 20000 || !pkgs.contains_key("") {
        return Err("Missing root or oversized lock package map".into());
    }
    for (path, meta) in pkgs {
        if path.is_empty() {
            obj(meta)?;
            continue;
        }
        let name = npm::lock_name(path).ok_or("Unsupported package path in lock graph")?;
        if path.split('/').count() > 80 {
            return Err("Oversized lock path".into());
        }
        obj(meta)?;
        allowed_source(meta, &name, version(meta)?, allow, test_http)?;
        // Unknown fields could carry resolver semantics that this verifier cannot prove.
        if obj(meta)?.keys().any(|k| {
            ![
                "name",
                "version",
                "resolved",
                "integrity",
                "dev",
                "optional",
                "devOptional",
                "peer",
                "license",
                "engines",
                "bin",
                "funding",
                "deprecated",
                "hasInstallScript",
                "os",
                "cpu",
                "libc",
                "dependencies",
                "optionalDependencies",
                "peerDependencies",
                "peerDependenciesMeta",
                "link",
                "devDependencies",
            ]
            .contains(&k.as_str())
        }) {
            return Err("Unknown lock record metadata; cannot verify graph".into());
        }
        if let Some(owner) = parent(path).filter(|p| !p.is_empty())
            && !pkgs.contains_key(owner)
        {
            return Err("Lock graph has orphaned package path".into());
        }
        check_edges(pkgs, path, meta)?;
    }
    Ok(())
}

/// Prevent name resolution from falling back to a different approved registry.
/// Invoke against both input and candidate using the exact reviewed local config.
pub fn verify_origin_mapping(
    lock_bytes: &[u8],
    default_registry: &str,
    scopes: &BTreeMap<String, String>,
) -> Result<()> {
    let registry = |raw: &str| -> Result<Url> {
        let u = safe_url(raw, false)?;
        if !u.path().ends_with('/') || u.path().contains('%') {
            return Err("Reviewed registry path must be canonical and end in slash".into());
        }
        Ok(u)
    };
    let default = registry(default_registry)?;
    let mut mapped = BTreeMap::new();
    for (scope, raw) in scopes {
        if !scope.starts_with('@')
            || scope.contains('/')
            || !npm::package_name(&format!("{scope}/fixture"))
        {
            return Err("Invalid configured npm registry scope".into());
        }
        mapped.insert(scope.as_str(), registry(raw)?);
    }
    let all = std::iter::once(&default)
        .chain(mapped.values())
        .map(|u| u.origin().ascii_serialization())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let allow = origins(&all, false)?;
    let lock = strict_json(lock_bytes)?;
    verify_registry_lock_inner(&lock, &allow, false)?;
    for (path, meta) in packages(&lock)? {
        if path.is_empty() {
            continue;
        }
        let name = npm::lock_name(path).ok_or("Invalid registry package path")?;
        let expected = if name.starts_with('@') {
            name.split_once('/')
                .and_then(|(scope, _)| mapped.get(scope))
                .unwrap_or(&default)
        } else {
            &default
        };
        let actual = safe_url(
            meta.get("resolved")
                .and_then(Value::as_str)
                .ok_or("Missing registry source")?,
            false,
        )?;
        if actual.origin() != expected.origin() || !actual.path().starts_with(expected.path()) {
            return Err(
                "Package lock origin or path differs from its effective reviewed local registry"
                    .into(),
            );
        }
    }
    Ok(())
}
fn verify_root(m: &Value, l: &Value) -> Result<BTreeMap<String, (String, String)>> {
    let direct = direct(m)?;
    let pkgs = packages(l)?;
    let root = pkgs.get("").ok_or("Missing lock root")?;
    for key in npm::DIRECT {
        if dep_map(m, key)? != dep_map(root, key)? {
            return Err("Manifest and lock root declarations disagree".into());
        }
    }
    for key in ["name", "version"] {
        if root.get(key) != m.get(key) || l.get(key) != m.get(key) {
            return Err("Manifest and lock root identity disagree".into());
        }
    }
    for (name, (_, range)) in &direct {
        let meta = pkgs
            .get(&format!("node_modules/{name}"))
            .ok_or("Missing exact direct lock record")?;
        if !npm::range(range)
            .zip(npm::strict_version(version(meta)?))
            .is_some_and(|(r, v)| r.satisfies(&v))
        {
            return Err("Direct lock version does not satisfy declaration".into());
        }
    }
    Ok(direct)
}
/// Verify a committed registry lock and manifest before an explicitly
/// authorized version-only lookup; no target selection or network here.
pub(crate) fn verify_lookup_source(
    manifest: &[u8],
    lock: &[u8],
    allowed_origins: &[String],
) -> Result<()> {
    let allow = origins(allowed_origins, false)?;
    let m = strict_json(manifest)?;
    let l = strict_json(lock)?;
    verify_registry_lock_inner(&l, &allow, false)?;
    verify_root(&m, &l).map(|_| ())
}
fn verify_input(
    m: &Value,
    l: &Value,
    changes: &[Change],
    allow: &BTreeSet<String>,
    test_http: bool,
) -> Result<Value> {
    verify_registry_lock_inner(l, allow, test_http)?;
    let direct = verify_root(m, l)?;
    let pkgs = packages(l)?;
    if changes.is_empty() || changes.len() > 100 {
        return Err("Select 1–100 exact direct packages".into());
    }
    let mut seen = BTreeSet::new();
    let mut expected = m.clone();
    for c in changes {
        let (category, range) = direct
            .get(&c.name)
            .ok_or("Approved direct package absent")?;
        let current = version(
            pkgs.get(&format!("node_modules/{}", c.name))
                .ok_or("Approved direct lock absent")?,
        )?;
        if !seen.insert(&c.name)
            || !npm::WRITABLE.contains(&c.category.as_str())
            || category != &c.category
            || range != &c.declared
            || c.id != format!("{}:{}", c.category, c.name)
            || current != c.from
            || !npm::stable(current)
                .zip(npm::stable(&c.target))
                .is_some_and(|(a, b)| a < b && b.to_string() == c.target)
        {
            return Err("Exact reviewed selection does not match current project".into());
        }
        expected[&c.category][&c.name] = Value::String(c.target.clone());
    }
    Ok(expected)
}
/// Pure preflight: expected manifest bytes pin only exact reviewed direct targets.
pub fn validate_input(
    manifest: &[u8],
    lock: &[u8],
    changes: &[Change],
    allowed_origins: &[String],
) -> Result<Vec<u8>> {
    let allow = origins(allowed_origins, false)?;
    let expected = verify_input(
        &strict_json(manifest)?,
        &strict_json(lock)?,
        changes,
        &allow,
        false,
    )?;
    Ok(serde_json::to_vec_pretty(&expected)?)
}
/// Pure verification of a locally generated candidate; no external network, source
/// execution, or claim of runtime compatibility. All unselected direct *records*
/// are unchanged, not just versions. Every remaining delta is displayed.
pub fn verify_pair(
    before_manifest: &[u8],
    before_lock: &[u8],
    after_manifest: &[u8],
    after_lock: &[u8],
    changes: &[Change],
    allowed_origins: &[String],
) -> Result<Vec<LockDelta>> {
    verify_pair_inner(
        before_manifest,
        before_lock,
        after_manifest,
        after_lock,
        changes,
        allowed_origins,
        false,
    )
}
fn verify_pair_inner(
    before_manifest: &[u8],
    before_lock: &[u8],
    after_manifest: &[u8],
    after_lock: &[u8],
    changes: &[Change],
    allowed_origins: &[String],
    test_http: bool,
) -> Result<Vec<LockDelta>> {
    let allow = origins(allowed_origins, test_http)?;
    let (m, l, am, al) = (
        strict_json(before_manifest)?,
        strict_json(before_lock)?,
        strict_json(after_manifest)?,
        strict_json(after_lock)?,
    );
    if verify_input(&m, &l, changes, &allow, test_http)? != am {
        return Err("Resolver changed unapproved manifest fields".into());
    }
    verify_registry_lock_inner(&al, &allow, test_http)?;
    let direct = verify_root(&am, &al)?;
    let (before, after) = (packages(&l)?, packages(&al)?);
    for (name, _) in direct {
        let path = format!("node_modules/{name}");
        match changes.iter().find(|c| c.name == name) {
            Some(c) if version(&after[&path])? != c.target => {
                return Err("Selected direct did not resolve exact approved target".into());
            }
            None if before.get(&path) != after.get(&path) => {
                return Err("Unselected direct lock record changed".into());
            }
            _ => {}
        }
    }
    // Lock root may change only declarations of selected exact packages; top-level
    // lock metadata must remain byte-equivalent as JSON values.
    let mut expected_root = before[""].clone();
    for c in changes {
        expected_root[&c.category][&c.name] = Value::String(c.target.clone());
    }
    if expected_root != after[""] {
        return Err("Resolver changed unapproved root lock metadata".into());
    }
    for k in ["name", "version", "lockfileVersion", "requires"] {
        if l.get(k) != al.get(k) {
            return Err("Resolver changed top-level lock metadata".into());
        }
    }
    let mut delta = Vec::new();
    let paths: BTreeSet<_> = before
        .keys()
        .chain(after.keys())
        .filter(|p| !p.is_empty())
        .collect();
    for path in paths {
        let a = before.get(path);
        let b = after.get(path);
        if a == b {
            continue;
        }
        let previous = a.map(version).transpose()?.map(str::to_owned);
        let next = b.map(version).transpose()?.map(str::to_owned);
        let metadata_changed = a.is_some() && b.is_some() && previous == next;
        delta.push(LockDelta {
            path: path.clone(),
            before: previous,
            after: next,
            metadata_changed,
        });
    }
    if delta.is_empty() {
        return Err("No verified lock change".into());
    }
    Ok(delta)
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    fn entry(name: &str, v: &str, origin: &str) -> Value {
        let base = name.rsplit('/').next().unwrap();
        json!({"version":v,"resolved":format!("{origin}/{name}/-/{base}-{v}.tgz"),"integrity":format!("sha512-{}",STANDARD.encode([1u8;64]))})
    }
    fn fixture() -> (Value, Value, Value, Value, Vec<Change>, Vec<String>) {
        let public = "https://registry.npmjs.org";
        let private = "https://fixture-registry.example.invalid";
        let mut m = json!({"name":"fixture","version":"1.0.0","dependencies":{"@fixture/private":"^1.0.0","public-root":"^1.0.0"}});
        let mut l = json!({"name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":m.clone(),"node_modules/@fixture/private":entry("@fixture/private","1.0.0",private),"node_modules/public-root":entry("public-root","1.0.0",public),"node_modules/support":entry("support","1.0.0",public)}});
        l["packages"]["node_modules/@fixture/private"]["dependencies"] =
            json!({"support":"^1.0.0"});
        let (old_m, old_l) = (m.clone(), l.clone());
        m["dependencies"]["@fixture/private"] = json!("2.0.0");
        l["packages"][""]["dependencies"]["@fixture/private"] = json!("2.0.0");
        l["packages"]["node_modules/@fixture/private"] =
            entry("@fixture/private", "2.0.0", private);
        l["packages"]["node_modules/@fixture/private"]["dependencies"] =
            json!({"support":"^2.0.0"});
        l["packages"]["node_modules/support"] = entry("support", "2.0.0", public);
        let changes = vec![Change {
            id: "dependencies:@fixture/private".into(),
            category: "dependencies".into(),
            name: "@fixture/private".into(),
            from: "1.0.0".into(),
            target: "2.0.0".into(),
            declared: "^1.0.0".into(),
            update_type: "major".into(),
        }];
        (
            old_m,
            old_l,
            m,
            l,
            changes,
            vec![public.into(), private.into()],
        )
    }
    fn pair(
        m: &Value,
        l: &Value,
        am: &Value,
        al: &Value,
        c: &[Change],
        o: &[String],
    ) -> Result<Vec<LockDelta>> {
        verify_pair(
            &serde_json::to_vec(m)?,
            &serde_json::to_vec(l)?,
            &serde_json::to_vec(am)?,
            &serde_json::to_vec(al)?,
            c,
            o,
        )
    }
    #[test]
    fn approved_private_exact_target_and_public_transitive_delta() {
        let (m, l, am, al, c, o) = fixture();
        let expected = validate_input(
            &serde_json::to_vec(&m).unwrap(),
            &serde_json::to_vec(&l).unwrap(),
            &c,
            &o,
        )
        .unwrap();
        assert_eq!(strict_json(&expected).unwrap(), am);
        let delta = pair(&m, &l, &am, &al, &c, &o).unwrap();
        assert_eq!(delta.len(), 2);
        assert!(
            delta
                .iter()
                .any(|x| x.path == "node_modules/@fixture/private"
                    && x.after.as_deref() == Some("2.0.0"))
        );
        assert!(
            delta
                .iter()
                .any(|x| x.path == "node_modules/support" && x.after.as_deref() == Some("2.0.0"))
        );
    }
    #[test]
    fn rejects_unselected_direct_and_unapproved_manifest_or_graph_changes() {
        let (m, l, am, al, c, o) = fixture();
        let mut new = al.clone();
        new["packages"]["node_modules/public-root"]["license"] = json!("MIT");
        assert!(pair(&m, &l, &am, &new, &c, &o).is_err());
        let mut new = am.clone();
        new["scripts"] = json!({"postinstall":"ignored"});
        assert!(pair(&m, &l, &new, &al, &c, &o).is_err());
        let mut new = al.clone();
        new["packages"]["node_modules/support"]["version"] = json!("1.0.0");
        assert!(pair(&m, &l, &am, &new, &c, &o).is_err());
        let mut new = al.clone();
        new["packages"]["node_modules/@fixture/private"]["dependencies"] = json!({"missing":"^1"});
        assert!(pair(&m, &l, &am, &new, &c, &o).is_err());
    }
    #[test]
    fn refuses_unapproved_sources_credentials_and_insecure_urls() {
        let (m, l, am, al, c, o) = fixture();
        let p = "node_modules/@fixture/private";
        for s in [
            "https://other.example.invalid/private-2.0.0.tgz",
            "https://user:password@fixture-registry.example.invalid/private-2.0.0.tgz",
            "https://fixture-registry.example.invalid/private-2.0.0.tgz?token=secret",
            "https://fixture-registry.example.invalid/private-2.0.0.tgz#fragment",
            "http://fixture-registry.example.invalid/private-2.0.0.tgz",
            "file:private-2.0.0.tgz",
            "git+https://fixture-registry.example.invalid/private-2.0.0.tgz",
        ] {
            let mut new = al.clone();
            new["packages"][p]["resolved"] = json!(s);
            assert!(pair(&m, &l, &am, &new, &c, &o).is_err());
        }
        let mut new = al.clone();
        new["packages"][p]["integrity"] = json!("sha1-weak");
        assert!(pair(&m, &l, &am, &new, &c, &o).is_err());
        assert!(pair(&m, &l, &am, &al, &c, &["https://registry.npmjs.org".into()]).is_err());
        assert!(origins(&["http://127.0.0.1:9999".into()], false).is_err());
        assert!(origins(&["http://127.0.0.1:9999".into()], true).is_ok());
        assert!(origins(&["http://example.invalid".into()], true).is_err());
        assert!(origins(&["https://registry.npmjs.org/api".into()], false).is_err());
    }
    #[test]
    fn verifies_effective_scope_registry_and_denies_wrong_approved_origin() {
        let (_, l, _, mut al, _, _) = fixture();
        let default = "https://registry.npmjs.org";
        let mapped = BTreeMap::from([(
            "@fixture".into(),
            "https://fixture-registry.example.invalid".into(),
        )]);
        assert!(verify_origin_mapping(&serde_json::to_vec(&l).unwrap(), default, &mapped).is_ok());
        assert!(verify_origin_mapping(&serde_json::to_vec(&al).unwrap(), default, &mapped).is_ok());
        al["packages"]["node_modules/@fixture/private"]["resolved"] =
            json!("https://registry.npmjs.org/@fixture/private/-/private-2.0.0.tgz");
        assert!(
            verify_origin_mapping(&serde_json::to_vec(&al).unwrap(), default, &mapped).is_err()
        );
    }
    #[test]
    fn reviewed_registry_prefix_cannot_fall_back_to_other_repository_on_same_host() {
        let (_, mut lock, _, _, _, _) = fixture();
        let path = "node_modules/@fixture/private";
        let default = "https://registry.npmjs.org/";
        let mapped = BTreeMap::from([(
            "@fixture".into(),
            "https://fixture-registry.example.invalid/repository/team/".into(),
        )]);
        lock["packages"][path]["resolved"] = json!(
            "https://fixture-registry.example.invalid/repository/team/@fixture/private/-/private-1.0.0.tgz"
        );
        assert!(
            verify_origin_mapping(&serde_json::to_vec(&lock).unwrap(), default, &mapped).is_ok()
        );
        lock["packages"][path]["resolved"] = json!(
            "https://fixture-registry.example.invalid/repository/team-other/@fixture/private/-/private-1.0.0.tgz"
        );
        assert!(
            verify_origin_mapping(&serde_json::to_vec(&lock).unwrap(), default, &mapped).is_err()
        );
    }
    #[test]
    fn refuses_duplicate_json_and_nonregistry_or_ambiguous_project_layout() {
        let (m, l, _am, _al, c, o) = fixture();
        let mut new = m.clone();
        new["workspaces"] = json!(["packages/*"]);
        assert!(
            validate_input(
                &serde_json::to_vec(&new).unwrap(),
                &serde_json::to_vec(&l).unwrap(),
                &c,
                &o
            )
            .is_err()
        );
        let mut new = m;
        new["devDependencies"] = json!({"@fixture/private":"^1.0.0"});
        assert!(
            validate_input(
                &serde_json::to_vec(&new).unwrap(),
                &serde_json::to_vec(&l).unwrap(),
                &c,
                &o
            )
            .is_err()
        );
        assert!(
            validate_input(
                br#"{"name":"a","name":"b"}"#,
                &serde_json::to_vec(&l).unwrap(),
                &c,
                &o
            )
            .is_err()
        );
    }
}
