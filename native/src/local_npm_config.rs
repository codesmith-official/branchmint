//! Explicit, local-only npm registry configuration for the mixed-lock lane.
//! Deliberately limited to registry mapping and origin-bound token authentication.
//! Credentials enter only the approved npm child environment; generated temporary config has placeholders only.
use crate::{Result, scan};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use url::Url;

const PUBLIC: &str = "https://registry.npmjs.org/";
const MAX_CONFIG: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdditionalCa {
    pub path: String,
    pub sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub default_registry: String,
    pub scoped_registries: BTreeMap<String, String>,
    pub credential_registries: Vec<String>,
    pub credential_environment: Vec<String>,
    pub fingerprint: String,
    pub runtime_node: String,
    pub runtime_cli: String,
    pub runtime_fingerprint: String,
    pub additional_ca: Option<AdditionalCa>,
}
pub(crate) struct Config {
    pub profile: Profile,
    routing: Vec<u8>,
    auth_environment: BTreeMap<OsString, OsString>,
}
fn registry(raw: &str) -> Result<String> {
    let u = Url::parse(raw).map_err(|_| "Invalid npm registry URL")?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.path().contains('%')
        || !u.path().ends_with('/')
        || u.as_str() != raw
    {
        return Err(
            "Only canonical HTTPS npm registry URLs without credentials are supported".into(),
        );
    }
    Ok(u.to_string())
}
fn scope(s: &str) -> bool {
    s.starts_with('@') && !s.contains('/') && crate::npm::package_name(&format!("{s}/package"))
}
fn var(s: &str) -> bool {
    matches!(
        s,
        "NPM_TOKEN" | "NODE_AUTH_TOKEN" | "GITHUB_TOKEN" | "GH_TOKEN"
    ) || (s.starts_with("NPM_TOKEN_")
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
}
fn auth_value(s: &str, vars: &mut BTreeSet<String>) -> Result<()> {
    if let Some(v) = s.strip_prefix("${").and_then(|x| x.strip_suffix('}')) {
        if !var(v) {
            return Err(
                "Unsupported credential environment variable; use an npm-specific token variable"
                    .into(),
            );
        }
        vars.insert(v.into());
    } else if s.is_empty()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b))
    {
        return Err("Unsupported npm authentication value format".into());
    }
    Ok(())
}
#[derive(Default)]
struct Parsed {
    default_registry: Option<String>,
    scopes: BTreeMap<String, String>,
    auth: BTreeMap<String, String>,
}
fn parse(bytes: &[u8]) -> Result<Parsed> {
    if bytes.len() > MAX_CONFIG {
        return Err("npm configuration exceeds limit".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "npm configuration is not UTF-8")?;
    let mut p = Parsed::default();
    let mut seen = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or("Unsupported npm configuration line")?;
        let (k, v) = (k.trim(), v.trim());
        if !seen.insert(k.to_ascii_lowercase())
            || k.chars().any(char::is_control)
            || v.chars().any(char::is_control)
        {
            return Err("Duplicate or ambiguous npm configuration setting".into());
        }
        match k {
            "registry"=>p.default_registry=Some(registry(v)?),
            "strict-ssl" if v=="true"=>{},
            "always-auth" if matches!(v,"true"|"false")=>{},
            _ if k.ends_with(":registry")=>{
                let s=k.strip_suffix(":registry").unwrap();
                if !scope(s){return Err("Invalid npm registry scope".into())}
                p.scopes.insert(s.into(),registry(v)?);
            },
            _ if k.starts_with("//") && k.ends_with(":_authToken")=>{
                let u=registry(&format!("https:{}",k.strip_suffix(":_authToken").unwrap()))?;
                auth_value(v,&mut BTreeSet::new())?;
                p.auth.insert(u,v.into());
            },
            _=>return Err("npm configuration has an unsupported setting; only registry mappings and scoped token authentication are supported".into()),
        }
    }
    Ok(p)
}
fn read(path: &Path) -> Result<Vec<u8>> {
    if !path.is_absolute() {
        return Err("npm configuration path must be absolute".into());
    }
    #[cfg(windows)]
    if !matches!(path.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)|std::path::Prefix::VerbatimDisk(_)))
    {
        return Err("npm configuration must be on a local drive".into());
    }
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(_) => return Err("Cannot inspect local npm configuration".into()),
        Ok(m) if !m.is_file() || m.file_type().is_symlink() || m.len() > MAX_CONFIG as u64 => {
            return Err("Unsafe local npm configuration file".into());
        }
        _ => {}
    }
    let canonical =
        dunce::canonicalize(path).map_err(|_| "Cannot verify npm configuration path")?;
    if canonical != path {
        return Err("Linked or noncanonical npm configuration file".into());
    }
    let mut out = vec![];
    fs::File::open(path)
        .map_err(|_| "Cannot read local npm configuration")?
        .take((MAX_CONFIG + 1) as u64)
        .read_to_end(&mut out)
        .map_err(|_| "Cannot read local npm configuration")?;
    if out.len() > MAX_CONFIG {
        return Err("npm configuration exceeds limit".into());
    }
    Ok(out)
}
fn build(
    user: Vec<u8>,
    project: Vec<u8>,
    get_env: impl Fn(&str) -> Option<OsString>,
) -> Result<Config> {
    let a = parse(&user)?;
    let b = parse(&project)?;
    let default_registry = b
        .default_registry
        .or(a.default_registry)
        .unwrap_or_else(|| PUBLIC.into());
    let mut scoped_registries = a.scopes;
    scoped_registries.extend(b.scopes);
    let registries = std::iter::once(&default_registry)
        .chain(scoped_registries.values())
        .collect::<BTreeSet<_>>();
    let mut auth = a.auth;
    auth.extend(b.auth);
    if auth.keys().any(|u| !registries.contains(u)) {
        return Err(
            "Credential registry must exactly match a reviewed npm registry mapping".into(),
        );
    }
    let mut routing = format!("registry={default_registry}\nstrict-ssl=true\n");
    for (scope, registry) in &scoped_registries {
        routing.push_str(&format!("{scope}:registry={registry}\n"));
    }
    let mut auth_environment = BTreeMap::new();
    let mut vars = BTreeSet::new();
    let mut sources = BTreeMap::new();
    for (i, (registry, raw)) in auth.iter().enumerate() {
        let value = if let Some(k) = raw.strip_prefix("${").and_then(|x| x.strip_suffix('}')) {
            vars.insert(k.to_owned());
            sources.insert(registry.clone(), format!("env:{k}"));
            get_env(k).ok_or("Required npm credential environment variable is missing")?
        } else {
            sources.insert(registry.clone(), "local-config-token".to_owned());
            raw.into()
        };
        let v = value
            .to_str()
            .ok_or("Unsupported npm credential environment format")?;
        if v.is_empty()
            || v.len() > MAX_CONFIG
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b))
        {
            return Err("Unsupported npm credential environment format".into());
        }
        // Never stage original credentials (even literal tokens) to disk.
        let key = format!("BRANCHMINT_NPM_AUTH_{i}");
        routing.push_str(&format!(
            "{}:_authToken=${{{key}}}\n",
            registry
                .strip_prefix("https:")
                .ok_or("Invalid npm registry URL")?
        ));
        auth_environment.insert(key.into(), value);
    }
    let credential_registries = auth.keys().cloned().collect::<Vec<_>>();
    let credential_environment = vars.into_iter().collect::<Vec<_>>();
    // Only routing and credential source identities, never a token or token hash.
    let fingerprint = scan::hash(&serde_json::to_vec(&(
        &default_registry,
        &scoped_registries,
        &credential_registries,
        &credential_environment,
        &sources,
    ))?);
    let profile = Profile {
        default_registry,
        scoped_registries,
        credential_registries,
        credential_environment,
        fingerprint,
        runtime_node: String::new(),
        runtime_cli: String::new(),
        runtime_fingerprint: String::new(),
        additional_ca: None,
    };
    Ok(Config {
        profile,
        routing: routing.into_bytes(),
        auth_environment,
    })
}
impl Profile {
    pub fn scope_origins(&self) -> Result<BTreeMap<String, String>> {
        self.scoped_registries
            .iter()
            .map(|(s, r)| Ok((s.clone(), Url::parse(r)?.origin().ascii_serialization())))
            .collect()
    }
    pub fn origins(&self) -> Result<Vec<String>> {
        std::iter::once(&self.default_registry)
            .chain(self.scoped_registries.values())
            .map(|r| Ok(Url::parse(r)?.origin().ascii_serialization()))
            .collect::<Result<BTreeSet<_>>>()
            .map(|v| v.into_iter().collect())
    }
    pub fn origin_for(&self, name: &str) -> Result<String> {
        let r = name
            .split_once('/')
            .and_then(|(s, _)| self.scoped_registries.get(s))
            .unwrap_or(&self.default_registry);
        Ok(Url::parse(r)?.origin().ascii_serialization())
    }
}
const AMBIENT_PROXY_CA: &[&str] = &[
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_USE_ENV_PROXY",
    "NODE_EXTRA_CA_CERTS",
];
fn reviewed_ca_bytes(path: &Path) -> Result<(AdditionalCa, Vec<u8>)> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let bytes = read(path)?;
    if bytes.is_empty() {
        return Err(
            "Additional npm CA must be an existing canonical local PEM certificate file".into(),
        );
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| "Additional npm CA must be certificate-only PEM")?;
    let mut payload = String::new();
    let mut open = false;
    let mut count = 0usize;
    for line in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
        match line {
            "-----BEGIN CERTIFICATE-----" if !open => {
                open = true;
                payload.clear();
            }
            "-----END CERTIFICATE-----" if open => {
                if payload.is_empty() || STANDARD.decode(&payload).is_err() {
                    return Err("Additional npm CA must be certificate-only PEM".into());
                }
                open = false;
                count += 1;
                if count > 32 {
                    return Err("Too many additional npm CA certificates".into());
                }
            }
            _ if open
                && line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)) =>
            {
                payload.push_str(line)
            }
            _ => return Err("Additional npm CA must be certificate-only PEM".into()),
        }
    }
    if open || count == 0 {
        return Err("Additional npm CA must be certificate-only PEM".into());
    }
    let profile = AdditionalCa {
        path: path.to_str().ok_or("Unsupported npm CA path")?.into(),
        sha256: scan::hash(&bytes),
    };
    Ok((profile, bytes))
}
fn reviewed_ca(path: &Path) -> Result<AdditionalCa> {
    reviewed_ca_bytes(path).map(|(p, _)| p)
}
pub(crate) fn clear_ambient_routing(env: &mut BTreeMap<OsString, OsString>) {
    for key in AMBIENT_PROXY_CA {
        env.remove(&OsString::from(key));
    }
}
impl Config {
    pub fn discover(repo: &Path) -> Result<Self> {
        if [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "ALL_PROXY",
            "https_proxy",
            "http_proxy",
            "all_proxy",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "NODE_USE_ENV_PROXY",
        ]
        .iter()
        .any(|k| env::var_os(k).is_some_and(|v| !v.is_empty()))
        {
            return Err("Local npm authorization does not support ambient proxy or external TLS overrides; review a supported direct registry connection".into());
        }
        let home = env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .ok_or("Local npm home not configured")?;
        let user = env::var_os("NPM_CONFIG_USERCONFIG")
            .or_else(|| env::var_os("npm_config_userconfig"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(home).join(".npmrc"));
        let project = repo.join(".npmrc");
        // Explicit global overrides cannot silently change the reviewed source.
        if env::var_os("NPM_CONFIG_REGISTRY").is_some()
            || env::var_os("npm_config_registry").is_some()
            || env::var_os("NPM_CONFIG_GLOBALCONFIG").is_some()
            || env::var_os("npm_config_globalconfig").is_some()
        {
            return Err("Explicit npm registry/global config override is unsupported; configure reviewed user or project .npmrc".into());
        }
        let mut config = build(read(&user)?, read(&project)?, |k| env::var_os(k))?;
        let (node, cli, runtime) = crate::resolution::local_npm_runtime_identity()?;
        config.profile.runtime_node = node;
        config.profile.runtime_cli = cli;
        config.profile.runtime_fingerprint = runtime;
        config.profile.additional_ca = env::var_os("NODE_EXTRA_CA_CERTS")
            .map(PathBuf::from)
            .as_deref()
            .map(reviewed_ca)
            .transpose()?;
        config.profile.fingerprint = scan::hash(&serde_json::to_vec(&(
            &config.profile.fingerprint,
            &config.profile.runtime_fingerprint,
            &config.profile.additional_ca,
        ))?);
        Ok(config)
    }
    pub(crate) fn stage(
        &self,
        job: &Path,
        copies: &[&Path],
        env: &mut BTreeMap<OsString, OsString>,
    ) -> Result<()> {
        // The job's user config was created empty by the isolated resolver.
        let user = job.join("home/.npmrc");
        private_write(&user, &self.routing, false)?;
        for d in copies {
            let path = d.join(".npmrc");
            if path.try_exists()? {
                return Err("Unexpected npm configuration in isolated snapshot".into());
            }
            private_write(&path, b"", true)?;
        }
        clear_ambient_routing(env);
        if let Some(ca) = &self.profile.additional_ca {
            let (actual, bytes) = reviewed_ca_bytes(Path::new(&ca.path))?;
            if actual != *ca {
                return Err("Reviewed additional npm CA changed; review again".into());
            }
            // Pass the exact verified public certificate blocks, not a mutable
            // original path. No private key material is accepted.
            let staged = job.join("home/reviewed-ca.pem");
            private_write(&staged, &bytes, true)?;
            env.insert("NODE_EXTRA_CA_CERTS".into(), staged.into_os_string());
        }
        env.remove(&OsString::from("npm_config_registry"));
        env.extend(self.auth_environment.clone());
        Ok(())
    }
    pub(crate) fn clear(
        &self,
        job: &Path,
        copies: &[&Path],
        env: &mut BTreeMap<OsString, OsString>,
    ) -> Result<()> {
        for d in copies {
            fs::remove_file(d.join(".npmrc"))
                .map_err(|_| "Cannot remove temporary npm credentials")?;
        }
        private_write(&job.join("home/.npmrc"), b"", false)?;
        for k in self.auth_environment.keys() {
            env.remove(k);
        }
        env.remove(&OsString::from("NODE_EXTRA_CA_CERTS"));
        if self.profile.additional_ca.is_some() {
            fs::remove_file(job.join("home/reviewed-ca.pem"))
                .map_err(|_| "Cannot clear temporary npm CA")?;
        }
        env.insert("npm_config_registry".into(), PUBLIC.into());
        Ok(())
    }
}
fn private_write(path: &Path, bytes: &[u8], create: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true);
    if create {
        options.create_new(true);
    } else {
        options.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|_| "Cannot stage private npm configuration".into())
}

/// Return only known static, secret-free local review diagnostics. All OS,
/// Git, JSON parser and unanticipated errors use a fixed generic string.
pub(crate) fn safe_error(error: &(dyn std::error::Error + Send + Sync)) -> String {
    let e = error.to_string();
    match e.as_str() {
        "Latest report required"|"Fresh selected branch report required"|"Fresh clean registered root npm report and exact selections required"|
        "Duplicate selection"|"Selection not in scan"|"Invalid package identity"|"Unresolved locked version"|"Invalid package declaration"|"Enter an exact stable version"|"Unsupported direct package selection"|
        "Target must be a newer stable version"|"Invalid stable source version"|"Invalid stable target version"|"Local npm authorization does not support ambient proxy or external TLS overrides; review a supported direct registry connection"|"Additional npm CA must be certificate-only PEM"|"Additional npm CA must be an existing canonical local PEM certificate file"|
        "Local npm home not configured"|"Explicit npm registry/global config override is unsupported; configure reviewed user or project .npmrc"|
        "npm configuration path must be absolute"|"npm configuration must be on a local drive"|"Cannot inspect local npm configuration"|"Unsafe local npm configuration file"|"Cannot verify npm configuration path"|"Linked or noncanonical npm configuration file"|"Cannot read local npm configuration"|"npm configuration exceeds limit"|
        "Invalid npm registry URL"|"Only canonical HTTPS npm registry URLs without credentials are supported"|"npm configuration is not UTF-8"|"Unsupported npm configuration line"|"Duplicate or ambiguous npm configuration setting"|"Invalid npm registry scope"|"npm configuration has an unsupported setting; only registry mappings and scoped token authentication are supported"|"Credential registry must exactly match a reviewed npm registry mapping"|"Required npm credential environment variable is missing"|"Unsupported npm credential environment format"|"Unsupported credential environment variable; use an npm-specific token variable"|"Unsupported npm authentication value format"|
         "Check out the selected branch yourself before preparing local npm"|"package.json or package-lock.json has uncommitted changes; preview unavailable"|"Root npm pair is missing from checked-out worktree"|"Missing committed root npm pair"|"Package files or local npm configuration have staged changes; preview unavailable"|"Project .npmrc has uncommitted changes; review a clean configuration first"|"Project .npmrc changed"|"Unsafe package file identity or permissions for dirty apply"|"Reviewed package file identity or permissions changed"|"Dirty local npm application qualified only on Linux x64"|"Package files have staged changes; dirty application unavailable"|"Conflicting local npm lanes"|"Fresh clean scan required after committed npm preview"|"Committed preview plan expired; review again"|"Fresh explicit committed npm preview scan required"|"Fresh registered committed root npm report required"|"Use a fresh ordinary scan for a clean selected branch"|"Local npm config or credential source changed; review a fresh plan"|"Clean exact selected worktree required"|"Selected branch moved; rescan"|"Competing or workspace lockfiles are unsupported"|"Missing committed manifest"|"Missing committed npm lock"|"Selected manifest or lock changed; rescan"|
        "Approve 1-20 exact registry origins"|"Registry allowlist must contain unique canonical origins"|"Only canonical npm v3 lockfile format is supported"|"Missing root or oversized lock package map"|"Unsupported package path in lock graph"|"Invalid exact lock version"|"Registry tarball source missing"|"Lock entry has source outside approved registry origins"|"Lock source is not the exact package/version registry tarball"|"Strong tarball integrity required"|"Strong tarball integrity required for every registry record"|"Unknown lock record metadata; cannot verify graph"|
        "Manifest and lock root declarations disagree"|"Manifest and lock root identity disagree"|"Missing exact direct lock record"|"Direct lock version does not satisfy declaration"|"Exact reviewed selection does not match current project"|"Package lock origin or path differs from its effective reviewed local registry"|"Unsupported dependency graph"|"Dependency graph has unresolved required package"|"Dependency graph has incompatible resolved version"|
        "Plan no longer matches original verified scan"|"Project profile changed or is no longer authorized; rescan and reapprove"=>e,
        _=>"Local npm review blocked. Recheck the selected committed branch, exact stable targets, and supported registry configuration.".into()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_scoped_auth_review_without_secrets() {
        let c=build(b"registry=https://registry.npmjs.org/\n".to_vec(),b"@demo:registry=https://private.example.invalid/npm/\n//private.example.invalid/npm/:_authToken=${NPM_TOKEN_DEMO}\n".to_vec(),|_|Some("fake-token".into())).unwrap();
        assert_eq!(
            c.profile.origin_for("@demo/private").unwrap(),
            "https://private.example.invalid"
        );
        assert_eq!(
            c.profile.origin_for("picocolors").unwrap(),
            "https://registry.npmjs.org"
        );
        assert!(
            !serde_json::to_string(&c.profile)
                .unwrap()
                .contains("fake-token")
        );
        assert_eq!(c.profile.credential_environment, ["NPM_TOKEN_DEMO"]);
        let rotated=build(b"registry=https://registry.npmjs.org/\n".to_vec(),b"@demo:registry=https://private.example.invalid/npm/\n//private.example.invalid/npm/:_authToken=${NPM_TOKEN_DEMO}\n".to_vec(),|_|Some("other-token".into())).unwrap();
        assert_eq!(c.profile.fingerprint, rotated.profile.fingerprint);
        let literal = build(
            vec![],
            b"//registry.npmjs.org/:_authToken=literal-secret\n".to_vec(),
            |_| None,
        )
        .unwrap();
        assert!(!String::from_utf8_lossy(&literal.routing).contains("literal-secret"));
        assert!(String::from_utf8_lossy(&literal.routing).contains("${BRANCHMINT_NPM_AUTH_0}"));
        assert_eq!(
            literal
                .auth_environment
                .get(&OsString::from("BRANCHMINT_NPM_AUTH_0")),
            Some(&OsString::from("literal-secret"))
        );
        assert_ne!(c.profile.fingerprint, literal.profile.fingerprint);
    }
    #[test]
    fn additional_ca_is_certificate_only_and_ambient_routing_is_removed() {
        let t = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(t.path()).unwrap();
        let ca = root.join("cert.pem");
        fs::write(
            &ca,
            b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let first = reviewed_ca(&ca).unwrap();
        fs::write(
            &ca,
            b"-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert_ne!(first, reviewed_ca(&ca).unwrap());
        fs::write(
            &ca,
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nAQID\n-----END ",
                "PRIVATE KEY-----\n"
            ),
        )
        .unwrap();
        assert!(reviewed_ca(&ca).is_err());
        let mut env = BTreeMap::from([
            ("HTTPS_PROXY".into(), "fixture".into()),
            ("NODE_EXTRA_CA_CERTS".into(), "fixture".into()),
            ("PATH".into(), "fixture".into()),
        ]);
        clear_ambient_routing(&mut env);
        assert_eq!(env.len(), 1);
        assert!(env.contains_key(&OsString::from("PATH")));
    }
    #[test]
    fn reject_insecure_or_ambiguous_config_without_secret_echo() {
        for raw in [
            "registry=http://private.example.invalid/",
            "registry=https://secret@private.example.invalid/",
            "registry=https://private.example.invalid/?token=secret",
            "script-shell=secret",
            "node-options=secret",
            "strict-ssl=false",
            "//foreign.example.invalid/:_authToken=secret",
            "registry=https://registry.npmjs.org/\nregistry=https://private.example.invalid/",
            "//registry.npmjs.org/:_authToken=${AWS_SECRET_ACCESS_KEY}",
        ] {
            let err = build(vec![], raw.as_bytes().to_vec(), |_| Some("secret".into()))
                .err()
                .unwrap()
                .to_string();
            assert!(!err.contains("secret"), "{err}");
        }
    }
}
