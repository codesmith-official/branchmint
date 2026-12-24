//! Fixed-origin public npm metadata client. Scan policy decides which names
//! may be disclosed; this client cannot follow a project-provided registry URL.
use crate::{
    npm,
    repository::LIMIT,
    scan::{LookupFailure, LookupResult, Metadata},
};
use serde_json::Value;
use std::{io::Read, thread, time::Duration};
use ureq::{
    Agent,
    tls::{RootCerts, TlsConfig, TlsProvider},
};

fn failure() -> LookupFailure {
    LookupFailure {
        code: "metadata_failed",
        reason: "Registry metadata lookup failed; retry or use an offline catalog.",
    }
}
pub struct PublicRegistry {
    agent: Agent,
}
impl Default for PublicRegistry {
    fn default() -> Self {
        let agent = Agent::config_builder()
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(20)))
            .timeout_resolve(Some(Duration::from_secs(5)))
            .max_response_header_size(64 * 1024)
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .new_agent();
        Self { agent }
    }
}
impl PublicRegistry {
    pub fn fetch(&self, name: &str) -> LookupResult {
        let url = package_url(name).ok_or_else(failure)?;
        for attempt in 0..2 {
            if let Ok(mut response) = self
                .agent
                .get(url.as_str())
                .header("accept", "application/vnd.npm.install-v1+json")
                .call()
            {
                let status = response.status().as_u16();
                if status == 200 {
                    let mut bytes = Vec::new();
                    response
                        .body_mut()
                        .as_reader()
                        .take((LIMIT + 1) as u64)
                        .read_to_end(&mut bytes)
                        .map_err(|_| failure())?;
                    return parse_metadata(&bytes, name).ok_or_else(failure);
                }
                if status != 429 && status < 500 {
                    return Err(failure());
                }
            }
            if attempt == 0 {
                thread::sleep(Duration::from_millis(350));
            }
        }
        Err(failure())
    }
}
fn package_url(name: &str) -> Option<url::Url> {
    if !npm::package_name(name) {
        return None;
    }
    let mut url = url::Url::parse("https://registry.npmjs.org/").ok()?;
    url.path_segments_mut().ok()?.pop_if_empty().push(name);
    Some(url)
}
fn parse_metadata(bytes: &[u8], name: &str) -> Option<Metadata> {
    if bytes.len() > LIMIT {
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    if value.get("name")?.as_str() != Some(name) {
        return None;
    }
    let versions = value
        .get("versions")?
        .as_object()?
        .keys()
        .cloned()
        .collect();
    let latest = value
        .get("dist-tags")
        .and_then(|v| v.get("latest"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(Metadata {
        versions,
        latest,
        source: Some("npm public registry".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_origin() {
        let u = package_url("@test/package").unwrap();
        assert_eq!(u.host_str(), Some("registry.npmjs.org"));
        assert_eq!(u.path(), "/@test%2Fpackage");
        for s in ["../x", "https://wrong.invalid", "@x/../y", "a?b", "a#b"] {
            assert!(package_url(s).is_none());
        }
    }
    #[test]
    fn metadata_parse_fails_closed() {
        assert!(
            parse_metadata(br#"{"name":"different","versions":{"1.0.0":{}}}"#, "test").is_none()
        );
        assert!(parse_metadata(br#"{"name":"test","versions":[]}"#, "test").is_none());
        let m = parse_metadata(
            br#"{"name":"test","versions":{"1.0.0":{},"2.0.0":{}},"dist-tags":{"latest":"2.0.0"}}"#,
            "test",
        )
        .unwrap();
        assert_eq!(m.versions, ["1.0.0", "2.0.0"]);
        assert_eq!(m.latest.as_deref(), Some("2.0.0"));
    }
    #[test]
    #[ignore = "live public npm lookup; explicitly opt in"]
    fn live_public_package() {
        let m = PublicRegistry::default().fetch("is-number").unwrap();
        assert!(m.versions.iter().any(|v| v == "7.0.0"));
        assert!(m.latest.is_some());
    }
}
