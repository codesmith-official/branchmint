//! Provider-specific notification transports. Credentials are resolved from the
//! exact approved vault entry. No redirects, logs, proxies, raw error disclosure.
use crate::{
    Result,
    delivery::{DispatchRequest, Outcome, Transport},
    notification_settings::Recipient,
    outbox,
    vault::Vault,
};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::{Arc, atomic::Ordering, mpsc},
    thread,
    time::Duration,
};
use ureq::{
    Agent,
    config::Config,
    http::Uri,
    tls::{RootCerts, TlsConfig, TlsProvider},
    unversioned::{
        resolver::{ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};
use url::Url;

fn re(p: &str, value: &str) -> bool {
    Regex::new(p).is_ok_and(|r| r.is_match(value))
}
pub fn public_hostname(host: &str) -> bool {
    host.len() <= 253
        && re(
            r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$",
            host,
        )
        && !re(
            r"(?i)(?:^|\.)(?:localhost|local|internal|lan|home|onion|arpa)$",
            host,
        )
}
pub fn public_ipv4(ip: Ipv4Addr) -> bool {
    let n = u32::from(ip);
    for (network, bits) in [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([224, 0, 0, 0], 4),
        ([240, 0, 0, 0], 4),
    ] {
        let mask = u32::MAX << (32 - bits);
        if n & mask == u32::from_be_bytes(network) & mask {
            return false;
        }
    }
    true
}
fn select_ip(addrs: &[Ipv4Addr]) -> Result<Ipv4Addr> {
    if addrs.is_empty() || addrs.len() > 64 || addrs.iter().any(|a| !public_ipv4(*a)) {
        return Err("Public IPv4 required; private or mixed DNS refused".into());
    }
    Ok(addrs[0])
}
fn resolve(host: &str, port: u16) -> Result<Ipv4Addr> {
    if !public_hostname(host) {
        return Err("Public DNS hostname required".into());
    }
    let host = host.to_owned();
    let (tx, rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let result = (host.as_str(), port).to_socket_addrs().map(|iter| {
            iter.filter_map(|p| {
                if let IpAddr::V4(ip) = p.ip() {
                    Some(ip)
                } else {
                    None
                }
            })
            .take(65)
            .collect::<Vec<_>>()
        });
        let _ = tx.send(result);
    });
    let addresses = rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| "DNS lookup timed out")??;
    select_ip(&addresses)
}
#[derive(Debug)]
struct PinnedResolver {
    host: String,
    ip: Ipv4Addr,
}
impl Resolver for PinnedResolver {
    fn resolve(
        &self,
        uri: &Uri,
        _: &Config,
        _: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        if uri.scheme_str() != Some("https")
            || uri.host() != Some(self.host.as_str())
            || uri.port_u16().unwrap_or(443) != 443
            || !public_ipv4(self.ip)
        {
            return Err(ureq::Error::HostNotFound);
        }
        let mut result = self.empty();
        result.push(SocketAddr::new(IpAddr::V4(self.ip), 443));
        Ok(result)
    }
}
struct Endpoint {
    url: Url,
    method: &'static str,
    bearer: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Matrix {
    homeserver: String,
    access_token: String,
    unencrypted_room: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Smtp {
    host: String,
    port: u16,
    user: String,
    password: String,
    from: String,
}
fn bearer(s: &str) -> bool {
    re(r"^[A-Za-z0-9._~+/=-]{12,2048}$", s)
}
fn safe_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
fn email(s: &str) -> bool {
    s.len() <= 200 && safe_text(s, 200) && s.parse::<lettre::Address>().is_ok()
}
fn smtp_config(recipient: &Recipient, secret: &str) -> Result<Smtp> {
    let c: Smtp = serde_json::from_str(secret).map_err(|_| "Invalid SMTP connection")?;
    if recipient.channel != "email"
        || !email(&recipient.destination)
        || !email(&c.from)
        || !public_hostname(&c.host)
        || !matches!(c.port, 465 | 587)
        || !safe_text(&c.user, 200)
        || !safe_text(&c.password, 1024)
    {
        return Err(
            "SMTP requires public host, TLS port 465/587, username, password and From address"
                .into(),
        );
    }
    Ok(c)
}
fn matrix_config(secret: &str) -> Result<Matrix> {
    let c: Matrix = serde_json::from_str(secret).map_err(|_| "Invalid Matrix connection")?;
    if !c.unencrypted_room || !bearer(&c.access_token) {
        return Err("Matrix requires explicitly unencrypted room and token".into());
    }
    Ok(c)
}
fn query_valid(url: &Url, required: &[&str], allowed: &[&str]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    for (k, v) in url.query_pairs() {
        if !allowed.contains(&k.as_ref()) || !seen.insert(k.into_owned()) || v.is_empty() {
            return false;
        }
    }
    required.iter().all(|k| seen.contains(*k))
}
fn endpoint(r: &Recipient, secret: &str, attempt_id: &str) -> Result<Endpoint> {
    if secret.is_empty() || secret.len() > 4096 {
        return Err("Invalid provider connection".into());
    }
    if r.channel == "webex" {
        if !bearer(secret) || !re(r"^[A-Za-z0-9_+/=-]{12,200}$", &r.destination) {
            return Err("Invalid Webex connection".into());
        }
        return Ok(Endpoint {
            url: Url::parse("https://webexapis.com/v1/messages")?,
            method: "POST",
            bearer: Some(secret.into()),
        });
    }
    if r.channel == "telegram" {
        if !re(r"^\d{3,20}:[A-Za-z0-9_-]{20,200}$", secret)
            || !re(r"^(?:-?\d{1,20}|@[A-Za-z0-9_]{5,64})$", &r.destination)
        {
            return Err("Invalid Telegram connection".into());
        }
        return Ok(Endpoint {
            url: Url::parse(&format!("https://api.telegram.org/bot{secret}/sendMessage"))?,
            method: "POST",
            bearer: None,
        });
    }
    let matrix = if r.channel == "matrix" {
        if !re(
            r"^![^\s:\x00-\x1f]+(?::[A-Za-z0-9.-]+(?::\d+)?)?$",
            &r.destination,
        ) {
            return Err("Invalid Matrix room ID".into());
        }
        Some(matrix_config(secret)?)
    } else {
        None
    };
    let raw = matrix.as_ref().map_or(secret, |c| c.homeserver.as_str());
    if !raw.starts_with("https://")
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Invalid HTTPS provider connection".into());
    }
    let mut url = Url::parse(raw).map_err(|_| "Invalid HTTPS provider connection")?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
    {
        return Err("Invalid HTTPS provider connection".into());
    }
    let host = url.host_str().ok_or("Invalid provider host")?;
    let path = url.path();
    let allowed = match r.channel.as_str() {
        "slack" => {
            host == "hooks.slack.com"
                && re(
                    r"^/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_-]{12,200}$",
                    path,
                )
                && url.query().is_none()
        }
        "google_chat" => {
            host == "chat.googleapis.com"
                && re(r"^/v1/spaces/[A-Za-z0-9_-]+/messages$", path)
                && query_valid(&url, &["key", "token"], &["key", "token"])
        }
        "discord" => {
            host == "discord.com"
                && re(
                    r"^/api/(?:v10/)?webhooks/\d{10,25}/[A-Za-z0-9_-]{20,200}$",
                    path,
                )
                && query_valid(&url, &[], &["wait"])
        }
        "teams" => {
            let modern = re(
                r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.environment\.api\.powerplatform\.com$",
                host,
            ) && re(
                r"^/powerautomate/automations/direct/(?:cu/\d+/)?workflows/[a-zA-Z0-9-]+/triggers/manual/paths/invoke$",
                path,
            );
            let legacy = re(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.logic\.azure\.com$", host)
                && re(
                    r"^/workflows/[a-zA-Z0-9-]+/triggers/manual/paths/invoke$",
                    path,
                );
            (modern || legacy)
                && query_valid(
                    &url,
                    &["api-version", "sp", "sv", "sig"],
                    &["api-version", "sp", "sv", "sig"],
                )
                && url
                    .query_pairs()
                    .any(|(k, v)| k == "sp" && v == "/triggers/manual/run")
        }
        "mattermost" => {
            public_hostname(host)
                && re(r"^/hooks/[A-Za-z0-9_-]{12,200}$", path)
                && url.query().is_none()
        }
        "rocket_chat" => {
            public_hostname(host)
                && re(r"^/hooks/[A-Za-z0-9_-]{8,200}/[A-Za-z0-9_-]{12,200}$", path)
                && url.query().is_none()
        }
        "matrix" => public_hostname(host) && path == "/" && url.query().is_none(),
        "custom_webhook" => public_hostname(host) && path.len() > 1 && path.len() <= 2048,
        _ => false,
    };
    if !allowed {
        return Err("Provider endpoint is not approved".into());
    }
    if r.channel == "discord" {
        url.set_query(None);
        url.query_pairs_mut().append_pair("wait", "true");
    }
    if let Some(c) = matrix {
        if !re(r"^[A-Za-z0-9_-]{1,128}$", attempt_id) {
            return Err("Invalid Matrix transaction ID".into());
        }
        url.path_segments_mut()
            .map_err(|_| "Invalid Matrix URL")?
            .pop_if_empty()
            .extend([
                "_matrix",
                "client",
                "v3",
                "rooms",
                &r.destination,
                "send",
                "m.room.message",
                attempt_id,
            ]);
        return Ok(Endpoint {
            url,
            method: "PUT",
            bearer: Some(c.access_token),
        });
    }
    Ok(Endpoint {
        url,
        method: "POST",
        bearer: None,
    })
}
pub fn validate_connection(r: &Recipient, secret: &str) -> Result<()> {
    if secret.len() > 4096 || secret.is_empty() {
        return Err("Invalid secret size".into());
    }
    if r.channel == "email" {
        smtp_config(r, secret)?;
    } else {
        endpoint(r, secret, "validation")?;
    }
    Ok(())
}
fn field<'a>(payload: &'a Value, key: &str, max: usize) -> Result<&'a str> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| {
            !s.trim().is_empty()
                && s.chars().count() <= max
                && !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
        })
        .ok_or_else(|| "Invalid message payload".into())
}
fn provider_body(req: &DispatchRequest) -> Result<Value> {
    let p = &req.payload;
    Ok(match req.recipient.channel.as_str() {
        "slack" => outbox::render("slack", "BranchMint", field(p, "text", 3800)?)?,
        "google_chat" | "mattermost" | "rocket_chat" => outbox::render(
            &req.recipient.channel,
            "BranchMint",
            field(p, "text", 3800)?,
        )?,
        "discord" => outbox::render("discord", "BranchMint", field(p, "content", 1900)?)?,
        "telegram" => {
            json!({"chat_id":req.recipient.destination,"text":field(p,"text",3800)?,"link_preview_options":{"is_disabled":true}})
        }
        "webex" => json!({"roomId":req.recipient.destination,"text":field(p,"text",3800)?}),
        "matrix" => outbox::render("matrix", "BranchMint", field(p, "body", 3800)?)?,
        "custom_webhook" => {
            json!({"type":"branchmint.notification","subject":field(p,"subject",150)?,"text":field(p,"text",3800)?})
        }
        "teams" => {
            let blocks = p
                .get("attachments")
                .and_then(Value::as_array)
                .filter(|a| a.len() == 1)
                .and_then(|a| a[0].get("content"))
                .and_then(|v| v.get("body"))
                .and_then(Value::as_array)
                .filter(|a| a.len() == 2)
                .ok_or("Invalid Teams payload")?;
            outbox::render(
                "teams",
                field(&blocks[0], "text", 150)?,
                field(&blocks[1], "text", 3800)?,
            )?
        }
        _ => return Err("Unsupported HTTP provider".into()),
    })
}
fn classify(channel: &str, status: u16, header: Option<&str>, body: &str) -> Outcome {
    let ok = (200..300).contains(&status);
    if channel == "custom_webhook" && !ok {
        return Outcome::Unknown;
    }
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    if status == 429 {
        let seconds = header
            .and_then(|s| s.parse::<f64>().ok())
            .or_else(|| {
                v.get("retry_after")
                    .or_else(|| v.get("parameters").and_then(|p| p.get("retry_after")))
                    .and_then(Value::as_f64)
            })
            .filter(|n| n.is_finite() && *n >= 0.0)
            .unwrap_or(0.0);
        return Outcome::RetryableNotSent {
            retry_after_ms: (seconds * 1000.0).ceil().min(86_400_000.0) as u64,
        };
    }
    if [400, 401, 403, 404, 410, 413, 422].contains(&status) {
        return Outcome::PermanentNotSent;
    }
    if !ok {
        return Outcome::Unknown;
    }
    let accepted = match channel {
        "slack" | "mattermost" => status == 200 && body.trim() == "ok",
        "google_chat" => v
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.starts_with("spaces/") && n.contains("/messages/")),
        "discord" => v
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|s| re(r"^\d+$", s)),
        "telegram" => {
            v.get("ok").and_then(Value::as_bool) == Some(true)
                && v.get("result")
                    .and_then(|r| r.get("message_id"))
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n > 0)
        }
        "rocket_chat" => v.get("success").and_then(Value::as_bool) == Some(true),
        "webex" => v
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "matrix" => v
            .get("event_id")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with('$')),
        "custom_webhook" => true,
        "teams" => matches!(status, 200 | 202),
        _ => false,
    };
    if accepted {
        Outcome::Accepted
    } else {
        Outcome::Unknown
    }
}
fn send_http(req: &DispatchRequest, secret: &str) -> Outcome {
    let prepared = (|| -> Result<(Endpoint, Vec<u8>, String, Ipv4Addr)> {
        let e = endpoint(&req.recipient, secret, &req.attempt_id)?;
        let bytes = serde_json::to_vec(&provider_body(req)?)?;
        if bytes.len() > 32768 {
            return Err("Provider body exceeds limit".into());
        }
        let host = e.url.host_str().ok_or("Invalid endpoint host")?.to_owned();
        let ip = resolve(&host, 443)?;
        Ok((e, bytes, host, ip))
    })();
    let Ok((e, bytes, host, ip)) = prepared else {
        return Outcome::PermanentNotSent;
    };
    if req.cancelled.load(Ordering::Acquire) {
        return Outcome::Unknown;
    }
    let config = Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(req.timeout))
        .max_response_header_size(64 * 1024)
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build();
    let agent = Agent::with_parts(
        config,
        DefaultConnector::default(),
        PinnedResolver { host, ip },
    );
    let mut request = if e.method == "PUT" {
        agent.put(e.url.as_str())
    } else {
        agent.post(e.url.as_str())
    }
    .header("content-type", "application/json")
    .header("accept", "application/json,text/plain");
    if let Some(token) = e.bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let Ok(mut response) = request.send(bytes.as_slice()) else {
        return Outcome::Unknown;
    };
    let status = response.status().as_u16();
    let header = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut body = Vec::new();
    if response
        .body_mut()
        .as_reader()
        .take(65_537)
        .read_to_end(&mut body)
        .is_err()
        || body.len() > 65_536
        || req.cancelled.load(Ordering::Acquire)
    {
        return Outcome::Unknown;
    }
    classify(
        &req.recipient.channel,
        status,
        header.as_deref(),
        &String::from_utf8_lossy(&body),
    )
}
fn send_smtp(req: &DispatchRequest, secret: &str) -> Outcome {
    use lettre::{
        Message, SmtpTransport, Transport as MailTransport,
        message::header::ContentType,
        transport::smtp::{
            authentication::Credentials,
            client::{Tls, TlsParameters, TlsVersion},
        },
    };
    let Ok(c) = smtp_config(&req.recipient, secret) else {
        return Outcome::SmtpNotSent("smtp_configuration");
    };
    let prepared = (|| -> Result<Message> {
        let subject = field(&req.payload, "subject", 150)?;
        if subject.chars().any(char::is_control) {
            return Err("Invalid mail subject".into());
        }
        Ok(Message::builder()
            .from(c.from.parse()?)
            .to(req.recipient.destination.parse()?)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(field(&req.payload, "text", 3800)?.to_owned())?)
    })();
    let Ok(message) = prepared else {
        return Outcome::SmtpNotSent("smtp_message_invalid");
    };
    let Ok(ip) = resolve(&c.host, c.port) else {
        return Outcome::SmtpNotSent("smtp_dns_or_address");
    };
    let Ok(tls) = TlsParameters::builder(c.host)
        .set_min_tls_version(TlsVersion::Tlsv12)
        .build_native()
    else {
        return Outcome::SmtpNotSent("smtp_tls_setup");
    };
    let tls = if c.port == 465 {
        Tls::Wrapper(tls)
    } else {
        Tls::Required(tls)
    };
    let client = SmtpTransport::builder_dangerous(ip.to_string())
        .port(c.port)
        .tls(tls)
        .timeout(Some(req.timeout))
        .credentials(Credentials::new(c.user, c.password))
        .build();
    if req.cancelled.load(Ordering::Acquire) {
        return Outcome::Unknown;
    }
    // Lettre returns explicit SMTP rejection from connection/send. The
    // connection's QUIT/abort errors after acceptance are discarded, so an
    // explicit 4xx/5xx here is not a post-acceptance disconnect.
    match client.send(&message) {
        Ok(_) => Outcome::Accepted,
        Err(e) if e.is_transient() => Outcome::RetryableNotSent {
            retry_after_ms: 60_000,
        },
        Err(e) if e.is_permanent() => Outcome::SmtpNotSent("smtp_permanent_rejection"),
        Err(_) => Outcome::Unknown,
    }
}
type SecretResolver = Arc<dyn Fn(&Recipient) -> Result<String> + Send + Sync>;
pub struct ProviderTransport {
    resolver: SecretResolver,
}
impl ProviderTransport {
    pub fn new(vault: Arc<Vault>) -> Self {
        Self {
            resolver: Arc::new(move |r| vault.resolve(r)),
        }
    }
    pub fn bound(resolver: SecretResolver) -> Self {
        Self { resolver }
    }
}
impl Transport for ProviderTransport {
    fn send(&self, request: DispatchRequest) -> Outcome {
        let Ok(secret) = (self.resolver)(&request.recipient) else {
            return Outcome::PermanentNotSent;
        };
        if request.recipient.channel == "email" {
            send_smtp(&request, &secret)
        } else {
            send_http(&request, &secret)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn r(channel: &str, dest: &str) -> Recipient {
        Recipient {
            channel: channel.into(),
            destination: dest.into(),
            role: "developer".into(),
            connection_ref: Some("fixture".into()),
        }
    }
    #[test]
    fn public_network_blocks_reserved_and_mixed() {
        for ip in [
            "127.0.0.1",
            "192.168.1.2",
            "10.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "203.0.113.1",
            "224.0.0.1",
        ] {
            assert!(!public_ipv4(ip.parse().unwrap()));
        }
        assert!(public_ipv4("8.8.8.8".parse().unwrap()));
        assert!(select_ip(&["8.8.8.8".parse().unwrap(), "127.0.0.1".parse().unwrap()]).is_err());
        assert!(public_hostname("example.com"));
        assert!(!public_hostname("localhost"));
        assert!(!public_hostname("foo.internal"));
    }
    #[test]
    fn fixed_origin_and_payload_acknowledgement() {
        let slack = r("slack", "fixture");
        assert!(
            validate_connection(
                &slack,
                "https://hooks.slack.com/services/T1/B1/abcdefghijklmnop"
            )
            .is_ok()
        );
        assert!(
            validate_connection(
                &slack,
                "https://hooks.slack.com.evil.invalid/services/T1/B1/abcdefghijklmnop"
            )
            .is_err()
        );
        assert!(
            validate_connection(
                &slack,
                "https://user@hooks.slack.com/services/T1/B1/abcdefghijklmnop"
            )
            .is_err()
        );
        assert!(
            validate_connection(&r("custom_webhook", "fixture"), "https://127.0.0.1/hook").is_err()
        );
        assert!(
            validate_connection(
                &r("google_chat", "fixture"),
                "https://chat.googleapis.com/v1/spaces/abc/messages?key=k&token=t"
            )
            .is_ok()
        );
        let d = endpoint(
            &r("discord", "fixture"),
            "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrst",
            "validation",
        )
        .unwrap();
        assert_eq!(d.url.query(), Some("wait=true"));
        assert_eq!(classify("slack", 200, None, "ok"), Outcome::Accepted);
        assert_eq!(classify("slack", 200, None, "unexpected"), Outcome::Unknown);
        assert_eq!(
            classify("discord", 429, Some("10"), ""),
            Outcome::RetryableNotSent {
                retry_after_ms: 10_000
            }
        );
        assert_eq!(
            classify("custom_webhook", 400, None, "error"),
            Outcome::Unknown
        );
        assert_eq!(classify("slack", 500, None, "error"), Outcome::Unknown);
    }
}
