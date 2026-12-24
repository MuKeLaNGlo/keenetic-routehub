use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

pub const SETTINGS_LIMIT: usize = 64 << 10;
pub const BLOCKLIST_LIMIT: u64 = 16 << 20;
const MAX_DOMAINS: usize = 550_000;
const MAX_REWRITES: usize = 128;
const MAX_BLOCKED_DOMAINS: usize = 512;
const MAX_LINE: u64 = 65_536;
const DEFAULT_LISTEN_PORT: u16 = 18955;

pub fn bootstrap_ip_for_host(host: &str) -> Option<IpAddr> {
    match canonical_name(host).as_str() {
        "dns.quad9.net" => Some(IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9))),
        "cloudflare-dns.com" => Some(IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1))),
        "dns.google" => Some(IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8))),
        "dns.adguard-dns.com" => Some(IpAddr::V4(std::net::Ipv4Addr::new(94, 140, 14, 14))),
        "common.dot.dns.yandex.net" => Some(IpAddr::V4(std::net::Ipv4Addr::new(77, 88, 8, 8))),
        _ => None,
    }
}

pub const BOOTSTRAP_HOSTS: [(&str, [u8; 4]); 5] = [
    ("dns.quad9.net", [9, 9, 9, 9]),
    ("cloudflare-dns.com", [1, 1, 1, 1]),
    ("dns.google", [8, 8, 8, 8]),
    ("dns.adguard-dns.com", [94, 140, 14, 14]),
    ("common.dot.dns.yandex.net", [77, 88, 8, 8]),
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ipv6GuardMode {
    #[default]
    Off,
    VpnOnly,
    AllExternal,
}

impl Ipv6GuardMode {
    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::VpnOnly => "vpn-only",
            Self::AllExternal => "all-external",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RewriteMatch {
    #[default]
    Exact,
    Suffix,
}

fn default_rewrite_match() -> RewriteMatch {
    RewriteMatch::Exact
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsRewrite {
    pub domain: String,
    #[serde(rename = "match", default = "default_rewrite_match")]
    pub match_mode: RewriteMatch,
    pub ip: String,
}

// Partial JSON requests start with Go-compatible zero values.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub protocol: String,
    pub primary: String,
    pub secondary: String,
    pub cache: bool,
    pub adblock: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub lan: bool,
    #[serde(deserialize_with = "null_list")]
    pub lists: Vec<String>,
    #[serde(deserialize_with = "null_list")]
    pub exceptions: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_rewrites",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub rewrites: Vec<DnsRewrite>,
    #[serde(
        default,
        rename = "ipv6Guard",
        alias = "ipv6GuardMode",
        alias = "ipv6_guard",
        skip_serializing_if = "Ipv6GuardMode::is_off"
    )]
    pub ipv6_guard: Ipv6GuardMode,
    #[serde(
        rename = "blockedDomains",
        default,
        deserialize_with = "null_list",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub blocked_domains: Vec<String>,
    #[serde(rename = "viaVpn", default, skip_serializing_if = "is_false")]
    pub via_vpn: bool,
    #[serde(
        rename = "fallbackDirect",
        default = "default_true",
        skip_serializing_if = "is_true"
    )]
    pub fallback_direct: bool,
    #[serde(
        rename = "directUpstream",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub direct_upstream: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            protocol: String::new(),
            primary: String::new(),
            secondary: String::new(),
            cache: false,
            adblock: false,
            lan: false,
            lists: Vec::new(),
            exceptions: Vec::new(),
            rewrites: Vec::new(),
            ipv6_guard: Ipv6GuardMode::Off,
            blocked_domains: Vec::new(),
            via_vpn: false,
            fallback_direct: true,
            direct_upstream: String::new(),
        }
    }
}

fn is_false(flag: &bool) -> bool {
    !flag
}

fn is_true(flag: &bool) -> bool {
    *flag
}

fn default_true() -> bool {
    true
}

fn null_list<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Option::deserialize(deserializer).map(Option::unwrap_or_default)
}

fn null_rewrites<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<DnsRewrite>, D::Error> {
    Option::deserialize(deserializer).map(Option::unwrap_or_default)
}

impl Settings {
    pub fn fallback() -> Self {
        Self {
            protocol: "doh".into(),
            primary: "https://dns.quad9.net/dns-query".into(),
            secondary: "https://cloudflare-dns.com/dns-query".into(),
            cache: true,
            lists: vec!["normal".into()],
            ..Self::default()
        }
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let descriptor = match open_readonly(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::fallback()),
            Err(error) => return Err(error.into()),
        };
        let metadata = descriptor.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.permissions().mode() & 0o077 == 0
                && metadata.len() <= SETTINGS_LIMIT as u64,
            "файл настроек DNS должен быть приватным"
        );
        let mut data = Vec::new();
        descriptor
            .take(SETTINGS_LIMIT as u64 + 1)
            .read_to_end(&mut data)?;
        ensure!(
            data.len() <= SETTINGS_LIMIT,
            "файл настроек DNS должен быть приватным"
        );
        serde_json::from_slice::<Self>(&data)
            .context("некорректные сохранённые настройки DNS")?
            .validate()
    }

    pub fn validate(mut self) -> Result<Self> {
        self.primary = endpoint(&self.primary, &self.protocol)?;
        self.secondary = self.secondary.trim().to_owned();
        if !self.secondary.is_empty() {
            self.secondary = endpoint(&self.secondary, &self.protocol)?;
            ensure!(
                self.secondary != self.primary,
                "основной и резервный серверы должны различаться"
            );
        }
        if self.lists.is_empty() {
            self.lists.push("normal".into());
        }
        ensure!(
            self.lists.len() == 1 && asset(&self.lists[0]).is_some(),
            "выберите один список HaGeZi"
        );
        ensure!(
            self.exceptions.len() <= 256,
            "поддерживается до 256 исключений"
        );
        let mut exceptions = Vec::with_capacity(self.exceptions.len());
        for raw in self.exceptions {
            let domain = canonical_name(&raw);
            ensure!(
                domain.contains('.') && domain_ok(&domain),
                "укажите домен исключения без схемы, звёздочки и пути"
            );
            if !exceptions.contains(&domain) {
                exceptions.push(domain);
            }
        }
        self.exceptions = exceptions;
        ensure!(
            self.rewrites.len() <= MAX_REWRITES,
            "поддерживается до {MAX_REWRITES} локальных DNS-записей"
        );
        let mut rewrites = Vec::with_capacity(self.rewrites.len());
        let mut seen = std::collections::HashSet::with_capacity(self.rewrites.len());
        for raw in self.rewrites {
            ensure!(
                !raw.domain.chars().any(char::is_control),
                "укажите корректный домен для локальной DNS-записи"
            );
            let domain = canonical_name(&raw.domain);
            ensure!(
                domain_ok(&domain),
                "укажите корректный домен для локальной DNS-записи"
            );
            let ip = raw
                .ip
                .trim()
                .parse::<IpAddr>()
                .map(|addr| addr.to_canonical().to_string())
                .map_err(|_| {
                    anyhow::anyhow!(
                        "укажите корректный IPv4 или IPv6 адрес для локальной DNS-записи"
                    )
                })?;
            if seen.insert((domain.clone(), raw.match_mode)) {
                rewrites.push(DnsRewrite {
                    domain,
                    match_mode: raw.match_mode,
                    ip,
                });
            }
        }
        self.rewrites = rewrites;
        ensure!(
            self.blocked_domains.len() <= MAX_BLOCKED_DOMAINS,
            "поддерживается до {MAX_BLOCKED_DOMAINS} пользовательских заблокированных доменов"
        );
        let mut blocked_domains = Vec::with_capacity(self.blocked_domains.len());
        for raw in self.blocked_domains {
            let domain = canonical_name(&raw);
            ensure!(
                domain.contains('.') && domain_ok(&domain),
                "укажите домен чёрного списка без схемы, звёздочки и пути"
            );
            if !blocked_domains.contains(&domain) {
                blocked_domains.push(domain);
            }
        }
        self.blocked_domains = blocked_domains;
        self.direct_upstream = self.direct_upstream.trim().to_owned();
        if !self.direct_upstream.is_empty() {
            let (direct_proto, raw_target) = parse_direct_upstream(&self.direct_upstream);
            let normalized = endpoint(raw_target, direct_proto)?;
            self.direct_upstream = if direct_proto == "dot" {
                format!("tls://{normalized}")
            } else {
                normalized
            };
        }
        if self.via_vpn {
            validate_via_vpn_endpoint(&self.protocol, &self.primary)?;
            if !self.secondary.is_empty() {
                validate_via_vpn_endpoint(&self.protocol, &self.secondary)?;
            }
        }
        Ok(self)
    }
}

fn is_plain_ip_or_ip_port(value: &str) -> bool {
    if value.parse::<SocketAddr>().is_ok() || strip_ipv6_brackets(value).parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((host, port)) = value.rsplit_once(':')
        && !host.is_empty()
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && strip_ipv6_brackets(host).parse::<IpAddr>().is_ok()
    {
        return true;
    }
    false
}

pub fn parse_direct_upstream(value: &str) -> (&'static str, &str) {
    let value = value.trim();
    if value
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        ("doh", value)
    } else if value
        .as_bytes()
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"tls://"))
    {
        ("dot", &value[6..])
    } else if is_plain_ip_or_ip_port(value) {
        ("plain", value)
    } else {
        ("dot", value)
    }
}

fn validate_via_vpn_endpoint(protocol: &str, value: &str) -> Result<()> {
    match protocol {
        "plain" => Ok(()),
        "dot" => {
            if value.parse::<SocketAddr>().is_ok()
                || strip_ipv6_brackets(value).parse::<IpAddr>().is_ok()
            {
                return Ok(());
            }
            let (host, _) = value.rsplit_once(':').unwrap_or((value, "853"));
            ensure!(
                bootstrap_ip_for_host(host).is_some(),
                "для DNS через VPN укажите IP-адрес или известный DoT-сервер с bootstrap IP (Quad9, Cloudflare, Google, AdGuard, Yandex)"
            );
            Ok(())
        }
        "doh" => {
            let url = Url::parse(value).context("некорректный адрес DoH-сервера")?;
            match url.host() {
                Some(Host::Ipv4(_) | Host::Ipv6(_)) => Ok(()),
                Some(Host::Domain(domain)) if bootstrap_ip_for_host(domain).is_some() => Ok(()),
                _ => bail!(
                    "для DNS через VPN укажите IP-адрес или известный DoH-сервер с bootstrap IP (Quad9, Cloudflare, Google, AdGuard, Yandex)"
                ),
            }
        }
        _ => bail!("неизвестный протокол DNS"),
    }
}

fn open_readonly(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

pub fn canonical_name(value: &str) -> String {
    let value = value.trim();
    value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase()
}

fn domain_labels_ok(domain: &str, allow_underscore: bool) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'
                        || (allow_underscore && byte == b'_')
                })
        })
}

pub fn domain_ok(domain: &str) -> bool {
    domain_labels_ok(domain, false)
}

fn blocklist_domain_ok(domain: &str) -> bool {
    domain_labels_ok(domain, true)
}

fn address_ok(address: IpAddr) -> bool {
    let address = address.to_canonical();
    !address.is_unspecified() && !address.is_multicast()
}

fn public_endpoint_ip_ok(address: IpAddr) -> bool {
    let address = address.to_canonical();
    if !address_ok(address) || address.is_loopback() {
        return false;
    }
    match address {
        IpAddr::V4(ip) => !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local(),
    }
}

fn strip_ipv6_brackets(value: &str) -> &str {
    value
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .filter(|inner| inner.contains(':'))
        .unwrap_or(value)
}

fn format_ip_endpoint(ip: IpAddr, port: u16, default_port: u16) -> String {
    let ip = ip.to_canonical();
    if port == default_port {
        if ip.is_ipv6() && default_port == 853 {
            format!("[{ip}]")
        } else {
            ip.to_string()
        }
    } else {
        SocketAddr::new(ip, port).to_string()
    }
}

fn endpoint(value: &str, protocol: &str) -> Result<String> {
    let value = value.trim();
    ensure!(
        !value.is_empty() && value.len() <= 1000,
        "укажите адрес DNS-сервера"
    );
    match protocol {
        "plain" => {
            if let Ok(address) = value.parse::<SocketAddr>() {
                let ip = address.ip().to_canonical();
                let port = address.port();
                if port > 0 && address_ok(ip) && !(ip.is_loopback() && port == DEFAULT_LISTEN_PORT)
                {
                    return Ok(format_ip_endpoint(ip, port, 53));
                }
            } else if let Ok(address) = strip_ipv6_brackets(value).parse::<IpAddr>()
                && address_ok(address)
            {
                return Ok(address.to_canonical().to_string());
            }
        }
        "dot" => {
            if let Ok(address) = value.parse::<SocketAddr>() {
                let port = address.port();
                if port > 0 && public_endpoint_ip_ok(address.ip()) {
                    return Ok(format_ip_endpoint(address.ip(), port, 853));
                }
            } else if let Ok(address) = strip_ipv6_brackets(value).parse::<IpAddr>() {
                if public_endpoint_ip_ok(address) {
                    return Ok(format_ip_endpoint(address, 853, 853));
                }
            } else {
                let (host, port_str) = value.rsplit_once(':').unwrap_or((value, "853"));
                let host = canonical_name(host);
                if let Ok(port) = port_str.parse::<u16>()
                    && port > 0
                    && host.parse::<IpAddr>().is_err()
                    && host != "localhost"
                    && !host.ends_with(".localhost")
                    && host.contains('.')
                    && domain_ok(&host)
                {
                    return Ok(if port == 853 {
                        host
                    } else {
                        format!("{host}:{port}")
                    });
                }
            }
        }
        "doh" => {
            if let Ok(endpoint) = Url::parse(value)
                && endpoint.scheme() == "https"
                && value.split_once("://").is_some_and(|(_, authority)| {
                    let host = authority.split('/').next().unwrap_or_default();
                    !host.contains('@') && authority.contains('/')
                })
                && endpoint.fragment().is_none()
                && endpoint.query().is_none()
                && endpoint.host().is_some_and(|host| match host {
                    Host::Domain(domain) => {
                        let domain = canonical_name(domain);
                        domain != "localhost"
                            && !domain.ends_with(".localhost")
                            && domain.parse::<IpAddr>().is_err()
                            && domain_ok(&domain)
                    }
                    Host::Ipv4(ip) => public_endpoint_ip_ok(ip.into()),
                    Host::Ipv6(ip) => public_endpoint_ip_ok(ip.into()),
                })
            {
                return Ok(endpoint.into());
            }
        }
        _ => {}
    }
    bail!("адрес DNS-сервера не соответствует выбранному протоколу")
}

pub fn asset(id: &str) -> Option<&'static str> {
    match id {
        "normal" => Some("multi-onlydomains.txt"),
        "pro" => Some("pro.mini-onlydomains.txt"),
        "proplus" => Some("pro.plus.mini-onlydomains.txt"),
        _ => None,
    }
}

/// A sorted index into one byte buffer avoids a heap allocation per domain.
#[derive(Default)]
pub struct Blocklist {
    names: Vec<u8>,
    starts: Vec<u32>,
}

fn domain_at(names: &[u8], start: u32) -> &[u8] {
    let name = &names[start as usize..];
    &name[..name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(name.len())]
}

impl Blocklist {
    pub fn read(path: &Path) -> Result<Self> {
        let file = open_readonly(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.len() <= BLOCKLIST_LIMIT,
            "некорректный локальный список DNS"
        );
        Self::parse(BufReader::new(file.take(BLOCKLIST_LIMIT + 1)))
    }

    fn parse(mut reader: impl BufRead) -> Result<Self> {
        let mut result = Self::default();
        let mut line = Vec::new();
        let mut bytes = 0;
        loop {
            line.clear();
            let size = reader
                .by_ref()
                .take(MAX_LINE + 1)
                .read_until(b'\n', &mut line)?;
            if size == 0 {
                break;
            }
            bytes += size as u64;
            ensure!(
                size as u64 <= MAX_LINE && bytes <= BLOCKLIST_LIMIT,
                "неподдерживаемый размер списка DNS"
            );
            let line = std::str::from_utf8(&line).context("ответ не является списком доменов")?;
            let domain = canonical_name(line);
            if domain.is_empty() || domain.starts_with('#') {
                continue;
            }
            if !domain.contains('.') || !blocklist_domain_ok(&domain) {
                continue;
            }
            result.starts.push(result.names.len() as u32);
            result.names.extend(domain.bytes());
            result.names.push(0);
        }
        let names = &result.names;
        result
            .starts
            .sort_unstable_by(|a, b| domain_at(names, *a).cmp(domain_at(names, *b)));
        result
            .starts
            .dedup_by(|a, b| domain_at(names, *a) == domain_at(names, *b));
        ensure!(
            (1000..=MAX_DOMAINS).contains(&result.starts.len()),
            "неподдерживаемый размер списка DNS"
        );
        result.names.shrink_to_fit();
        result.starts.shrink_to_fit();
        Ok(result)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.starts
            .binary_search_by(|&start| domain_at(&self.names, start).cmp(name.as_bytes()))
            .is_ok()
    }

    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.starts
            .iter()
            .filter_map(|&start| std::str::from_utf8(domain_at(&self.names, start)).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_settings_and_rejects_mismatched_protocols() {
        assert_eq!(
            endpoint(" DNS.EXAMPLE.:853 ", "dot").unwrap(),
            "dns.example"
        );
        assert_eq!(
            endpoint("dns.example:8853", "dot").unwrap(),
            "dns.example:8853"
        );
        assert_eq!(
            endpoint("[2606:4700:4700::1111]:853", "dot").unwrap(),
            "[2606:4700:4700::1111]"
        );
        assert_eq!(
            endpoint("[2606:4700:4700::1111]:8853", "dot").unwrap(),
            "[2606:4700:4700::1111]:8853"
        );
        assert_eq!(
            endpoint("[::ffff:192.0.2.3]", "plain").unwrap(),
            "192.0.2.3"
        );
        assert_eq!(endpoint("1.1.1.1:53", "plain").unwrap(), "1.1.1.1");
        assert_eq!(endpoint("1.1.1.1:5353", "plain").unwrap(), "1.1.1.1:5353");
        assert_eq!(
            endpoint("[2606:4700:4700::1111]:5353", "plain").unwrap(),
            "[2606:4700:4700::1111]:5353"
        );
        assert!(endpoint("1.1.1.1:0", "plain").is_err());
        assert!(endpoint("1.1.1.1:70000", "plain").is_err());
        assert!(endpoint("127.0.0.1:18955", "plain").is_err());
        assert!(endpoint("[::1]:18955", "plain").is_err());
        assert!(endpoint("127.0.0.1:5353", "plain").is_ok());
        assert!(endpoint("ff02::1", "plain").is_err());
        assert!(endpoint("[::ffff:224.0.0.1]", "plain").is_err());
        assert!(endpoint("https://dns.example", "doh").is_err());
        assert!(endpoint("https://user@dns.example/q", "doh").is_err());
        assert!(endpoint("https://dns.example/q?token=1", "doh").is_err());
        // SSRF protection for DoH and DoT
        assert!(endpoint("https://127.0.0.1/dns-query", "doh").is_err());
        assert!(endpoint("https://[::1]/dns-query", "doh").is_err());
        assert!(endpoint("https://[::ffff:127.0.0.1]/dns-query", "doh").is_err());
        assert!(endpoint("https://169.254.169.254/dns-query", "doh").is_err());
        assert!(endpoint("https://[fe80::1]/dns-query", "doh").is_err());
        assert!(endpoint("https://localhost/dns-query", "doh").is_err());
        assert!(endpoint("127.0.0.1:853", "dot").is_err());
        assert!(endpoint("[::1]:853", "dot").is_err());
        assert!(endpoint("169.254.1.1:853", "dot").is_err());
        assert!(endpoint("[fe80::1]:853", "dot").is_err());
        assert!(endpoint("localhost:853", "dot").is_err());

        let config = Settings {
            exceptions: vec!["Example.NET.".into(), "example.net".into()],
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        assert_eq!(config.exceptions, Vec::from(["example.net"]));
    }

    #[test]
    fn blocklist_index_keeps_only_unique_domains() {
        let data = (0..1000)
            .rev()
            .map(|index| format!("DNS{index}.EXAMPLE.\n"))
            .collect::<String>();
        let duplicate = data.clone() + "dns0.example\n# ignore this comment\n";
        let parsed = Blocklist::parse(duplicate.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 1000);
        assert!(parsed.contains("dns0.example"));
        assert!(parsed.contains("dns999.example"));
        assert!(!parsed.contains("dns1000.example"));
    }

    #[test]
    fn blocklist_allows_underscores_and_skips_rare_malformed_lines() {
        let mut data = (0..1000)
            .map(|index| format!("ad{index}.example\n"))
            .collect::<String>();
        data.push_str("_dmarc.tracker.example\n");
        data.push_str("ad_pixel.example\n");
        data.push_str("not a valid line / weird\n");
        data.push_str("singlelabel\n");
        let parsed = Blocklist::parse(data.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 1002);
        assert!(parsed.contains("_dmarc.tracker.example"));
        assert!(parsed.contains("ad_pixel.example"));
    }

    #[test]
    fn rewrites_validate_normalize_dedup_and_enforce_limits() {
        let mut settings = Settings {
            rewrites: vec![
                DnsRewrite {
                    domain: " NAS.Homelab.LAN. ".into(),
                    match_mode: RewriteMatch::Exact,
                    ip: " 192.168.1.50 ".into(),
                },
                DnsRewrite {
                    domain: "nas.homelab.lan".into(),
                    match_mode: RewriteMatch::Exact,
                    ip: "192.168.1.99".into(),
                },
                DnsRewrite {
                    domain: "nas.homelab.lan".into(),
                    match_mode: RewriteMatch::Suffix,
                    ip: "::ffff:192.168.1.51".into(),
                },
                DnsRewrite {
                    domain: "v6.home.arpa".into(),
                    match_mode: RewriteMatch::Exact,
                    ip: "fd00::10".into(),
                },
            ],
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        assert_eq!(settings.rewrites.len(), 3);
        assert_eq!(settings.rewrites[0].domain, "nas.homelab.lan");
        assert_eq!(settings.rewrites[0].match_mode, RewriteMatch::Exact);
        assert_eq!(settings.rewrites[0].ip, "192.168.1.50");
        assert_eq!(settings.rewrites[1].match_mode, RewriteMatch::Suffix);
        assert_eq!(settings.rewrites[1].ip, "192.168.1.51");
        assert_eq!(settings.rewrites[2].ip, "fd00::10");

        // Default match mode deserializes to Exact, and empty rewrites omits key.
        let parsed: DnsRewrite =
            serde_json::from_str(r#"{"domain":"router.lan","ip":"192.168.1.1"}"#).unwrap();
        assert_eq!(parsed.match_mode, RewriteMatch::Exact);
        let default_json = serde_json::to_value(Settings::fallback()).unwrap();
        assert!(default_json.get("rewrites").is_none());

        // Reject invalid domains (leading dot, whitespace, control char) and invalid IP.
        for bad_domain in [".homelab.lan", "bad domain.lan", "foo\n.lan", "", "a..b"] {
            let bad = Settings {
                rewrites: vec![DnsRewrite {
                    domain: bad_domain.into(),
                    match_mode: RewriteMatch::Exact,
                    ip: "192.168.1.1".into(),
                }],
                ..Settings::fallback()
            };
            assert!(bad.validate().is_err(), "domain {bad_domain:?} must fail");
        }
        let bad_ip = Settings {
            rewrites: vec![DnsRewrite {
                domain: "nas.lan".into(),
                match_mode: RewriteMatch::Exact,
                ip: "not-an-ip".into(),
            }],
            ..Settings::fallback()
        };
        assert!(bad_ip.validate().is_err());

        // Reject > 128 rewrites.
        settings.rewrites = (0..129)
            .map(|i| DnsRewrite {
                domain: format!("host{i}.lan"),
                match_mode: RewriteMatch::Exact,
                ip: "192.168.1.10".into(),
            })
            .collect();
        assert!(settings.validate().is_err());
    }

    #[test]
    fn blocked_domains_and_via_vpn_bootstrap_validation_and_default_serialization() {
        // Default settings MUST omit blockedDomains, viaVpn, fallbackDirect (dns-defaults.body byte-for-byte!)
        let fallback_json = serde_json::to_value(Settings::fallback()).unwrap();
        assert!(fallback_json.get("blockedDomains").is_none());
        assert!(fallback_json.get("viaVpn").is_none());
        assert!(fallback_json.get("fallbackDirect").is_none());

        // blockedDomains normalizes lowercase, deduplicates, and caps at 512.
        let normalized = Settings {
            blocked_domains: vec![
                " Ads.Example.COM. ".into(),
                "ads.example.com".into(),
                "tracker.test".into(),
            ],
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        assert_eq!(
            normalized.blocked_domains,
            vec!["ads.example.com", "tracker.test"]
        );

        let too_many_blocked = Settings {
            blocked_domains: (0..513).map(|i| format!("bad{i}.example")).collect(),
            ..Settings::fallback()
        };
        assert!(too_many_blocked.validate().is_err());

        // Critic B4: viaVpn=true accepts bootstrap hosts & IP literals, rejects unknown hostnames!
        let valid_doh_bootstrap = Settings {
            via_vpn: true,
            ..Settings::fallback()
        };
        assert!(valid_doh_bootstrap.validate().is_ok());

        let valid_dot_bootstrap = Settings {
            protocol: "dot".into(),
            primary: "dns.adguard-dns.com".into(),
            secondary: "common.dot.dns.yandex.net:853".into(),
            via_vpn: true,
            ..Settings::fallback()
        };
        assert!(valid_dot_bootstrap.validate().is_ok());

        let valid_ip_literal = Settings {
            protocol: "doh".into(),
            primary: "https://1.1.1.1/dns-query".into(),
            secondary: String::new(),
            via_vpn: true,
            ..Settings::fallback()
        };
        assert!(valid_ip_literal.validate().is_ok());

        let unknown_doh = Settings {
            protocol: "doh".into(),
            primary: "https://custom-doh.example/dns-query".into(),
            secondary: String::new(),
            via_vpn: true,
            ..Settings::fallback()
        };
        assert!(unknown_doh.validate().is_err());

        let unknown_dot = Settings {
            protocol: "dot".into(),
            primary: "custom-dot.example:853".into(),
            secondary: String::new(),
            via_vpn: true,
            ..Settings::fallback()
        };
        assert!(unknown_dot.validate().is_err());

        // directUpstream: omitted when empty, supports doh/dot/plain without requiring viaVpn bootstrap.
        assert!(fallback_json.get("directUpstream").is_none());

        let direct_doh = Settings {
            via_vpn: true,
            direct_upstream: " https://common.dot.dns.yandex.net/dns-query ".into(),
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        assert_eq!(
            direct_doh.direct_upstream,
            "https://common.dot.dns.yandex.net/dns-query"
        );
        assert_eq!(
            parse_direct_upstream(&direct_doh.direct_upstream),
            ("doh", "https://common.dot.dns.yandex.net/dns-query")
        );

        let direct_dot = Settings {
            via_vpn: true,
            direct_upstream: "TLS://Custom-RU.Example.:853".into(),
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        assert_eq!(direct_dot.direct_upstream, "tls://custom-ru.example");
        assert_eq!(
            parse_direct_upstream(&direct_dot.direct_upstream),
            ("dot", "custom-ru.example")
        );

        let direct_plain = Settings {
            direct_upstream: "77.88.8.8:53".into(),
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        assert_eq!(direct_plain.direct_upstream, "77.88.8.8");
        assert_eq!(
            parse_direct_upstream(&direct_plain.direct_upstream),
            ("plain", "77.88.8.8")
        );

        let direct_bare_dot = Settings {
            direct_upstream: "common.dot.dns.yandex.net:853".into(),
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        assert_eq!(
            direct_bare_dot.direct_upstream,
            "tls://common.dot.dns.yandex.net"
        );
        assert_eq!(
            parse_direct_upstream("common.dot.dns.yandex.net:853"),
            ("dot", "common.dot.dns.yandex.net:853")
        );

        let direct_bare_dot_noport = Settings {
            direct_upstream: "common.dot.dns.yandex.net".into(),
            ..Settings::fallback()
        }
        .validate()
        .unwrap();
        assert_eq!(
            direct_bare_dot_noport.direct_upstream,
            "tls://common.dot.dns.yandex.net"
        );

        // Reject invalid / SSRF / multi-byte UTF-8 directUpstream values without panicking.
        for bad in [
            "https://127.0.0.1/dns-query",
            "tls://127.0.0.1:853",
            "127.0.0.1:18955",
            "not-an-ip-or-url",
            "aяндекс.рф",
        ] {
            let s = Settings {
                direct_upstream: bad.into(),
                ..Settings::fallback()
            };
            assert!(
                s.validate().is_err(),
                "directUpstream {bad:?} must be rejected"
            );
        }
    }
}
