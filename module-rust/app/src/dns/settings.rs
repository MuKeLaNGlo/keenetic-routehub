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
const MAX_LINE: u64 = 65_536;
const DEFAULT_LISTEN_PORT: u16 = 18955;

// Partial JSON requests start with Go-compatible zero values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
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
}

fn is_false(flag: &bool) -> bool {
    !flag
}

fn null_list<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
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
        Ok(self)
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
}
