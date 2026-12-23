use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use reqwest::{Client, RequestBuilder, Response, redirect::Policy};
use url::Url;

use crate::vpn_health::SocksFallback;

pub const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const STICKY_TTL: Duration = Duration::from_secs(6 * 3600);
const MAX_STICKY_HOSTS: usize = 64;

pub struct ClientOptions {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub user_agent: String,
    pub https_only: bool,
    pub pool_max_idle_per_host: usize,
    pub redirect: Arc<dyn Fn() -> Policy + Send + Sync>,
}

impl ClientOptions {
    pub fn new(
        timeout: Duration,
        user_agent: impl Into<String>,
        redirect: impl Fn() -> Policy + Send + Sync + 'static,
    ) -> Self {
        Self {
            timeout,
            connect_timeout: DIRECT_CONNECT_TIMEOUT,
            user_agent: user_agent.into(),
            https_only: true,
            pool_max_idle_per_host: 0,
            redirect: Arc::new(redirect),
        }
    }

    pub fn with_https_only(mut self, https_only: bool) -> Self {
        self.https_only = https_only;
        self
    }

    pub fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }
}

#[derive(Default)]
pub struct StickyHosts {
    entries: Mutex<HashMap<String, Instant>>,
}

impl StickyHosts {
    fn global() -> &'static Self {
        static GLOBAL: OnceLock<StickyHosts> = OnceLock::new();
        GLOBAL.get_or_init(StickyHosts::default)
    }

    pub fn prefer_vpn(&self, host: &str, now: Instant) -> bool {
        let key = host.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|_, expires| *expires > now);
        map.get(&key).is_some_and(|expires| *expires > now)
    }

    pub fn mark_vpn(&self, host: &str, now: Instant) {
        let key = host.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|_, expires| *expires > now);
        if map.len() >= MAX_STICKY_HOSTS
            && !map.contains_key(&key)
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, expires)| *expires)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(key, now + STICKY_TTL);
    }

    pub fn clear(&self, host: &str) {
        let key = host.trim().to_ascii_lowercase();
        if key.is_empty() {
            return;
        }
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
    }
}

pub fn is_loopback_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn build_direct_client(opts: &ClientOptions) -> Result<Client> {
    Client::builder()
        .no_proxy()
        .https_only(opts.https_only)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(opts.connect_timeout)
        .timeout(opts.timeout)
        .user_agent(&opts.user_agent)
        .pool_max_idle_per_host(opts.pool_max_idle_per_host)
        .redirect((opts.redirect)())
        .build()
        .context("не удалось создать HTTP-клиент")
}

pub fn build_socks_client(opts: &ClientOptions, fallback: &SocksFallback) -> Result<Client> {
    let proxy_url = fallback.proxy_url()?;
    let proxy = reqwest::Proxy::all(proxy_url).context("не удалось настроить SOCKS5-прокси")?;
    Client::builder()
        .no_proxy()
        .proxy(proxy)
        .https_only(opts.https_only)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(opts.connect_timeout.max(Duration::from_secs(8)))
        .timeout(opts.timeout)
        .user_agent(&opts.user_agent)
        .pool_max_idle_per_host(opts.pool_max_idle_per_host)
        .redirect((opts.redirect)())
        .build()
        .context("не удалось создать HTTP-клиент через VPN")
}

pub fn is_transport_error(err: &reqwest::Error) -> bool {
    if err.is_redirect() || err.is_builder() || err.is_status() {
        return false;
    }
    err.is_connect() || err.is_timeout() || err.is_request() || err.is_body()
}

fn sanitize_error(err: &reqwest::Error, fallback: Option<&SocksFallback>) -> anyhow::Error {
    use std::error::Error as StdError;
    let mut parts = vec![err.to_string()];
    let mut source = err.source();
    while let Some(cause) = source {
        parts.push(cause.to_string());
        source = cause.source();
    }
    let mut text = parts.join(": ");
    if let Some(fb) = fallback {
        if !fb.password.is_empty() {
            text = text.replace(&fb.password, "<redacted>");
        }
        if !fb.user.is_empty() {
            text = text.replace(&fb.user, "<redacted>");
        }
    }
    anyhow!("{text}")
}

/// Send an HTTP request direct-first with a single automatic fallback via the
/// authenticated `routehub-vpn-health` SOCKS5 proxy on transport errors only.
///
/// Loopback URLs never use VPN fallback. Clean HTTP responses (including 4xx/5xx)
/// never trigger fallback. If direct fails and VPN succeeds, the host is cached
/// as sticky-VPN for 6 hours.
pub async fn send_with_fallback<F>(
    url: &Url,
    opts: &ClientOptions,
    fallback: Option<&SocksFallback>,
    build_req: F,
) -> Result<Response>
where
    F: Fn(&Client, &Url) -> RequestBuilder,
{
    send_with_fallback_sticky(url, opts, fallback, StickyHosts::global(), build_req)
        .await
        .map(|(resp, _)| resp)
}

pub async fn send_with_fallback_sticky<F>(
    url: &Url,
    opts: &ClientOptions,
    fallback: Option<&SocksFallback>,
    sticky: &StickyHosts,
    build_req: F,
) -> Result<(Response, bool)>
where
    F: Fn(&Client, &Url) -> RequestBuilder,
{
    let host = url.host_str().unwrap_or_default();
    let effective_fallback = (!is_loopback_url(url)).then_some(fallback).flatten();
    let now = Instant::now();

    if let Some(fb) = effective_fallback
        && sticky.prefer_vpn(host, now)
    {
        if let Ok(socks_client) = build_socks_client(opts, fb) {
            match build_req(&socks_client, url).send().await {
                Ok(resp) => return Ok((resp, true)),
                Err(err) if is_transport_error(&err) => {
                    // Sticky VPN failed with transport error; probe direct once.
                    let direct = build_direct_client(opts)?;
                    match build_req(&direct, url).send().await {
                        Ok(resp) => {
                            sticky.clear(host);
                            return Ok((resp, false));
                        }
                        Err(_) => return Err(sanitize_error(&err, Some(fb))),
                    }
                }
                Err(err) => return Err(sanitize_error(&err, Some(fb))),
            }
        }
    }

    let direct = build_direct_client(opts)?;
    match build_req(&direct, url).send().await {
        Ok(resp) => Ok((resp, false)),
        Err(direct_err) => {
            if let Some(fb) = effective_fallback
                && is_transport_error(&direct_err)
            {
                let socks_client = build_socks_client(opts, fb)?;
                match build_req(&socks_client, url).send().await {
                    Ok(resp) => {
                        sticky.mark_vpn(host, Instant::now());
                        return Ok((resp, true));
                    }
                    Err(socks_err) => return Err(sanitize_error(&socks_err, Some(fb))),
                }
            }
            Err(sanitize_error(&direct_err, None))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn sticky_host_cache_respects_ttl_and_clear() {
        let sticky = StickyHosts::default();
        let t0 = Instant::now();
        assert!(!sticky.prefer_vpn("api.github.com", t0));
        sticky.mark_vpn("API.GITHUB.COM", t0);
        assert!(sticky.prefer_vpn("api.github.com", t0 + Duration::from_secs(60)));
        assert!(!sticky.prefer_vpn("api.github.com", t0 + STICKY_TTL + Duration::from_secs(1)));
        sticky.mark_vpn("example.com", t0);
        sticky.clear("example.com");
        assert!(!sticky.prefer_vpn("example.com", t0));
    }

    #[test]
    fn loopback_detection_and_credential_redaction() {
        assert!(is_loopback_url(
            &Url::parse("http://127.0.0.1:8080/a").unwrap()
        ));
        assert!(is_loopback_url(&Url::parse("https://localhost/a").unwrap()));
        assert!(is_loopback_url(&Url::parse("http://[::1]:8080/a").unwrap()));
        assert!(!is_loopback_url(
            &Url::parse("https://api.github.com/").unwrap()
        ));

        let fb = SocksFallback {
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 19999),
            user: "secretuser".into(),
            password: "secretpassword".into(),
        };
        let dbg = format!("{fb:?}");
        assert!(!dbg.contains("secretuser"));
        assert!(!dbg.contains("secretpassword"));
        let url = fb.proxy_url().unwrap();
        assert_eq!(url.scheme(), "socks5h");
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert_eq!(url.port(), Some(19999));
        assert_eq!(url.username(), "secretuser");
        assert_eq!(url.password(), Some("secretpassword"));
    }

    #[tokio::test]
    async fn loopback_never_uses_socks_and_404_never_falls_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });

        let fb = SocksFallback {
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1), // unreachable SOCKS port
            user: "u".into(),
            password: "p".into(),
        };
        let sticky = StickyHosts::default();
        let opts = ClientOptions::new(Duration::from_secs(5), "RouteHub-Test", Policy::none)
            .with_https_only(false);
        let url = Url::parse(&format!("http://{addr}/missing")).unwrap();
        let (resp, used_vpn) =
            send_with_fallback_sticky(&url, &opts, Some(&fb), &sticky, |c, u| c.get(u.clone()))
                .await
                .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
        assert!(!used_vpn);
        assert!(!sticky.prefer_vpn("127.0.0.1", Instant::now()));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn redirect_policy_rejects_disallowed_target_without_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/payload\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });

        let sticky = StickyHosts::default();
        let opts = ClientOptions::new(Duration::from_secs(5), "RouteHub-Test", || {
            Policy::custom(|attempt| attempt.error("blocked redirect"))
        })
        .with_https_only(false);
        let url = Url::parse(&format!("http://{addr}/start")).unwrap();
        let err = send_with_fallback_sticky(&url, &opts, None, &sticky, |c, u| c.get(u.clone()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("blocked redirect"));
        server.await.unwrap();
    }
}
