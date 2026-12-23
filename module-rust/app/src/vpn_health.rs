use std::{
    fmt, io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::RwLock,
    time::Duration,
};

use anyhow::{Result, ensure};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::{
    net::TcpListener,
    sync::watch,
    time::{self, MissedTickBehavior},
};
use url::Url;

use crate::{config::Plan, runtime::Selected};

#[derive(Clone)]
pub struct SocksFallback {
    pub address: SocketAddrV4,
    pub user: String,
    pub password: String,
}

impl fmt::Debug for SocksFallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocksFallback")
            .field("address", &self.address)
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

impl SocksFallback {
    pub fn proxy_url(&self) -> Result<Url> {
        ensure!(
            self.address.ip().is_loopback() && self.address.port() != 0,
            "SOCKS5 fallback должен слушать loopback"
        );
        ensure!(
            !self.user.is_empty() && !self.password.is_empty(),
            "SOCKS5 fallback требует учётные данные"
        );
        let mut url = Url::parse(&format!("socks5h://{}", self.address))?;
        url.set_username(&self.user)
            .map_err(|_| anyhow::anyhow!("некорректный логин SOCKS5"))?;
        url.set_password(Some(&self.password))
            .map_err(|_| anyhow::anyhow!("некорректный пароль SOCKS5"))?;
        Ok(url)
    }

    pub fn as_subscription_proxy(&self) -> routehub_subscriptions::SocksProxy {
        routehub_subscriptions::SocksProxy {
            address: self.address,
            username: self.user.clone(),
            password: self.password.clone(),
        }
    }
}

pub struct Health {
    address: SocketAddrV4,
    user: String,
    password: String,
    selection: watch::Sender<Option<Active>>,
    latest: RwLock<Option<Value>>,
}

#[derive(Clone, PartialEq, Eq)]
struct Active {
    id: String,
    group: bool,
}

impl Health {
    pub async fn reserve(avoid: &[u16]) -> Result<(Self, TcpListener)> {
        for _ in 0..8 {
            let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let SocketAddr::V4(address) = reservation.local_addr()? else {
                continue;
            };
            if avoid.contains(&address.port()) {
                continue;
            }
            let mut nonce = [0u8; 32];
            getrandom::fill(&mut nonce).map_err(|error| io::Error::other(error.to_string()))?;
            return Ok((
                Self {
                    address,
                    user: hex::encode(&nonce[..8]),
                    password: hex::encode(&nonce[8..]),
                    selection: watch::channel(None).0,
                    latest: RwLock::new(None),
                },
                reservation,
            ));
        }
        anyhow::bail!("не удалось зарезервировать порт проверки VPN");
    }

    pub fn from_adopted(port: u16, user: String, password: String) -> Option<Self> {
        if port == 0 || user.is_empty() || password.is_empty() {
            return None;
        }
        Some(Self {
            address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            user,
            password,
            selection: watch::channel(None).0,
            latest: RwLock::new(None),
        })
    }

    pub fn credentials(&self) -> (u16, &str, &str) {
        (self.address.port(), &self.user, &self.password)
    }

    pub fn socks_fallback(&self) -> Option<SocksFallback> {
        if self.selection.borrow().is_none()
            || !self.address.ip().is_loopback()
            || self.address.port() == 0
            || self.user.is_empty()
            || self.password.is_empty()
        {
            return None;
        }
        Some(SocksFallback {
            address: self.address,
            user: self.user.clone(),
            password: self.password.clone(),
        })
    }

    pub fn append_config(&self, config: &mut Value, plan: &Plan) -> Result<()> {
        const ID: &str = "routehub-vpn-health";
        let selected = (!plan.health_target.is_empty())
            .then(|| {
                plan.profiles
                    .iter()
                    .find(|profile| profile.id == plan.health_target)
            })
            .flatten();
        let route = match selected {
            Some(profile) if profile.xray_group.is_some() => {
                let tag = format!("@rh/group/{}", profile.id);
                ensure!(
                    config["routing"]["balancers"]
                        .as_array()
                        .is_some_and(|list| list.iter().any(|entry| entry["tag"] == tag)),
                    "активная группа VPN отсутствует в Xray"
                );
                json!({"type":"field","inboundTag":[ID],"balancerTag":tag})
            }
            Some(profile) => {
                ensure!(
                    config["outbounds"]
                        .as_array()
                        .is_some_and(|list| list.iter().any(|entry| entry["tag"] == profile.id)),
                    "активный выход VPN отсутствует в Xray"
                );
                json!({"type":"field","inboundTag":[ID],"outboundTag":profile.id})
            }
            None => json!({"type":"field","inboundTag":[ID],"outboundTag":"@block"}),
        };
        config["inbounds"].as_array_mut().expect("Xray inbounds").push(json!({
            "tag":ID,"listen":"127.0.0.1","port":self.address.port(),"protocol":"socks",
            "settings":{"auth":"password","accounts":[{"user":self.user,"pass":self.password}],"udp":false}
        }));
        // SSRF guard: block private, loopback, link-local, and CGNAT destinations
        // on routehub-vpn-health ahead of the VPN route so socks5h:// fallback can
        // never dial internal router or LAN addresses.
        let ssrf_block = json!({
            "type": "field",
            "inboundTag": [ID],
            "ip": [
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "100.64.0.0/10",
                "::1/128",
                "fc00::/7",
                "fe80::/10"
            ],
            "outboundTag": "@block"
        });
        let rules = config["routing"]["rules"]
            .as_array_mut()
            .expect("Xray route rules");
        rules.insert(0, route);
        rules.insert(0, ssrf_block);
        Ok(())
    }

    pub fn select(&self, choice: Option<(&Selected, &Plan)>) {
        let next = choice
            .filter(|(choice, _)| choice.vpn)
            .and_then(|(choice, plan)| {
                plan.profiles
                    .iter()
                    .find(|profile| profile.id == choice.profile)
                    .map(|profile| Active {
                        id: profile.id.clone(),
                        group: profile.xray_group.is_some(),
                    })
            });
        *self
            .latest
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.selection.send_replace(next);
    }

    pub fn status(&self) -> Option<Value> {
        self.latest
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub async fn verify(&self, group: bool) -> bool {
        matches!(
            routehub_subscriptions::probe_socks_https(
                self.address,
                &self.user,
                &self.password,
                group
            )
            .await,
            Some((204, _))
        )
    }

    pub async fn run(&self) {
        let mut selected = self.selection.subscribe();
        let mut ticker = time::interval(Duration::from_secs(300));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {},
                ready = selected.changed() => if ready.is_err() { return; }
            }
            let Some(active) = selected.borrow_and_update().clone() else {
                continue;
            };
            let result = tokio::select! {
                result = routehub_subscriptions::probe_socks_https(self.address, &self.user, &self.password, active.group) => result,
                _ = selected.changed() => { ticker.reset_immediately(); continue; },
            };
            let at = Utc::now();
            let status = match result {
                Some((204, ms)) => json!({"status":"verified","latencyMs":ms,"checkedAt":at,
                    "message":"Контрольный HTTPS-запрос прошёл через активный VPN."}),
                Some(_) => json!({"status":"unverified","checkedAt":at,
                    "message":"Контрольный HTTPS-запрос через активный VPN получил неожиданный ответ."}),
                None => json!({"status":"failed","checkedAt":at,
                    "message":"Контрольный HTTPS-запрос через активный VPN не получил ответа."}),
            };
            if !selected.has_changed().unwrap_or(true) {
                *self
                    .latest
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(status);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use routehub_subscriptions::Profile;

    #[test]
    fn append_config_inserts_private_ip_block_before_vpn_route() {
        let health = Health::from_adopted(19999, "u".into(), "p".into()).unwrap();
        let plan = Plan {
            health_target: "vpn-1".into(),
            profiles: vec![Profile {
                id: "vpn-1".into(),
                protocol: "vless".into(),
                ..Default::default()
            }],
            ..Plan::default()
        };
        let mut config = json!({
            "inbounds": [],
            "outbounds": [{"tag": "vpn-1", "protocol": "vless"}],
            "routing": {
                "rules": [{"type": "field", "outboundTag": "direct"}]
            }
        });

        health.append_config(&mut config, &plan).unwrap();

        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        // Rule 0 MUST be the @block SSRF guard for routehub-vpn-health
        assert_eq!(rules[0]["inboundTag"], json!(["routehub-vpn-health"]));
        assert_eq!(rules[0]["outboundTag"], json!("@block"));
        let ips = rules[0]["ip"].as_array().unwrap();
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ] {
            assert!(ips.contains(&json!(cidr)), "missing SSRF CIDR {cidr}");
        }
        // Rule 1 MUST be the VPN route for routehub-vpn-health
        assert_eq!(rules[1]["inboundTag"], json!(["routehub-vpn-health"]));
        assert_eq!(rules[1]["outboundTag"], json!("vpn-1"));
        // Rule 2 is the original rule
        assert_eq!(rules[2]["outboundTag"], json!("direct"));
    }
}
