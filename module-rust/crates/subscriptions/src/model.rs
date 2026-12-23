use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::source::validate_hostname_parts;

fn is_false(val: &bool) -> bool {
    !val
}

fn is_zero(val: &usize) -> bool {
    *val == 0
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub protocol: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound: Option<Value>,
    #[serde(rename = "xrayPool", skip_serializing_if = "Option::is_none")]
    pub xray_group: Option<XrayProfileGroup>,
    #[serde(rename = "xrayGroup", skip_serializing_if = "is_false")]
    pub is_xray_group: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub group_size: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub awg_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub awg_config: String,
    #[serde(skip_serializing_if = "is_false")]
    pub awg_native: bool,
    #[serde(rename = "subscriptionId", skip_serializing_if = "String::is_empty")]
    pub subscription_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_key: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub subscription_missing: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub catalog_profile: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_keepalive_sec: Option<u16>,
}

impl Profile {
    pub fn is_paused(&self, now: DateTime<Utc>) -> bool {
        if !self.disabled {
            return false;
        }
        if let Some(until_raw) = self
            .paused_until
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            && let Ok(until) = DateTime::parse_from_rfc3339(until_raw)
            && until.with_timezone(&Utc) <= now
        {
            return false;
        }
        true
    }

    pub fn parsed_awg_mtu(&self) -> Option<u16> {
        if self.protocol != "amneziawg" || self.awg_config.is_empty() {
            return None;
        }
        for line in self.awg_config.lines() {
            if let Some((key, value)) = line.split_once('=')
                && key.trim().eq_ignore_ascii_case("mtu")
            {
                return value.split('#').next()?.trim().parse::<u16>().ok();
            }
        }
        None
    }

    pub fn parsed_awg_keepalive(&self) -> Option<u16> {
        if self.protocol != "amneziawg" || self.awg_config.is_empty() {
            return None;
        }
        for line in self.awg_config.lines() {
            if let Some((key, value)) = line.split_once('=')
                && key.trim().eq_ignore_ascii_case("persistentkeepalive")
            {
                return value.split('#').next()?.trim().parse::<u16>().ok();
            }
        }
        None
    }

    pub fn effective_awg_mtu(&self) -> Option<u16> {
        if self.protocol != "amneziawg" || self.awg_config.is_empty() {
            return None;
        }
        self.awg_mtu.or_else(|| self.parsed_awg_mtu())
    }

    pub fn effective_awg_keepalive_sec(&self) -> Option<u16> {
        if self.protocol != "amneziawg" || self.awg_config.is_empty() {
            return None;
        }
        self.awg_keepalive_sec
            .or_else(|| self.parsed_awg_keepalive())
    }

    pub fn public(&self) -> Self {
        Self {
            id: self.id.clone(),
            protocol: self.protocol.clone(),
            label: self.label.clone(),
            location: self.location.clone(),
            server: self.endpoint(),
            awg_version: self.awg_version.clone(),
            awg_native: !self.interface.is_empty(),
            subscription_id: self.subscription_id.clone(),
            upstream_key: self.upstream_key.clone(),
            upstream_name: self.upstream_name.clone(),
            subscription_missing: self.subscription_missing,
            is_xray_group: self.xray_group.is_some(),
            group_size: self.group_size(),
            disabled: self.disabled,
            paused_until: self.paused_until.clone(),
            awg_mtu: self.effective_awg_mtu(),
            awg_keepalive_sec: self.effective_awg_keepalive_sec(),
            ..Self::default()
        }
    }

    pub fn group_size(&self) -> usize {
        self.xray_group
            .as_ref()
            .map_or(0, |group| group.members.len())
    }

    pub fn endpoint(&self) -> String {
        if !self.uri.is_empty() {
            return validate_hostname_parts(&self.uri)
                .map(|parts| socket_address(&parts.host, parts.port.unwrap_or(443)))
                .unwrap_or_default();
        }
        if let Some(settings) = self
            .outbound
            .as_ref()
            .and_then(|outbound| outbound.get("settings"))
        {
            let address = ["vnext", "servers"]
                .iter()
                .find_map(|name| settings[*name].get(0))
                .unwrap_or(settings);
            if let (Some(host), Some(port)) =
                (address["address"].as_str(), address["port"].as_u64())
                && !host.is_empty()
                && (1..=65535).contains(&port)
            {
                return socket_address(host, port as u16);
            }
        }
        if self.protocol == "amneziawg" {
            for line in self.awg_config.lines() {
                if let Some((key, value)) = line.split_once('=')
                    && key.trim().eq_ignore_ascii_case("endpoint")
                {
                    return value
                        .split('#')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_owned();
                }
            }
        }
        String::new()
    }
}

pub(crate) fn socket_address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct XrayProfileGroup {
    pub strategy: String,
    pub members: Vec<XrayGroupMember>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<XrayGroupStrategySettings>,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct XrayGroupMember {
    pub protocol: String,
    #[serde(skip_serializing)]
    pub label: Option<String>,
    pub outbound: Value,
    #[serde(skip_serializing_if = "is_false")]
    pub fallback_only: bool,
}

fn is_zero_int(val: &i32) -> bool {
    *val == 0
}
fn is_zero_float(val: &f64) -> bool {
    *val == 0.0
}

fn serialize_float<S>(value: &f64, writer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if value.fract() == 0.0 && (-9.0e18..=9.0e18).contains(value) {
        writer.serialize_i64(*value as i64)
    } else {
        writer.serialize_f64(*value)
    }
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct XrayGroupStrategySettings {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub baselines: Vec<String>,
    #[serde(skip_serializing_if = "is_zero_int")]
    pub expected: i32,
    #[serde(rename = "maxRTT", skip_serializing_if = "String::is_empty")]
    pub max_rtt: String,
    #[serde(
        skip_serializing_if = "is_zero_float",
        serialize_with = "serialize_float"
    )]
    pub tolerance: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub costs: Vec<XrayGroupCost>,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct XrayGroupCost {
    pub member: usize,
    #[serde(serialize_with = "serialize_float")]
    pub value: f64,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Subscription {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
    #[serde(rename = "deviceId", skip_serializing_if = "String::is_empty")]
    pub device_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user_agent: String,
    #[serde(rename = "hasDeviceId", skip_serializing_if = "is_false")]
    pub has_device_id: bool,
    pub interval_hours: i32,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success: Option<SubscriptionSuccess>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt: Option<SubscriptionAttempt>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub etag: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_modified: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionSuccess {
    pub at: DateTime<Utc>,
    pub revision: String,
    pub profiles: usize,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionAttempt {
    pub at: DateTime<Utc>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionStatus {
    #[serde(rename = "subscriptionId")]
    pub id: String,
    pub last_success: Option<SubscriptionSuccess>,
    pub last_attempt: Option<SubscriptionAttempt>,
    pub next_run: Option<DateTime<Utc>>,
}

impl Subscription {
    pub fn retry_backoff(&self, consecutive_failures: u32) -> chrono::Duration {
        let base_mins: i64 = match consecutive_failures {
            0 | 1 => 15,
            2 => 30,
            3 => 60,
            4 => 120,
            _ => 240,
        };
        let cap_mins = (i64::from(self.interval_hours.max(1)) * 60).min(240);
        chrono::Duration::minutes(base_mins.min(cap_mins))
    }

    pub fn status(&self) -> SubscriptionStatus {
        SubscriptionStatus {
            id: self.id.clone(),
            last_success: self.last_success.clone(),
            last_attempt: self.last_attempt.clone(),
            next_run: self.enabled.then(|| {
                self.last_attempt
                    .as_ref()
                    .map(|attempt| attempt.at)
                    .or(self.added_at)
                    .unwrap_or(DateTime::UNIX_EPOCH)
                    + chrono::Duration::hours(self.interval_hours.into())
            }),
        }
    }

    pub fn status_with_backoff(
        &self,
        failure_state: Option<(u32, DateTime<Utc>)>,
    ) -> SubscriptionStatus {
        let mut status = self.status();
        if !self.enabled {
            return status;
        }
        if let Some((failures, last_failed_at)) = failure_state
            && failures > 0
            && self.last_attempt.as_ref().is_some_and(|a| !a.ok)
        {
            status.next_run = Some(last_failed_at + self.retry_backoff(failures));
        } else if let Some(attempt) = self.last_attempt.as_ref()
            && !attempt.ok
        {
            status.next_run = Some(attempt.at + self.retry_backoff(1));
        }
        status
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncompatibleSubscriptionRow {
    pub upstream_key: String,
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionParse {
    pub profiles: Vec<Profile>,
    pub incompatible: Vec<IncompatibleSubscriptionRow>,
}

#[derive(Debug)]
pub struct SubscriptionParseError {
    pub error: String,
    pub incompatible: Vec<IncompatibleSubscriptionRow>,
}

impl std::fmt::Display for SubscriptionParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.error)
    }
}

impl std::error::Error for SubscriptionParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscription_exponential_retry_backoff_caps_at_min_interval_and_4h() {
        let now = Utc::now();
        let sub = Subscription {
            id: "sub-1".into(),
            interval_hours: 24,
            enabled: true,
            last_attempt: Some(SubscriptionAttempt {
                at: now,
                ok: false,
                reason: "timeout".into(),
            }),
            ..Default::default()
        };
        assert_eq!(sub.retry_backoff(1), chrono::Duration::minutes(15));
        assert_eq!(sub.retry_backoff(2), chrono::Duration::minutes(30));
        assert_eq!(sub.retry_backoff(3), chrono::Duration::minutes(60));
        assert_eq!(sub.retry_backoff(4), chrono::Duration::minutes(120));
        assert_eq!(sub.retry_backoff(5), chrono::Duration::minutes(240));
        assert_eq!(sub.retry_backoff(10), chrono::Duration::minutes(240));

        let status = sub.status_with_backoff(Some((3, now)));
        assert_eq!(status.next_run, Some(now + chrono::Duration::minutes(60)));

        // When interval_hours < 4, backoff caps at interval_hours.
        let fast_sub = Subscription {
            interval_hours: 1,
            ..sub
        };
        assert_eq!(fast_sub.retry_backoff(1), chrono::Duration::minutes(15));
        assert_eq!(fast_sub.retry_backoff(3), chrono::Duration::minutes(60));
        assert_eq!(fast_sub.retry_backoff(5), chrono::Duration::minutes(60));
    }
}
