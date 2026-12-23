use crate::{
    config::{Plan, ZapretServices},
    exit_groups::resolve_group_target_with_profiles,
};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashMap, fs::File, io::Read, os::unix::fs::PermissionsExt, path::Path};

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Boot {
    pub vpn: bool,
    pub profile: String,
    #[serde(rename = "zapretYouTube")]
    pub zapret_youtube: bool,
    pub zapret_discord: bool,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Settings {
    pub boot: Boot,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_profile: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub youtube_strategy: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub discord_strategy: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Selected {
    pub vpn: bool,
    pub profile: String,
    pub youtube: bool,
    pub discord: bool,
    pub youtube_strategy: String,
    pub discord_strategy: String,
}

impl Settings {
    pub fn load(config: &Path) -> Result<Option<Self>> {
        let location = config.with_file_name("runtime.json");
        let file = match File::open(location) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let stat = file.metadata()?;
        ensure!(
            stat.is_file() && stat.len() <= 4096 && stat.permissions().mode() & 0o077 == 0,
            "runtime.json должен быть обычным приватным файлом не более 4 КиБ"
        );
        Ok(Some(
            serde_json::from_reader(file.take(4097)).context("некорректные настройки запуска")?,
        ))
    }
}

impl Selected {
    pub fn boot(plan: &Plan, settings: Option<&Settings>) -> Self {
        let find = |id: &str| {
            plan.profiles.iter().any(|p| p.id == id) || plan.exit_groups.iter().any(|g| g.id == id)
        };
        let first = || {
            plan.profiles
                .first()
                .map(|entry| entry.id.clone())
                .unwrap_or_default()
        };
        match settings {
            Some(settings) => {
                let profile = if !settings.boot.profile.is_empty() {
                    settings.boot.profile.clone()
                } else if find(&settings.last_profile) {
                    settings.last_profile.clone()
                } else {
                    first()
                };
                Self {
                    vpn: settings.boot.vpn && find(&profile),
                    profile,
                    youtube_strategy: settings.youtube_strategy.clone(),
                    discord_strategy: settings.discord_strategy.clone(),
                    ..Self::default()
                }
            }
            None => {
                let profile = if find(&plan.default_target) {
                    plan.default_target.clone()
                } else {
                    first()
                };
                Self {
                    vpn: !profile.is_empty(),
                    profile,
                    ..Self::default()
                }
            }
        }
    }

    pub fn zapret_active(&self) -> bool {
        self.youtube || self.discord
    }

    pub fn zapret_differs(&self, other: &Self) -> bool {
        self.youtube != other.youtube
            || self.discord != other.discord
            || self.youtube && self.youtube_strategy != other.youtube_strategy
            || self.discord && self.discord_strategy != other.discord_strategy
    }

    pub fn target<'a>(&'a self, target: &'a str) -> &'a str {
        if target == "@vpn" {
            return if self.vpn {
                self.profile.as_str()
            } else {
                "direct"
            };
        }
        if !self.vpn && !matches!(target, "direct" | "zapret" | "@block" | "")
            || target == "zapret" && !self.youtube && !self.discord
        {
            return "direct";
        }
        target
    }

    pub fn changes_policy(&self, plan: &Plan) -> bool {
        let original = plan.zapret_services.clone().unwrap_or_default();
        let active = &plan.exit_group_active;
        original.youtube != self.youtube
            || original.discord != self.discord
            || self.resolve_target(&plan.default_target, plan, active) != plan.default_target
            || plan
                .rules
                .iter()
                .any(|rule| self.resolve_target(&rule.target, plan, active) != rule.target)
            || plan.devices.iter().any(|device| {
                self.resolve_target(&device.default_target, plan, active) != device.default_target
                    || device
                        .rules
                        .iter()
                        .any(|rule| self.resolve_target(&rule.target, plan, active) != rule.target)
            })
    }

    pub fn resolve_target<'a>(
        &'a self,
        target: &'a str,
        plan: &'a Plan,
        active_groups: &'a HashMap<String, String>,
    ) -> &'a str {
        let base = self.target(target);
        if matches!(base, "direct" | "zapret" | "@block" | "") {
            return base;
        }
        let now = Utc::now();
        let resolved = resolve_group_target_with_profiles(
            base,
            &plan.exit_groups,
            active_groups,
            &plan.profiles,
            now,
        );
        if !matches!(resolved, "direct" | "zapret" | "@block" | "")
            && plan
                .profiles
                .iter()
                .find(|p| p.id == resolved)
                .is_some_and(|p| p.is_paused(now))
        {
            return "@block";
        }
        resolved
    }

    pub fn apply(&self, plan: Plan) -> Plan {
        let active = plan.exit_group_active.clone();
        self.apply_with_groups(plan, &active)
    }

    pub fn apply_with_groups(
        &self,
        mut plan: Plan,
        active_groups: &HashMap<String, String>,
    ) -> Plan {
        let now = Utc::now();
        plan.exit_group_active = active_groups.clone();
        if self.vpn {
            let resolved_health = resolve_group_target_with_profiles(
                &self.profile,
                &plan.exit_groups,
                active_groups,
                &plan.profiles,
                now,
            );
            let paused = plan
                .profiles
                .iter()
                .find(|p| p.id == resolved_health)
                .is_some_and(|p| p.is_paused(now));
            plan.health_target =
                if paused || matches!(resolved_health, "direct" | "zapret" | "@block" | "") {
                    String::new()
                } else {
                    resolved_health.to_owned()
                };
        }
        let default_resolved = self
            .resolve_target(&plan.default_target, &plan, active_groups)
            .to_owned();
        plan.default_target = default_resolved;
        let groups = plan.exit_groups.clone();
        let profiles = plan.profiles.clone();
        let map_target = |raw: &str| -> String {
            let base = self.target(raw);
            if matches!(base, "direct" | "zapret" | "@block" | "") {
                return base.to_owned();
            }
            let resolved =
                resolve_group_target_with_profiles(base, &groups, active_groups, &profiles, now);
            if !matches!(resolved, "direct" | "zapret" | "@block" | "")
                && profiles
                    .iter()
                    .find(|p| p.id == resolved)
                    .is_some_and(|p| p.is_paused(now))
            {
                return "@block".to_owned();
            }
            resolved.to_owned()
        };
        for rule in &mut plan.rules {
            rule.target = map_target(&rule.target);
        }
        for device in &mut plan.devices {
            device.default_target = map_target(&device.default_target);
            for rule in &mut device.rules {
                rule.target = map_target(&rule.target);
            }
        }
        plan.zapret = self.youtube || self.discord;
        plan.zapret_services = Some(ZapretServices {
            youtube: self.youtube,
            discord: self.discord,
        });
        plan
    }

    pub fn state(&self, version: &str, plan: &Plan, boot: &Boot, lan: bool) -> Value {
        let mut state = json!({
            "vpn":{"enabled":self.vpn,"profile":self.profile,"available":!plan.profiles.is_empty() || !plan.exit_groups.is_empty()},
            "zapret":{"available":false,
               "youtube":{"enabled":self.youtube,"strategy":self.youtube_strategy},
               "discord":{"enabled":self.discord,"strategy":self.discord_strategy},"strategies":[]},
            "boot":boot,"lan":lan,
        });
        if !version.is_empty() {
            state["xrayVersion"] = json!(version);
        }
        state
    }
}
