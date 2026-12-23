use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Result, bail, ensure};
use chrono::{DateTime, Utc};
use routehub_subscriptions::Profile;
use serde::{Deserialize, Serialize};

use crate::config::{Plan, valid_domain};

pub const FAIL_SENTINEL: &str = "@fail";
const MIN_INTERVAL_SEC: u32 = 15;
const MAX_INTERVAL_SEC: u32 = 3600;
const MIN_FAIL_THRESHOLD: u32 = 2;
const MAX_FAIL_THRESHOLD: u32 = 20;
const MIN_SWITCH_PAUSE_SEC: u32 = 15;
const MAX_SWITCH_PAUSE_SEC: u32 = 3600;
const BEST_HYSTERESIS_MS: u64 = 25;

fn default_mode() -> String {
    "failover".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ExitGroupPin {
    Id(String),
    Timed {
        #[serde(rename = "profileId")]
        profile_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<String>,
    },
}

impl ExitGroupPin {
    pub fn profile_id(&self) -> &str {
        match self {
            Self::Id(id) => id.as_str(),
            Self::Timed { profile_id, .. } => profile_id.as_str(),
        }
    }

    pub fn until_raw(&self) -> Option<&str> {
        match self {
            Self::Id(_) => None,
            Self::Timed { until, .. } => until.as_deref().filter(|s| !s.trim().is_empty()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.profile_id().trim().is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ExitGroupRevert {
    Bool(bool),
    Detailed {
        enabled: bool,
        #[serde(default, rename = "delaySec", skip_serializing_if = "Option::is_none")]
        delay_sec: Option<u64>,
        #[serde(
            default,
            rename = "successStreak",
            skip_serializing_if = "Option::is_none"
        )]
        success_streak: Option<u32>,
    },
}

impl Default for ExitGroupRevert {
    fn default() -> Self {
        Self::Bool(false)
    }
}

impl ExitGroupRevert {
    pub fn is_default_disabled(&self) -> bool {
        matches!(self, Self::Bool(false))
    }

    pub fn enabled(&self) -> bool {
        match self {
            Self::Bool(enabled) => *enabled,
            Self::Detailed { enabled, .. } => *enabled,
        }
    }

    pub fn delay_sec(&self) -> Option<u64> {
        match self {
            Self::Bool(_) => None,
            Self::Detailed { delay_sec, .. } => *delay_sec,
        }
    }

    pub fn success_streak(&self) -> u32 {
        match self {
            Self::Bool(_) => 1,
            Self::Detailed { success_streak, .. } => success_streak.unwrap_or(1).max(1),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ExitGroupProbe {
    pub interval_sec: u32,
    pub fail_threshold: u32,
    pub switch_pause_sec: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samples: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_advantage_ms: Option<u32>,
}

impl Default for ExitGroupProbe {
    fn default() -> Self {
        Self {
            interval_sec: 30,
            fail_threshold: 3,
            switch_pause_sec: 30,
            url: None,
            samples: None,
            min_advantage_ms: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ExitGroupFailAction {
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ExitGroup {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub member_ids: Vec<String>,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<ExitGroupPin>,
    #[serde(default)]
    pub probe: ExitGroupProbe,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_action: Option<ExitGroupFailAction>,
    #[serde(default, skip_serializing_if = "ExitGroupRevert::is_default_disabled")]
    pub revert_to_preferred: ExitGroupRevert,
}

impl Default for ExitGroup {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            member_ids: Vec::new(),
            mode: default_mode(),
            pin: None,
            probe: ExitGroupProbe::default(),
            fail_action: None,
            revert_to_preferred: ExitGroupRevert::Bool(false),
        }
    }
}

impl ExitGroup {
    pub fn active_pin_at(&self, now: DateTime<Utc>) -> Option<&str> {
        let pin = self.pin.as_ref()?;
        let id = pin.profile_id().trim();
        if id.is_empty() || !self.member_ids.iter().any(|m| m == id) {
            return None;
        }
        if let Some(until_raw) = pin.until_raw() {
            let until = DateTime::parse_from_rfc3339(until_raw)
                .ok()?
                .with_timezone(&Utc);
            if now >= until {
                return None;
            }
        }
        Some(id)
    }

    pub fn preferred_member(&self) -> Option<&str> {
        if let Some(pinned) = self.active_pin_at(Utc::now()) {
            return Some(pinned);
        }
        self.member_ids.first().map(String::as_str)
    }
}

pub fn validate_exit_groups(
    groups: &mut [ExitGroup],
    used_ids: &mut HashSet<String>,
    profiles: &[Profile],
) -> Result<()> {
    let profile_ids: HashSet<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
    let mut group_ids = HashSet::with_capacity(groups.len());

    for group in groups.iter_mut() {
        ensure!(
            valid_domain(&group.id) && !group.id.contains('.') && used_ids.insert(group.id.clone()),
            "недопустимый или повторный ID группы выходов {:?}",
            group.id
        );
        group_ids.insert(group.id.clone());

        group.name = group.name.trim().to_owned();
        ensure!(
            group.name.chars().count() <= 100 && !group.name.chars().any(char::is_control),
            "название группы выходов {:?} должно содержать не более 100 символов без управляющих знаков",
            group.id
        );

        if group.mode.is_empty() {
            group.mode = default_mode();
        }
        ensure!(
            matches!(group.mode.as_str(), "manual" | "failover" | "best"),
            "неизвестный режим группы выходов {:?}: {:?}",
            group.id,
            group.mode
        );

        ensure!(
            (2..=8).contains(&group.member_ids.len()),
            "группа выходов {:?} должна содержать от 2 до 8 профилей",
            group.id
        );
        let mut seen_members = HashSet::with_capacity(group.member_ids.len());
        for member_id in &group.member_ids {
            ensure!(
                profile_ids.contains(member_id.as_str()) && seen_members.insert(member_id.as_str()),
                "группа выходов {:?} содержит неизвестный или повторный профиль {:?}",
                group.id,
                member_id
            );
        }

        if let Some(pin) = &group.pin {
            if pin.is_empty() {
                group.pin = None;
            } else {
                ensure!(
                    seen_members.contains(pin.profile_id().trim()),
                    "закреплённый профиль {:?} не входит в группу выходов {:?}",
                    pin.profile_id(),
                    group.id
                );
                if let Some(until) = pin.until_raw() {
                    ensure!(
                        DateTime::parse_from_rfc3339(until).is_ok(),
                        "некорректное время окончания закрепления {:?} в группе {:?}",
                        until,
                        group.id
                    );
                }
            }
        }

        ensure!(
            (MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(&group.probe.interval_sec),
            "интервал проверки группы {:?} должен быть от {MIN_INTERVAL_SEC} до {MAX_INTERVAL_SEC} с",
            group.id
        );
        ensure!(
            (MIN_FAIL_THRESHOLD..=MAX_FAIL_THRESHOLD).contains(&group.probe.fail_threshold),
            "порог сбоев группы {:?} должен быть от {MIN_FAIL_THRESHOLD} до {MAX_FAIL_THRESHOLD}",
            group.id
        );
        ensure!(
            (MIN_SWITCH_PAUSE_SEC..=MAX_SWITCH_PAUSE_SEC).contains(&group.probe.switch_pause_sec),
            "пауза переключения группы {:?} должна быть от {MIN_SWITCH_PAUSE_SEC} до {MAX_SWITCH_PAUSE_SEC} с",
            group.id
        );
        if let Some(samples) = group.probe.samples {
            ensure!(
                (1..=20).contains(&samples),
                "число замеров группы {:?} должно быть от 1 до 20",
                group.id
            );
        }
        if let Some(min_adv) = group.probe.min_advantage_ms {
            ensure!(
                min_adv <= 5000,
                "минимальный выигрыш задержки группы {:?} не должен превышать 5000 мс",
                group.id
            );
        }
        if let Some(delay) = group.revert_to_preferred.delay_sec() {
            ensure!(
                delay <= 86_400,
                "задержка возврата группы {:?} не должна превышать 86400 с",
                group.id
            );
        }
        if let ExitGroupRevert::Detailed {
            success_streak: Some(streak),
            ..
        } = &group.revert_to_preferred
        {
            ensure!(
                (1..=50).contains(streak),
                "серия успешных проверок для возврата группы {:?} должна быть от 1 до 50",
                group.id
            );
        }
    }

    // Validate fail_action targets now that all group_ids are collected.
    let mut edges: HashMap<&str, &str> = HashMap::new();
    for group in groups.iter_mut() {
        if let Some(action) = &mut group.fail_action {
            if action.kind == "@block" {
                action.kind = "block".into();
            }
            match action.kind.as_str() {
                "block" | "direct" => {
                    ensure!(
                        action.group_id.is_empty(),
                        "failAction {:?} в группе {:?} не использует groupId",
                        action.kind,
                        group.id
                    );
                }
                "group" => {
                    ensure!(
                        !action.group_id.is_empty()
                            && action.group_id != group.id
                            && group_ids.contains(&action.group_id),
                        "резервная группа {:?} в failAction группы {:?} не найдена или совпадает с текущей",
                        action.group_id,
                        group.id
                    );
                    edges.insert(group.id.as_str(), action.group_id.as_str());
                }
                other => {
                    bail!(
                        "неизвестное действие при сбое {:?} в группе {:?}",
                        other,
                        group.id
                    );
                }
            }
        }
    }

    // Acyclicity check on fail_action.group_id edges (3-color DFS).
    let mut state: HashMap<&str, u8> = HashMap::new();
    for &start in edges.keys() {
        if state.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut cursor = Some(start);
        let mut path = Vec::new();
        while let Some(node) = cursor {
            match state.get(node).copied().unwrap_or(0) {
                1 => {
                    bail!("обнаружен цикл в failAction.groupId для группы {:?}", node);
                }
                2 => break,
                _ => {
                    state.insert(node, 1);
                    path.push(node);
                    cursor = edges.get(node).copied();
                }
            }
        }
        for node in path {
            state.insert(node, 2);
        }
    }

    Ok(())
}

#[cfg(test)]
pub fn resolve_group_target<'a>(
    group_id: &'a str,
    groups: &'a [ExitGroup],
    active_map: &'a HashMap<String, String>,
) -> &'a str {
    resolve_group_target_with_profiles(group_id, groups, active_map, &[], Utc::now())
}

fn is_profile_paused(id: &str, profiles: &[Profile], now: DateTime<Utc>) -> bool {
    profiles
        .iter()
        .find(|p| p.id == id)
        .is_some_and(|p| p.is_paused(now))
}

pub fn resolve_group_target_with_profiles<'a>(
    group_id: &'a str,
    groups: &'a [ExitGroup],
    active_map: &'a HashMap<String, String>,
    profiles: &[Profile],
    now: DateTime<Utc>,
) -> &'a str {
    let mut current = group_id;
    for _ in 0..=groups.len() {
        let Some(group) = groups.iter().find(|g| g.id == current) else {
            return current;
        };
        let fail_target = |group: &'a ExitGroup| -> Option<&'a str> {
            match group.fail_action.as_ref() {
                Some(action) if action.kind == "direct" => Some("direct"),
                Some(action) if action.kind == "group" && !action.group_id.is_empty() => None,
                _ => Some("@block"),
            }
        };
        let first_unpaused = || -> Option<&'a str> {
            if let Some(pinned) = group.active_pin_at(now)
                && !is_profile_paused(pinned, profiles, now)
            {
                return Some(pinned);
            }
            group
                .member_ids
                .iter()
                .map(String::as_str)
                .find(|id| !is_profile_paused(id, profiles, now))
        };
        let active = active_map.get(current).map(String::as_str);
        match active {
            Some(FAIL_SENTINEL) => {
                if let Some(target) = fail_target(group) {
                    return target;
                }
                current = group.fail_action.as_ref().unwrap().group_id.as_str();
            }
            Some(member_id)
                if group.member_ids.iter().any(|id| id == member_id)
                    && !is_profile_paused(member_id, profiles, now) =>
            {
                return member_id;
            }
            _ => {
                if let Some(candidate) = first_unpaused() {
                    return candidate;
                }
                if let Some(target) = fail_target(group) {
                    return target;
                }
                current = group.fail_action.as_ref().unwrap().group_id.as_str();
            }
        }
    }
    "@block"
}

#[derive(Clone, Debug, Default)]
struct MemberProbeState {
    ok: Option<bool>,
    latency_ms: Option<u64>,
    checked_at: Option<DateTime<Utc>>,
    consecutive_failures: u32,
    consecutive_successes: u32,
}

#[derive(Clone, Debug)]
struct GroupRuntimeState {
    active_member: String, // member profile ID or FAIL_SENTINEL
    last_switch_mono: Option<Instant>,
    last_switch_at: Option<DateTime<Utc>>,
    last_reason: Option<String>,
    members: HashMap<String, MemberProbeState>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailoverTransition {
    pub group_id: String,
    pub from: String,
    pub to: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitGroupMemberView {
    pub id: String,
    pub active: bool,
    pub ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<DateTime<Utc>>,
    pub consecutive_failures: u32,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExitGroupRuntimeView {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub mode: String,
    pub active_member: Option<String>,
    pub effective_target: String,
    pub degraded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_switch_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reason: Option<String>,
    pub members: Vec<ExitGroupMemberView>,
}

#[derive(Default)]
pub struct ExitGroupManager {
    states: RwLock<HashMap<String, GroupRuntimeState>>,
}

impl ExitGroupManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconcile RAM-only failover state with the active `Plan`.
    /// Preserves existing active selections when still valid; enforces active unexpired `pin`
    /// across `manual`, `failover`, and `best` modes; optionally restores `handoff_active`.
    pub fn sync_plan(&self, plan: &Plan, handoff_active: Option<&HashMap<String, String>>) {
        let mut states = self
            .states
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let valid_ids: HashSet<&str> = plan.exit_groups.iter().map(|g| g.id.as_str()).collect();
        states.retain(|id, _| valid_ids.contains(id.as_str()));
        let now_utc = Utc::now();

        for group in &plan.exit_groups {
            let is_available = |id: &str| !is_profile_paused(id, &plan.profiles, now_utc);
            let active_pin = group
                .active_pin_at(now_utc)
                .filter(|id| is_available(id))
                .map(str::to_owned);
            let preferred = active_pin
                .clone()
                .or_else(|| group.member_ids.iter().find(|id| is_available(id)).cloned())
                .unwrap_or_else(|| FAIL_SENTINEL.to_owned());
            let restored = handoff_active
                .and_then(|map| map.get(&group.id))
                .filter(|id| {
                    id.as_str() == FAIL_SENTINEL
                        || (group.member_ids.iter().any(|m| m == *id) && is_available(id))
                })
                .cloned();
            let entry = states.entry(group.id.clone()).or_insert_with(|| {
                let initial = if let Some(pinned) = &active_pin {
                    pinned.clone()
                } else if group.mode == "manual" {
                    preferred.clone()
                } else {
                    restored.clone().unwrap_or_else(|| preferred.clone())
                };
                GroupRuntimeState {
                    active_member: initial,
                    last_switch_mono: None,
                    last_switch_at: None,
                    last_reason: None,
                    members: HashMap::new(),
                }
            });
            if let Some(pinned) = active_pin {
                entry.active_member = pinned;
            } else if group.mode == "manual" {
                entry.active_member = preferred;
            } else if let Some(restored_id) = restored {
                entry.active_member = restored_id;
            } else if entry.active_member != FAIL_SENTINEL
                && (!group.member_ids.iter().any(|m| m == &entry.active_member)
                    || !is_available(&entry.active_member))
            {
                entry.active_member = preferred;
            } else if entry.active_member == FAIL_SENTINEL && preferred != FAIL_SENTINEL {
                entry.active_member = preferred;
            }
            entry
                .members
                .retain(|id, _| group.member_ids.iter().any(|m| m == id));
        }
    }

    pub fn active_map(&self) -> HashMap<String, String> {
        self.states
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(id, state)| (id.clone(), state.active_member.clone()))
            .collect()
    }

    pub fn set_active_member(
        &self,
        group: &ExitGroup,
        member_id: &str,
        reason: String,
    ) -> Result<Option<FailoverTransition>> {
        ensure!(
            member_id == FAIL_SENTINEL || group.member_ids.iter().any(|id| id == member_id),
            "профиль {:?} не входит в группу {:?}",
            member_id,
            group.id
        );
        let mut states = self
            .states
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = states
            .entry(group.id.clone())
            .or_insert_with(|| GroupRuntimeState {
                active_member: group.preferred_member().unwrap_or(FAIL_SENTINEL).to_owned(),
                last_switch_mono: None,
                last_switch_at: None,
                last_reason: None,
                members: HashMap::new(),
            });
        if state.active_member == member_id {
            return Ok(None);
        }
        let from = state.active_member.clone();
        state.active_member = member_id.to_owned();
        state.last_switch_mono = Some(Instant::now());
        state.last_switch_at = Some(Utc::now());
        state.last_reason = Some(reason.clone());
        Ok(Some(FailoverTransition {
            group_id: group.id.clone(),
            from,
            to: member_id.to_owned(),
            reason,
        }))
    }

    /// Revert `active_member` back to `transition.from` if applying the transition to Xray failed.
    pub fn rollback_transition(&self, transition: &FailoverTransition) {
        let mut states = self
            .states
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = states.get_mut(&transition.group_id)
            && state.active_member == transition.to
        {
            state.active_member = transition.from.clone();
            state.last_switch_mono = None;
            state.last_reason = Some(format!(
                "Откат переключения на {} из-за ошибки применения",
                transition.from
            ));
        }
    }

    /// Record a probe result for one member and evaluate pin / failover / best / revert transitions.
    /// Pure RAM state machine — performs zero disk I/O.
    pub fn record_probe(
        &self,
        group: &ExitGroup,
        member_id: &str,
        outcome: Option<(u16, u128)>,
        now: Instant,
    ) -> Option<FailoverTransition> {
        self.record_probe_at(group, member_id, outcome, now, Utc::now())
    }

    pub fn record_probe_at(
        &self,
        group: &ExitGroup,
        member_id: &str,
        outcome: Option<(u16, u128)>,
        now: Instant,
        now_utc: DateTime<Utc>,
    ) -> Option<FailoverTransition> {
        let mut states = self
            .states
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = states
            .entry(group.id.clone())
            .or_insert_with(|| GroupRuntimeState {
                active_member: group.preferred_member().unwrap_or(FAIL_SENTINEL).to_owned(),
                last_switch_mono: None,
                last_switch_at: None,
                last_reason: None,
                members: HashMap::new(),
            });

        let member = state.members.entry(member_id.to_owned()).or_default();
        member.checked_at = Some(now_utc);
        match outcome {
            Some((204, ms)) => {
                member.ok = Some(true);
                member.latency_ms = Some(ms.min(u64::MAX as u128) as u64);
                member.consecutive_failures = 0;
                member.consecutive_successes = member.consecutive_successes.saturating_add(1);
            }
            _ => {
                member.ok = Some(false);
                member.latency_ms = None;
                member.consecutive_failures = member.consecutive_failures.saturating_add(1);
                member.consecutive_successes = 0;
            }
        }

        // Enforce active unexpired `pin` across manual, failover, AND best modes.
        if let Some(pinned) = group.active_pin_at(now_utc) {
            if state.active_member != pinned {
                let from = state.active_member.clone();
                let reason = format!("Закреплённый профиль {pinned}");
                state.active_member = pinned.to_owned();
                state.last_switch_mono = Some(now);
                state.last_switch_at = Some(now_utc);
                state.last_reason = Some(reason.clone());
                return Some(FailoverTransition {
                    group_id: group.id.clone(),
                    from,
                    to: pinned.to_owned(),
                    reason,
                });
            }
            return None;
        }

        if group.mode == "manual" {
            return None;
        }

        let pause_elapsed = state.last_switch_mono.is_none_or(|last| {
            now.saturating_duration_since(last)
                >= Duration::from_secs(u64::from(group.probe.switch_pause_sec))
        });

        let active_id = state.active_member.clone();
        let active_failed = active_id == FAIL_SENTINEL
            || state
                .members
                .get(&active_id)
                .is_some_and(|m| m.consecutive_failures >= group.probe.fail_threshold);

        let is_healthy = |id: &str| {
            state
                .members
                .get(id)
                .is_some_and(|m| m.ok == Some(true) && m.consecutive_failures == 0)
        };
        let is_untested = |id: &str| state.members.get(id).is_none_or(|m| m.ok.is_none());

        let mut next_choice: Option<(String, String)> = None;

        if active_failed {
            // Allow immediate recovery from FAIL_SENTINEL or switch once pause elapsed
            if active_id == FAIL_SENTINEL || pause_elapsed {
                let candidate = if group.mode == "best" {
                    group
                        .member_ids
                        .iter()
                        .filter(|id| id.as_str() != active_id && is_healthy(id))
                        .min_by_key(|id| {
                            state
                                .members
                                .get(id.as_str())
                                .and_then(|m| m.latency_ms)
                                .unwrap_or(u64::MAX)
                        })
                        .or_else(|| {
                            group
                                .member_ids
                                .iter()
                                .find(|id| id.as_str() != active_id && is_untested(id))
                        })
                } else {
                    group
                        .member_ids
                        .iter()
                        .find(|id| id.as_str() != active_id && is_healthy(id))
                        .or_else(|| {
                            group
                                .member_ids
                                .iter()
                                .find(|id| id.as_str() != active_id && is_untested(id))
                        })
                };

                if let Some(target) = candidate {
                    let reason = if active_id == FAIL_SENTINEL {
                        format!("Восстановление группы на профиль {target}")
                    } else {
                        format!(
                            "Переключение с {active_id} на {target} после {} сбоев подряд",
                            group.probe.fail_threshold
                        )
                    };
                    next_choice = Some((target.clone(), reason));
                } else if active_id != FAIL_SENTINEL {
                    next_choice = Some((
                        FAIL_SENTINEL.to_owned(),
                        format!(
                            "Все участники группы {} недоступны, применён failAction",
                            group.id
                        ),
                    ));
                }
            }
        } else if pause_elapsed {
            if group.mode == "failover" && group.revert_to_preferred.enabled() {
                let min_delay = group
                    .revert_to_preferred
                    .delay_sec()
                    .unwrap_or(u64::from(group.probe.switch_pause_sec));
                let delay_ok = state.last_switch_mono.is_none_or(|last| {
                    now.saturating_duration_since(last) >= Duration::from_secs(min_delay)
                });
                let min_streak = group.revert_to_preferred.success_streak();
                if delay_ok
                    && let Some(preferred) = group.member_ids.first().map(String::as_str)
                    && preferred != active_id
                    && state.members.get(preferred).is_some_and(|m| {
                        m.ok == Some(true)
                            && m.consecutive_failures == 0
                            && m.consecutive_successes >= min_streak
                    })
                {
                    next_choice = Some((
                        preferred.to_owned(),
                        format!("Возврат на приоритетный профиль {preferred}"),
                    ));
                }
            } else if group.mode == "best" {
                let min_advantage = group
                    .probe
                    .min_advantage_ms
                    .map(u64::from)
                    .unwrap_or(BEST_HYSTERESIS_MS);
                let active_latency = state
                    .members
                    .get(&active_id)
                    .and_then(|m| m.latency_ms)
                    .unwrap_or(u64::MAX);
                if let Some((best_id, best_ms)) = group
                    .member_ids
                    .iter()
                    .filter(|id| is_healthy(id))
                    .filter_map(|id| {
                        let ms = state.members.get(id.as_str())?.latency_ms?;
                        Some((id, ms))
                    })
                    .min_by_key(|(_, ms)| *ms)
                    && best_id.as_str() != active_id
                    && active_latency != u64::MAX
                    && best_ms.saturating_add(min_advantage) <= active_latency
                    && best_ms * 4 <= active_latency * 3
                {
                    next_choice = Some((
                        best_id.clone(),
                        format!(
                            "Выбран более быстрый профиль {best_id} ({best_ms} мс против {active_latency} мс)"
                        ),
                    ));
                }
            }
        }

        let (to, reason) = next_choice?;
        if to == state.active_member {
            return None;
        }
        let from = state.active_member.clone();
        state.active_member = to.clone();
        state.last_switch_mono = Some(now);
        state.last_switch_at = Some(now_utc);
        state.last_reason = Some(reason.clone());
        Some(FailoverTransition {
            group_id: group.id.clone(),
            from,
            to,
            reason,
        })
    }

    pub fn runtime_views(&self, plan: &Plan) -> Vec<ExitGroupRuntimeView> {
        let states = self
            .states
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let active_map: HashMap<String, String> = states
            .iter()
            .map(|(k, v)| (k.clone(), v.active_member.clone()))
            .collect();

        plan.exit_groups
            .iter()
            .map(|group| {
                let state = states.get(&group.id);
                let active_raw = state
                    .map(|s| s.active_member.as_str())
                    .or_else(|| group.preferred_member())
                    .unwrap_or(FAIL_SENTINEL);
                let active_member = (active_raw != FAIL_SENTINEL).then(|| active_raw.to_owned());
                let effective_target = resolve_group_target_with_profiles(
                    &group.id,
                    &plan.exit_groups,
                    &active_map,
                    &plan.profiles,
                    Utc::now(),
                )
                .to_owned();
                let preferred = group.preferred_member();
                let degraded = active_member.is_none()
                    || (group.mode == "failover"
                        && preferred.is_some()
                        && active_member.as_deref() != preferred);
                let members = group
                    .member_ids
                    .iter()
                    .map(|id| {
                        let probe = state.and_then(|s| s.members.get(id));
                        ExitGroupMemberView {
                            id: id.clone(),
                            active: active_member.as_deref() == Some(id.as_str()),
                            ok: probe.and_then(|p| p.ok),
                            latency_ms: probe.and_then(|p| p.latency_ms),
                            checked_at: probe.and_then(|p| p.checked_at),
                            consecutive_failures: probe.map_or(0, |p| p.consecutive_failures),
                        }
                    })
                    .collect();
                ExitGroupRuntimeView {
                    id: group.id.clone(),
                    name: group.name.clone(),
                    mode: group.mode.clone(),
                    active_member,
                    effective_target,
                    degraded,
                    last_switch_at: state.and_then(|s| s.last_switch_at),
                    last_reason: state.and_then(|s| s.last_reason.clone()),
                    members,
                }
            })
            .collect()
    }
}

/// Background prober loop for multi-exit failover groups.
/// Probes pre-materialized members via `routehub-vpn-health` (`m:<profile_id>`).
pub async fn run_prober(app: Arc<crate::server::App>) {
    let mut last_tick: HashMap<String, Instant> = HashMap::new();
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        let Some(health) = app.health_handle() else {
            continue;
        };
        let snapshot = app.snapshot();
        if snapshot.plan.exit_groups.is_empty() {
            last_tick.clear();
            continue;
        }
        let now = Instant::now();
        let active_ports = app.managed_awg_ports_snapshot();

        for group in &snapshot.plan.exit_groups {
            if group.mode == "manual" {
                continue;
            }
            let due = last_tick.get(&group.id).is_none_or(|prev| {
                now.saturating_duration_since(*prev)
                    >= Duration::from_secs(u64::from(group.probe.interval_sec))
            });
            if !due {
                continue;
            }
            last_tick.insert(group.id.clone(), now);

            let now_utc = Utc::now();
            for member_id in &group.member_ids {
                let Some(profile) = snapshot.plan.profiles.iter().find(|p| p.id == *member_id)
                else {
                    continue;
                };
                if profile.is_paused(now_utc) {
                    continue;
                }
                // Skip idle managed_awg standby members that are not materialized in Xray.
                let is_managed_awg =
                    profile.protocol == "amneziawg" && !profile.awg_config.is_empty();
                if is_managed_awg && !active_ports.contains_key(member_id) {
                    continue;
                }
                let is_xray_group = profile.xray_group.is_some();
                let outcome = health.probe_member(member_id, is_xray_group).await;
                if let Some(transition) =
                    app.exit_groups
                        .record_probe(group, member_id, outcome, Instant::now())
                {
                    if app
                        .apply_exit_group_transition(transition.clone())
                        .await
                        .is_err()
                    {
                        app.exit_groups.rollback_transition(&transition);
                    }
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(id: &str, proto: &str) -> Profile {
        Profile {
            id: id.into(),
            protocol: proto.into(),
            ..Default::default()
        }
    }

    #[test]
    fn validates_exit_groups_cycles_uniqueness_and_minimums() {
        let profiles = vec![
            profile("awg1", "amneziawg"),
            profile("vless1", "vless"),
            profile("hy2", "hysteria2"),
            profile("tr1", "trojan"),
        ];

        // Valid group (with detailed tuning fields + timed pin)
        let mut used = HashSet::from([
            "direct".into(),
            "zapret".into(),
            "awg1".into(),
            "vless1".into(),
            "hy2".into(),
            "tr1".into(),
        ]);
        let mut groups = vec![ExitGroup {
            id: "grp-main".into(),
            name: "Main Failover".into(),
            member_ids: vec!["awg1".into(), "vless1".into(), "hy2".into(), "tr1".into()],
            mode: "failover".into(),
            pin: Some(ExitGroupPin::Id("awg1".into())),
            probe: ExitGroupProbe {
                interval_sec: 15,
                fail_threshold: 2,
                switch_pause_sec: 15,
                url: None,
                samples: Some(5),
                min_advantage_ms: Some(30),
            },
            fail_action: Some(ExitGroupFailAction {
                kind: "block".into(),
                group_id: String::new(),
            }),
            revert_to_preferred: ExitGroupRevert::Detailed {
                enabled: true,
                delay_sec: Some(120),
                success_streak: Some(3),
            },
        }];
        validate_exit_groups(&mut groups, &mut used, &profiles).unwrap();

        // Reject duplicate ID with existing profile
        let mut used_dup = HashSet::from(["direct".into(), "zapret".into(), "awg1".into()]);
        let mut dup = vec![ExitGroup {
            id: "awg1".into(),
            member_ids: vec!["awg1".into(), "vless1".into()],
            ..Default::default()
        }];
        assert!(validate_exit_groups(&mut dup, &mut used_dup, &profiles).is_err());

        // Reject < 2 members
        let mut used_one = HashSet::from(["direct".into(), "zapret".into()]);
        let mut one = vec![ExitGroup {
            id: "grp-one".into(),
            member_ids: vec!["awg1".into()],
            ..Default::default()
        }];
        assert!(validate_exit_groups(&mut one, &mut used_one, &profiles).is_err());

        // Reject threshold < 2 / interval < 15 / pause < 15
        for bad_probe in [
            ExitGroupProbe {
                interval_sec: 14,
                fail_threshold: 2,
                switch_pause_sec: 15,
                ..Default::default()
            },
            ExitGroupProbe {
                interval_sec: 15,
                fail_threshold: 1,
                switch_pause_sec: 15,
                ..Default::default()
            },
            ExitGroupProbe {
                interval_sec: 15,
                fail_threshold: 2,
                switch_pause_sec: 14,
                ..Default::default()
            },
        ] {
            let mut used_p = HashSet::from(["direct".into(), "zapret".into()]);
            let mut bad = vec![ExitGroup {
                id: "grp-bad".into(),
                member_ids: vec!["awg1".into(), "vless1".into()],
                probe: bad_probe,
                ..Default::default()
            }];
            assert!(validate_exit_groups(&mut bad, &mut used_p, &profiles).is_err());
        }

        // Reject cycle g1 -> g2 -> g1
        let mut used_cyc = HashSet::from(["direct".into(), "zapret".into()]);
        let mut cyc = vec![
            ExitGroup {
                id: "g1".into(),
                member_ids: vec!["awg1".into(), "vless1".into()],
                fail_action: Some(ExitGroupFailAction {
                    kind: "group".into(),
                    group_id: "g2".into(),
                }),
                ..Default::default()
            },
            ExitGroup {
                id: "g2".into(),
                member_ids: vec!["hy2".into(), "tr1".into()],
                fail_action: Some(ExitGroupFailAction {
                    kind: "group".into(),
                    group_id: "g1".into(),
                }),
                ..Default::default()
            },
        ];
        assert!(validate_exit_groups(&mut cyc, &mut used_cyc, &profiles).is_err());
    }

    #[test]
    fn failover_state_machine_switches_respects_pause_and_reverts() {
        let group = ExitGroup {
            id: "g-fail".into(),
            name: "Primary".into(),
            member_ids: vec!["p1".into(), "p2".into()],
            mode: "failover".into(),
            pin: None,
            probe: ExitGroupProbe {
                interval_sec: 15,
                fail_threshold: 2,
                switch_pause_sec: 20,
                ..Default::default()
            },
            fail_action: Some(ExitGroupFailAction {
                kind: "direct".into(),
                group_id: String::new(),
            }),
            revert_to_preferred: ExitGroupRevert::Bool(true),
        };
        let mgr = ExitGroupManager::new();
        let t0 = Instant::now();

        // Mark p2 healthy first
        assert!(
            mgr.record_probe(&group, "p2", Some((204, 45)), t0)
                .is_none()
        );
        // 1 failure on p1 -> below threshold 2 -> no switch
        assert!(mgr.record_probe(&group, "p1", None, t0).is_none());
        // 2nd failure on p1 -> switches to p2!
        let tr = mgr
            .record_probe(&group, "p1", None, t0 + Duration::from_secs(15))
            .expect("should failover to p2");
        assert_eq!(tr.from, "p1");
        assert_eq!(tr.to, "p2");

        // p1 recovers within switch_pause_sec (5s < 20s) -> must NOT revert yet
        assert!(
            mgr.record_probe(&group, "p1", Some((204, 30)), t0 + Duration::from_secs(20))
                .is_none()
        );
        // After switch_pause_sec (25s >= 20s) -> reverts to preferred p1!
        let back = mgr
            .record_probe(&group, "p1", Some((204, 28)), t0 + Duration::from_secs(40))
            .expect("should revert to p1");
        assert_eq!(back.from, "p2");
        assert_eq!(back.to, "p1");

        // Both fail -> FAIL_SENTINEL -> resolves to fail_action ("direct")
        mgr.record_probe(&group, "p2", None, t0 + Duration::from_secs(65));
        mgr.record_probe(&group, "p2", None, t0 + Duration::from_secs(66));
        mgr.record_probe(&group, "p1", None, t0 + Duration::from_secs(67));
        let all_down = mgr
            .record_probe(&group, "p1", None, t0 + Duration::from_secs(68))
            .expect("should trigger fail_action");
        assert_eq!(all_down.to, FAIL_SENTINEL);
        assert_eq!(
            resolve_group_target("g-fail", &[group], &mgr.active_map()),
            "direct"
        );
    }

    #[test]
    fn pin_enforced_in_failover_and_best_modes_until_expiry_and_rollback_reverts() {
        let now_utc = Utc::now();
        let future = (now_utc + chrono::TimeDelta::seconds(120)).to_rfc3339();
        let expired = (now_utc - chrono::TimeDelta::seconds(10)).to_rfc3339();

        let mut group = ExitGroup {
            id: "g-best".into(),
            member_ids: vec!["p1".into(), "p2".into()],
            mode: "best".into(),
            pin: Some(ExitGroupPin::Timed {
                profile_id: "p2".into(),
                until: Some(future),
            }),
            probe: ExitGroupProbe {
                interval_sec: 15,
                fail_threshold: 2,
                switch_pause_sec: 15,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut plan = Plan::default();
        plan.exit_groups = vec![group.clone()];

        let mgr = ExitGroupManager::new();
        // sync_plan enforces active pin in `best` mode!
        mgr.sync_plan(&plan, None);
        assert_eq!(
            mgr.active_map().get("g-best").map(String::as_str),
            Some("p2")
        );

        let t0 = Instant::now();
        // Even if p1 is much faster and p2 fails repeatedly, pin holds p2 until expiry.
        assert!(
            mgr.record_probe_at(&group, "p1", Some((204, 10)), t0, now_utc)
                .is_none()
        );
        assert!(
            mgr.record_probe_at(&group, "p2", None, t0 + Duration::from_secs(15), now_utc)
                .is_none()
        );
        assert!(
            mgr.record_probe_at(&group, "p2", None, t0 + Duration::from_secs(30), now_utc)
                .is_none()
        );
        assert_eq!(
            mgr.active_map().get("g-best").map(String::as_str),
            Some("p2")
        );

        // Once pin expires, failover/best switches to healthy p1!
        group.pin = Some(ExitGroupPin::Timed {
            profile_id: "p2".into(),
            until: Some(expired),
        });
        let tr = mgr
            .record_probe_at(&group, "p2", None, t0 + Duration::from_secs(45), now_utc)
            .expect("expired pin must allow switching to p1");
        assert_eq!(tr.from, "p2");
        assert_eq!(tr.to, "p1");
        assert_eq!(
            mgr.active_map().get("g-best").map(String::as_str),
            Some("p1")
        );

        // Rollback reverts active_member back to `transition.from` on apply failure!
        mgr.rollback_transition(&tr);
        assert_eq!(
            mgr.active_map().get("g-best").map(String::as_str),
            Some("p2")
        );
    }

    #[test]
    fn paused_member_in_exit_group_falls_back_to_unpaused_or_fail_action() {
        let now = Utc::now();
        let group = ExitGroup {
            id: "grp-pause".into(),
            member_ids: vec!["p1".into(), "p2".into()],
            mode: "failover".into(),
            fail_action: Some(ExitGroupFailAction {
                kind: "direct".into(),
                group_id: String::new(),
            }),
            ..Default::default()
        };
        let mut p1 = profile("p1", "vless");
        p1.disabled = true;
        let mut p2 = profile("p2", "vless");

        let active = HashMap::from([("grp-pause".into(), "p1".into())]);
        // p1 is paused -> falls back to unpaused p2
        assert_eq!(
            resolve_group_target_with_profiles(
                "grp-pause",
                std::slice::from_ref(&group),
                &active,
                &[p1.clone(), p2.clone()],
                now,
            ),
            "p2"
        );

        // Both paused -> falls back to fail_action ("direct")
        p2.disabled = true;
        assert_eq!(
            resolve_group_target_with_profiles(
                "grp-pause",
                std::slice::from_ref(&group),
                &active,
                &[p1.clone(), p2.clone()],
                now,
            ),
            "direct"
        );

        // Expired pausedUntil on p1 -> p1 is active again!
        p1.paused_until = Some((now - chrono::TimeDelta::seconds(5)).to_rfc3339());
        assert_eq!(
            resolve_group_target_with_profiles("grp-pause", &[group], &active, &[p1, p2], now,),
            "p1"
        );
    }
}
