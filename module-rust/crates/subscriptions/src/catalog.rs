use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{IncompatibleSubscriptionRow, Profile, Subscription, socket_address};
use crate::source::{
    MAX_CATALOG_PROFILES, digest, label, node_location, nonempty, normalize_host, parse_query,
    query_value, validate_hostname_parts,
};
use crate::xray::json_server;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionPreview {
    #[serde(rename = "subscriptionId")]
    pub id: String,
    pub fetched_at: DateTime<Utc>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    pub added: Vec<AddedSubscriptionProfile>,
    pub changed: Vec<ChangedSubscriptionProfile>,
    pub missing: Vec<MissingSubscriptionProfile>,
    pub incompatible: Vec<IncompatibleSubscriptionRow>,
    pub ambiguous: Vec<AmbiguousSubscriptionProfile>,
}

impl SubscriptionPreview {
    pub fn new(id: impl Into<String>, fetched_at: DateTime<Utc>) -> Self {
        Self {
            id: id.into(),
            fetched_at,
            ok: false,
            error: String::new(),
            token: String::new(),
            added: Vec::new(),
            changed: Vec::new(),
            missing: Vec::new(),
            incompatible: Vec::new(),
            ambiguous: Vec::new(),
        }
    }
}

fn is_false(value: &bool) -> bool {
    !value
}
fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddedSubscriptionProfile {
    pub upstream_key: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub xray_group: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub group_size: usize,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangedSubscriptionProfile {
    pub profile_id: String,
    pub from: String,
    pub to: String,
    pub kind: String,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissingSubscriptionProfile {
    pub profile_id: String,
    pub name: String,
    pub used_by: Vec<String>,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmbiguousSubscriptionProfile {
    pub profile_id: String,
    pub candidates: Vec<String>,
}

#[derive(Clone, Default)]
pub struct CatalogReferences<'a> {
    pub default_target: &'a str,
    pub global_targets: &'a [String],
    pub device_targets: &'a [String],
    pub active_profile: &'a str,
    pub boot_profile: &'a str,
    pub last_profile: &'a str,
}

impl CatalogReferences<'_> {
    pub fn for_profile(&self, id: &str) -> Vec<String> {
        let mut refs = Vec::new();
        if self.default_target == id {
            refs.push("Маршрут по умолчанию".into());
        }
        if self.global_targets.iter().any(|target| target == id) {
            refs.push("Общее правило".into());
        }
        if self.device_targets.iter().any(|target| target == id) {
            refs.push("Правила устройств".into());
        }
        if !self.active_profile.is_empty() && self.active_profile == id {
            refs.push("Основной профиль".into());
        }
        if !self.boot_profile.is_empty() && self.boot_profile == id {
            refs.push("Автозапуск".into());
        }
        if !self.last_profile.is_empty()
            && self.last_profile == id
            && self.active_profile != id
            && self.boot_profile != id
        {
            refs.push("Последний профиль".into());
        }
        refs
    }
}

pub fn validate_subscription_profiles(
    profiles: &[Profile],
    sources: &[Subscription],
) -> Result<(), String> {
    let sources: HashSet<_> = sources.iter().map(|source| source.id.as_str()).collect();
    let mut keys = HashSet::new();
    let mut count = 0;
    for entry in profiles {
        count += usize::from(entry.catalog_profile);
        if entry.subscription_id.is_empty() {
            if !entry.upstream_key.is_empty()
                || !entry.upstream_name.is_empty()
                || entry.subscription_missing
            {
                return Err("метаданные профиля требуют существующую подписку".into());
            }
            continue;
        }
        if !sources.contains(entry.subscription_id.as_str())
            || !entry.catalog_profile
            || !matches!(entry.protocol.as_str(), "vless" | "hysteria2")
            || entry.uri.is_empty() && entry.outbound.is_none() && entry.xray_group.is_none()
            || entry.upstream_key.len() != 32
            || !entry
                .upstream_key
                .bytes()
                .all(|n| matches!(n,b'0'..=b'9'|b'a'..=b'f'))
            || entry.upstream_name.is_empty()
            || label(&entry.upstream_name) != entry.upstream_name
            || !keys.insert((entry.subscription_id.as_str(), entry.upstream_key.as_str()))
        {
            return Err("проверьте происхождение профилей из подписок".into());
        }
    }
    if count > MAX_CATALOG_PROFILES {
        return Err(format!(
            "в каталоге подписок может быть до {MAX_CATALOG_PROFILES} профилей"
        ));
    }
    Ok(())
}

type IndexGroups = HashMap<String, (usize, usize)>;

fn group_rows(
    entries: &[Profile],
    indexes: impl Iterator<Item = usize>,
    key: impl Fn(&Profile) -> String,
) -> IndexGroups {
    let mut groups = IndexGroups::new();
    for index in indexes {
        let value = key(&entries[index]);
        if !value.is_empty() {
            let item = groups.entry(value).or_insert((index, 0));
            item.1 += 1;
        }
    }
    groups
}

pub fn merge_subscription_profiles(
    base: &[Profile],
    source: &Subscription,
    incoming: &[Profile],
    references: &CatalogReferences<'_>,
    preview: &mut SubscriptionPreview,
) -> Result<Vec<Profile>, String> {
    let changes = subscription_profile_changes(base, source, incoming, references, preview)?;
    let mut next = base.to_vec();
    changes.apply(&mut next);
    Ok(next)
}

/// A reviewed subscription update retains only affected profiles. Apply the
/// changes to the exact catalog revision the review used.
#[derive(Default)]
pub struct ProfileDelta {
    replacement: BTreeMap<usize, Profile>,
    added: Vec<Profile>,
    removed: HashSet<usize>,
}

impl ProfileDelta {
    pub fn profiles<'a>(&'a self, base: &'a [Profile]) -> impl Iterator<Item = &'a Profile> {
        base.iter()
            .enumerate()
            .filter(|(index, _)| !self.removed.contains(index))
            .map(|(index, original)| self.replacement.get(&index).unwrap_or(original))
            .chain(self.added.iter())
    }

    pub fn unchanged(&self) -> bool {
        self.replacement.is_empty() && self.added.is_empty() && self.removed.is_empty()
    }

    pub fn mark_removed(&mut self, index: usize) {
        self.replacement.remove(&index);
        self.removed.insert(index);
    }

    pub fn apply(self, base: &mut Vec<Profile>) {
        for (index, profile) in self.replacement {
            if !self.removed.contains(&index) {
                base[index] = profile;
            }
        }
        if !self.removed.is_empty() {
            let mut index = 0;
            base.retain(|_| {
                let keep = !self.removed.contains(&index);
                index += 1;
                keep
            });
        }
        base.extend(self.added);
    }
}

pub fn prune_unreferenced_missing(
    profiles: &mut Vec<Profile>,
    subscription_id: &str,
    references: &CatalogReferences<'_>,
) -> usize {
    let before = profiles.len();
    profiles.retain(|profile| {
        !(profile.subscription_id == subscription_id
            && profile.subscription_missing
            && references.for_profile(&profile.id).is_empty())
    });
    before - profiles.len()
}

pub fn prune_missing_in_delta(
    base: &[Profile],
    subscription_id: &str,
    references: &CatalogReferences<'_>,
    delta: &mut ProfileDelta,
    preview: &mut SubscriptionPreview,
) {
    for (i, prior) in base.iter().enumerate() {
        if prior.subscription_id == subscription_id
            && prior.subscription_missing
            && references.for_profile(&prior.id).is_empty()
        {
            delta.mark_removed(i);
            preview.missing.push(MissingSubscriptionProfile {
                profile_id: prior.id.clone(),
                name: nonempty(&prior.label, &prior.upstream_name).into(),
                used_by: Vec::new(),
            });
        }
    }
}

fn normalize_group_name(name: &str) -> String {
    name.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn xray_group_name_key(entry: &Profile) -> String {
    if entry.xray_group.is_some() {
        let name = normalize_group_name(&entry.upstream_name);
        if !name.is_empty() {
            return format!("xray-group-name|{name}");
        }
    }
    String::new()
}

fn push_ambiguous_candidates(
    prior: &Profile,
    incoming: &[Profile],
    next_to_old: &HashMap<usize, usize>,
    preview: &mut SubscriptionPreview,
) {
    let endpoint = subscription_endpoint_key(prior);
    if endpoint.is_empty() {
        return;
    }
    let candidates: Vec<_> = incoming
        .iter()
        .enumerate()
        .filter(|(index, candidate)| {
            !next_to_old.contains_key(index) && endpoint == subscription_endpoint_key(candidate)
        })
        .map(|(_, candidate)| candidate.upstream_name.clone())
        .collect();
    if !candidates.is_empty() {
        preview.ambiguous.push(AmbiguousSubscriptionProfile {
            profile_id: prior.id.clone(),
            candidates,
        });
    }
}

pub fn subscription_profile_changes(
    base: &[Profile],
    source: &Subscription,
    incoming: &[Profile],
    references: &CatalogReferences<'_>,
    preview: &mut SubscriptionPreview,
) -> Result<ProfileDelta, String> {
    let mut delta = ProfileDelta::default();
    let mut old_by_key = HashMap::new();
    let mut used_ids = HashSet::new();
    for (i, entry) in base.iter().enumerate() {
        used_ids.insert(entry.id.clone());
        if entry.subscription_id == source.id {
            old_by_key.insert(entry.upstream_key.as_str(), i);
        }
    }
    let mut matched = HashSet::new();
    let mut next_to_old = HashMap::new();
    for (n, candidate) in incoming.iter().enumerate() {
        if let Some(&old) = old_by_key.get(candidate.upstream_key.as_str()) {
            matched.insert(old);
            next_to_old.insert(n, old);
        }
    }
    let by_endpoint_and_name = |entry: &Profile| {
        let endpoint = subscription_endpoint_key(entry);
        if endpoint.is_empty() {
            String::new()
        } else {
            format!("{endpoint}|{}", entry.upstream_name)
        }
    };
    for key in [
        by_endpoint_and_name as fn(&Profile) -> String,
        subscription_endpoint_key,
        xray_group_name_key,
    ] {
        let old = group_rows(
            base,
            old_by_key
                .values()
                .copied()
                .filter(|i| !matched.contains(i)),
            key,
        );
        let new = group_rows(
            incoming,
            (0..incoming.len()).filter(|i| !next_to_old.contains_key(i)),
            key,
        );
        for (value, (old, count)) in old {
            if count == 1
                && let Some(&(new, 1)) = new.get(&value)
            {
                matched.insert(old);
                next_to_old.insert(new, old);
            }
        }
    }
    for (new_index, candidate) in incoming.iter().enumerate() {
        if let Some(&old) = next_to_old.get(&new_index) {
            let prior = &base[old];
            let renamed = prior.upstream_name != candidate.upstream_name;
            let updated = prior.upstream_key != candidate.upstream_key;
            let fill_label = prior.label.is_empty() && !candidate.upstream_name.is_empty();
            if !updated && !renamed && !prior.subscription_missing && !fill_label {
                continue;
            }
            let mut update = prior.clone();
            let kind = if updated {
                update.uri.clone_from(&candidate.uri);
                update.upstream_key.clone_from(&candidate.upstream_key);
                update.protocol.clone_from(&candidate.protocol);
                update.outbound.clone_from(&candidate.outbound);
                update.xray_group.clone_from(&candidate.xray_group);
                "params"
            } else if renamed {
                "renamed"
            } else if prior.subscription_missing {
                "params"
            } else {
                ""
            };
            update.subscription_missing = false;
            update.upstream_name.clone_from(&candidate.upstream_name);
            if prior.label == prior.upstream_name || prior.label.is_empty() {
                update.label.clone_from(&candidate.upstream_name);
            }
            delta.replacement.insert(old, update);
            if !kind.is_empty() {
                preview.changed.push(ChangedSubscriptionProfile {
                    profile_id: prior.id.clone(),
                    from: prior.upstream_name.clone(),
                    to: candidate.upstream_name.clone(),
                    kind: kind.into(),
                });
            }
            continue;
        }
        let prefix = format!(
            "sub-{}",
            &digest(format!("{}/{}", source.id, candidate.upstream_key))[..16]
        );
        let mut id = prefix.clone();
        let mut n = 2;
        while !used_ids.insert(id.clone()) {
            id = format!("{prefix}-{n}");
            n += 1;
        }
        delta.added.push(Profile {
            id,
            subscription_id: source.id.clone(),
            ..candidate.clone()
        });
        preview.added.push(AddedSubscriptionProfile {
            upstream_key: candidate.upstream_key.clone(),
            name: candidate.upstream_name.clone(),
            xray_group: candidate.xray_group.is_some(),
            group_size: candidate.group_size(),
        });
    }
    for (i, prior) in base.iter().enumerate() {
        if prior.subscription_id != source.id || matched.contains(&i) {
            continue;
        }
        let used_by = references.for_profile(&prior.id);
        if used_by.is_empty() {
            delta.removed.insert(i);
            preview.missing.push(MissingSubscriptionProfile {
                profile_id: prior.id.clone(),
                name: nonempty(&prior.label, &prior.upstream_name).into(),
                used_by,
            });
            if !prior.subscription_missing {
                push_ambiguous_candidates(prior, incoming, &next_to_old, preview);
            }
            continue;
        }
        if prior.subscription_missing {
            continue;
        }
        delta.replacement.insert(
            i,
            Profile {
                subscription_missing: true,
                ..prior.clone()
            },
        );
        preview.missing.push(MissingSubscriptionProfile {
            profile_id: prior.id.clone(),
            name: nonempty(&prior.label, &prior.upstream_name).into(),
            used_by,
        });
        push_ambiguous_candidates(prior, incoming, &next_to_old, preview);
    }
    if delta
        .profiles(base)
        .filter(|entry| {
            entry.catalog_profile
                && (!entry.subscription_missing || !references.for_profile(&entry.id).is_empty())
        })
        .count()
        > MAX_CATALOG_PROFILES
    {
        return Err(format!(
            "каталог достиг лимита в {MAX_CATALOG_PROFILES} профилей. Удалите ненужные профили и повторите"
        ));
    }
    Ok(delta)
}

pub fn subscription_snapshot(profiles: &[Profile], id: &str) -> (String, usize) {
    let mut keys: Vec<_> = profiles
        .iter()
        .filter(|entry| entry.subscription_id == id && !entry.subscription_missing)
        .map(|entry| format!("{}|{}", entry.upstream_key, entry.upstream_name))
        .collect();
    keys.sort_unstable();
    (digest(keys.join("\n")), keys.len())
}

pub fn engine_profiles<'a>(
    profiles: &'a [Profile],
    active_targets: &HashSet<&str>,
    runtime_health_target: &str,
) -> Vec<&'a Profile> {
    profiles
        .iter()
        .filter(|entry| {
            !entry.catalog_profile
                || active_targets.contains(entry.id.as_str())
                || entry.id == runtime_health_target
        })
        .collect()
}

pub fn subscription_endpoint_key(entry: &Profile) -> String {
    if let Some(group) = &entry.xray_group {
        let mut members: Vec<_> = group
            .members
            .iter()
            .map(|member| json_endpoint_key(&member.outbound))
            .collect();
        if members.iter().any(String::is_empty) {
            return String::new();
        }
        members.sort_unstable();
        return format!("group|{}", digest(members.join("\n")));
    }
    if let Some(outbound) = &entry.outbound {
        if entry.protocol == "hysteria2" {
            return format!("hysteria2|{}", entry.endpoint());
        }
        return json_endpoint_key(outbound);
    }
    let Ok(parts) = validate_hostname_parts(&entry.uri) else {
        return String::new();
    };
    let query = parse_query(parts.query).unwrap_or_default();
    let fields = ["type", "security", "sni", "host", "path", "serviceName"];
    format!(
        "uri|{}|{}",
        node_location(&parts),
        fields.map(|name| query_value(&query, name)).join("|")
    )
}

fn json_endpoint_key(outbound: &Value) -> String {
    let Some((server, _)) = json_server(outbound) else {
        return String::new();
    };
    let address = socket_address(&normalize_host(&server.address), server.port);
    let stream = &outbound["streamSettings"];
    let get = |k| stream[k].as_str().unwrap_or_default();
    let inner = |k: &str, p: &str| stream[k][p].as_str().unwrap_or_default();
    [
        "json",
        &address,
        get("network"),
        get("security"),
        inner("tlsSettings", "serverName"),
        inner("realitySettings", "serverName"),
        inner("grpcSettings", "serviceName"),
        inner("wsSettings", "host"),
        inner("wsSettings", "path"),
        inner("xhttpSettings", "host"),
        inner("xhttpSettings", "path"),
        inner("splithttpSettings", "host"),
        inner("splithttpSettings", "path"),
        inner("httpupgradeSettings", "host"),
        inner("httpupgradeSettings", "path"),
    ]
    .join("|")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{XrayGroupMember, XrayProfileGroup};
    use serde_json::json;

    fn vless_profile(id: &str, name: &str, host: &str, sub_id: &str) -> Profile {
        let uri = format!(
            "vless://a3333333-b333-4333-8333-a33333333333@{host}:443?type=tcp&security=tls#{name}"
        );
        Profile {
            id: id.into(),
            protocol: "vless".into(),
            label: name.into(),
            uri: uri.clone(),
            subscription_id: sub_id.into(),
            upstream_key: digest(&uri),
            upstream_name: name.into(),
            catalog_profile: true,
            ..Default::default()
        }
    }

    fn group_profile(id: &str, name: &str, hosts: &[&str], sub_id: &str) -> Profile {
        let members: Vec<_> = hosts
            .iter()
            .map(|host| XrayGroupMember {
                protocol: "vless".into(),
                label: Some((*host).into()),
                outbound: json!({
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": "a3333333-b333-4333-8333-a33333333333", "encryption": "none"}]}]},
                    "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"host": host, "path": "/"}}
                }),
                fallback_only: false,
            })
            .collect();
        Profile {
            id: id.into(),
            protocol: "vless".into(),
            label: name.into(),
            xray_group: Some(XrayProfileGroup {
                strategy: "leastPing".into(),
                members,
                ..Default::default()
            }),
            subscription_id: sub_id.into(),
            upstream_key: digest(format!("{name}|{}", hosts.join(","))),
            upstream_name: name.into(),
            catalog_profile: true,
            ..Default::default()
        }
    }

    #[test]
    fn prunes_unreferenced_missing_and_retains_referenced_profiles() {
        let source = Subscription {
            id: "sub-1".into(),
            ..Default::default()
        };
        let mut stale_missing = vless_profile("sub-stale", "Stale", "stale.example.net", "sub-1");
        stale_missing.subscription_missing = true;
        let disappeared_unref = vless_profile("sub-gone", "Gone", "gone.example.net", "sub-1");
        let disappeared_active =
            vless_profile("sub-active", "Active", "active.example.net", "sub-1");
        let kept = vless_profile("sub-kept", "Kept", "kept.example.net", "sub-1");

        let base = vec![
            stale_missing,
            disappeared_unref,
            disappeared_active,
            kept.clone(),
        ];
        let incoming = vec![Profile {
            id: String::new(),
            ..kept
        }];
        let refs = CatalogReferences {
            active_profile: "sub-active",
            ..Default::default()
        };
        let mut preview = SubscriptionPreview::new(&source.id, Utc::now());
        let delta =
            subscription_profile_changes(&base, &source, &incoming, &refs, &mut preview).unwrap();

        assert_eq!(preview.missing.len(), 3);
        let delta_ids: Vec<_> = delta.profiles(&base).map(|p| p.id.as_str()).collect();
        assert_eq!(delta_ids, vec!["sub-active", "sub-kept"]);

        let mut applied = base.clone();
        delta.apply(&mut applied);
        assert_eq!(applied.len(), 2);
        assert_eq!(applied[0].id, "sub-active");
        assert!(applied[0].subscription_missing);
        assert_eq!(applied[1].id, "sub-kept");
        assert!(!applied[1].subscription_missing);

        let unreferenced_refs = CatalogReferences::default();
        let pruned = prune_unreferenced_missing(&mut applied, "sub-1", &unreferenced_refs);
        assert_eq!(pruned, 1);
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].id, "sub-kept");
    }

    #[test]
    fn prune_unreferenced_missing_is_scoped_to_subscription_id() {
        let mut missing_sub_a =
            vless_profile("sub-a-missing", "Missing A", "a.example.net", "sub-a");
        missing_sub_a.subscription_missing = true;
        let mut missing_sub_b =
            vless_profile("sub-b-missing", "Missing B", "b.example.net", "sub-b");
        missing_sub_b.subscription_missing = true;

        let mut profiles = vec![missing_sub_a, missing_sub_b];
        let pruned =
            prune_unreferenced_missing(&mut profiles, "sub-b", &CatalogReferences::default());
        assert_eq!(pruned, 1);
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, "sub-a-missing");
    }

    #[test]
    fn xray_group_updates_in_place_on_pool_resize_without_ghost_duplicate() {
        let source = Subscription {
            id: "sub-1".into(),
            ..Default::default()
        };
        let mut old_group = group_profile(
            "sub-stable-group",
            "🇫🇮 LTE АВТО",
            &["n1.example.net", "n2.example.net", "n3.example.net"],
            "sub-1",
        );
        old_group.label = "Мой Финляндия".into();

        let incoming_group = group_profile(
            "",
            "  🇫🇮   LTE АВТО ",
            &["n1.example.net", "n4.example.net"],
            "",
        );

        let mut preview = SubscriptionPreview::new(&source.id, Utc::now());
        let merged = merge_subscription_profiles(
            &[old_group],
            &source,
            &[incoming_group.clone()],
            &CatalogReferences::default(),
            &mut preview,
        )
        .unwrap();

        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, "sub-stable-group");
        assert_eq!(merged[0].label, "Мой Финляндия");
        assert_eq!(merged[0].upstream_key, incoming_group.upstream_key);
        assert_eq!(merged[0].xray_group.as_ref().unwrap().members.len(), 2);
        assert!(preview.added.is_empty());
        assert!(preview.missing.is_empty());
        assert_eq!(preview.changed.len(), 1);
        assert_eq!(preview.changed[0].kind, "params");
    }

    #[test]
    fn removed_missing_profiles_do_not_count_against_catalog_limit() {
        let source = Subscription {
            id: "sub-1".into(),
            ..Default::default()
        };
        let mut base = Vec::new();
        for idx in 0..MAX_CATALOG_PROFILES {
            let mut profile = vless_profile(
                &format!("sub-old-{idx}"),
                &format!("Old {idx}"),
                &format!("old{idx}.example.net"),
                "sub-1",
            );
            profile.subscription_missing = idx < 10;
            base.push(profile);
        }
        let incoming: Vec<_> = (0..MAX_CATALOG_PROFILES)
            .map(|idx| {
                vless_profile(
                    "",
                    &format!("New {idx}"),
                    &format!("new{idx}.example.net"),
                    "",
                )
            })
            .collect();
        let mut preview = SubscriptionPreview::new(&source.id, Utc::now());
        let merged = merge_subscription_profiles(
            &base,
            &source,
            &incoming,
            &CatalogReferences::default(),
            &mut preview,
        )
        .unwrap();
        assert_eq!(merged.len(), MAX_CATALOG_PROFILES);
    }
}
