use std::{
    collections::{BTreeSet, HashSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tokio::{process::Command, time::timeout};

use crate::transaction;

pub const BUILTIN_STRATEGIES: [&str; 3] = ["variant-1", "variant-2", "variant-3"];
pub const SERVICES: [&str; 2] = ["youtube", "discord"];
pub const MAX_CUSTOM_STRATEGY_BYTES: usize = 16 << 10;
pub const MAX_CUSTOM_STRATEGIES: usize = 32;

const DEFAULT_HELPER_ZAPRET2_PREFIX: &str = "/opt/lib/routehub/zapret2/";
const ALLOWED_DEFAULT_LUA_FILES: [&str; 6] = [
    "zapret-lib.lua",
    "zapret-lib.lua.gz",
    "zapret-antidpi.lua",
    "zapret-antidpi.lua.gz",
    "zapret-auto.lua",
    "zapret-auto.lua.gz",
];

const FORBIDDEN_FLAG_PREFIXES: [&str; 16] = [
    "--hostlist",
    "--ipset",
    "--debug",
    "--q",
    "--fw",
    "--pi",
    "--da",
    "--dry",
    "--int",
    "--uid",
    "--user",
    "--gid",
    "--writeable",
    "--vers",
    "--he",
    "--comment",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileBlock {
    pub args: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedManagedStrategy {
    pub shared: Vec<String>,
    pub blocks: Vec<ProfileBlock>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomStrategyMeta {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub services: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomStrategyIndex {
    #[serde(default)]
    strategies: Vec<CustomStrategyMeta>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZapretStrategyInfo {
    pub id: String,
    pub name: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub services: Vec<String>,
    #[serde(rename = "builtIn")]
    pub builtin: bool,
    pub editable: bool,
    pub protos: Vec<String>,
    #[serde(rename = "requiresConnbytes")]
    pub requires_connbytes: bool,
    #[serde(default, rename = "inUseBy")]
    pub in_use_by: Vec<String>,
    pub blocks: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub args: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZapretBundleMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundled_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lua_bundle_version: Option<String>,
    pub blob_count: usize,
    pub using_bundled_binary: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZapretProcessMetrics {
    pub pid: Option<u32>,
    pub rss_kb: Option<u64>,
    pub uptime_sec: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ZapretProbeScore {
    pub id: String,
    pub status: String,
    pub zero_interruption: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    pub body16k_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_download_ms: Option<u64>,
    pub udp_status: String,
    pub tier: u8,
    pub score: u32,
    pub recommended: bool,
    pub message: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct RawBundleJson {
    version: Option<String>,
    upstream_tag: Option<String>,
    bundled_version: Option<String>,
    nfqws2_version: Option<String>,
    lua_bundle_version: Option<String>,
    lua_version: Option<String>,
    lua_compat: Option<u32>,
    blob_count: Option<usize>,
    blobs: Vec<String>,
}

pub fn derive_protos(parsed: &ParsedManagedStrategy) -> Vec<String> {
    let mut protos = Vec::new();
    let has_tcp = parsed
        .blocks
        .iter()
        .any(|b| b.args.iter().any(|a| a.starts_with("--filter-tcp=")));
    let has_udp = parsed
        .blocks
        .iter()
        .any(|b| b.args.iter().any(|a| a.starts_with("--filter-udp=")));
    if has_tcp {
        protos.push("tcp".to_owned());
    }
    if has_udp {
        protos.push("udp".to_owned());
    }
    if protos.is_empty() {
        protos.push("tcp".to_owned());
    }
    protos
}

pub fn requires_connbytes(args: &str) -> bool {
    let lower = args.to_ascii_lowercase();
    lower.contains("--in-range=") || lower.contains("autottl") || lower.contains("connbytes")
}

fn transliterate_slug_char(c: char) -> &'static str {
    match c {
        'а' | 'А' => "a",
        'б' | 'Б' => "b",
        'в' | 'В' => "v",
        'г' | 'Г' => "g",
        'д' | 'Д' => "d",
        'е' | 'Е' | 'ё' | 'Ё' => "e",
        'ж' | 'Ж' => "zh",
        'з' | 'З' => "z",
        'и' | 'И' => "i",
        'й' | 'Й' => "y",
        'к' | 'К' => "k",
        'л' | 'Л' => "l",
        'м' | 'М' => "m",
        'н' | 'Н' => "n",
        'о' | 'О' => "o",
        'п' | 'П' => "p",
        'р' | 'Р' => "r",
        'с' | 'С' => "s",
        'т' | 'Т' => "t",
        'у' | 'У' => "u",
        'ф' | 'Ф' => "f",
        'х' | 'Х' => "h",
        'ц' | 'Ц' => "ts",
        'ч' | 'Ч' => "ch",
        'ш' | 'Ш' => "sh",
        'щ' | 'Щ' => "sch",
        'ы' | 'Ы' => "y",
        'э' | 'Э' => "e",
        'ю' | 'Ю' => "yu",
        'я' | 'Я' => "ya",
        'ъ' | 'Ъ' | 'ь' | 'Ь' => "",
        _ => "-",
    }
}

fn truncate_slug(raw: &str, max_len: usize) -> String {
    let end = raw.len().min(max_len);
    raw[..end].trim_matches('-').to_owned()
}

pub fn generate_custom_slug(name: &str, builtin_ids: &[String], existing_ids: &[String]) -> String {
    let mut raw = String::new();
    let mut last_dash = true;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            raw.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else {
            let mapped = transliterate_slug_char(ch);
            if mapped == "-" {
                if !last_dash {
                    raw.push('-');
                    last_dash = true;
                }
            } else if !mapped.is_empty() {
                raw.push_str(mapped);
                last_dash = false;
            }
        }
    }
    let mut base = truncate_slug(&raw, 32);
    if base.is_empty() {
        base = "custom".to_owned();
    } else if !valid_custom_slug(&base, builtin_ids) {
        let prefixed = format!("custom-{base}");
        base = truncate_slug(&prefixed, 32);
    }
    if valid_custom_slug(&base, builtin_ids) && !existing_ids.iter().any(|e| e == &base) {
        return base;
    }
    let start_idx: usize = if base == "custom" { 1 } else { 2 };
    for n in start_idx..10_000 {
        let suffix = format!("-{n}");
        let prefix = truncate_slug(&base, 32usize.saturating_sub(suffix.len()));
        let prefix = if prefix.is_empty() {
            "custom".to_owned()
        } else {
            prefix
        };
        let candidate = format!("{prefix}{suffix}");
        if valid_custom_slug(&candidate, builtin_ids)
            && !existing_ids.iter().any(|e| e == &candidate)
        {
            return candidate;
        }
    }
    "custom-strategy".to_owned()
}

pub fn valid_custom_slug(slug: &str, builtin_ids: &[String]) -> bool {
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return false;
    }
    if slug == "custom"
        || BUILTIN_STRATEGIES.contains(&slug)
        || builtin_ids.iter().any(|b| b == slug)
    {
        return false;
    }
    true
}

pub fn normalize_services(raw: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for s in raw {
        let lower = s.trim().to_ascii_lowercase();
        ensure!(
            SERVICES.contains(&lower.as_str()),
            "неизвестный сервис Zapret: {s:?} (поддерживаются youtube и discord)"
        );
        if !out.contains(&lower) {
            out.push(lower);
        }
    }
    ensure!(
        !out.is_empty(),
        "укажите хотя бы один сервис (youtube или discord)"
    );
    Ok(out)
}

pub fn normalize_strategy_name(raw: &str) -> Result<String> {
    let name = raw.trim().to_owned();
    ensure!(
        !name.is_empty() && name.chars().count() <= 80 && !name.chars().any(char::is_control),
        "название стратегии должно содержать от 1 до 80 символов без управляющих знаков"
    );
    Ok(name)
}

pub fn normalize_strategy_description(raw: Option<&str>) -> Result<String> {
    let desc = raw.unwrap_or_default().trim().to_owned();
    ensure!(
        desc.chars().count() <= 240 && !desc.chars().any(char::is_control),
        "описание стратегии должно содержать не более 240 символов без управляющих знаков"
    );
    Ok(desc)
}

fn contains_shell_metachar(line: &str) -> bool {
    line.bytes().any(|b| {
        matches!(
            b,
            b'\0'
                | b'\r'
                | b'\t'
                | b' '
                | b';'
                | b'|'
                | b'&'
                | b'$'
                | b'`'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'\\'
                | b'"'
                | b'\''
                | b'*'
                | b'?'
                | b'{'
                | b'}'
                | b'['
                | b']'
                | b'!'
                | b'~'
        )
    })
}

fn is_forbidden_flag(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    FORBIDDEN_FLAG_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

pub fn parse_managed_blocks(data: &str) -> Result<ParsedManagedStrategy> {
    ensure!(
        !data.contains(['\0', '\r']),
        "некорректный символ в стратегии Zapret (запрещены NUL и CR)"
    );
    let mut shared: Vec<String> = Vec::new();
    let mut blocks: Vec<ProfileBlock> = Vec::new();
    let mut current_args: Vec<String> = Vec::new();
    let mut current_has_desync = false;

    for raw_line in data.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        ensure!(line.len() <= 1024, "строка стратегии превышает 1024 байта");
        ensure!(
            !contains_shell_metachar(line),
            "строка стратегии содержит недопустимые спецсимволы или пробелы"
        );
        if line == "--new" {
            ensure!(
                !current_args.is_empty() && current_has_desync,
                "каждый блок стратегии до --new должен содержать хотя бы один --lua-desync"
            );
            blocks.push(ProfileBlock {
                args: std::mem::take(&mut current_args),
            });
            current_has_desync = false;
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .context("укажите значение аргумента Zapret в формате --flag=value")?;
        ensure!(
            !value.is_empty(),
            "укажите непустое значение аргумента Zapret"
        );
        ensure!(
            !is_forbidden_flag(name),
            "аргумент {name} запрещён в управляемой стратегии Zapret"
        );
        match name {
            "--lua-init" | "--blob" => {
                if !shared.iter().any(|s| s == line) {
                    shared.push(line.to_owned());
                }
            }
            "--filter-l3" | "--filter-tcp" | "--filter-udp" | "--filter-l7" | "--payload"
            | "--in-range" | "--out-range" | "--lua-desync" => {
                current_args.push(line.to_owned());
                if name == "--lua-desync" {
                    current_has_desync = true;
                }
            }
            _ => bail!("неподдерживаемый аргумент стратегии Zapret: {name}"),
        }
    }

    ensure!(
        !current_args.is_empty() && current_has_desync,
        "стратегия Zapret должна содержать хотя бы один --lua-desync в последнем блоке"
    );
    blocks.push(ProfileBlock { args: current_args });

    Ok(ParsedManagedStrategy { shared, blocks })
}

fn valid_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn extract_allowed_filename<'a>(
    raw_path: &'a str,
    helper_sub: &Path,
    default_sub: &str,
) -> Option<&'a str> {
    if raw_path.contains("..") {
        return None;
    }
    let helper_prefix = format!("{}/", helper_sub.to_string_lossy().trim_end_matches('/'));
    if let Some(name) = raw_path.strip_prefix(default_sub) {
        return valid_safe_filename(name).then_some(name);
    }
    if let Some(name) = raw_path.strip_prefix(&helper_prefix) {
        return valid_safe_filename(name).then_some(name);
    }
    if !raw_path.contains('/') && valid_safe_filename(raw_path) {
        return Some(raw_path);
    }
    None
}

fn allowed_lua_files(helper_dir: &Path) -> HashSet<String> {
    let mut allowed: HashSet<String> = ALLOWED_DEFAULT_LUA_FILES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let lua_dir = helper_dir.join("zapret2/lua");
    if let Ok(entries) = fs::read_dir(&lua_dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = fs::symlink_metadata(entry.path())
                && meta.is_file()
                && let Some(name) = entry.file_name().to_str()
                && valid_safe_filename(name)
                && (name.ends_with(".lua") || name.ends_with(".lua.gz"))
            {
                allowed.insert(name.to_owned());
                if let Some(base) = name.strip_suffix(".gz") {
                    allowed.insert(base.to_owned());
                }
            }
        }
    }
    allowed
}

fn validate_lua_init_arg(arg: &str, helper_dir: &Path) -> Result<()> {
    let value = arg
        .strip_prefix("--lua-init=")
        .context("некорректный --lua-init")?;
    ensure!(
        value.starts_with('@'),
        "--lua-init допускает только файлы @ из каталога zapret2/lua (встроенный Lua запрещён)"
    );
    let raw_path = &value[1..];
    let lua_dir = helper_dir.join("zapret2/lua");
    let filename = extract_allowed_filename(raw_path, &lua_dir, "/opt/lib/routehub/zapret2/lua/")
        .context("--lua-init ссылается на недопустимый путь вне zapret2/lua")?;
    ensure!(
        filename.ends_with(".lua") || filename.ends_with(".lua.gz"),
        "--lua-init допускает только файлы .lua или .lua.gz"
    );
    let allowlist = allowed_lua_files(helper_dir);
    ensure!(
        allowlist.contains(filename),
        "файл Lua {filename:?} отсутствует в белом списке zapret2/lua"
    );
    if lua_dir.is_dir() {
        let direct = lua_dir.join(filename);
        let gz = lua_dir.join(format!("{filename}.gz"));
        let exists_regular = |p: &Path| {
            fs::symlink_metadata(p)
                .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink())
        };
        ensure!(
            exists_regular(&direct) || (filename.ends_with(".lua") && exists_regular(&gz)),
            "файл Lua {filename:?} не найден в {}",
            lua_dir.display()
        );
    }
    Ok(())
}

fn validate_blob_arg(arg: &str, helper_dir: &Path) -> Result<()> {
    let value = arg.strip_prefix("--blob=").context("некорректный --blob")?;
    let (id, spec) = value
        .split_once(':')
        .context("--blob должен иметь формат --blob=<id>:@<file.bin> или --blob=<id>:0x<hex>")?;
    ensure!(
        !id.is_empty()
            && id.len() <= 32
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "некорректный идентификатор --blob: {id:?}"
    );
    if let Some(raw_path) = spec.strip_prefix('@') {
        let fake_dir = helper_dir.join("zapret2/fake");
        let filename =
            extract_allowed_filename(raw_path, &fake_dir, "/opt/lib/routehub/zapret2/fake/")
                .context("--blob ссылается на недопустимый путь вне zapret2/fake")?;
        ensure!(
            filename.ends_with(".bin"),
            "--blob допускает только файлы .bin из zapret2/fake"
        );
        if fake_dir.is_dir() {
            let candidate = fake_dir.join(filename);
            ensure!(
                fs::symlink_metadata(&candidate)
                    .is_ok_and(|meta| meta.is_file() && !meta.file_type().is_symlink()),
                "файл blob {filename:?} не найден в {}",
                fake_dir.display()
            );
        }
        return Ok(());
    }
    if let Some(hex_str) = spec.strip_prefix("0x").or_else(|| spec.strip_prefix("0X")) {
        ensure!(
            !hex_str.is_empty()
                && hex_str.len().is_multiple_of(2)
                && hex_str.len() <= 4096
                && hex_str.bytes().all(|b| b.is_ascii_hexdigit()),
            "hex-литерал --blob должен содержать чётное число hex-символов длиной до 2048 байт"
        );
        return Ok(());
    }
    bail!("--blob допускает только @<file.bin> из zapret2/fake или hex-литерал 0x...")
}

pub fn validate_custom_strategy_args(
    data: &str,
    helper_dir: &Path,
) -> Result<ParsedManagedStrategy> {
    ensure!(
        data.len() <= MAX_CUSTOM_STRATEGY_BYTES,
        "размер стратегии превышает 16 КиБ"
    );
    let parsed = parse_managed_blocks(data)?;
    for arg in &parsed.shared {
        if arg.starts_with("--lua-init=") {
            validate_lua_init_arg(arg, helper_dir)?;
        } else if arg.starts_with("--blob=") {
            validate_blob_arg(arg, helper_dir)?;
        }
    }
    Ok(parsed)
}

pub fn is_udp_voice_stun_block(block: &ProfileBlock) -> bool {
    let has_tcp = block.args.iter().any(|a| a.starts_with("--filter-tcp="));
    if has_tcp {
        return false;
    }
    let has_voice_udp = block.args.iter().any(|a| {
        a.strip_prefix("--filter-udp=").is_some_and(|ports| {
            !ports.is_empty()
                && ports != "443"
                && ports.split(',').all(|part| {
                    part != "443"
                        && !part.is_empty()
                        && part.bytes().all(|b| b.is_ascii_digit() || b == b'-')
                })
        })
    });
    let has_stun_or_discord = block.args.iter().any(|a| {
        let lower = a.to_ascii_lowercase();
        (lower.starts_with("--filter-l7=") || lower.starts_with("--payload="))
            && (lower.contains("stun") || lower.contains("discord"))
    });
    has_voice_udp && has_stun_or_discord
}

fn resolve_lua_gz_fallback(path: PathBuf) -> PathBuf {
    if !path.exists()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "lua")
    {
        let mut gz_os = path.as_os_str().to_os_string();
        gz_os.push(".gz");
        let gz = PathBuf::from(gz_os);
        if gz.exists() {
            return gz;
        }
    }
    path
}

pub fn rewrite_asset_arg(arg: &str, helper_dir: &Path) -> String {
    if let Some(rest) = arg.strip_prefix("--lua-init=@") {
        let resolved = if let Some(rel) = rest.strip_prefix(DEFAULT_HELPER_ZAPRET2_PREFIX) {
            helper_dir.join("zapret2").join(rel)
        } else if !rest.contains('/') {
            helper_dir.join("zapret2/lua").join(rest)
        } else {
            PathBuf::from(rest)
        };
        let final_path = resolve_lua_gz_fallback(resolved);
        return format!("--lua-init=@{}", final_path.display());
    }
    if let Some(rest) = arg.strip_prefix("--blob=")
        && let Some((id, spec)) = rest.split_once(':')
        && let Some(path_str) = spec.strip_prefix('@')
    {
        let resolved = if let Some(rel) = path_str.strip_prefix(DEFAULT_HELPER_ZAPRET2_PREFIX) {
            helper_dir.join("zapret2").join(rel)
        } else if !path_str.contains('/') {
            helper_dir.join("zapret2/fake").join(path_str)
        } else {
            PathBuf::from(path_str)
        };
        return format!("--blob={id}:@{}", resolved.display());
    }
    arg.to_owned()
}

pub fn emit_blocks_for_domains(
    parsed: &ParsedManagedStrategy,
    domains: &str,
    helper_dir: &Path,
    trial_mark_filter: Option<(u32, u32)>,
    shared_out: &mut Vec<String>,
    profiles_out: &mut Vec<String>,
) {
    for arg in &parsed.shared {
        let rewritten = rewrite_asset_arg(arg, helper_dir);
        if !shared_out.contains(&rewritten) {
            shared_out.push(rewritten);
        }
    }
    for block in &parsed.blocks {
        if !profiles_out.is_empty() {
            profiles_out.push("--new".to_owned());
        }
        if !is_udp_voice_stun_block(block) {
            profiles_out.push(format!("--hostlist-domains={domains}"));
        }
        if let Some((value, mask)) = trial_mark_filter {
            profiles_out.push(format!("--filter-mark={value:#x}/{mask:#x}"));
        }
        profiles_out.extend(block.args.iter().cloned());
    }
}

pub fn discover_builtin_ids(data_dir: &Path) -> Vec<String> {
    let mut set: BTreeSet<String> = BUILTIN_STRATEGIES.iter().map(|s| (*s).to_owned()).collect();
    let dir = data_dir.join("zapret-strategies");
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            let name = entry.file_name();
            let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".args")) else {
                continue;
            };
            let mut matched_prefixed = false;
            for svc in SERVICES {
                if let Some(id) = stem.strip_prefix(&format!("{svc}-"))
                    && !id.is_empty()
                    && id != "custom"
                {
                    set.insert(id.to_owned());
                    matched_prefixed = true;
                }
            }
            if !matched_prefixed && !stem.is_empty() && stem != "custom" {
                set.insert(stem.to_owned());
            }
        }
    }
    set.into_iter().collect()
}

fn custom_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("zapret-strategies/custom")
}

fn custom_index_path(data_dir: &Path) -> PathBuf {
    custom_dir(data_dir).join("index.json")
}

fn custom_args_path(data_dir: &Path, id: &str) -> PathBuf {
    custom_dir(data_dir).join(format!("{id}.args"))
}

pub fn load_custom_strategies(data_dir: &Path) -> Vec<CustomStrategyMeta> {
    let path = custom_index_path(data_dir);
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > 256 << 10 {
        return Vec::new();
    }
    let mut raw = String::new();
    if file.take((256 << 10) + 1).read_to_string(&mut raw).is_err() {
        return Vec::new();
    }
    serde_json::from_str::<CustomStrategyIndex>(&raw)
        .map(|idx| idx.strategies)
        .unwrap_or_default()
}

pub fn read_custom_strategy_args(data_dir: &Path, id: &str) -> Result<String> {
    let path = custom_args_path(data_dir, id);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .context("файл пользовательской стратегии Zapret недоступен")?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.permissions().mode() & 0o077 == 0
            && meta.len() <= MAX_CUSTOM_STRATEGY_BYTES as u64,
        "файл пользовательской стратегии должен быть приватным и не больше 16 КиБ"
    );
    let mut data = String::new();
    file.take((MAX_CUSTOM_STRATEGY_BYTES + 1) as u64)
        .read_to_string(&mut data)?;
    ensure!(
        data.len() <= MAX_CUSTOM_STRATEGY_BYTES,
        "файл пользовательской стратегии превышает 16 КиБ"
    );
    Ok(data)
}

pub fn read_builtin_strategy_args(data_dir: &Path, service: &str, id: &str) -> Result<String> {
    let base_dir = data_dir.join("zapret-strategies");
    let prefixed = base_dir.join(format!("{service}-{id}.args"));
    let shared = base_dir.join(format!("{id}.args"));
    let path = if prefixed.exists() { prefixed } else { shared };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("файл встроенной стратегии Zapret недоступен")?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o022 == 0 && meta.len() <= 32 << 10,
        "файл встроенной стратегии не должен быть доступен для записи другим пользователям и не больше 32 КиБ"
    );
    let mut data = String::new();
    file.take((32 << 10) + 1).read_to_string(&mut data)?;
    ensure!(data.len() <= 32 << 10, "файл стратегии превышает 32 КиБ");
    Ok(data)
}

fn write_private_text_atomic(dest: &Path, content: &str) -> Result<()> {
    let parent = dest.parent().context("отсутствует каталог стратегии")?;
    fs::create_dir_all(parent)?;
    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    let mut staged = NamedTempFile::new_in(parent)?;
    fs::set_permissions(staged.path(), fs::Permissions::from_mode(0o600))?;
    staged.write_all(content.as_bytes())?;
    if !content.ends_with('\n') {
        staged.write_all(b"\n")?;
    }
    staged.as_file().sync_all()?;
    staged.persist(dest).map_err(|e| e.error)?;
    Ok(())
}

fn save_custom_index(data_dir: &Path, strategies: &[CustomStrategyMeta]) -> Result<()> {
    let dir = custom_dir(data_dir);
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let index_path = custom_index_path(data_dir);
    let index = CustomStrategyIndex {
        strategies: strategies.to_vec(),
    };
    transaction::stage(&index_path, &index)?
        .persist(&index_path)
        .map_err(|e| e.error)?;
    Ok(())
}

fn is_default_or_bundled_nfqws2(path: &Path, helper_dir: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw == "/opt/usr/bin/nfqws2"
        || raw == "/opt/lib/routehub/zapret2/nfqws2"
        || raw == "/opt/lib/routehub/zapret2/bin/nfqws2"
        || raw == "/tmp/routehub-live/helpers/zapret2/nfqws2"
        || raw == "/tmp/routehub-live/helpers/zapret2/bin/nfqws2"
        || raw == "/storage/routehub/opt/lib/routehub/zapret2/nfqws2"
        || path == helper_dir.join("zapret2/nfqws2")
        || path == helper_dir.join("zapret2/bin/nfqws2")
}

pub fn resolve_nfqws2_binary(helper_dir: &Path, data_dir: &Path) -> Option<PathBuf> {
    let mut configured: Option<PathBuf> = None;
    if let Ok(conf) = fs::read_to_string(data_dir.join("zapret.conf")) {
        for line in conf.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((key, val)) = trimmed.split_once('=')
                && key.trim() == "NFQWS"
                && !val.trim().is_empty()
            {
                configured = Some(PathBuf::from(val.trim()));
            }
        }
    }
    let bundled = helper_dir.join("zapret2/bin/nfqws2");
    let default_system = PathBuf::from("/opt/usr/bin/nfqws2");
    let is_custom_override = configured
        .as_ref()
        .is_some_and(|p| !is_default_or_bundled_nfqws2(p, helper_dir));
    let candidates = if is_custom_override {
        [configured, Some(bundled), Some(default_system)]
    } else {
        [Some(bundled), configured, Some(default_system)]
    };
    for candidate in candidates.into_iter().flatten() {
        if fs::metadata(&candidate)
            .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        {
            return Some(candidate);
        }
    }
    None
}

pub async fn dry_run_strategy(
    helper_dir: &Path,
    data_dir: &Path,
    parsed: &ParsedManagedStrategy,
) -> Result<()> {
    let Some(binary) = resolve_nfqws2_binary(helper_dir, data_dir) else {
        return Ok(());
    };
    let mut shared = Vec::new();
    let mut profiles = Vec::new();
    emit_blocks_for_domains(
        parsed,
        "example.com",
        helper_dir,
        None,
        &mut shared,
        &mut profiles,
    );
    let mut args = vec![
        "--dry-run".to_owned(),
        "--qnum=314".to_owned(),
        "--fwmark=0x40000000".to_owned(),
    ];
    args.extend(shared);
    args.extend(profiles);
    let output = timeout(
        Duration::from_secs(4),
        Command::new(&binary)
            .args(&args)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .context("nfqws2 --dry-run не ответил вовремя")?
    .context("не удалось запустить nfqws2 --dry-run")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let snippet = stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(4)
            .collect::<Vec<_>>()
            .join("; ");
        if snippet.is_empty() {
            bail!("nfqws2 --dry-run отклонил стратегию ({})", output.status);
        }
        bail!("nfqws2 --dry-run отклонил стратегию: {snippet}");
    }
    Ok(())
}

pub fn create_custom_strategy_files(
    data_dir: &Path,
    helper_dir: &Path,
    meta: CustomStrategyMeta,
    args: &str,
) -> Result<ZapretStrategyInfo> {
    let builtins = discover_builtin_ids(data_dir);
    ensure!(
        valid_custom_slug(&meta.id, &builtins),
        "недопустимый идентификатор стратегии {:?} (требуется [a-z0-9][a-z0-9-]{{0,31}}, не совпадающий со встроенными)",
        meta.id
    );
    let parsed = validate_custom_strategy_args(args, helper_dir)?;
    let mut existing = load_custom_strategies(data_dir);
    ensure!(
        existing.len() < MAX_CUSTOM_STRATEGIES,
        "достигнут лимит пользовательских стратегий ({MAX_CUSTOM_STRATEGIES})"
    );
    ensure!(
        !existing.iter().any(|s| s.id == meta.id),
        "стратегия с идентификатором {:?} уже существует",
        meta.id
    );
    write_private_text_atomic(&custom_args_path(data_dir, &meta.id), args)?;
    existing.push(meta.clone());
    if let Err(err) = save_custom_index(data_dir, &existing) {
        let _ = fs::remove_file(custom_args_path(data_dir, &meta.id));
        return Err(err);
    }
    Ok(ZapretStrategyInfo {
        id: meta.id,
        label: meta.name.clone(),
        name: meta.name,
        description: meta.description,
        services: meta.services,
        builtin: false,
        editable: true,
        protos: derive_protos(&parsed),
        requires_connbytes: requires_connbytes(args),
        in_use_by: Vec::new(),
        blocks: parsed.blocks.len(),
        args: args.to_owned(),
    })
}

pub fn update_custom_strategy_files(
    data_dir: &Path,
    helper_dir: &Path,
    id: &str,
    name: Option<String>,
    description: Option<String>,
    services: Option<Vec<String>>,
    args: &str,
) -> Result<ZapretStrategyInfo> {
    let parsed = validate_custom_strategy_args(args, helper_dir)?;
    let mut existing = load_custom_strategies(data_dir);
    let entry = existing
        .iter_mut()
        .find(|s| s.id == id)
        .context("пользовательская стратегия не найдена")?;
    if let Some(n) = name {
        entry.name = n;
    }
    if let Some(d) = description {
        entry.description = d;
    }
    if let Some(svcs) = services {
        entry.services = svcs;
    }
    let updated = entry.clone();
    write_private_text_atomic(&custom_args_path(data_dir, id), args)?;
    save_custom_index(data_dir, &existing)?;
    Ok(ZapretStrategyInfo {
        id: updated.id,
        label: updated.name.clone(),
        name: updated.name,
        description: updated.description,
        services: updated.services,
        builtin: false,
        editable: true,
        protos: derive_protos(&parsed),
        requires_connbytes: requires_connbytes(args),
        in_use_by: Vec::new(),
        blocks: parsed.blocks.len(),
        args: args.to_owned(),
    })
}

pub fn delete_custom_strategy_files(data_dir: &Path, id: &str) -> Result<bool> {
    let mut existing = load_custom_strategies(data_dir);
    let before = existing.len();
    existing.retain(|s| s.id != id);
    if existing.len() == before {
        return Ok(false);
    }
    save_custom_index(data_dir, &existing)?;
    let _ = fs::remove_file(custom_args_path(data_dir, id));
    Ok(true)
}

pub fn read_bundle_meta(helper_dir: &Path, data_dir: &Path) -> ZapretBundleMeta {
    let bundle_path = helper_dir.join("zapret2/bundle.json");
    let raw: RawBundleJson = fs::read_to_string(&bundle_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let bundled_version = raw
        .bundled_version
        .or(raw.upstream_tag)
        .or(raw.nfqws2_version)
        .or(raw.version.clone());
    let lua_bundle_version = raw
        .lua_bundle_version
        .or(raw.lua_version)
        .or_else(|| raw.lua_compat.map(|c| format!("compat-{c}")))
        .or(raw.version);
    let fake_dir = helper_dir.join("zapret2/fake");
    let disk_blob_count = fs::read_dir(&fake_dir)
        .ok()
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    e.file_type().is_ok_and(|t| t.is_file())
                        && e.file_name().to_str().is_some_and(|n| n.ends_with(".bin"))
                })
                .count()
        })
        .unwrap_or(0);
    let blob_count = raw.blob_count.unwrap_or_else(|| {
        if !raw.blobs.is_empty() {
            raw.blobs.len()
        } else {
            disk_blob_count
        }
    });

    let bundled_bin = helper_dir.join("zapret2/bin/nfqws2");
    let resolved = resolve_nfqws2_binary(helper_dir, data_dir);
    let using_bundled_binary = resolved.as_ref().is_some_and(|p| *p == bundled_bin);

    ZapretBundleMeta {
        bundled_version,
        lua_bundle_version,
        blob_count,
        using_bundled_binary,
    }
}

pub fn parse_proc_status_rss_kb(status_text: &str) -> Option<u64> {
    status_text.lines().find_map(|line| {
        let rest = line.strip_prefix("VmRSS:")?.trim();
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })
}

pub fn compute_proc_uptime_sec(stat_text: &str, proc_uptime: &str, clk_tck: u64) -> Option<u64> {
    if clk_tck == 0 {
        return None;
    }
    let (_, after_comm) = stat_text.rsplit_once(") ")?;
    let mut fields = after_comm.split_whitespace();
    if fields.next()? == "Z" {
        return None;
    }
    // Field 22 overall = field 20 after `) `, index 18 after popping state (field 1).
    let start_ticks = fields.nth(18)?.parse::<u64>().ok()?;
    let sys_uptime = proc_uptime.split_whitespace().next()?.parse::<f64>().ok()?;
    let start_secs = start_ticks as f64 / clk_tck as f64;
    if !sys_uptime.is_finite() || sys_uptime < start_secs {
        return Some(0);
    }
    Some((sys_uptime - start_secs).floor() as u64)
}

pub fn read_process_metrics(pid: Option<u32>, proc_dir: &Path) -> ZapretProcessMetrics {
    let Some(pid) = pid else {
        return ZapretProcessMetrics::default();
    };
    let status = fs::read_to_string(proc_dir.join(format!("{pid}/status"))).ok();
    let rss_kb = status.as_deref().and_then(parse_proc_status_rss_kb);
    let stat = fs::read_to_string(proc_dir.join(format!("{pid}/stat"))).ok();
    let uptime = fs::read_to_string(proc_dir.join("uptime")).ok();
    let clk_tck = {
        #[cfg(unix)]
        {
            // SAFETY: sysconf(_SC_CLK_TCK) is always safe to call.
            let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            if v > 0 { v as u64 } else { 100 }
        }
        #[cfg(not(unix))]
        {
            100u64
        }
    };
    let uptime_sec = stat
        .as_deref()
        .zip(uptime.as_deref())
        .and_then(|(s, u)| compute_proc_uptime_sec(s, u, clk_tck));
    ZapretProcessMetrics {
        pid: Some(pid),
        rss_kb,
        uptime_sec,
    }
}

pub fn validate_probe_domain(raw: &str) -> Result<String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        crate::config::valid_domain(&domain) && domain.contains('.'),
        "укажите корректное доменное имя (например, example.com)"
    );
    ensure!(
        domain.parse::<IpAddr>().is_err(),
        "укажите доменное имя, а не IP-адрес"
    );
    for forbidden in [".local", ".localhost", ".lan", ".home.arpa", ".internal"] {
        ensure!(
            !domain.ends_with(forbidden) && domain != "localhost",
            "проверка локальных и внутренних доменов запрещена"
        );
    }
    Ok(domain)
}

pub fn validate_probe_path(raw: Option<&str>) -> Result<String> {
    let path = raw.unwrap_or("/").trim();
    if path.is_empty() {
        return Ok("/".to_owned());
    }
    ensure!(
        path.starts_with('/')
            && path.len() <= 256
            && !path
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
        "путь проверки должен начинаться с / и не содержать пробелов или управляющих символов"
    );
    Ok(path.to_owned())
}

#[allow(clippy::too_many_arguments)]
pub fn score_probe_result(
    id: String,
    status: String,
    http_status: Option<u16>,
    latency_ms: Option<u64>,
    body16k_status: String,
    body_bytes: Option<u64>,
    body_download_ms: Option<u64>,
    udp_status: String,
    message: String,
) -> ZapretProbeScore {
    let stage1_ok = status == "verified";
    let stage1_soft =
        status == "unverified" && http_status.is_some_and(|code| (200..400).contains(&code));

    let tier: u8 = if stage1_ok && body16k_status == "ok" && udp_status == "ok" {
        3
    } else if stage1_ok && matches!(body16k_status.as_str(), "ok" | "small") {
        2
    } else if stage1_ok || stage1_soft {
        1
    } else {
        0
    };

    let score: u32 = if tier == 0 {
        0
    } else {
        let mut s = u32::from(tier) * 1000;
        if body16k_status == "ok" {
            s += 200;
        } else if body16k_status == "small" {
            s += 100;
        }
        if udp_status == "ok" {
            s += 150;
        }
        let lat_bonus = 500u32.saturating_sub(latency_ms.unwrap_or(500).min(500) as u32);
        s += lat_bonus;
        if body16k_status == "ok" {
            let body_bonus =
                200u32.saturating_sub((body_download_ms.unwrap_or(2000) / 10).min(200) as u32);
            s += body_bonus;
        }
        s
    };

    ZapretProbeScore {
        id,
        status,
        zero_interruption: true,
        http_status,
        latency_ms,
        body16k_status,
        body_bytes,
        body_download_ms,
        udp_status,
        tier,
        score,
        recommended: false,
        message,
    }
}

pub fn pick_recommended(results: &mut [ZapretProbeScore]) -> Option<String> {
    let best_idx = results
        .iter()
        .enumerate()
        .filter(|(_, r)| r.tier >= 1 && r.status == "verified")
        .max_by(|(_, a), (_, b)| a.tier.cmp(&b.tier).then_with(|| a.score.cmp(&b.score)))
        .map(|(i, _)| i)?;
    results[best_idx].recommended = true;
    Some(results[best_idx].id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_block_new_parser_injects_domains_per_block_except_voice_stun() {
        let strategy = "\
# Pro multi-block Discord strategy
--lua-init=@/opt/lib/routehub/zapret2/lua/zapret-lib.lua
--lua-init=@/opt/lib/routehub/zapret2/lua/zapret-antidpi.lua
--blob=tls_google:@/opt/lib/routehub/zapret2/fake/tls_clienthello_www_google_com.bin
--filter-tcp=443
--filter-l7=tls
--payload=tls_client_hello
--lua-desync=multisplit:pos=1,midsld
--new
--filter-udp=443
--filter-l7=quic
--payload=quic_initial
--lua-desync=fake:blob=fake_default_quic:repeats=2
--new
--filter-udp=19294-19344,50000-50100
--filter-l7=discord,stun
--payload=discord_ip_discovery,stun
--lua-desync=fake:repeats=2
";
        let parsed = parse_managed_blocks(strategy).unwrap();
        assert_eq!(parsed.blocks.len(), 3);
        assert!(!is_udp_voice_stun_block(&parsed.blocks[0]));
        assert!(!is_udp_voice_stun_block(&parsed.blocks[1]));
        assert!(is_udp_voice_stun_block(&parsed.blocks[2]));

        let dir = tempfile::tempdir().unwrap();
        let lua_dir = dir.path().join("zapret2/lua");
        fs::create_dir_all(&lua_dir).unwrap();
        fs::write(lua_dir.join("zapret-lib.lua.gz"), b"gz").unwrap();
        fs::write(lua_dir.join("zapret-antidpi.lua"), b"lua").unwrap();

        let mut shared = Vec::new();
        let mut profiles = Vec::new();
        emit_blocks_for_domains(
            &parsed,
            "discord.com,discord.gg",
            dir.path(),
            None,
            &mut shared,
            &mut profiles,
        );

        assert_eq!(
            shared[0],
            format!(
                "--lua-init=@{}",
                lua_dir.join("zapret-lib.lua.gz").display()
            )
        );
        assert_eq!(
            shared[1],
            format!(
                "--lua-init=@{}",
                lua_dir.join("zapret-antidpi.lua").display()
            )
        );
        assert_eq!(
            shared[2],
            format!(
                "--blob=tls_google:@{}",
                dir.path()
                    .join("zapret2/fake/tls_clienthello_www_google_com.bin")
                    .display()
            )
        );

        // Domain hostlist must be injected into TCP block and QUIC block, NOT into voice/STUN block.
        let hostlist_count = profiles
            .iter()
            .filter(|a| *a == "--hostlist-domains=discord.com,discord.gg")
            .count();
        assert_eq!(hostlist_count, 2);
        let new_count = profiles.iter().filter(|a| *a == "--new").count();
        assert_eq!(new_count, 2);

        // Unscoped UDP block without stun/discord MUST still get --hostlist-domains!
        let unscoped = "--filter-udp=1000-2000\n--lua-desync=fake:repeats=1\n";
        let parsed_unscoped = parse_managed_blocks(unscoped).unwrap();
        assert!(!is_udp_voice_stun_block(&parsed_unscoped.blocks[0]));
    }

    #[test]
    fn custom_strategy_security_rejects_rce_path_traversal_and_forbidden_flags() {
        let dir = tempfile::tempdir().unwrap();
        let lua_dir = dir.path().join("zapret2/lua");
        let fake_dir = dir.path().join("zapret2/fake");
        fs::create_dir_all(&lua_dir).unwrap();
        fs::create_dir_all(&fake_dir).unwrap();
        fs::write(lua_dir.join("zapret-lib.lua"), b"-- ok").unwrap();
        fs::write(fake_dir.join("tls_google.bin"), b"\x16\x03\x01").unwrap();

        // Valid custom strategy with allowlisted lua, allowlisted blob, and hex blob
        let ok = "\
--lua-init=@zapret-lib.lua
--blob=tls_g:@tls_google.bin
--blob=myhex:0x1603010005
--filter-tcp=443
--filter-l7=tls
--payload=tls_client_hello
--lua-desync=multisplit:pos=midsld
";
        assert!(validate_custom_strategy_args(ok, dir.path()).is_ok());

        // Reject inline Lua RCE (missing @)
        let inline_lua = "--lua-init=os.execute('id')\n--lua-desync=fake\n";
        assert!(validate_custom_strategy_args(inline_lua, dir.path()).is_err());

        // Reject path traversal in --lua-init
        let traversal_lua =
            "--lua-init=@/opt/lib/routehub/zapret2/lua/../../etc/passwd\n--lua-desync=fake\n";
        assert!(validate_custom_strategy_args(traversal_lua, dir.path()).is_err());

        // Reject arbitrary path in --lua-init
        let arbitrary_lua = "--lua-init=@/tmp/evil.lua\n--lua-desync=fake\n";
        assert!(validate_custom_strategy_args(arbitrary_lua, dir.path()).is_err());

        // Reject path traversal in --blob
        let traversal_blob = "--blob=x:@../secret.bin\n--lua-desync=fake\n";
        assert!(validate_custom_strategy_args(traversal_blob, dir.path()).is_err());

        // Reject non-.bin in --blob
        let non_bin_blob = "--blob=x:@/etc/shadow\n--lua-desync=fake\n";
        assert!(validate_custom_strategy_args(non_bin_blob, dir.path()).is_err());

        // Reject oversized hex blob (> 2048 bytes = 4096 hex chars)
        let huge_hex = format!("--blob=x:0x{}\n--lua-desync=fake\n", "aa".repeat(2049));
        assert!(validate_custom_strategy_args(&huge_hex, dir.path()).is_err());

        // Reject shell metacharacters / NUL / CR
        for bad in [
            "--lua-desync=fake;id\n",
            "--lua-desync=fake|nc\n",
            "--lua-desync=$(whoami)\n",
            "--lua-desync=fake\r\n",
            "--lua-desync=fake\0x\n",
        ] {
            assert!(
                validate_custom_strategy_args(bad, dir.path()).is_err(),
                "must reject {bad:?}"
            );
        }

        // Reject forbidden flags
        for forbidden in [
            "--hostlist-domains=evil.com\n--lua-desync=fake\n",
            "--ipset=/tmp/ips\n--lua-desync=fake\n",
            "--debug=1\n--lua-desync=fake\n",
            "--qnum=99\n--lua-desync=fake\n",
            "--fwmark=0x1\n--lua-desync=fake\n",
            "--pidfile=/tmp/p\n--lua-desync=fake\n",
            "--daemon=1\n--lua-desync=fake\n",
            "--dry-run=1\n--lua-desync=fake\n",
            "--uid=0\n--lua-desync=fake\n",
            "--user=root\n--lua-desync=fake\n",
            "--gid=0\n--lua-desync=fake\n",
            "--writeable=/tmp\n--lua-desync=fake\n",
        ] {
            assert!(
                validate_custom_strategy_args(forbidden, dir.path()).is_err(),
                "must reject forbidden flag in {forbidden:?}"
            );
        }

        // Reject oversized strategy (> 16 KiB)
        let big = format!(
            "--lua-desync=fake\n# {}\n",
            "x".repeat(MAX_CUSTOM_STRATEGY_BYTES)
        );
        assert!(validate_custom_strategy_args(&big, dir.path()).is_err());
    }

    #[test]
    fn tiered_scorer_prefers_non_stalled_and_udp_working_strategies() {
        let mut results = vec![
            // Tier 1: verified TLS, but stalled at 16KB (fast handshake shouldn't beat non-stalled!)
            score_probe_result(
                "stalled-fast".into(),
                "verified".into(),
                Some(200),
                Some(35),
                "stalled".into(),
                Some(16384),
                Some(5000),
                "timeout".into(),
                "stalled".into(),
            ),
            // Tier 2: verified TLS + full 32KB body, UDP timed out
            score_probe_result(
                "tcp-full".into(),
                "verified".into(),
                Some(200),
                Some(120),
                "ok".into(),
                Some(32768),
                Some(310),
                "timeout".into(),
                "tcp ok".into(),
            ),
            // Tier 3: verified TLS + full 32KB body + UDP QUIC/STUN ok
            score_probe_result(
                "pro-full".into(),
                "verified".into(),
                Some(200),
                Some(180),
                "ok".into(),
                Some(32768),
                Some(400),
                "ok".into(),
                "all ok".into(),
            ),
            // Tier 0: failed
            score_probe_result(
                "failed".into(),
                "failed".into(),
                None,
                None,
                "skipped".into(),
                None,
                None,
                "skipped".into(),
                "failed".into(),
            ),
        ];

        assert_eq!(results[0].tier, 1);
        assert_eq!(results[1].tier, 2);
        assert_eq!(results[2].tier, 3);
        assert_eq!(results[3].tier, 0);
        assert_eq!(results[3].score, 0);
        assert!(results[2].score > results[1].score);
        assert!(results[1].score > results[0].score);

        let rec = pick_recommended(&mut results);
        assert_eq!(rec.as_deref(), Some("pro-full"));
        assert!(results[2].recommended);
        assert!(!results[0].recommended);
        assert!(!results[1].recommended);
    }

    #[test]
    fn validate_probe_domain_rejects_ssrf_and_invalid_inputs() {
        assert_eq!(
            validate_probe_domain("YouTube.COM.").unwrap(),
            "youtube.com"
        );
        assert_eq!(validate_probe_domain("discord.gg").unwrap(), "discord.gg");
        for bad in [
            "",
            "localhost",
            "router.local",
            "printer.lan",
            "host.home.arpa",
            "svc.internal",
            "127.0.0.1",
            "192.168.1.1",
            "::1",
            "http://example.com",
            "bad domain.com",
        ] {
            assert!(
                validate_probe_domain(bad).is_err(),
                "must reject probe domain {bad:?}"
            );
        }
    }

    #[test]
    fn proc_status_and_uptime_parsing() {
        let status = "Name:\tnfqws2\nVmPeak:\t   12000 kB\nVmRSS:\t    2840 kB\n";
        assert_eq!(parse_proc_status_rss_kb(status), Some(2840));

        // 19 fields after state: fields[0]=S, fields[1..=18]=18 zeros, fields[19]=starttime=1500
        let stat = "1234 (nfqws2) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1500 0 0";
        assert_eq!(compute_proc_uptime_sec(stat, "100.5 200.0", 100), Some(85));
    }

    #[test]
    fn all_shipped_managed_presets_parse_cleanly_as_multi_block_strategies() {
        let presets_dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../module/zapret/managed-presets");
        let mut count = 0usize;
        for entry in fs::read_dir(&presets_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("args") {
                continue;
            }
            let content = fs::read_to_string(&path).unwrap();
            let parsed = parse_managed_blocks(&content)
                .unwrap_or_else(|e| panic!("preset {} failed to parse: {e}", path.display()));
            assert!(
                !parsed.blocks.is_empty(),
                "preset {} must have >= 1 block",
                path.display()
            );
            count += 1;
        }
        assert!(count >= 6, "expected >= 6 shipped presets, found {count}");
    }

    #[test]
    fn builtin_strategy_allows_0644_and_0600_but_rejects_group_or_world_writable() {
        let dir = tempfile::tempdir().unwrap();
        let presets_dir = dir.path().join("zapret-strategies");
        fs::create_dir_all(&presets_dir).unwrap();
        let preset = presets_dir.join("youtube-2026-test.args");
        let body = "--filter-tcp=443\n--lua-desync=multisplit:pos=midsld\n";
        fs::write(&preset, body).unwrap();

        fs::set_permissions(&preset, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_builtin_strategy_args(dir.path(), "youtube", "2026-test").unwrap(),
            body
        );

        fs::set_permissions(&preset, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_builtin_strategy_args(dir.path(), "youtube", "2026-test").unwrap(),
            body
        );

        for bad_mode in [0o664, 0o646, 0o666] {
            fs::set_permissions(&preset, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                read_builtin_strategy_args(dir.path(), "youtube", "2026-test").is_err(),
                "must reject writable built-in preset mode {bad_mode:#o}"
            );
        }
    }

    #[test]
    fn bundle_meta_reads_fetch_zapret2_schema_and_bin_nfqws2_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("helpers");
        let data_dir = dir.path().join("data");
        let bin_dir = helper_dir.join("zapret2/bin");
        let fake_dir = helper_dir.join("zapret2/fake");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&fake_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        let bundled_bin = bin_dir.join("nfqws2");
        fs::write(&bundled_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bundled_bin, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            helper_dir.join("zapret2/bundle.json"),
            r#"{"upstreamTag":"v1.0.9","luaCompat":6,"binarySha256":"deadbeef","luaFiles":["zapret-lib.lua.gz"],"blobCount":10}"#,
        )
        .unwrap();

        // Shipped default zapret.conf points NFQWS=/opt/usr/bin/nfqws2 -> bundled /bin/nfqws2 MUST win.
        fs::write(
            data_dir.join("zapret.conf"),
            "ENABLED=1\nNFQWS=/opt/usr/bin/nfqws2\n",
        )
        .unwrap();

        assert_eq!(
            resolve_nfqws2_binary(&helper_dir, &data_dir).as_deref(),
            Some(bundled_bin.as_path())
        );
        let meta = read_bundle_meta(&helper_dir, &data_dir);
        assert_eq!(meta.bundled_version.as_deref(), Some("v1.0.9"));
        assert_eq!(meta.lua_bundle_version.as_deref(), Some("compat-6"));
        assert_eq!(meta.blob_count, 10);
        assert!(meta.using_bundled_binary);

        // Legacy flat zapret2/nfqws2 coexisting with bundled zapret2/bin/nfqws2 MUST NOT shadow
        // the upgraded bundled binary when zapret.conf still references the legacy flat path.
        let legacy_flat_bin = helper_dir.join("zapret2/nfqws2");
        fs::write(&legacy_flat_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&legacy_flat_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            data_dir.join("zapret.conf"),
            format!("ENABLED=1\nNFQWS={}\n", legacy_flat_bin.display()),
        )
        .unwrap();
        assert_eq!(
            resolve_nfqws2_binary(&helper_dir, &data_dir).as_deref(),
            Some(bundled_bin.as_path())
        );
        assert!(read_bundle_meta(&helper_dir, &data_dir).using_bundled_binary);

        // Explicit custom override pointing to another existing executable MUST take precedence.
        let custom_bin = dir.path().join("custom-nfqws2");
        fs::write(&custom_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&custom_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            data_dir.join("zapret.conf"),
            format!("ENABLED=1\nNFQWS={}\n", custom_bin.display()),
        )
        .unwrap();

        assert_eq!(
            resolve_nfqws2_binary(&helper_dir, &data_dir).as_deref(),
            Some(custom_bin.as_path())
        );
        let custom_meta = read_bundle_meta(&helper_dir, &data_dir);
        assert!(!custom_meta.using_bundled_binary);
    }

    #[test]
    fn generate_custom_slug_handles_cyrillic_collisions_and_empty_names() {
        let builtins = vec!["variant-1".to_owned(), "2026-autottl".to_owned()];
        let mut existing = Vec::new();

        let s1 = generate_custom_slug("Моя стратегия 2026!", &builtins, &existing);
        assert_eq!(s1, "moya-strategiya-2026");
        assert!(valid_custom_slug(&s1, &builtins));
        existing.push(s1);

        let s2 = generate_custom_slug("Моя стратегия 2026!", &builtins, &existing);
        assert_eq!(s2, "moya-strategiya-2026-2");
        assert!(valid_custom_slug(&s2, &builtins));

        let s3 = generate_custom_slug("!!!", &builtins, &existing);
        assert_eq!(s3, "custom-1");
        assert!(valid_custom_slug(&s3, &builtins));

        let s4 = generate_custom_slug("variant-1", &builtins, &existing);
        assert_eq!(s4, "custom-variant-1");
        assert!(valid_custom_slug(&s4, &builtins));
    }
}
