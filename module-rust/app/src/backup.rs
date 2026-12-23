use std::{
    fs,
    io::{Read, Write},
    num::NonZeroU32,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router, body,
    extract::{Request, State},
    http::{StatusCode, header},
    routing::post,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use ring::{aead, pbkdf2};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::task::spawn_blocking;

use crate::{
    alerts::AlertsConfig,
    auth::Auth,
    config::Plan,
    dns::Settings as DnsSettings,
    geo_cache::GeoCache,
    runtime::Settings as RuntimeSettings,
    server::{App, ServerError},
};

pub const BACKUP_FORMAT: &str = "routehub-backup";
pub const BACKUP_VERSION: u32 = 1;
pub const BUNDLE_SCHEMA_VERSION: u32 = 1;
pub const KDF_ALGORITHM: &str = "pbkdf2-hmac-sha256";
pub const KDF_ITERATIONS: u32 = 310_000;
const MIN_KDF_ITERATIONS: u32 = 100_000;
const MAX_KDF_ITERATIONS: u32 = 1_000_000;
pub const CIPHER_ALGORITHM: &str = "aes-256-gcm";
pub const COMPRESSION_ALGORITHM: &str = "gzip";
pub const MIN_PASSWORD_CHARS: usize = 8;
pub const MAX_ENCRYPTED_REQUEST_BYTES: usize = 2 << 20; // 2 MiB
pub const MAX_DECOMPRESSED_BYTES: usize = 4_718_592; // 4.5 MiB

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupKdf {
    pub alg: String,
    pub iterations: u32,
    pub salt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupEnvelope {
    pub format: String,
    pub version: u32,
    pub created_at: String,
    pub app_version: String,
    pub kdf: BackupKdf,
    pub cipher: String,
    pub nonce: String,
    pub compression: String,
    pub ciphertext: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalHeaderAad<'a> {
    format: &'a str,
    version: u32,
    created_at: &'a str,
    app_version: &'a str,
    kdf: &'a BackupKdf,
    cipher: &'a str,
    nonce: &'a str,
    compression: &'a str,
}

impl BackupEnvelope {
    fn canonical_aad(&self) -> Result<Vec<u8>> {
        let header = CanonicalHeaderAad {
            format: &self.format,
            version: self.version,
            created_at: &self.created_at,
            app_version: &self.app_version,
            kdf: &self.kdf,
            cipher: &self.cipher,
            nonce: &self.nonce,
            compression: &self.compression,
        };
        Ok(serde_json::to_vec(&header)?)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupBundle {
    pub schema_version: u32,
    pub config: Plan,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts: Option<AlertsConfig>,
}

pub fn encrypt_bundle(bundle: &BackupBundle, password: &str) -> Result<BackupEnvelope> {
    ensure!(
        password.chars().count() >= MIN_PASSWORD_CHARS,
        "пароль резервной копии должен содержать не менее {MIN_PASSWORD_CHARS} символов"
    );
    let json_bytes = serde_json::to_vec(bundle)?;
    ensure!(
        json_bytes.len() <= MAX_DECOMPRESSED_BYTES,
        "размер резервной копии превышает лимит 4.5 МиБ"
    );

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&json_bytes)?;
    let compressed = encoder.finish()?;

    encrypt_compressed_bytes(&compressed, password, KDF_ITERATIONS)
}

fn encrypt_compressed_bytes(
    compressed: &[u8],
    password: &str,
    iterations: u32,
) -> Result<BackupEnvelope> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|e| anyhow::anyhow!("нет энтропии для соли: {e}"))?;
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| anyhow::anyhow!("нет энтропии для nonce: {e}"))?;

    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iterations).context("некорректное число итераций KDF")?,
        &salt,
        password.as_bytes(),
        &mut key_bytes,
    );

    let mut envelope = BackupEnvelope {
        format: BACKUP_FORMAT.into(),
        version: BACKUP_VERSION,
        created_at: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        app_version: env!("CARGO_PKG_VERSION").into(),
        kdf: BackupKdf {
            alg: KDF_ALGORITHM.into(),
            iterations,
            salt: BASE64.encode(salt),
        },
        cipher: CIPHER_ALGORITHM.into(),
        nonce: BASE64.encode(nonce_bytes),
        compression: COMPRESSION_ALGORITHM.into(),
        ciphertext: String::new(),
    };
    let aad_bytes = envelope.canonical_aad()?;
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &key_bytes)
        .map_err(|_| anyhow::anyhow!("не удалось инициализировать ключ AES-256-GCM"))?;
    let key = aead::LessSafeKey::new(unbound);
    let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = compressed.to_vec();
    key.seal_in_place_append_tag(nonce, aead::Aad::from(&aad_bytes), &mut in_out)
        .map_err(|_| anyhow::anyhow!("ошибка шифрования резервной копии"))?;
    envelope.ciphertext = BASE64.encode(&in_out);
    Ok(envelope)
}

pub fn decrypt_bundle(envelope: &BackupEnvelope, password: &str) -> Result<BackupBundle> {
    ensure!(
        envelope.format == BACKUP_FORMAT && envelope.version == BACKUP_VERSION,
        "неподдерживаемый формат или версия файла резервной копии"
    );
    ensure!(
        envelope.kdf.alg == KDF_ALGORITHM
            && (MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&envelope.kdf.iterations),
        "неподдерживаемые параметры KDF резервной копии"
    );
    ensure!(
        envelope.cipher == CIPHER_ALGORITHM && envelope.compression == COMPRESSION_ALGORITHM,
        "неподдерживаемый шифр или сжатие резервной копии"
    );
    ensure!(
        !password.is_empty(),
        "укажите пароль для расшифровки резервной копии"
    );

    let salt = BASE64
        .decode(envelope.kdf.salt.as_bytes())
        .context("некорректная соль в заголовке резервной копии")?;
    ensure!(salt.len() == 16, "некорректная длина соли");
    let nonce_raw = BASE64
        .decode(envelope.nonce.as_bytes())
        .context("некорректный nonce в заголовке резервной копии")?;
    let nonce_bytes: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("некорректная длина nonce"))?;

    ensure!(
        envelope.ciphertext.len() <= MAX_ENCRYPTED_REQUEST_BYTES,
        "размер зашифрованных данных превышает лимит 2 МиБ"
    );
    let mut ciphertext = BASE64
        .decode(envelope.ciphertext.as_bytes())
        .context("некорректные зашифрованные данные")?;
    ensure!(
        ciphertext.len() <= MAX_ENCRYPTED_REQUEST_BYTES && ciphertext.len() >= 16,
        "некорректный размер зашифрованного блока"
    );

    let mut key_bytes = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(envelope.kdf.iterations).context("некорректное число итераций KDF")?,
        &salt,
        password.as_bytes(),
        &mut key_bytes,
    );

    let aad_bytes = envelope.canonical_aad()?;
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &key_bytes)
        .map_err(|_| anyhow::anyhow!("ошибка инициализации ключа расшифровки"))?;
    let key = aead::LessSafeKey::new(unbound);
    let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);
    let compressed = key
        .open_in_place(nonce, aead::Aad::from(&aad_bytes), &mut ciphertext)
        .map_err(|_| {
            anyhow::anyhow!("неверный пароль или повреждённый/изменённый файл резервной копии")
        })?;

    // Hard decompressed size cap BEFORE full read (blocks gzip bombs).
    let mut decoder = GzDecoder::new(&compressed[..]).take(MAX_DECOMPRESSED_BYTES as u64 + 1);
    let mut plain = Vec::new();
    decoder
        .read_to_end(&mut plain)
        .context("повреждённый сжатый архив резервной копии")?;
    ensure!(
        plain.len() <= MAX_DECOMPRESSED_BYTES,
        "распакованная резервная копия превышает безопасный лимит 4.5 МиБ"
    );

    let bundle: BackupBundle =
        serde_json::from_slice(&plain).context("некорректное содержимое резервной копии")?;
    ensure!(
        bundle.schema_version == BUNDLE_SCHEMA_VERSION,
        "неподдерживаемая версия схемы резервной копии"
    );
    Ok(bundle)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportBackupRequest {
    password: String,
    #[serde(default = "default_true")]
    include_dns: bool,
    #[serde(default = "default_true")]
    include_runtime: bool,
    #[serde(default = "default_true")]
    include_alerts: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreBackupRequest {
    backup: BackupEnvelope,
    password: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    base_revision: String,
    #[serde(default = "default_true")]
    preserve_network: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CountDiff {
    pub before: usize,
    pub after: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreDiff {
    pub profiles: CountDiff,
    pub rules: CountDiff,
    pub devices: CountDiff,
    pub exit_groups: CountDiff,
    pub subscriptions: CountDiff,
    pub dns_changed: bool,
    pub runtime_changed: bool,
    pub alerts_changed: bool,
    pub network_preserved: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreBackupResponse {
    pub ok: bool,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    pub warnings: Vec<String>,
    pub diff: RestoreDiff,
}

pub(crate) struct ValidatedRestore {
    pub plan: Plan,
    pub dns: Option<DnsSettings>,
    pub runtime: Option<RuntimeSettings>,
    pub alerts: Option<AlertsConfig>,
    pub warnings: Vec<String>,
    pub missing_geo_ids: Vec<String>,
    pub missing_hagezi: bool,
    pub diff: RestoreDiff,
}

fn disable_rules_referencing_missing_geo(plan: &mut Plan, missing_geo_ids: &[String]) -> usize {
    if missing_geo_ids.is_empty() {
        return 0;
    }
    let mut disabled = 0usize;
    for rule in &mut plan.rules {
        if !rule.disabled
            && (!rule.geo_ip.is_empty() || !rule.geo_site.is_empty())
            && missing_geo_ids.iter().any(|id| id == &rule.geo_source)
        {
            rule.disabled = true;
            disabled += 1;
        }
    }
    for device in &mut plan.devices {
        for rule in &mut device.rules {
            if !rule.disabled
                && (!rule.geo_ip.is_empty() || !rule.geo_site.is_empty())
                && missing_geo_ids.iter().any(|id| id == &rule.geo_source)
            {
                rule.disabled = true;
                disabled += 1;
            }
        }
    }
    disabled
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_restore_bundle(
    current_plan: &Plan,
    current_dns: &DnsSettings,
    current_runtime: Option<&RuntimeSettings>,
    current_alerts: &AlertsConfig,
    data_dir: &Path,
    mut bundle: BackupBundle,
    preserve_network: bool,
) -> Result<ValidatedRestore> {
    let mut warnings = Vec::new();

    if preserve_network {
        bundle
            .config
            .panel_host
            .clone_from(&current_plan.panel_host);
        bundle
            .config
            .panel_network
            .clone_from(&current_plan.panel_network);
        bundle.config.panel_port = current_plan.panel_port;
        bundle.config.socks_port = current_plan.socks_port;
        bundle.config.transparent = current_plan.transparent.clone();
    }

    // Check missing local GeoIP / GeoSite sources before normalizing.
    let geo = GeoCache::load(data_dir, &bundle.config.geo_sources)?;
    let missing_geo_ids = geo.missing_source_ids();
    if !missing_geo_ids.is_empty() {
        warnings.push(format!(
            "Локальные базы GeoIP/GeoSite отсутствуют ({}); будет запущена фоновая загрузка",
            missing_geo_ids.join(", ")
        ));
    }

    // Normalize config; if normalization fails only due to missing local geo data,
    // temporarily disable rules referencing those missing geo sources with a clear warning.
    if let Err(err) = bundle.config.normalize(&geo) {
        if !missing_geo_ids.is_empty() {
            let disabled =
                disable_rules_referencing_missing_geo(&mut bundle.config, &missing_geo_ids);
            if disabled > 0 {
                bundle.config.normalize(&geo)?;
                warnings.push(format!(
                    "Временно отключено {disabled} правил GeoIP/GeoSite до завершения фоновой загрузки баз"
                ));
            } else {
                return Err(err);
            }
        } else {
            return Err(err);
        }
    }

    // Warn on awgNative interfaces that do not exist on this router.
    for profile in &bundle.config.profiles {
        if profile.protocol == "amneziawg"
            && !profile.interface.is_empty()
            && !Path::new("/sys/class/net")
                .join(&profile.interface)
                .exists()
        {
            warnings.push(format!(
                "Интерфейс AmneziaWG {:?} для профиля {:?} не найден на этом роутере",
                profile.interface, profile.id
            ));
        }
    }

    // Validate DNS settings & warn on missing HaGeZi list without failing.
    let mut missing_hagezi = false;
    let dns = match bundle.dns {
        Some(raw_dns) => {
            let validated = raw_dns
                .validate()
                .context("некорректная секция DNS в резервной копии")?;
            if validated.adblock
                && let Some(list_id) = validated.lists.first()
            {
                let txt = data_dir.join(format!("dns-hagezi-{list_id}.txt"));
                if !txt.is_file() {
                    missing_hagezi = true;
                    warnings.push(format!(
                        "Список HaGeZi ({list_id}) отсутствует локально; будет загружен в фоне"
                    ));
                }
            }
            Some(validated)
        }
        None => None,
    };

    // Validate runtime settings against restored profiles & exit groups.
    let runtime = match bundle.runtime {
        Some(mut rt) => {
            let target_exists = |id: &str| {
                !id.is_empty()
                    && (bundle.config.profiles.iter().any(|p| p.id == id)
                        || bundle.config.exit_groups.iter().any(|g| g.id == id))
            };
            if !rt.boot.profile.is_empty() && !target_exists(&rt.boot.profile) {
                warnings.push(format!(
                    "Профиль автозапуска {:?} отсутствует в резервной копии и был сброшен",
                    rt.boot.profile
                ));
                rt.boot.profile.clear();
                rt.boot.vpn = false;
            }
            if !rt.last_profile.is_empty() && !target_exists(&rt.last_profile) {
                rt.last_profile.clear();
            }
            Some(rt)
        }
        None => None,
    };

    // Validate alerts config.
    let alerts = match bundle.alerts {
        Some(mut cfg) => {
            cfg.validate()
                .context("некорректная секция уведомлений в резервной копии")?;
            Some(cfg)
        }
        None => None,
    };

    let diff = RestoreDiff {
        profiles: CountDiff {
            before: current_plan.profiles.len(),
            after: bundle.config.profiles.len(),
        },
        rules: CountDiff {
            before: current_plan.rules.len(),
            after: bundle.config.rules.len(),
        },
        devices: CountDiff {
            before: current_plan.devices.len(),
            after: bundle.config.devices.len(),
        },
        exit_groups: CountDiff {
            before: current_plan.exit_groups.len(),
            after: bundle.config.exit_groups.len(),
        },
        subscriptions: CountDiff {
            before: current_plan.subscriptions.len(),
            after: bundle.config.subscriptions.len(),
        },
        dns_changed: dns.as_ref().is_some_and(|d| d != current_dns),
        runtime_changed: runtime.as_ref().is_some_and(|r| {
            current_runtime
                .is_none_or(|cur| serde_json::to_vec(cur).ok() != serde_json::to_vec(r).ok())
        }),
        alerts_changed: alerts.as_ref().is_some_and(|a| a != current_alerts),
        network_preserved: preserve_network,
    };

    Ok(ValidatedRestore {
        plan: bundle.config,
        dns,
        runtime,
        alerts,
        warnings,
        missing_geo_ids,
        missing_hagezi,
        diff,
    })
}

/// Snapshot of the 4 managed configuration files for atomic rollback on restore error.
pub struct FourFileSnapshot {
    entries: [(PathBuf, Option<Vec<u8>>); 4],
}

impl FourFileSnapshot {
    pub fn capture(config_path: &Path, data_dir: &Path) -> Result<Self> {
        let paths = [
            config_path.to_path_buf(),
            data_dir.join("dns.json"),
            config_path.with_file_name("runtime.json"),
            crate::alerts::alerts_path(data_dir),
        ];
        let mut entries: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::with_capacity(4);
        for path in paths {
            let bytes = match fs::read(&path) {
                Ok(data) => Some(data),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(err.into()),
            };
            entries.push((path, bytes));
        }
        Ok(Self {
            entries: entries.try_into().expect("4 entries"),
        })
    }

    pub fn restore_all(&self) -> Result<()> {
        for (path, content) in &self.entries {
            match content {
                Some(bytes) => {
                    let dir = path.parent().unwrap_or(Path::new("."));
                    let mut tmp = tempfile::Builder::new()
                        .prefix(".routehub-rollback-")
                        .tempfile_in(dir)?;
                    tmp.as_file_mut().write_all(bytes)?;
                    tmp.as_file().sync_all()?;
                    tmp.as_file()
                        .set_permissions(fs::Permissions::from_mode(0o600))?;
                    tmp.persist(path).map_err(|e| e.error)?;
                }
                None => {
                    if path.exists() {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
        Ok(())
    }
}

async fn read_auth_json<T: serde::de::DeserializeOwned>(
    app: &App,
    req: Request,
    limit: usize,
) -> Result<T, ServerError> {
    if !app.auth.can_edit()
        || !Auth::same_origin(req.headers())
        || !app.auth.authorized(req.headers())
    {
        return Err(ServerError {
            status: StatusCode::FORBIDDEN,
            message: "Доступ к управлению запрещён".into(),
        });
    }
    let media = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if media.split(';').next().map(str::trim) != Some("application/json") {
        return Err(ServerError {
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            message: "Требуется application/json".into(),
        });
    }
    let bytes = body::to_bytes(req.into_body(), limit)
        .await
        .map_err(|_| ServerError {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            message: "Размер запроса резервной копии превышает лимит".into(),
        })?;
    serde_json::from_slice(&bytes).map_err(|_| ServerError {
        status: StatusCode::BAD_REQUEST,
        message: "Некорректный JSON запроса резервной копии".into(),
    })
}

pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/backup/export", post(export_backup))
        .route("/api/backup/restore", post(restore_backup))
}

async fn export_backup(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<Json<BackupEnvelope>, ServerError> {
    let input: ExportBackupRequest = read_auth_json(&app, req, 4096).await?;
    if input.password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(ServerError {
            status: StatusCode::BAD_REQUEST,
            message: format!(
                "Пароль резервной копии должен содержать не менее {MIN_PASSWORD_CHARS} символов"
            ),
        });
    }
    let _permit = app.backup_slot.try_acquire().map_err(|_| ServerError {
        status: StatusCode::TOO_MANY_REQUESTS,
        message: "Дождитесь завершения текущей операции резервного копирования".into(),
    })?;

    let snapshot = app.snapshot();
    let dns = if input.include_dns {
        Some(app.dns_settings().await)
    } else {
        None
    };
    let runtime = if input.include_runtime {
        RuntimeSettings::load(&app.config_path).ok().flatten()
    } else {
        None
    };
    let alerts = if input.include_alerts {
        Some(app.alerts.config())
    } else {
        None
    };
    let bundle = BackupBundle {
        schema_version: BUNDLE_SCHEMA_VERSION,
        config: snapshot.plan.clone(),
        dns,
        runtime,
        alerts,
    };
    let password = input.password;
    let envelope = spawn_blocking(move || encrypt_bundle(&bundle, &password))
        .await
        .map_err(|_| ServerError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "Ошибка шифрования резервной копии".into(),
        })?
        .map_err(|err| ServerError {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: err.to_string(),
        })?;
    Ok(Json(envelope))
}

async fn restore_backup(
    State(app): State<Arc<App>>,
    req: Request,
) -> Result<Json<RestoreBackupResponse>, ServerError> {
    let input: RestoreBackupRequest =
        read_auth_json(&app, req, MAX_ENCRYPTED_REQUEST_BYTES).await?;
    let _permit = app.backup_slot.try_acquire().map_err(|_| ServerError {
        status: StatusCode::TOO_MANY_REQUESTS,
        message: "Дождитесь завершения текущей операции резервного копирования".into(),
    })?;

    let envelope = input.backup;
    let password = input.password;
    let bundle = spawn_blocking(move || decrypt_bundle(&envelope, &password))
        .await
        .map_err(|_| ServerError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "Ошибка расшифровки резервной копии".into(),
        })?
        .map_err(|err| ServerError {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: err.to_string(),
        })?;

    let current = app.snapshot();
    let current_dns = app.dns_settings().await;
    let current_runtime = RuntimeSettings::load(&app.config_path).ok().flatten();
    let current_alerts = app.alerts.config();

    let validated = validate_restore_bundle(
        &current.plan,
        &current_dns,
        current_runtime.as_ref(),
        &current_alerts,
        &app.data_dir,
        bundle,
        input.preserve_network,
    )
    .map_err(|err| ServerError {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        message: err.to_string(),
    })?;

    if input.dry_run {
        return Ok(Json(RestoreBackupResponse {
            ok: true,
            dry_run: true,
            revision: None,
            warnings: validated.warnings,
            diff: validated.diff,
        }));
    }

    if input.base_revision.is_empty() || input.base_revision != current.revision {
        return Err(ServerError {
            status: StatusCode::CONFLICT,
            message: "Правила изменились. Загрузите свежую конфигурацию".into(),
        });
    }

    let prev_dns = current_dns.clone();
    let file_snapshot =
        FourFileSnapshot::capture(&app.config_path, &app.data_dir).map_err(|err| ServerError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("Не удалось создать снимок текущих файлов: {err}"),
        })?;

    // Step 1: Atomically commit config.json + runtime.json together via Worker
    // (reconciles selected/boot profile against the incoming plan without 422 on old IDs).
    let (new_revision, rollback_state) = app
        .commit_restore(&input.base_revision, validated.plan, validated.runtime)
        .await?;

    // Step 2-3: Apply dns.json and alerts.json; rollback ALL 4 files + in-memory state on error!
    let apply_rest: Result<()> = async {
        if let Some(dns_cfg) = validated.dns {
            app.restore_dns_settings(dns_cfg)
                .await
                .map_err(|e| anyhow::anyhow!(e.message))?;
        }
        if let Some(alerts_cfg) = validated.alerts {
            app.alerts.save(alerts_cfg)?;
        }
        Ok(())
    }
    .await;

    if let Err(err) = apply_rest {
        // Atomic rollback of in-memory state + exact 4-file disk snapshot.
        // Do NOT call `app.alerts.save(...)`: `file_snapshot.restore_all()` deletes
        // `alerts.json` if it was absent prior to restore, then `reload_from_disk()`
        // syncs in-memory alerts without writing to flash.
        let _ = app.restore_dns_settings(prev_dns).await;
        let _ = file_snapshot.restore_all();
        let _ = app.rollback_restore(rollback_state).await;
        app.alerts.reload_from_disk();
        return Err(ServerError {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            message: format!("Восстановление отменено, прежние файлы восстановлены: {err}"),
        });
    }

    // Trigger background fetches for missing GeoIP/GeoSite sources & HaGeZi lists.
    if !validated.missing_geo_ids.is_empty() {
        let app_bg = Arc::clone(&app);
        let ids = validated.missing_geo_ids;
        tokio::spawn(async move {
            let _ = app_bg.refresh_geo_ids_background(ids).await;
        });
    }
    if validated.missing_hagezi {
        app.trigger_dns_blocklist_refresh();
    }

    app.diagnostics.event(
        "backup",
        "ok",
        "RouteHub",
        "Конфигурация восстановлена из резервной копии",
        json!({"warnings": validated.warnings.len()}).to_string(),
    );

    Ok(Json(RestoreBackupResponse {
        ok: true,
        dry_run: false,
        revision: Some(new_revision),
        warnings: validated.warnings,
        diff: validated.diff,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bundle() -> BackupBundle {
        let mut plan = Plan::default();
        plan.default_target = "@block".into();
        BackupBundle {
            schema_version: BUNDLE_SCHEMA_VERSION,
            config: plan,
            dns: Some(DnsSettings::fallback()),
            runtime: Some(RuntimeSettings::default()),
            alerts: Some(AlertsConfig::default()),
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_rejects_short_password_wrong_password_tampered_aad() {
        let bundle = sample_bundle();
        // Reject password shorter than 8 chars
        assert!(encrypt_bundle(&bundle, "short77").is_err());

        let envelope = encrypt_bundle(&bundle, "strong-passphrase-2026").unwrap();
        assert_eq!(envelope.format, BACKUP_FORMAT);
        assert_eq!(envelope.kdf.iterations, KDF_ITERATIONS);
        assert_eq!(envelope.cipher, CIPHER_ALGORITHM);

        // Valid decrypt roundtrip
        let decrypted = decrypt_bundle(&envelope, "strong-passphrase-2026").unwrap();
        assert_eq!(decrypted.config.default_target, "@block");
        assert_eq!(decrypted.dns, bundle.dns);

        // Wrong password fails
        assert!(decrypt_bundle(&envelope, "wrong-passphrase-2026").is_err());

        // Tampered header AAD (e.g., createdAt or appVersion modified) MUST fail auth tag!
        let mut tampered = envelope.clone();
        tampered.app_version = "9.9.9".into();
        assert!(decrypt_bundle(&tampered, "strong-passphrase-2026").is_err());

        let mut tampered_time = envelope.clone();
        tampered_time.created_at = "2000-01-01T00:00:00Z".into();
        assert!(decrypt_bundle(&tampered_time, "strong-passphrase-2026").is_err());
    }

    #[test]
    fn rejects_gzip_bomb_before_full_decompression() {
        // Compress 6 MiB of zeros (compresses to ~6 KiB — classic gzip bomb)
        let zeros = vec![0u8; 6 * 1024 * 1024];
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&zeros).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(
            compressed.len() < 32 * 1024,
            "compressed payload should be tiny"
        );

        let envelope =
            encrypt_compressed_bytes(&compressed, "bomb-password-123", MIN_KDF_ITERATIONS).unwrap();
        let err = decrypt_bundle(&envelope, "bomb-password-123")
            .err()
            .expect("gzip bomb must be rejected");
        assert!(
            err.to_string().contains("4.5"),
            "expected 4.5 MiB cap error, got: {err}"
        );
    }

    #[test]
    fn four_file_snapshot_atomically_rolls_back_all_four_files() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let dns_path = dir.path().join("dns.json");
        let runtime_path = dir.path().join("runtime.json");
        let alerts_path = crate::alerts::alerts_path(dir.path());

        fs::write(&config_path, b"orig-config").unwrap();
        fs::write(&dns_path, b"orig-dns").unwrap();
        fs::write(&runtime_path, b"orig-runtime").unwrap();
        // alerts.json did NOT exist before!

        let snap = FourFileSnapshot::capture(&config_path, dir.path()).unwrap();

        // Simulate partial writes before failure
        fs::write(&config_path, b"mutated-config").unwrap();
        fs::write(&dns_path, b"mutated-dns").unwrap();
        fs::write(&runtime_path, b"mutated-runtime").unwrap();
        fs::write(&alerts_path, b"new-alerts").unwrap();

        snap.restore_all().unwrap();

        assert_eq!(fs::read(&config_path).unwrap(), b"orig-config");
        assert_eq!(fs::read(&dns_path).unwrap(), b"orig-dns");
        assert_eq!(fs::read(&runtime_path).unwrap(), b"orig-runtime");
        assert!(
            !alerts_path.exists(),
            "alerts.json that did not exist before must be removed on rollback"
        );
    }

    #[test]
    fn dry_run_validation_preserves_network_and_warns_on_missing_hagezi() {
        let dir = tempfile::tempdir().unwrap();
        let mut current = Plan::default();
        current.panel_host = "192.168.50.1".into();
        current.panel_network = "192.168.50.0/24".into();
        current.panel_port = 18952;
        current.socks_port = 18953;

        let mut incoming_plan = Plan::default();
        incoming_plan.panel_host = "10.0.0.1".into();
        incoming_plan.panel_network = "10.0.0.0/24".into();
        incoming_plan.panel_port = 19999;
        incoming_plan.default_target = "@block".into();

        let incoming_dns = DnsSettings {
            adblock: true,
            lists: vec!["pro".into()],
            ..DnsSettings::fallback()
        };
        let bundle = BackupBundle {
            schema_version: BUNDLE_SCHEMA_VERSION,
            config: incoming_plan,
            dns: Some(incoming_dns),
            runtime: None,
            alerts: None,
        };

        let validated = validate_restore_bundle(
            &current,
            &DnsSettings::fallback(),
            None,
            &AlertsConfig::default(),
            dir.path(),
            bundle,
            true,
        )
        .unwrap();

        assert_eq!(validated.plan.panel_host, "192.168.50.1");
        assert_eq!(validated.plan.panel_port, 18952);
        assert_eq!(validated.plan.default_target, "@block");
        assert!(validated.missing_hagezi);
        assert!(
            validated.warnings.iter().any(|w| w.contains("HaGeZi")),
            "expected HaGeZi warning, got {:?}",
            validated.warnings
        );
        assert!(validated.diff.dns_changed);
        assert!(validated.diff.network_preserved);
    }
}
