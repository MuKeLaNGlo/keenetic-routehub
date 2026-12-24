use axum::{
    Json, body,
    extract::Request,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Write},
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const COOKIE: &str = "routehub_session";
const LIFE: Duration = Duration::from_secs(12 * 3600);
const ROUNDS: u32 = 600_000;
const KEY_HEADER: &str = "x-routehub-key";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandoffSession {
    pub digest: String,
    pub remaining_secs: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialFile {
    version: u8,
    salt: String,
    digest: String,
}

struct Credential {
    salt: [u8; 16],
    digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct Attempt {
    count: u8,
    in_flight: u8,
    until: Instant,
}

struct InFlightGuard<'a> {
    state: &'a Mutex<Sessions>,
    peer: IpAddr,
    active: bool,
}

impl InFlightGuard<'_> {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut state) = self.state.lock()
            && let Some(entry) = state.attempts.get_mut(&self.peer)
        {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            if entry.count == 0 && entry.in_flight == 0 {
                state.attempts.remove(&self.peer);
            }
        }
    }
}

#[derive(Default)]
struct Sessions {
    credential: Option<Credential>,
    sessions: HashMap<[u8; 32], Instant>,
    attempts: HashMap<IpAddr, Attempt>,
}

pub struct Auth {
    path: PathBuf,
    available: bool,
    key: Option<[u8; 32]>,
    state: Mutex<Sessions>,
    write_lock: Mutex<()>,
    verify_slots: tokio::sync::Semaphore,
}

fn digest(string: &str) -> [u8; 32] {
    Sha256::digest(string.as_bytes()).into()
}

fn read_credential(path: &Path) -> std::io::Result<Credential> {
    let invalid =
        || std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid panel credential");
    let file = File::open(path)?;
    let stat = file.metadata()?;
    if !stat.is_file() || stat.permissions().mode() & 0o077 != 0 || stat.len() > 1024 {
        return Err(invalid());
    }
    let disk: CredentialFile = serde_json::from_reader(file.take(1025)).map_err(|_| invalid())?;
    let salt = STANDARD
        .decode(disk.salt)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(invalid)?;
    let digest = STANDARD
        .decode(disk.digest)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(invalid)?;
    if disk.version != 1 {
        return Err(invalid());
    }
    Ok(Credential { salt, digest })
}

fn save_credential(path: &Path, value: &Credential) -> anyhow::Result<()> {
    let directory = path.parent().unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(
        file.as_file_mut(),
        &CredentialFile {
            version: 1,
            salt: STANDARD.encode(value.salt),
            digest: STANDARD.encode(value.digest),
        },
    )?;
    file.flush()?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

fn token(headers: &HeaderMap) -> Option<[u8; 32]> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .find(|(name, value)| *name == COOKIE && value.len() == 64)
        .map(|(_, value)| digest(value))
}

pub fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({"error":message}))).into_response()
}

fn session_response(status: &str, cookie: Option<String>) -> Response {
    let mut response = Json(json!({"status":status})).into_response();
    if let Some(cookie) = cookie.and_then(|s| HeaderValue::from_str(&s).ok()) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

fn hash_password(password: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut output = [0; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ROUNDS, &mut output);
    output
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct PasswordRequest {
    password: String,
    current_password: String,
    new_password: String,
}

impl Auth {
    pub fn new(path: PathBuf, initial: Option<String>) -> Self {
        let key = initial.map(|v| digest(&v));
        let (available, credential) = match read_credential(&path) {
            Ok(credential) => (true, Some(credential)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (key.is_some(), None),
            Err(_) => (false, None),
        };
        Self {
            path,
            available,
            key,
            state: Mutex::new(Sessions {
                credential,
                ..Default::default()
            }),
            write_lock: Mutex::new(()),
            verify_slots: tokio::sync::Semaphore::new(2),
        }
    }

    pub fn can_edit(&self) -> bool {
        self.key.is_some()
    }

    pub fn export_sessions(&self) -> Vec<HandoffSession> {
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        state.sessions.retain(|_, expiry| *expiry > now);
        state
            .sessions
            .iter()
            .filter_map(|(digest, expiry)| {
                let remaining = expiry.saturating_duration_since(now);
                if remaining.is_zero() {
                    return None;
                }
                let secs = remaining.as_secs().clamp(1, LIFE.as_secs());
                Some(HandoffSession {
                    digest: hex::encode(digest),
                    remaining_secs: secs,
                })
            })
            .collect()
    }

    pub fn restore_sessions(&self, entries: &[HandoffSession]) {
        if !self.available || entries.is_empty() {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let now = Instant::now();
        state.sessions.retain(|_, expiry| *expiry > now);
        for entry in entries {
            if state.sessions.len() >= 64 {
                break;
            }
            if entry.remaining_secs == 0 {
                continue;
            }
            let Ok(bytes) = hex::decode(&entry.digest) else {
                continue;
            };
            let Ok(session_digest) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                continue;
            };
            let ttl = Duration::from_secs(entry.remaining_secs.min(LIFE.as_secs()));
            let new_expiry = now + ttl;
            state
                .sessions
                .entry(session_digest)
                .and_modify(|existing| {
                    if new_expiry > *existing {
                        *existing = new_expiry;
                    }
                })
                .or_insert(new_expiry);
        }
    }

    pub fn valid(&self, headers: &HeaderMap) -> bool {
        if !self.available {
            return false;
        }
        token(headers).is_some_and(|value| {
            self.state
                .lock()
                .ok()
                .and_then(|s| s.sessions.get(&value).copied())
                .is_some_and(|expiry| expiry > Instant::now())
        })
    }

    pub fn authorized(&self, headers: &HeaderMap) -> bool {
        self.valid(headers)
            || self.key.is_some_and(|key| {
                headers
                    .get(KEY_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|candidate| bool::from(key.ct_eq(&digest(candidate))))
            })
    }

    pub fn same_origin(headers: &HeaderMap) -> bool {
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        matches!((host,origin),(Some(host),Some(origin)) if origin.strip_prefix("http://") == Some(host))
    }

    pub async fn session(self: std::sync::Arc<Self>, request: Request, peer: IpAddr) -> Response {
        if request.method() == Method::GET {
            if !self.available {
                return Json(json!({"status":"unavailable","error":"На роутере не настроен доступ к панели"})).into_response();
            }
            return session_response(
                if self.valid(request.headers()) {
                    "signed-in"
                } else {
                    "signed-out"
                },
                None,
            );
        }
        if !Self::same_origin(request.headers()) {
            return error(StatusCode::FORBIDDEN, "Запрос должен исходить из панели");
        }
        if !self.available {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "На роутере не настроен доступ к панели",
            );
        }
        let method = request.method().clone();
        let old = token(request.headers());
        if method == Method::DELETE {
            if let (Ok(mut state), Some(old)) = (self.state.lock(), old) {
                state.sessions.remove(&old);
            }
            return session_response(
                "signed-out",
                Some(format!(
                    "{COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
                )),
            );
        }
        let input = body::to_bytes(request.into_body(), 4096)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice::<PasswordRequest>(&bytes).ok());
        let Some(input) = input.filter(|p| {
            [&p.password, &p.current_password, &p.new_password]
                .iter()
                .all(|s| s.len() <= 256)
        }) else {
            return error(StatusCode::BAD_REQUEST, "Некорректный запрос пароля");
        };
        let Ok(_permit) = self.verify_slots.try_acquire() else {
            let mut response = error(
                StatusCode::TOO_MANY_REQUESTS,
                "Слишком много проверок пароля. Повторите через несколько секунд",
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            return response;
        };
        let auth = std::sync::Arc::clone(&self);
        tokio::task::spawn_blocking(move || {
            auth.authenticate(input, method == Method::PUT, old, peer)
        })
        .await
        .unwrap_or_else(|_| error(StatusCode::SERVICE_UNAVAILABLE, "Не удалось создать сессию"))
    }

    fn authenticate(
        &self,
        input: PasswordRequest,
        change: bool,
        old: Option<[u8; 32]>,
        peer: IpAddr,
    ) -> Response {
        if change
            && (input.new_password.chars().count() < 8
                || input.new_password.trim().is_empty()
                || input.current_password == input.new_password)
        {
            return error(
                StatusCode::BAD_REQUEST,
                "Укажите новый пароль длиной от 8 символов",
            );
        }
        let credential_snapshot = {
            let Ok(mut state) = self.state.lock() else {
                return error(StatusCode::SERVICE_UNAVAILABLE, "Не удалось создать сессию");
            };
            let now = Instant::now();
            state.sessions.retain(|_, expiry| *expiry > now);
            if change && !old.is_some_and(|old| state.sessions.contains_key(&old)) {
                return error(StatusCode::UNAUTHORIZED, "Войдите в панель");
            }
            state
                .attempts
                .retain(|_, attempt| attempt.until > now || attempt.in_flight > 0);
            let previous = state.attempts.get(&peer).copied();
            if previous.is_some_and(|a| a.count.saturating_add(a.in_flight) >= 6)
                || previous.is_none() && state.attempts.len() >= 128
            {
                let mut response = error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Слишком много попыток. Повторите через минуту",
                );
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                return response;
            }
            let entry = state.attempts.entry(peer).or_insert(Attempt {
                count: 0,
                in_flight: 0,
                until: now + Duration::from_secs(60),
            });
            entry.in_flight = entry.in_flight.saturating_add(1);
            state
                .credential
                .as_ref()
                .map(|credential| (credential.salt, credential.digest))
        };
        let mut in_flight_guard = InFlightGuard {
            state: &self.state,
            peer,
            active: true,
        };
        let password = if change {
            &input.current_password
        } else {
            &input.password
        };
        let verified = if let Some((salt, expected_digest)) = credential_snapshot {
            bool::from(expected_digest.ct_eq(&hash_password(password, &salt)))
        } else {
            self.key
                .is_some_and(|key| bool::from(key.ct_eq(&digest(password))))
        };
        if !verified {
            let Ok(mut state) = self.state.lock() else {
                return error(StatusCode::SERVICE_UNAVAILABLE, "Не удалось создать сессию");
            };
            let now = Instant::now();
            state
                .attempts
                .retain(|_, attempt| attempt.until > now || attempt.in_flight > 0);
            let attempt = state.attempts.entry(peer).or_insert(Attempt {
                count: 0,
                in_flight: 0,
                until: now + Duration::from_secs(60),
            });
            attempt.in_flight = attempt.in_flight.saturating_sub(1);
            attempt.count = attempt.count.saturating_add(1);
            attempt.until = now + Duration::from_secs(60);
            in_flight_guard.disarm();
            return error(StatusCode::UNAUTHORIZED, "Неверный пароль");
        }
        let next_credential = if change {
            let mut salt = [0; 16];
            if getrandom::fill(&mut salt).is_err() {
                return error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Не удалось обновить пароль",
                );
            }
            Some(Credential {
                salt,
                digest: hash_password(&input.new_password, &salt),
            })
        } else {
            None
        };
        let mut bytes = [0; 32];
        if getrandom::fill(&mut bytes).is_err() {
            return error(StatusCode::SERVICE_UNAVAILABLE, "Не удалось создать сессию");
        }
        let value = hex::encode(bytes);
        let session_digest = digest(&value);
        let _write_guard = if next_credential.is_some() {
            Some(match self.write_lock.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    return error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Не удалось обновить пароль",
                    );
                }
            })
        } else {
            None
        };
        let Ok(mut state) = self.state.lock() else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "Не удалось создать сессию");
        };
        let now = Instant::now();
        state.sessions.retain(|_, expiry| *expiry > now);
        state
            .attempts
            .retain(|_, attempt| attempt.until > now || attempt.in_flight > 0);
        let current_snapshot = state.credential.as_ref().map(|c| (c.salt, c.digest));
        if current_snapshot != credential_snapshot {
            return error(StatusCode::UNAUTHORIZED, "Войдите в панель");
        }
        if change && !old.is_some_and(|old| state.sessions.contains_key(&old)) {
            return error(StatusCode::UNAUTHORIZED, "Войдите в панель");
        }
        if next_credential.is_none()
            && state.sessions.len() >= 64
            && !old.is_some_and(|old| state.sessions.contains_key(&old))
        {
            return error(StatusCode::SERVICE_UNAVAILABLE, "Не удалось создать сессию");
        }
        if let Some(credential) = next_credential.as_ref()
            && save_credential(&self.path, credential).is_err()
        {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Не удалось сохранить пароль",
            );
        }
        state.attempts.remove(&peer);
        in_flight_guard.disarm();
        if let Some(credential) = next_credential {
            state.credential = Some(credential);
            state.sessions.clear();
        }
        if let Some(old) = old {
            state.sessions.remove(&old);
        }
        state.sessions.insert(session_digest, now + LIFE);
        session_response(
            "signed-in",
            Some(format!(
                "{COOKIE}={value}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict",
                LIFE.as_secs()
            )),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    #[test]
    fn pbkdf2_verification_does_not_hold_state_mutex() {
        let dir = tempfile::tempdir().unwrap();
        let cred_path = dir.path().join("panel-password.json");
        let salt = [7u8; 16];
        let cred = Credential {
            salt,
            digest: hash_password("correct-password-123", &salt),
        };
        save_credential(&cred_path, &cred).unwrap();
        let auth = Arc::new(Auth::new(cred_path, None));
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let auth_clone = Arc::clone(&auth);
        let handle = std::thread::spawn(move || {
            auth_clone.authenticate(
                PasswordRequest {
                    password: "correct-password-123".into(),
                    ..Default::default()
                },
                false,
                None,
                peer,
            )
        });

        let start = Instant::now();
        let mut saw_in_flight = false;
        while !handle.is_finished() {
            let guard_start = Instant::now();
            let guard = auth.state.lock().unwrap();
            let lock_wait = guard_start.elapsed();
            if guard
                .attempts
                .get(&peer)
                .is_some_and(|attempt| attempt.in_flight > 0)
            {
                saw_in_flight = true;
            }
            assert!(
                lock_wait < Duration::from_secs(1),
                "auth.state mutex was blocked for {lock_wait:?} during PBKDF2"
            );
            drop(guard);
            std::thread::sleep(Duration::from_millis(2));
            if start.elapsed() > Duration::from_secs(20) {
                break;
            }
        }
        let total_elapsed = start.elapsed();
        let response = handle.join().unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        if total_elapsed >= Duration::from_millis(50) {
            assert!(
                saw_in_flight,
                "expected to acquire auth.state mutex while PBKDF2 was in flight"
            );
        }
    }

    #[test]
    fn concurrent_login_attempts_cannot_bypass_lockout() {
        let dir = tempfile::tempdir().unwrap();
        let cred_path = dir.path().join("panel-password.json");
        let salt = [9u8; 16];
        let cred = Credential {
            salt,
            digest: hash_password("correct-password-123", &salt),
        };
        save_credential(&cred_path, &cred).unwrap();
        let auth = Arc::new(Auth::new(cred_path, None));
        let peer = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));

        let barrier = Arc::new(std::sync::Barrier::new(10));
        let handles: Vec<_> = (0..10)
            .map(|_| {
                let auth = Arc::clone(&auth);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    auth.authenticate(
                        PasswordRequest {
                            password: "wrong-password-123".into(),
                            ..Default::default()
                        },
                        false,
                        None,
                        peer,
                    )
                    .status()
                })
            })
            .collect();

        let statuses: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let unauthorized = statuses
            .iter()
            .filter(|s| **s == StatusCode::UNAUTHORIZED)
            .count();
        let throttled = statuses
            .iter()
            .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
            .count();
        assert_eq!(unauthorized, 6);
        assert_eq!(throttled, 4);
    }

    #[test]
    fn revoked_session_during_password_change_does_not_overwrite_credential_file() {
        let dir = tempfile::tempdir().unwrap();
        let cred_path = dir.path().join("panel-password.json");
        let salt = [5u8; 16];
        let old_digest = hash_password("old-password-123", &salt);
        let cred = Credential {
            salt,
            digest: old_digest,
        };
        save_credential(&cred_path, &cred).unwrap();
        let auth = Arc::new(Auth::new(cred_path.clone(), None));
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let session_id = [42u8; 32];
        {
            let mut state = auth.state.lock().unwrap();
            state
                .sessions
                .insert(session_id, Instant::now() + Duration::from_secs(600));
        }

        let auth_clone = Arc::clone(&auth);
        let handle = std::thread::spawn(move || {
            auth_clone.authenticate(
                PasswordRequest {
                    current_password: "old-password-123".into(),
                    new_password: "new-password-456".into(),
                    ..Default::default()
                },
                true,
                Some(session_id),
                peer,
            )
        });

        // Wait until the worker enters PBKDF2 (in_flight == 1), then revoke its session.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            {
                let mut state = auth.state.lock().unwrap();
                if state
                    .attempts
                    .get(&peer)
                    .is_some_and(|attempt| attempt.in_flight > 0)
                {
                    state.sessions.remove(&session_id);
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for in-flight password check"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        let response = handle.join().unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let disk = read_credential(&cred_path).unwrap();
        assert_eq!(disk.digest, old_digest);
        let state = auth.state.lock().unwrap();
        assert_eq!(state.credential.as_ref().unwrap().digest, old_digest);
    }

    #[tokio::test]
    async fn session_semaphore_rejects_excess_concurrent_pbkdf2_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let cred_path = dir.path().join("panel-password.json");
        let salt = [11u8; 16];
        let cred = Credential {
            salt,
            digest: hash_password("correct-password-123", &salt),
        };
        save_credential(&cred_path, &cred).unwrap();
        let auth = Arc::new(Auth::new(cred_path, None));

        let build_req = || {
            Request::builder()
                .method(Method::POST)
                .header(header::HOST, "127.0.0.1:18952")
                .header(header::ORIGIN, "http://127.0.0.1:18952")
                .body(body::Body::from(r#"{"password":"wrong-password-123"}"#))
                .unwrap()
        };

        let (r1, r2, r3, r4) = tokio::join!(
            Arc::clone(&auth).session(build_req(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            Arc::clone(&auth).session(build_req(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11))),
            Arc::clone(&auth).session(build_req(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12))),
            Arc::clone(&auth).session(build_req(), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 13))),
        );
        let statuses = [r1.status(), r2.status(), r3.status(), r4.status()];
        assert_eq!(
            statuses
                .iter()
                .filter(|s| **s == StatusCode::UNAUTHORIZED)
                .count(),
            2
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
                .count(),
            2
        );
    }

    #[test]
    fn export_and_restore_sessions_preserves_valid_and_skips_expired() {
        let dir = tempfile::tempdir().unwrap();
        let cred_path = dir.path().join("panel-password.json");
        let salt = [3u8; 16];
        let cred = Credential {
            salt,
            digest: hash_password("correct-password-123", &salt),
        };
        save_credential(&cred_path, &cred).unwrap();

        let auth1 = Auth::new(cred_path.clone(), None);
        let valid_cookie = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let expired_cookie = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        {
            let mut state = auth1.state.lock().unwrap();
            state.sessions.insert(
                digest(valid_cookie),
                Instant::now() + Duration::from_secs(1200),
            );
            state.sessions.insert(
                digest(expired_cookie),
                Instant::now() - Duration::from_secs(10),
            );
        }

        let exported = auth1.export_sessions();
        assert_eq!(exported.len(), 1);
        assert!(exported[0].remaining_secs > 0 && exported[0].remaining_secs <= 1200);

        let auth2 = Auth::new(cred_path, None);
        auth2.restore_sessions(&exported);

        let mut valid_headers = HeaderMap::new();
        valid_headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{COOKIE}={valid_cookie}")).unwrap(),
        );
        assert!(auth2.valid(&valid_headers));

        let mut expired_headers = HeaderMap::new();
        expired_headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{COOKIE}={expired_cookie}")).unwrap(),
        );
        assert!(!auth2.valid(&expired_headers));
    }
}
