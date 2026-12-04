//! Attest the loopback runtime using the same challenge as the existing desktop and CLI.
use crate::http_wire::{read_bounded_body, read_response_head, response_framing};
use crate::platform::{constant_time_eq, hex_decode_lower, open_regular_key_file, random_hex};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

pub(crate) const CHALLENGE: &str = "x-opencodex-attestation-challenge";
pub(crate) const PROOF: &str = "x-opencodex-attestation-proof";

pub(crate) fn random_challenge() -> Result<String, String> {
    Ok(
        URL_SAFE_NO_PAD
            .encode(hex_decode_lower(&random_hex(32)?).ok_or("random challenge failed")?),
    )
}
pub(crate) fn is_nonce(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-'))
}
pub(crate) fn proof(secret: &str, challenge: &str, pid: u32, port: u16) -> Option<String> {
    if !is_nonce(secret) || !is_nonce(challenge) || pid == 0 || port == 0 {
        return None;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(format!("opencodex-local-management-v1\n{challenge}\n{pid}\n{port}").as_bytes());
    Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct RuntimeRecord {
    hostname: String,
    pid: u32,
    port: u16,
    attestation_secret: String,
    serving_generation: Option<String>,
    restart_owner: Option<String>,
    #[cfg(target_os = "macos")]
    launchd_label: Option<String>,
    #[serde(default)]
    native_client: bool,
    owner_scope: Option<serde_json::Value>,
    client_link_owner: Option<String>,
    client_stopping: Option<bool>,
    client_stop_requested: Option<bool>,
}
fn record(path: &Path) -> Result<RuntimeRecord, String> {
    let file = open_regular_key_file(path).map_err(|_| "runtime record unavailable")?;
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "runtime record unreadable")?;
    if bytes.len() > 65536 {
        return Err("runtime record too large".into());
    }
    serde_json::from_slice(&bytes).map_err(|_| "runtime record malformed".into())
}
#[cfg(unix)]
pub(crate) fn belongs_to(path: &Path, pid: u32, secret: &str, generation: &str) -> bool {
    record(path).is_ok_and(|r| {
        r.pid == pid
            && r.attestation_secret == secret
            && r.serving_generation.as_deref() == Some(generation)
    })
}

#[cfg(unix)]
pub(crate) fn serving(path: &Path, secret: &str, generation: &str) -> bool {
    record(path).is_ok_and(|r| {
        r.native_client
            && r.pid == std::process::id()
            && r.attestation_secret == secret
            && r.serving_generation.as_deref() == Some(generation)
            && r.client_stopping != Some(true)
            && r.client_stop_requested.is_none()
    })
}

#[cfg(unix)]
pub(crate) fn recoverable_owner(
    runtime: &Path,
    pid_file: &Path,
    port: u16,
    link_owner: &str,
    scope: &serde_json::Value,
) -> bool {
    let Ok(r) = record(runtime) else { return false };
    if !r.native_client
        || r.hostname != "127.0.0.1"
        || !is_nonce(&r.attestation_secret)
        || r.pid == 0
        || r.pid > i32::MAX as u32
        || r.port != port
        || r.client_stopping == Some(true)
        || r.client_stop_requested.is_some()
        || !r
            .serving_generation
            .as_deref()
            .is_some_and(crate::relay_auth::is_valid_hex64)
        || r.owner_scope.as_ref() != Some(scope)
        || r.client_link_owner.as_deref() != Some(link_owner)
        || crate::platform::process_is_alive(r.pid)
    {
        return false;
    }
    match std::fs::symlink_metadata(pid_file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Ok(_) => open_regular_key_file(pid_file).is_ok_and(|f| {
            let mut bytes = Vec::new();
            f.take(32).read_to_end(&mut bytes).is_ok() && bytes == r.pid.to_string().as_bytes()
        }),
        _ => false,
    }
}

#[cfg(unix)]
pub(crate) fn mark_stopping(home: &Path, secret: &str, generation: &str) -> Result<(), String> {
    let until = std::time::Instant::now() + Duration::from_millis(950);
    let _config = loop {
        match crate::mutation_lock::MutationLock::config(home) {
            Ok(guard) => break guard,
            Err(error)
                if error == "another writer holds the mutation lock"
                    && std::time::Instant::now() < until =>
            {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(error) => return Err(error),
        }
    };
    let path = home.join("runtime-port.json");
    if !belongs_to(&path, std::process::id(), secret, generation) {
        return Err("runtime ownership changed".into());
    }
    let mut bytes = Vec::new();
    open_regular_key_file(&path)?
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "runtime record unreadable")?;
    if bytes.len() > 65536 {
        return Err("runtime record too large".into());
    }
    let mut value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid runtime record")?;
    value["clientStopping"] = true.into();
    crate::platform::write_private_atomic(&path, &serde_json::to_vec(&value).unwrap())
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Health {
    service: String,
    role: String,
    version: String,
    pub(crate) pid: u32,
    pub(crate) port: u16,
    #[serde(skip)]
    pub(crate) link_owner: Option<String>,
    uptime: f64,
    #[serde(default, rename = "startedAt", skip_serializing)]
    started_at: Option<String>,
}
#[cfg(target_os = "macos")]
pub(crate) fn matches_launchd(home: &Path, health: &Health, label: &str, owner: &str) -> bool {
    record(&home.join("runtime-port.json")).is_ok_and(|r| {
        r.native_client
            && r.pid == health.pid
            && r.port == health.port
            && r.restart_owner.as_deref() == Some("service-manager")
            && r.launchd_label.as_deref() == Some(label)
            && r.client_link_owner.as_deref() == Some(owner)
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn tunnel_owner(
    home: &Path,
    identity: &str,
    port: u16,
    deadline: Instant,
) -> Result<u32, String> {
    let path = home.join("runtime-port.json");
    let r = record(&path)?;
    if !r.native_client
        || r.port != port
        || r.client_link_owner.as_deref() != Some(identity)
        || r.client_stopping == Some(true)
        || r.client_stop_requested.is_some()
    {
        return Err("runtime does not own this SSH link".into());
    }
    let live = observe_until(home, deadline)?;
    if live.pid != r.pid || record(&path)? != r {
        return Err("SSH link owner changed".into());
    }
    Ok(r.pid)
}

pub(crate) fn observe(home: &Path) -> Result<Health, String> {
    observe_until(home, Instant::now() + Duration::from_secs(2))
}
pub(crate) fn observe_until(home: &Path, deadline: Instant) -> Result<Health, String> {
    let path = home.join("runtime-port.json");
    let owner = record(&path)?;
    let challenge = random_challenge()?;
    let expected = proof(&owner.attestation_secret, &challenge, owner.pid, owner.port)
        .ok_or("invalid local runtime identity")?;
    if owner.hostname != "127.0.0.1" {
        return Err("Remote Link runtime must be loopback".into());
    }
    let (mut conn, addr) = connect(owner.port, deadline)?;
    write!(conn,"GET /healthz HTTP/1.1\r\nHost: {addr}\r\n{CHALLENGE}: {challenge}\r\nConnection: close\r\n\r\n").map_err(|_| "runtime probe write failed")?;
    let mut reader = bounded(conn, deadline);
    let head = read_response_head(&mut reader).map_err(|_| "invalid runtime response")?;
    let mut proofs = head
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(PROOF));
    if head.status != 200
        || !proofs
            .next()
            .is_some_and(|(_, v)| constant_time_eq(v.as_bytes(), expected.as_bytes()))
        || proofs.next().is_some()
    {
        return Err("runtime attestation failed".into());
    }
    let framing = response_framing(head.status, "GET", &head.headers)
        .map_err(|_| "invalid health framing")?;
    let bytes =
        read_bounded_body(&mut reader, framing, 65536).map_err(|_| "invalid health response")?;
    let mut health: Health =
        serde_json::from_slice(&bytes).map_err(|_| "invalid health document")?;
    #[cfg(unix)]
    let standalone = owner.native_client
        && health.role == "standalone"
        && owner.client_link_owner.as_deref()
            == Some(&crate::managed_link::standalone_identity(home, owner.port)?);
    #[cfg(not(unix))]
    let standalone = false;
    if health.pid != owner.pid
        || health.port != owner.port
        || (health.role != "client" && !standalone)
        || health.service != "opencodex"
        || record(&path)? != owner
    {
        return Err("runtime ownership changed".into());
    }
    health.link_owner = owner.client_link_owner;
    Ok(health)
}

fn connect(port: u16, deadline: Instant) -> Result<(TcpStream, SocketAddr), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let conn =
        TcpStream::connect_timeout(&addr, deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| "runtime unreachable")?;
    conn.set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))
        .map_err(|_| "runtime probe timeout")?;
    Ok((conn, addr))
}
fn bounded(conn: TcpStream, deadline: Instant) -> BufReader<crate::relay::DeadlineStream> {
    BufReader::new(crate::relay::DeadlineStream::new(
        conn,
        Some(deadline),
        Duration::from_secs(2),
    ))
}
pub(crate) fn readiness(home: &Path, live: &Health, deadline: Instant) -> Option<&'static str> {
    ready_document(home, live, deadline).map(|(status, _)| status)
}

fn ready_document(
    home: &Path,
    live: &Health,
    deadline: Instant,
) -> Option<(&'static str, serde_json::Value)> {
    let path = home.join("runtime-port.json");
    let owner = record(&path).ok()?;
    if owner.port != live.port || owner.pid != live.pid {
        return None;
    }
    let (mut conn, addr) = connect(live.port, deadline).ok()?;
    write!(
        conn,
        "GET /readyz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut reader = bounded(conn, deadline);
    let head = read_response_head(&mut reader).ok()?;
    let framing = response_framing(head.status, "GET", &head.headers).ok()?;
    let bytes = read_bounded_body(&mut reader, framing, 65536).ok()?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    if doc["service"] != "opencodex"
        || !doc["version"].as_str().is_some_and(|s| !s.is_empty())
        || !doc["uptime"]
            .as_f64()
            .is_some_and(|n| n.is_finite() && n >= 0.0)
        || doc["port"] != live.port
        || doc["pid"] != live.pid
        || record(&path).ok()? != owner
    {
        return None;
    }
    let status = match (head.status, doc["status"].as_str()?) {
        (200, "ready") => Some("ready"),
        (503, "pending") => Some("pending"),
        (503, "failed") => Some("failed"),
        _ => None,
    }?;
    Some((status, doc))
}

pub(crate) fn link_tunnel(home: &Path, port: u16) -> serde_json::Value {
    use serde_json::json;
    let Ok(live) = observe(home) else {
        return json!({"state":"unknown","reason":"runtime_not_running"});
    };
    if live.port != port {
        return json!({"state":"unknown","reason":"runtime_not_running"});
    }
    let started = Instant::now();
    for attempt in 0..2 {
        if let Some((status, doc)) =
            ready_document(home, &live, Instant::now() + Duration::from_secs(2))
        {
            match (
                status,
                doc["link"]["state"].as_str(),
                doc["link"]["reason"].as_str(),
            ) {
                ("ready", Some("available"), _) => return json!({"state":"up"}),
                ("failed" | "pending", Some("unavailable"), Some("link_unverified"))
                    if attempt == 0 =>
                {
                    std::thread::sleep(
                        (started + Duration::from_millis(5250))
                            .saturating_duration_since(Instant::now()),
                    );
                    continue;
                }
                ("failed" | "pending", Some("unavailable"), Some("link_unverified")) => {
                    return json!({"state":"unknown","reason":"link_unverified"});
                }
                (
                    "failed" | "pending",
                    Some("unavailable"),
                    Some(
                        reason @ ("tunnel_idle"
                        | "tunnel_connecting"
                        | "tunnel_failed"
                        | "tunnel_unavailable"
                        | "sidecar_invalid"
                        | "home_unreachable"
                        | "home_unauthorized"
                        | "link_auth_failed"
                        | "link_credential_unavailable"
                        | "client_state_changed"),
                    ),
                ) => return json!({"state":"down","reason":reason}),
                _ => {}
            }
        }
        break;
    }
    json!({"state":"unknown","reason":"runtime_unreadable"})
}

#[cfg(unix)]
pub(crate) fn shutdown_key(secret: &str) -> crate::platform::SecretString {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(b"opencodex-native-client-stop-v1");
    crate::platform::hex_encode(&mac.finalize().into_bytes()[..24]).into()
}

#[cfg(unix)]
pub(crate) fn stop(home: &Path) -> Result<(), String> {
    let path = home.join("runtime-port.json");
    let target = record(&path)?;
    stop_target(home, &target, false, || Ok(()))
}

#[cfg(target_os = "macos")]
pub(crate) fn drain_launchd(
    home: &Path,
    pid: u32,
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let target = record(&home.join("runtime-port.json"))?;
    if target.pid != pid || target.restart_owner.as_deref() != Some("service-manager") {
        return Err("launchd runtime owner changed before draining".into());
    }
    stop_target(home, &target, true, guard)
}

#[cfg(unix)]
fn stop_target(
    home: &Path,
    target: &RuntimeRecord,
    drain: bool,
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let path = home.join("runtime-port.json");
    if !target.native_client {
        return Err("recorded owner is not a standalone Rust client".into());
    }
    observe(home)?;
    guard()?;
    if &record(&path)? != target
        || !crate::daemon::send_shutdown(
            target.port,
            &shutdown_key(&target.attestation_secret),
            drain,
        )
    {
        return Err("native runtime refused shutdown".into());
    }
    let until = Instant::now()
        + Duration::from_secs(5)
        + if drain {
            crate::daemon::CLIENT_RESTART_DRAIN
        } else {
            Duration::ZERO
        };
    loop {
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Ok(_)
                if !belongs_to(
                    &path,
                    target.pid,
                    &target.attestation_secret,
                    target.serving_generation.as_deref().unwrap_or(""),
                ) =>
            {
                if drain && target.restart_owner.as_deref() == Some("service-manager") {
                    return Ok(());
                }
                return Err("a new owner appeared during stop".into());
            }
            Err(_) => return Err("could not verify runtime cleanup".into()),
            _ => {}
        }
        if std::time::Instant::now() >= until {
            return Err("native runtime cleanup timed out".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(unix)]
pub(crate) fn restart_after_apply(
    home: &Path,
    conn: &crate::managed_link::HomeRead<'_>,
    expected: Option<&str>,
) -> Result<(), String> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let Some(applied) = crate::managed_settings::record(home, conn.link_id()) else {
        return Ok(());
    };
    conn.verify()?;
    let (handoff, identity, _) = crate::managed_link::foreground_projection(home)?;
    if handoff.link_id != conn.link_id() || handoff.listen_port != conn.listen_port {
        return Err("Link changed after settings apply".into());
    }
    restart_live(
        home,
        handoff.listen_port,
        &identity,
        expected,
        Restart::AfterApply(applied.applied_ms),
        || conn.verify(),
    )
}

#[cfg(unix)]
pub(crate) fn restart(home: &Path) -> Result<(), String> {
    restart_local(home, Restart::Runtime)
}

#[cfg(target_os = "macos")]
pub(crate) fn restart_service(home: &Path) -> Result<(), String> {
    restart_local(home, Restart::Service)
}

#[cfg(unix)]
fn restart_local(home: &Path, reason: Restart) -> Result<(), String> {
    let _apply = crate::mutation_lock::MutationLock::link_apply(home)?;
    let projection = || -> Result<(u16, String), String> {
        if let Some(port) = crate::managed_link::standalone_port(home)? {
            return Ok((port, crate::managed_link::standalone_identity(home, port)?));
        }
        let (handoff, identity, _) = crate::managed_link::foreground_projection(home)?;
        Ok((handoff.listen_port, identity))
    };
    let (port, identity) = projection()?;
    let Some(expected) = crate::catalog_sync::runtime(home, port)? else {
        return match reason {
            Restart::Runtime if identity.starts_with("standalone:") => {
                crate::managed_start::ensure_bound(home, port, Some(&identity)).map(|_| ())
            }
            Restart::Runtime => crate::managed_start::command(home),
            _ => Err("no running service to restart".into()),
        };
    };
    let verify = || {
        let (now, owner) = projection()?;
        if now != port || owner != identity {
            return Err("connection changed during restart".into());
        }
        Ok(())
    };
    restart_live(home, port, &identity, &expected, reason, verify)
}

#[cfg(unix)]
enum Restart {
    Runtime,
    #[cfg(target_os = "macos")]
    Service,
    AfterApply(i64),
}

#[cfg(unix)]
fn restart_live(
    home: &Path,
    port: u16,
    identity: &str,
    expected: &str,
    reason: Restart,
    verify: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let applied_after = match reason {
        Restart::AfterApply(ms) => Some(ms),
        _ => None,
    };
    let guard = || {
        verify()?;
        if crate::catalog_sync::runtime(home, port)?.as_deref() != Some(expected) {
            return Err("runtime owner changed after settings apply".into());
        }
        Ok(())
    };
    guard()?;
    let started = |h: &Health| {
        h.started_at
            .as_ref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|v| v.timestamp_millis())
    };
    let live = observe(home)?;
    if applied_after.is_some_and(|a| started(&live).is_some_and(|t| t >= a)) {
        return Ok(());
    }
    let target = record(&home.join("runtime-port.json"))?;
    #[cfg(target_os = "macos")]
    if matches!(reason, Restart::Service)
        && target.restart_owner.as_deref() != Some("service-manager")
    {
        return Err("the running relay is not owned by launchd".into());
    }
    let prior_standalone = live.role == "standalone"
        && target.client_link_owner.as_deref()
            == Some(&crate::managed_link::standalone_identity(home, port)?);
    if target.port != port
        || target.pid != live.pid
        || !target.native_client
        || (!prior_standalone && target.client_link_owner.as_deref() != Some(identity))
    {
        return Err("the live runtime requires its owning service to restart".into());
    }
    crate::service_owner::restart_owner(home)?;
    let new = match target.restart_owner.as_deref() {
        Some("none") => {
            stop_target(home, &target, true, guard)?;
            verify()?;
            crate::managed_start::ensure_bound(home, port, Some(identity))?
        }
        #[cfg(target_os = "macos")]
        Some("service-manager") => {
            let job = crate::launchd::Job::find(live.pid, target.launchd_label.as_deref())?;
            stop_target(home, &target, true, || {
                guard()?;
                job.verify_owner()
            })?;
            job.start_replacement(home, &verify)?
        }
        _ if applied_after.is_some() => {
            eprintln!("Settings applied. Runtime restart is deferred to its supervisor.");
            return Ok(());
        }
        _ => return Err("runtime restart is owned by its supervisor".into()),
    };
    verify()?;
    let replacement = record(&home.join("runtime-port.json"))?;
    if replacement.pid != new.pid
        || new.port != port
        || replacement.port != port
        || !replacement.native_client
        || replacement.client_link_owner.as_deref() != Some(identity)
        || replacement.restart_owner != target.restart_owner
        || replacement.serving_generation == target.serving_generation
    {
        return Err("replacement runtime did not attest the same Link".into());
    }
    if new.pid == live.pid || applied_after.is_some_and(|a| started(&new).is_none_or(|t| t < a)) {
        return Err("replacement runtime did not attest a start after settings apply".into());
    }
    Ok(())
}
