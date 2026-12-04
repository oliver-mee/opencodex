use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::OCX_PROTOCOL_COMPAT_VERSION;
use crate::http_wire::{
    BodyFraming, FramingError, HUB_RELAY_RESPONSE_BODY_MAX_BYTES, HttpRequestHead,
    HttpResponseHead, LINK_RELAY_BODY_MAX_BYTES, is_sse_headers, read_bounded_body,
    read_request_head, read_response_head, response_framing, sanitize_response_headers,
    stream_upstream_to_chunked_client, validate_and_sanitize_request_headers, write_json_response,
};
use crate::journal::validate_existing_journal_paths;
use crate::parity::LinkChildParityReport;
use crate::platform::{
    FileLock, SecretBytes, constant_time_eq, format_iso8601_utc, now_epoch_ms, random_hex,
};
use crate::relay_auth::{
    LINK_RELAY_AUTH_PATH, LINK_RELAY_AUTH_VERSION, LINK_RELAY_CONNECTION_HEADER,
    LINK_RELAY_CONNECTION_PROOF_HEADER, LINK_RELAY_PROBE_HEADER, LINK_RELAY_PROOF_HEADER,
    LINK_RELAY_SESSION_HEADER, compute_child_shutdown_proof, compute_connection_proof,
    create_relay_challenge, is_valid_connection_generation, relay_proof_matches,
};
use crate::routes::{RelayAuthKind, RouteDecision, classify_child_ingress};
use crate::state::{
    ChildPaths, ChildStateV1, StateReadOutcome, read_child_state, read_verified_link_key,
};

const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole-request bound for one-shot Home calls made by lifecycle commands.
pub(crate) const FETCH_DEADLINE: Duration = Duration::from_secs(60);
/// Whole-request bound for a parity report; per-read timeouts alone never end a trickle.
const PARITY_DEADLINE: Duration = Duration::from_secs(10);
const FETCH_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Per-read and per-write timeout for a control connection handled while every worker is busy.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(1);
/// Deadline for every request head a control connection reads, so a sender that trickles
/// bytes inside `CONTROL_TIMEOUT` still releases its control slot.
const CONTROL_DEADLINE: Duration = Duration::from_secs(2);
/// Connect bound for a request that shutdown can cancel: a socket can be registered for
/// cancellation only once connected, so this bounds how long shutdown can wait on a connect.
const CANCELLABLE_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const HEADER_AND_SSE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_CONCURRENT_WORKERS: usize = 32;
const MAX_CONTROL_CONNECTIONS: usize = 256;
const PEER_FEATURES: &str = "relay-auth/2,link-management-relay,link-peer-report/1";

#[derive(Debug)]
pub enum UpstreamError {
    HomeUnreachable(String),
    RelayAuthFailed(String),
    RelayAuthTimedOut,
    ResponseHeadersTooLarge,
    ResponseBodyTooLarge,
    BadUpstreamResponse(String),
}

pub struct RelayCredentials {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub tunnel: Option<Arc<dyn crate::ssh_tunnel::Connector>>,
    pub api_key_id: String,
    pub link_id: String,
    pub token_fingerprint: String,
    pub raw_token: SecretBytes,
}

/// Upstream socket reader that enforces an optional whole-request deadline: each read is
/// bounded by the time left, so a peer trickling bytes cannot extend the request.
pub struct DeadlineStream {
    stream: TcpStream,
    deadline: Option<Instant>,
    per_read: Duration,
}

impl DeadlineStream {
    pub(crate) fn new(stream: TcpStream, deadline: Option<Instant>, per_read: Duration) -> Self {
        Self {
            stream,
            deadline,
            per_read,
        }
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.stream
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(deadline) = self.deadline {
            let now = Instant::now();
            if now >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "request deadline exceeded",
                ));
            }
            let wait = (deadline - now)
                .min(self.per_read)
                .max(Duration::from_millis(1));
            self.stream.set_read_timeout(Some(wait))?;
        }
        self.stream.read(buf)
    }
}

/// Holds the socket of an in-flight request so another thread can abort it. Registration
/// and cancellation share one mutex, so a request either sees the cancellation before it
/// registers or is registered when cancellation shuts its socket down.
#[derive(Default)]
pub struct CancelSlot {
    inner: Mutex<(bool, Option<TcpStream>)>,
}

impl CancelSlot {
    fn register(&self, stream: &TcpStream) -> Result<(), UpstreamError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.0 {
            return Err(UpstreamError::HomeUnreachable(
                "request cancelled by shutdown".to_owned(),
            ));
        }
        guard.1 =
            Some(stream.try_clone().map_err(|e| {
                UpstreamError::HomeUnreachable(format!("socket clone failed: {e}"))
            })?);
        Ok(())
    }

    fn is_cancelled(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).0
    }

    fn clear(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).1 = None;
    }

    /// Abort the registered request, if any, and refuse every later registration.
    pub fn cancel(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = true;
        if let Some(stream) = guard.1.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

/// Bounds for one upstream request.
#[derive(Clone, Copy)]
pub struct RequestLimits<'a> {
    pub deadline: Option<Instant>,
    pub cancel: Option<&'a CancelSlot>,
}

impl RequestLimits<'_> {
    fn remaining(&self, cap: Duration) -> Result<Duration, UpstreamError> {
        if self.cancel.is_some_and(CancelSlot::is_cancelled) {
            return Err(UpstreamError::HomeUnreachable(
                "request cancelled by shutdown".to_owned(),
            ));
        }
        match self.deadline {
            None => Ok(cap),
            Some(deadline) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    Err(UpstreamError::HomeUnreachable(
                        "request deadline exceeded".to_owned(),
                    ))
                } else {
                    Ok(left.min(cap))
                }
            }
        }
    }
}

/// A writer whose next write call can be given its own timeout.
pub(crate) trait TimedWrite: Write {
    fn set_write_timeout_left(&mut self, left: Duration) -> std::io::Result<()>;
}

impl TimedWrite for TcpStream {
    fn set_write_timeout_left(&mut self, left: Duration) -> std::io::Result<()> {
        self.set_write_timeout(Some(left))
    }
}

/// Write all of `buf` before `deadline`: every write call gets only the time left (at most `cap`), so
/// a peer draining a little at a time cannot stretch the whole write past the deadline.
pub(crate) fn write_all_before<W: TimedWrite>(
    w: &mut W,
    mut buf: &[u8],
    deadline: Instant,
    cap: Duration,
    now: &dyn Fn() -> Instant,
) -> std::io::Result<()> {
    while !buf.is_empty() {
        let left = deadline.saturating_duration_since(now()).min(cap);
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "write deadline exceeded",
            ));
        }
        w.set_write_timeout_left(left)?;
        match w.write(buf) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    w.flush()
}

pub struct AuthenticatedUpstream {
    pub reader: BufReader<DeadlineStream>,
    pub writer: TcpStream,
    pub nonce: String,
    pub connection_generation: Option<String>,
    /// Whether this very answer named the link WebSocket as on (verified; link_ws_advert).
    pub link_ws_on: bool,
    request_zstd: bool,
    preflight_seq: u64,
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Opens ONE `TcpStream` to `127.0.0.1:<tunnel_port>`, runs the v2 HMAC challenge/proof,
/// and returns that exact same `TcpStream` ready to transmit one bound data request.
pub fn open_authenticated_upstream(
    tunnel_port: u16,
    creds: &RelayCredentials,
    probe_only: bool,
) -> Result<AuthenticatedUpstream, UpstreamError> {
    open_authenticated_upstream_with(
        tunnel_port,
        creds,
        probe_only,
        RequestLimits {
            deadline: None,
            cancel: None,
        },
    )
}

/// Only a timed-out credential-free challenge may be retried. Each attempt gets its own
/// socket and nonce, and an invalid proof is returned without retry.
fn open_upload_upstream(
    tunnel_port: u16,
    creds: &RelayCredentials,
) -> Result<AuthenticatedUpstream, UpstreamError> {
    let attempt = || {
        open_authenticated_upstream_with(
            tunnel_port,
            creds,
            false,
            RequestLimits {
                deadline: Some(Instant::now() + AUTH_TIMEOUT),
                cancel: None,
            },
        )
    };
    let mut upstream = match attempt() {
        Err(UpstreamError::RelayAuthTimedOut) => attempt()?,
        result => result?,
    };
    upstream.reader.get_mut().deadline = None;
    Ok(upstream)
}

/// The Home leg of a link WebSocket (link_ws.rs): a data preflight on one connection, bounded by one
/// setup deadline and cancellable by stop.
pub(crate) fn open_link_ws_upstream(
    tunnel_port: u16,
    creds: &RelayCredentials,
    limits: RequestLimits<'_>,
) -> Result<AuthenticatedUpstream, UpstreamError> {
    open_authenticated_upstream_with(tunnel_port, creds, false, limits)
}

fn open_authenticated_upstream_with(
    tunnel_port: u16,
    creds: &RelayCredentials,
    probe_only: bool,
    limits: RequestLimits<'_>,
) -> Result<AuthenticatedUpstream, UpstreamError> {
    let addr = SocketAddr::from(([127, 0, 0, 1], tunnel_port));
    let connect_cap = if limits.cancel.is_some() {
        CANCELLABLE_CONNECT_TIMEOUT
    } else {
        AUTH_TIMEOUT
    };
    let timeout = limits.remaining(connect_cap)?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let connection = match &creds.tunnel {
        Some(supervisor) => supervisor.connect(Instant::now() + timeout),
        None => TcpStream::connect_timeout(&addr, timeout),
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let connection = TcpStream::connect_timeout(&addr, timeout);
    let stream = connection
        .map_err(|e| UpstreamError::HomeUnreachable(format!("tunnel connect failed: {e}")))?;
    if let Some(cancel) = limits.cancel {
        cancel.register(&stream)?;
    }
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(AUTH_TIMEOUT));
    let _ = stream.set_write_timeout(Some(limits.remaining(AUTH_TIMEOUT)?));
    let mut writer = stream
        .try_clone()
        .map_err(|e| UpstreamError::HomeUnreachable(format!("socket clone failed: {e}")))?;
    let mut reader = BufReader::new(DeadlineStream::new(stream, limits.deadline, AUTH_TIMEOUT));

    let challenge =
        create_relay_challenge(&creds.token_fingerprint, &creds.api_key_id, &creds.link_id)
            .map_err(UpstreamError::RelayAuthFailed)?;
    // Taken before the preflight is written: it orders this answer's link WebSocket state.
    let preflight_seq = crate::link_ws_advert::next_preflight();

    let target = format!(
        "{LINK_RELAY_AUTH_PATH}?version={LINK_RELAY_AUTH_VERSION}&key={}&link={}&nonce={}&proof={}",
        url_encode_component(&creds.api_key_id),
        url_encode_component(&creds.link_id),
        challenge.nonce,
        challenge.caller_proof,
    );
    let conn_hdr = if probe_only { "close" } else { "keep-alive" };
    let mut preflight = format!(
        "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{tunnel_port}\r\nAccept-Encoding: identity\r\nConnection: {conn_hdr}\r\nx-opencodex-link-peer-version: {OCX_PROTOCOL_COMPAT_VERSION}\r\nx-opencodex-link-peer-features: {PEER_FEATURES}\r\n"
    );
    if probe_only {
        preflight.push_str(&format!("{LINK_RELAY_PROBE_HEADER}: 1\r\n"));
    }
    preflight.push_str("\r\n");
    // With a whole-request deadline every write call gets only the time left; without one, as before.
    match limits.deadline {
        Some(deadline) => write_all_before(
            &mut writer,
            preflight.as_bytes(),
            deadline,
            AUTH_TIMEOUT,
            &Instant::now,
        ),
        None => writer
            .write_all(preflight.as_bytes())
            .and_then(|()| writer.flush()),
    }
    .map_err(|e| UpstreamError::HomeUnreachable(format!("preflight write failed: {e}")))?;

    let resp = read_response_head(&mut reader).map_err(|e| match e {
        FramingError::Eof => {
            UpstreamError::HomeUnreachable("tunnel closed during preflight".to_owned())
        }
        FramingError::HeadersTooLarge => UpstreamError::ResponseHeadersTooLarge,
        FramingError::ReadTimedOut => UpstreamError::RelayAuthTimedOut,
        _ => UpstreamError::RelayAuthFailed("malformed preflight response".to_owned()),
    })?;
    if resp.status != 204 {
        return Err(UpstreamError::RelayAuthFailed(format!(
            "preflight returned status {}",
            resp.status
        )));
    }
    if let Some(cl) = resp.header("content-length")
        && cl.trim() != "0"
    {
        return Err(UpstreamError::RelayAuthFailed(
            "preflight 204 carried non-zero content-length".to_owned(),
        ));
    }
    if resp.header("transfer-encoding").is_some() {
        return Err(UpstreamError::RelayAuthFailed(
            "preflight 204 carried transfer-encoding".to_owned(),
        ));
    }
    if !relay_proof_matches(
        resp.header(LINK_RELAY_PROOF_HEADER),
        Some(&challenge.expected_listener_proof),
    ) {
        return Err(UpstreamError::RelayAuthFailed(
            "listener HMAC proof mismatch".to_owned(),
        ));
    }

    let mut verified_gen = None;
    if let (Some(gen_val), Some(gen_proof)) = (
        resp.header(LINK_RELAY_CONNECTION_HEADER),
        resp.header(LINK_RELAY_CONNECTION_PROOF_HEADER),
    ) && is_valid_connection_generation(gen_val)
    {
        let expected_conn = compute_connection_proof(
            &creds.token_fingerprint,
            &creds.api_key_id,
            &creds.link_id,
            &challenge.nonce,
            gen_val,
        );
        if relay_proof_matches(Some(gen_proof), expected_conn.as_deref()) {
            verified_gen = Some(gen_val.to_owned());
        }
    }
    let link_ws_on = crate::link_ws_advert::answer_is_on(
        &resp.headers,
        &creds.token_fingerprint,
        &creds.api_key_id,
        &creds.link_id,
        &challenge.nonce,
    );
    crate::link_ws_advert::apply(&creds.link_id, preflight_seq, link_ws_on);

    Ok(AuthenticatedUpstream {
        reader,
        writer,
        nonce: challenge.nonce,
        connection_generation: verified_gen,
        link_ws_on,
        request_zstd: crate::request_compression::advertised(&resp.headers),
        preflight_seq,
    })
}

/// Request head carrying the link token, built in one allocation of its final size so no
/// partial copy is left behind, and wiped on drop.
pub(crate) fn token_request_head(
    before: &str,
    auth_kind: RelayAuthKind,
    token: &[u8],
    after: &str,
) -> SecretBytes {
    let name: &[u8] = match auth_kind {
        RelayAuthKind::ApiKeyHeader => b"x-opencodex-api-key: ",
        RelayAuthKind::Bearer => b"Authorization: Bearer ",
    };
    let mut head = Vec::with_capacity(before.len() + name.len() + token.len() + 2 + after.len());
    head.extend_from_slice(before.as_bytes());
    head.extend_from_slice(name);
    head.extend_from_slice(token);
    head.extend_from_slice(b"\r\n");
    head.extend_from_slice(after.as_bytes());
    SecretBytes::new(head)
}

pub(crate) const HOME_SETTINGS_PATH: &str = "/v1/link-management/codex-settings";

pub fn fetch_home_authenticated(
    tunnel_port: u16,
    creds: &RelayCredentials,
    method: &str,
    target: &str,
    auth_kind: RelayAuthKind,
    body: Option<(&str, &[u8])>,
    max_bytes: u64,
) -> Result<(HttpResponseHead, Vec<u8>, Option<String>), UpstreamError> {
    let timeout = if method == "GET"
        && matches!(
            target,
            crate::routes::CLAUDE_GATEWAY_MODELS | "/v1/hub-state"
        ) {
        Duration::from_secs(3)
    } else if method == "GET" && target == HOME_SETTINGS_PATH {
        Duration::from_secs(10)
    } else {
        FETCH_DEADLINE
    };
    let limits = RequestLimits {
        deadline: Some(Instant::now() + timeout),
        cancel: None,
    };
    fetch_home_with_limits(
        tunnel_port,
        creds,
        method,
        target,
        auth_kind,
        body,
        max_bytes,
        limits,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn fetch_home_with_limits(
    tunnel_port: u16,
    creds: &RelayCredentials,
    method: &str,
    target: &str,
    auth_kind: RelayAuthKind,
    body: Option<(&str, &[u8])>,
    max_bytes: u64,
    limits: RequestLimits<'_>,
) -> Result<(HttpResponseHead, Vec<u8>, Option<String>), UpstreamError> {
    let result = fetch_home_inner(
        tunnel_port,
        creds,
        method,
        target,
        auth_kind,
        body,
        max_bytes,
        limits,
    );
    if let Some(cancel) = limits.cancel {
        cancel.clear();
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn fetch_home_inner(
    tunnel_port: u16,
    creds: &RelayCredentials,
    method: &str,
    target: &str,
    auth_kind: RelayAuthKind,
    body: Option<(&str, &[u8])>,
    max_bytes: u64,
    limits: RequestLimits<'_>,
) -> Result<(HttpResponseHead, Vec<u8>, Option<String>), UpstreamError> {
    let mut upstream = open_authenticated_upstream_with(tunnel_port, creds, false, limits)?;
    upstream.reader.get_mut().per_read = FETCH_READ_TIMEOUT;
    let _ = upstream
        .writer
        .set_write_timeout(Some(limits.remaining(FETCH_READ_TIMEOUT)?));
    std::str::from_utf8(creds.raw_token.as_slice())
        .map_err(|_| UpstreamError::RelayAuthFailed("invalid utf8 token".to_owned()))?;
    let before = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{tunnel_port}\r\nAccept-Encoding: identity\r\nConnection: close\r\n{LINK_RELAY_SESSION_HEADER}: {}\r\n",
        upstream.nonce
    );
    let mut after = String::new();
    let settings = method == "GET" && target == HOME_SETTINGS_PATH;
    if settings {
        after.push_str("Accept: application/json\r\n");
    }
    if method == "GET" && target == crate::routes::CLAUDE_GATEWAY_MODELS {
        after.push_str("anthropic-version: 2023-06-01\r\n");
    }
    if let Some((ct, payload)) = body {
        after.push_str(&format!(
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    after.push_str("\r\n");
    let head = token_request_head(&before, auth_kind, creds.raw_token.as_slice(), &after);
    upstream
        .writer
        .write_all(head.as_slice())
        .map_err(|e| UpstreamError::HomeUnreachable(format!("request write failed: {e}")))?;
    if let Some((_, payload)) = body {
        upstream
            .writer
            .write_all(payload)
            .map_err(|e| UpstreamError::HomeUnreachable(format!("body write failed: {e}")))?;
    }
    upstream
        .writer
        .flush()
        .map_err(|e| UpstreamError::HomeUnreachable(format!("flush failed: {e}")))?;

    let resp_head = read_response_head(&mut upstream.reader).map_err(|e| match e {
        FramingError::HeadersTooLarge => UpstreamError::ResponseHeadersTooLarge,
        _ => UpstreamError::HomeUnreachable("failed reading Home response head".to_owned()),
    })?;
    if settings && !(200..300).contains(&resp_head.status) {
        return Ok((resp_head, Vec::new(), upstream.connection_generation));
    }
    let framing = response_framing(resp_head.status, method, &resp_head.headers)
        .map_err(|_| UpstreamError::BadUpstreamResponse("invalid response framing".to_owned()))?;
    let resp_body = read_bounded_body(&mut upstream.reader, framing, max_bytes).map_err(|e| {
        if e.to_string().contains("body_too_large") {
            UpstreamError::ResponseBodyTooLarge
        } else {
            UpstreamError::BadUpstreamResponse(format!("body read failed: {e}"))
        }
    })?;
    Ok((resp_head, resp_body, upstream.connection_generation))
}

pub fn post_child_parity_report(
    tunnel_port: u16,
    creds: &RelayCredentials,
    report: &LinkChildParityReport,
) -> Result<u16, String> {
    post_parity_with(tunnel_port, creds, report, None)
}

fn post_parity_with(
    tunnel_port: u16,
    creds: &RelayCredentials,
    report: &LinkChildParityReport,
    cancel: Option<&CancelSlot>,
) -> Result<u16, String> {
    post_parity_bytes(tunnel_port, creds, &report.to_bounded_json()?, cancel)
}
fn post_parity_bytes(
    tunnel_port: u16,
    creds: &RelayCredentials,
    json_bytes: &[u8],
    cancel: Option<&CancelSlot>,
) -> Result<u16, String> {
    let limits = RequestLimits {
        deadline: Some(Instant::now() + PARITY_DEADLINE),
        cancel,
    };
    let (head, _, _) = fetch_home_with_limits(
        tunnel_port,
        creds,
        "POST",
        "/v1/link-management/child-parity",
        RelayAuthKind::Bearer,
        Some(("application/json", json_bytes)),
        1024,
        limits,
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(head.status)
}

struct SharedServerState {
    backing: RelayBacking,
    listen_port: u16,
    started_instant: Instant,
    started_at_ms: u64,
    started_at_iso: String,
    stop_flag: AtomicBool,
    drain_workers: AtomicBool,
    stop_cv: (Mutex<bool>, Condvar),
    last_generation: Mutex<Option<String>>,
    compression_peer: Mutex<Option<(u64, String, u16, bool)>>,
    /// False until the lifecycle parent commits this generation; only `/healthz` is
    /// answered before that.
    committed: Arc<AtomicBool>,
    /// In-flight parity request, aborted by shutdown so the parity thread ends promptly.
    parity_cancel: CancelSlot,
}

enum RelayBacking {
    #[cfg(unix)]
    Standalone {
        home: std::path::PathBuf,
        secret: String,
        generation: String,
    },
    Ephemeral(ChildPaths),
    Managed {
        handoff: ManagedLinkHandoff,
        token_path: std::path::PathBuf,
        #[cfg(unix)]
        fence: Option<Arc<crate::managed_link::fence::Fence>>,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        supervisor: Option<Arc<crate::ssh_tunnel::supervisor::Supervisor>>,
    },
}

/// A short-lived owner sends this over stdin. Link credentials stay in the existing
/// owner-only service token file, never in the handoff, argv, or a new copy on disk.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ManagedLinkHandoff {
    pub(crate) schema: String,
    pub(crate) generation: String,
    pub(crate) listen_port: u16,
    pub(crate) tunnel_port: u16,
    pub(crate) link_id: String,
    pub(crate) api_key_id: String,
    pub(crate) token_fingerprint: String,
}

impl ManagedLinkHandoff {
    fn target(&self, token_path: &std::path::Path) -> Result<RelayTarget, &'static str> {
        let raw_token = read_verified_link_key(token_path, &self.token_fingerprint)
            .map_err(|_| "link_credential_unavailable")?;
        Ok(RelayTarget {
            tunnel_port: self.tunnel_port,
            creds: RelayCredentials {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                tunnel: None,
                api_key_id: self.api_key_id.clone(),
                link_id: self.link_id.clone(),
                token_fingerprint: self.token_fingerprint.clone(),
                raw_token,
            },
        })
    }
}

struct RelayTarget {
    tunnel_port: u16,
    creds: RelayCredentials,
}

fn ephemeral_target(paths: &ChildPaths, state: &ChildStateV1) -> Result<RelayTarget, &'static str> {
    let raw_token = read_verified_link_key(&paths.key_file, &state.token_fingerprint)
        .map_err(|_| "link_credential_unavailable")?;
    Ok(RelayTarget {
        tunnel_port: state.tunnel_port,
        creds: RelayCredentials {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            tunnel: None,
            api_key_id: state.api_key_id.clone(),
            link_id: state.link_id.clone(),
            token_fingerprint: state.token_fingerprint.clone(),
            raw_token,
        },
    })
}

impl SharedServerState {
    fn observe_compression(
        &self,
        up: &AuthenticatedUpstream,
        creds: &RelayCredentials,
        port: u16,
    ) -> bool {
        let Ok(mut last) = self.compression_peer.lock() else {
            return false;
        };
        let previous = last.as_ref().is_some_and(|(_, fingerprint, p, supported)| {
            fingerprint == &creds.token_fingerprint && *p == port && *supported
        });
        if last
            .as_ref()
            .is_none_or(|(seq, ..)| up.preflight_seq > *seq)
        {
            *last = Some((
                up.preflight_seq,
                creds.token_fingerprint.clone(),
                port,
                up.request_zstd,
            ));
        }
        previous && up.request_zstd
    }

    #[cfg(unix)]
    fn native_owner(&self) -> Option<(&std::path::Path, &str, &str)> {
        match &self.backing {
            RelayBacking::Standalone {
                home,
                secret,
                generation,
            } => Some((home, secret, generation)),
            RelayBacking::Managed {
                handoff,
                token_path,
                fence: Some(fence),
                ..
            } => Some((token_path.parent()?, &fence.secret, &handoff.generation)),
            _ => None,
        }
    }

    fn load_live_target(&self) -> Result<RelayTarget, &'static str> {
        match &self.backing {
            #[cfg(unix)]
            RelayBacking::Standalone { .. } => Err("client_not_connected"),
            RelayBacking::Ephemeral(paths) => match read_child_state(&paths.state_file) {
                StateReadOutcome::Valid(state) => ephemeral_target(paths, &state),
                _ => Err("link_credential_unavailable"),
            },
            RelayBacking::Managed {
                handoff,
                token_path,
                #[cfg(unix)]
                fence,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                supervisor,
            } => {
                #[cfg(unix)]
                if let Some(fence) = fence {
                    fence.check(token_path.parent().ok_or("client_state_changed")?, handoff)?;
                }
                let target = handoff.target(token_path)?;
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let target = {
                    let mut target = target;
                    target.creds.tunnel = supervisor
                        .as_ref()
                        .map(|s| s.clone() as Arc<dyn crate::ssh_tunnel::Connector>);
                    target
                };
                Ok(target)
            }
        }
    }

    fn shutdown_secret(&self) -> Option<crate::platform::SecretString> {
        match &self.backing {
            RelayBacking::Ephemeral(paths) => match read_child_state(&paths.state_file) {
                StateReadOutcome::Valid(st) => Some(st.shutdown_secret.clone()),
                _ => None,
            },
            #[cfg(unix)]
            _ => {
                let (home, secret, generation) = self.native_owner()?;
                crate::runtime_health::belongs_to(
                    &home.join("runtime-port.json"),
                    std::process::id(),
                    secret,
                    generation,
                )
                .then(|| crate::runtime_health::shutdown_key(secret))
            }
            #[cfg(not(unix))]
            _ => None,
        }
    }

    fn signal_shutdown(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.parity_cancel.cancel();
        if let Ok(mut guard) = self.stop_cv.0.lock() {
            *guard = true;
            self.stop_cv.1.notify_all();
        }
        // Wake blocking TcpListener::accept()
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.listen_port)),
            Duration::from_millis(100),
        );
    }
}

/// Watch stdin for the parent's commit line. Before the commit, EOF, a read error, or any
/// other line means the parent died or abandoned this generation: exit without serving.
pub fn spawn_commit_watcher(generation: String) -> Arc<AtomicBool> {
    let committed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&committed);
    thread::spawn(move || {
        let expected = format!("commit {generation}\n");
        let mut line = Vec::with_capacity(expected.len());
        let read = std::io::stdin()
            .lock()
            .take(expected.len() as u64 + 1)
            .read_until(b'\n', &mut line);
        if read.is_ok() && line == expected.as_bytes() {
            flag.store(true, Ordering::SeqCst);
            return;
        }
        std::process::exit(3);
    });
    committed
}

/// Serve a direct foreground relay started by the operator (no lifecycle parent).
pub fn serve_foreground(paths: ChildPaths, listen_port: u16) -> Result<(), String> {
    serve_foreground_inner(paths, listen_port, None)
}

/// Serve a relay started by a lifecycle parent: refuse unless state still records
/// `generation`, and answer only `/healthz` until `committed` is set.
pub fn serve_foreground_lifecycle(
    paths: ChildPaths,
    listen_port: u16,
    generation: &str,
    committed: Arc<AtomicBool>,
) -> Result<(), String> {
    serve_foreground_inner(paths, listen_port, Some((generation, committed)))
}

/// The managed data plane deliberately takes no Codex file ownership. The existing
/// TypeScript owner will drive sync and service operations through this runtime.
pub(crate) fn serve_managed(handoff: ManagedLinkHandoff) -> Result<(), String> {
    if handoff.schema != "ocx.full-link-handoff/1"
        || !crate::relay_auth::is_valid_hex64(&handoff.generation)
        || handoff.listen_port == 0
        || handoff.tunnel_port == 0
        || handoff.listen_port == handoff.tunnel_port
        || !crate::relay_auth::is_valid_link_id(&handoff.link_id)
        || !crate::relay_auth::is_valid_key_id(&handoff.api_key_id)
        || !crate::relay_auth::is_valid_hex64(&handoff.token_fingerprint)
    {
        return Err("invalid managed Link handoff".to_owned());
    }
    let token_path = crate::platform::resolve_opencodex_home().join("service-api-token");
    handoff.target(&token_path).map_err(str::to_owned)?;
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], handoff.listen_port)))
        .map_err(|error| format!("managed Link bind failed: {error}"))?;
    let committed = spawn_commit_watcher(handoff.generation.clone());
    serve_listener(
        listener,
        RelayBacking::Managed {
            handoff,
            token_path,
            #[cfg(unix)]
            fence: None,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            supervisor: None,
        },
        committed,
    )
}

#[cfg(unix)]
pub(crate) fn start_managed_foreground(
    requested_port: Option<u16>,
    allow_standalone: bool,
) -> Result<(), String> {
    let home = crate::platform::resolve_opencodex_home();
    let lease = crate::foreground_owner::Lease::acquire()?;
    // Another app's startup can briefly own the effective user's lifecycle lock.
    let lifecycle =
        crate::mutation_lock::MutationLock::lifecycle_with_timeout(Duration::from_secs(2))?;
    let restart_owner = crate::service_owner::restart_owner(&home)?;
    if allow_standalone && let Some(port) = crate::managed_link::standalone_port(&home)? {
        if requested_port.is_some_and(|p| p != port) {
            return Err("service port differs from the standalone configuration".into());
        }
        crate::platform::create_private_dir_if_missing(&home)?;
        let identity = crate::managed_link::standalone_identity(&home, port)?;
        if std::env::var_os("OCX_NATIVE_EXPECTED_LINK_OWNER")
            .is_some_and(|v| v.to_str() != Some(&identity))
        {
            return Err("connection changed before runtime restart".into());
        }
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
            .map_err(|e| format!("standalone listener bind failed: {e}"))?;
        let generation = crate::platform::random_hex(32)?;
        let owner = crate::foreground_owner::ForegroundOwner::publish(
            &home,
            port,
            &generation,
            &identity,
            restart_owner,
            &lease,
        )?;
        drop(lifecycle);
        drop(lease);
        let backing = RelayBacking::Standalone {
            home,
            generation,
            secret: owner.secret.clone(),
        };
        return serve_listener(listener, backing, Arc::new(AtomicBool::new(true)));
    }
    let (handoff, identity, _sidecar) = crate::managed_link::startup_projection(&home)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    if _sidecar.is_some() {
        return Err("child-managed SSH unavailable on this platform".into());
    }
    if std::env::var_os("OCX_NATIVE_EXPECTED_LINK_OWNER")
        .is_some_and(|v| v.to_str() != Some(&identity))
    {
        return Err("connection changed before runtime restart".into());
    }
    if requested_port.is_some_and(|port| port != handoff.listen_port) {
        return Err("service port differs from the saved Remote Link listener".into());
    }
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], handoff.listen_port)))
        .map_err(|e| format!("managed Link bind failed: {e}"))?;
    if _sidecar.is_some() {
        crate::managed_link::record_startup_marker(&home, &identity, &handoff)?;
    }
    let (current, current_identity, _) = crate::managed_link::foreground_projection(&home)?;
    if current_identity != identity || current.listen_port != handoff.listen_port {
        return Err("Remote Link changed during startup".into());
    }
    let owner = crate::foreground_owner::ForegroundOwner::publish(
        &home,
        handoff.listen_port,
        &handoff.generation,
        &identity,
        restart_owner,
        &lease,
    )?;
    drop(lifecycle);
    drop(lease);
    let fence = Arc::new(crate::managed_link::fence::Fence::new(
        owner.secret.clone(),
        identity,
    ));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let supervisor = _sidecar
        .map(|s| {
            let check = fence.clone();
            let record = handoff.clone();
            let root = home.clone();
            s.supervise(&home, move || check.check(&root, &record).is_ok())
                .map(Arc::new)
        })
        .transpose()?;
    serve_listener(
        listener,
        RelayBacking::Managed {
            handoff,
            token_path: home.join("service-api-token"),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            supervisor,
            fence: Some(fence),
        },
        Arc::new(AtomicBool::new(true)),
    )
}

fn serve_foreground_inner(
    paths: ChildPaths,
    listen_port: u16,
    lifecycle: Option<(&str, Arc<AtomicBool>)>,
) -> Result<(), String> {
    let startup_gate = FileLock::acquire_blocking(&paths.child_dir.join("daemon-start.lock"))
        .map_err(|_| "serve refused: daemon startup gate unavailable".to_owned())?;
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], listen_port)))
        .map_err(|e| format!("failed to bind 127.0.0.1:{listen_port}: {e}"))?;
    let state = match read_child_state(&paths.state_file) {
        StateReadOutcome::Valid(state)
            if state.pending_operation.is_none() && state.listen_port == listen_port =>
        {
            state
        }
        _ => return Err("serve refused: child state changed during startup".to_owned()),
    };
    if let Some((generation, _)) = &lifecycle
        && state.daemon_generation.as_deref() != Some(*generation)
    {
        return Err("serve refused: this daemon generation is not the recorded one".to_owned());
    }
    let committed = match lifecycle {
        Some((_, committed)) => committed,
        None => Arc::new(AtomicBool::new(true)),
    };
    if !matches!(validate_existing_journal_paths(&paths), Ok(true))
        || read_verified_link_key(&paths.key_file, &state.token_fingerprint).is_err()
    {
        return Err("serve refused: child recovery state changed during startup".to_owned());
    }
    drop(startup_gate);
    serve_listener(listener, RelayBacking::Ephemeral(paths), committed)
}

fn serve_listener(
    listener: TcpListener,
    backing: RelayBacking,
    committed: Arc<AtomicBool>,
) -> Result<(), String> {
    let actual_port = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?
        .port();
    let started_at_ms = now_epoch_ms();
    let shared = Arc::new(SharedServerState {
        backing,
        listen_port: actual_port,
        started_instant: Instant::now(),
        started_at_ms,
        started_at_iso: format_iso8601_utc(started_at_ms),
        stop_flag: AtomicBool::new(false),
        drain_workers: AtomicBool::new(false),
        stop_cv: (Mutex::new(false), Condvar::new()),
        last_generation: Mutex::new(None),
        compression_peer: Mutex::new(None),
        committed,
        parity_cancel: CancelSlot::default(),
    });

    #[cfg(unix)]
    let signal_handle = if shared.native_owner().is_some() {
        use signal_hook::{
            consts::{SIGINT, SIGTERM},
            iterator::Signals,
        };
        let mut signals =
            Signals::new([SIGINT, SIGTERM]).map_err(|_| "could not install shutdown handler")?;
        let handle = signals.handle();
        let shared = Arc::downgrade(&shared);
        thread::spawn(move || {
            if signals.forever().next().is_some()
                && let Some(shared) = shared.upgrade()
            {
                shared.signal_shutdown();
            }
        });
        Some(handle)
    } else {
        None
    };
    let parity_handle = match &shared.backing {
        RelayBacking::Ephemeral(paths) => {
            let paths = paths.clone();
            let shared = Arc::clone(&shared);
            Some(thread::spawn(move || run_parity_loop(shared, paths)))
        }
        #[cfg(unix)]
        RelayBacking::Managed {
            fence: Some(_),
            token_path,
            ..
        } => {
            let home = token_path.parent().unwrap().to_owned();
            let shared = Arc::clone(&shared);
            Some(thread::spawn(move || managed_parity::run(shared, &home)))
        }
        #[cfg(unix)]
        RelayBacking::Standalone { .. } => None,
        RelayBacking::Managed { .. } => None,
    };
    let sem = Arc::new((Mutex::new(0usize), Condvar::new()));
    let control_active = Arc::new(AtomicUsize::new(0));

    for incoming in listener.incoming() {
        if shared.stop_flag.load(Ordering::SeqCst) {
            break;
        }
        let Ok(client_stream) = incoming else {
            continue;
        };
        if shared.stop_flag.load(Ordering::SeqCst) {
            break;
        }
        let sem_clone = Arc::clone(&sem);
        let admitted = {
            let (lock, _) = &*sem_clone;
            let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
            if *active < MAX_CONCURRENT_WORKERS {
                *active += 1;
                true
            } else {
                false
            }
        };
        if !admitted {
            // Every worker is busy. Health checks and the authenticated shutdown still get a
            // short-lived control thread, so a full worker pool cannot keep the shutdown
            // connection from being handled. A control connection holds its slot for at most
            // `CONTROL_DEADLINE` per request head; past `MAX_CONTROL_CONNECTIONS` concurrent
            // ones, a new connection is closed unanswered.
            if control_active.fetch_add(1, Ordering::SeqCst) >= MAX_CONTROL_CONNECTIONS {
                control_active.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let control_shared = Arc::clone(&shared);
            let control_slot = ControlSlot(Arc::clone(&control_active));
            thread::spawn(move || {
                // Returned however the thread ends, a panic included.
                let _slot = control_slot;
                let _ = handle_client_connection(
                    client_stream,
                    &control_shared,
                    ConnectionMode::ControlOnly,
                );
            });
            continue;
        }
        let worker_shared = Arc::clone(&shared);
        let permit = WorkerPermit(sem_clone);
        thread::spawn(move || {
            // Returned however the worker ends, a panic included, so a panic never shrinks the pool.
            let _permit = permit;
            let _ = handle_client_connection(client_stream, &worker_shared, ConnectionMode::Full);
        });
    }

    #[cfg(unix)]
    if let Some(handle) = signal_handle {
        handle.close();
    }
    drop(listener);
    if shared.drain_workers.load(Ordering::SeqCst) {
        let (active, cv) = &*sem;
        let workers = active.lock().unwrap_or_else(|e| e.into_inner());
        drop(
            cv.wait_timeout_while(workers, crate::daemon::CLIENT_RESTART_DRAIN, |n| *n > 0)
                .unwrap_or_else(|e| e.into_inner()),
        );
    }
    shared.signal_shutdown();
    // Link WebSocket sockets close (1001, best effort) and are shut down within the close bound.
    crate::link_ws::stop_all();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let RelayBacking::Managed {
        supervisor: Some(supervisor),
        ..
    } = &shared.backing
    {
        supervisor.stop();
    }
    if let Some(handle) = parity_handle {
        let _ = handle.join();
    }
    Ok(())
}

/// One of the `MAX_CONCURRENT_WORKERS` admissions, returned when the worker thread ends.
struct WorkerPermit(Arc<(Mutex<usize>, Condvar)>);

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        let (lock, cv) = &*self.0;
        let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        cv.notify_one();
    }
}

/// One of the `MAX_CONTROL_CONNECTIONS` control slots, returned when the control thread ends.
struct ControlSlot(Arc<AtomicUsize>);

impl Drop for ControlSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(unix)]
#[path = "managed_parity.rs"]
mod managed_parity;

fn run_parity_loop(shared: Arc<SharedServerState>, paths: ChildPaths) {
    let backoffs_ms: [u64; 5] = [2_000, 5_000, 15_000, 30_000, 60_000];
    let mut failures = 0usize;
    let mut local_seq: u64 = 0;
    // Immediate initial attempt after short 250ms settle so Home sees parity quickly
    let mut wait_ms = 250u64;
    loop {
        {
            let (lock, cv) = &shared.stop_cv;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, _) = cv
                .wait_timeout_while(guard, Duration::from_millis(wait_ms), |stopped| !*stopped)
                .unwrap_or_else(|e| e.into_inner());
            if *guard || shared.stop_flag.load(Ordering::SeqCst) {
                return;
            }
        }
        if !shared.committed.load(Ordering::SeqCst) {
            wait_ms = 50;
            continue;
        }
        let StateReadOutcome::Valid(st) = read_child_state(&paths.state_file) else {
            wait_ms = 5_000;
            continue;
        };
        let Ok(target) = ephemeral_target(&paths, &st) else {
            wait_ms = 5_000;
            continue;
        };
        local_seq = local_seq.max(st.parity_sequence).saturating_add(1);
        let (last_apply_at, digest) = match &st.applied_settings {
            Some(rec) => (Some(rec.applied_at_ms), Some(rec.digest.clone())),
            None => (None, None),
        };
        let report = LinkChildParityReport {
            link_id: st.link_id,
            last_apply_at,
            runtime_started_at: shared.started_at_ms,
            applied_codex_settings_digest: digest,
            sequence: local_seq,
        };
        match post_parity_with(
            target.tunnel_port,
            &target.creds,
            &report,
            Some(&shared.parity_cancel),
        ) {
            Ok(204) => {
                failures = 0;
                wait_ms = 60_000;
            }
            Ok(404) => return, // Home does not support child-parity
            _ => {
                let idx = failures.min(backoffs_ms.len() - 1);
                wait_ms = backoffs_ms[idx];
                failures += 1;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionMode {
    Full,
    /// Accepted while every worker is busy, with short timeouts and a request-head deadline:
    /// `/healthz` and the authenticated shutdown only.
    ControlOnly,
}

fn handle_client_connection(
    stream: TcpStream,
    shared: &SharedServerState,
    mode: ConnectionMode,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let head_deadline = if mode == ConnectionMode::ControlOnly {
        let _ = stream.set_read_timeout(Some(CONTROL_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CONTROL_TIMEOUT));
        // One deadline covers the whole control exchange, including the shutdown proof frame.
        Some(Instant::now() + CONTROL_DEADLINE)
    } else {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(HEADER_AND_SSE_TIMEOUT));
        None
    };
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(DeadlineStream::new(stream, head_deadline, CONTROL_TIMEOUT));

    let req = match read_request_head(&mut reader) {
        Ok(r) => r,
        Err(FramingError::Eof) => return Ok(()),
        Err(FramingError::HeadersTooLarge) => {
            return write_json_response(
                &mut writer,
                431,
                "Request Header Fields Too Large",
                &[],
                br#"{"error":"link relay request headers too large"}"#,
            );
        }
        Err(_) => {
            return write_json_response(
                &mut writer,
                400,
                "Bad Request",
                &[],
                br#"{"error":"link relay request headers refused"}"#,
            );
        }
    };

    let decision = classify_child_ingress(
        &req.method,
        &req.path,
        &req.query,
        req.header("host"),
        req.header("origin"),
        req.header("upgrade"),
    );
    let committed = shared.committed.load(Ordering::SeqCst);
    if mode == ConnectionMode::ControlOnly
        && !matches!(
            decision,
            RouteDecision::LocalHealthz | RouteDecision::LocalShutdown
        )
    {
        return write_json_response(
            &mut writer,
            503,
            "Service Unavailable",
            &[("Retry-After", "1"), ("Cache-Control", "no-store")],
            br#"{"error":"child_busy"}"#,
        );
    }
    if !committed && decision != RouteDecision::LocalHealthz {
        return write_json_response(
            &mut writer,
            503,
            "Service Unavailable",
            &[("Retry-After", "1"), ("Cache-Control", "no-store")],
            br#"{"error":"child_starting"}"#,
        );
    }

    match decision {
        RouteDecision::LocalShutdown => {
            let valid_frame = |frame: &HttpRequestHead| {
                frame.method == "POST"
                    && frame.path == "/__ocx_child/shutdown"
                    && frame.query.is_empty()
                    && frame.header("origin").is_none()
                    && frame.header("upgrade").is_none()
                    && frame.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("host")).count() == 1
                    && frame.header("host") == Some(format!("127.0.0.1:{}", shared.listen_port).as_str())
                    && validate_and_sanitize_request_headers(&frame.headers)
                        .is_ok_and(|h| h.framing == BodyFraming::ContentLength(0))
            };
            let challenge_count = req.headers.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("x-ocx-child-shutdown-challenge"))
                .count();
            let Some(nonce) = req.header("x-ocx-child-shutdown-challenge") else {
                return write_json_response(&mut writer, 404, "Not Found", &[], br#"{"error":"not_found"}"#);
            };
            let Some(secret) = shared.shutdown_secret() else {
                return write_json_response(&mut writer, 404, "Not Found", &[], br#"{"error":"not_found"}"#);
            };
            if !valid_frame(&req) || challenge_count != 1 || !crate::relay_auth::is_valid_hex64(nonce) {
                return write_json_response(&mut writer, 404, "Not Found", &[], br#"{"error":"not_found"}"#);
            }
            let Ok(server_nonce) = random_hex(32) else {
                return write_json_response(&mut writer, 503, "Service Unavailable", &[], br#"{"error":"unavailable"}"#);
            };
            let binding = format!("{nonce}{server_nonce}");
            let Some(listener_proof) = compute_child_shutdown_proof(&secret, "listener", &binding) else {
                return write_json_response(&mut writer, 404, "Not Found", &[], br#"{"error":"not_found"}"#);
            };
            let Some(caller_proof) = compute_child_shutdown_proof(&secret, "caller", &binding) else {
                return Ok(());
            };
            write!(
                writer,
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nx-ocx-child-shutdown-nonce: {server_nonce}\r\nx-ocx-child-shutdown-proof: {listener_proof}\r\nx-ocx-native-drain: 1\r\nConnection: keep-alive\r\n\r\n"
            )?;
            writer.flush()?;
            let Ok(next) = read_request_head(&mut reader) else { return Ok(()) };
            let proof_count = next.headers.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("x-ocx-child-shutdown-proof"))
                .count();
            let still_current = shared.shutdown_secret().is_some_and(|current| constant_time_eq(current.as_bytes(),secret.as_bytes()));
            if valid_frame(&next)
                && proof_count == 1
                && still_current
                && next.header("x-ocx-child-shutdown-proof")
                    .is_some_and(|proof| constant_time_eq(proof.as_bytes(), caller_proof.as_bytes()))
            {
                #[cfg(unix)]
                if let Some((home,secret,generation))=shared.native_owner()
                    && crate::runtime_health::mark_stopping(home,secret,generation).is_err() {
                    return write_json_response(&mut writer,503,"Service Unavailable",&[],br#"{"error":"runtime_fence_unavailable"}"#);
                }
                if next.header("x-ocx-native-drain") == Some("1") {
                    shared.drain_workers.store(true,Ordering::SeqCst);
                }
                let _ = write_json_response(&mut writer, 200, "OK", &[], br#"{"ok":true}"#);
                shared.signal_shutdown();
                return Ok(());
            }
            write_json_response(&mut writer, 404, "Not Found", &[], br#"{"error":"not_found"}"#)
        }
        RouteDecision::LocalHealthz => {
            let health=serde_json::json!({
                "service": "opencodex",
                "version": OCX_PROTOCOL_COMPAT_VERSION,
                "role": "client",
                "ephemeralChild": matches!(&shared.backing, RelayBacking::Ephemeral(_)),
                "uptime": shared.started_instant.elapsed().as_secs_f64(),
                "pid": std::process::id(),
                "port": shared.listen_port,
                "startedAt": shared.started_at_iso,
                "generationCommitted": committed,
            });
            #[cfg(unix)]
            let health=if matches!(shared.backing,RelayBacking::Standalone{..}){
                let mut health=health;
                health["role"]="standalone".into();
                health["restartCapability"]="v1".into();
                health
            }else{health};
            let body=serde_json::to_vec(&health).unwrap_or_default();
            #[cfg(unix)]
            if let Some((_,secret,_))=shared.native_owner()
                && let Some(challenge) = req.header(crate::runtime_health::CHALLENGE)
                && let Some(proof) = crate::runtime_health::proof(secret,challenge,std::process::id(),shared.listen_port) {
                return write_json_response(&mut writer,200,"OK",&[(crate::runtime_health::PROOF,&proof)],&body);
            }
            write_json_response(&mut writer, 200, "OK", &[], &body)
        }
        RouteDecision::LocalReadyz => handle_local_readyz(&mut writer, shared),
        RouteDecision::Reject403Origin => write_json_response(
            &mut writer,
            403,
            "Forbidden",
            &[],
            br#"{"error":{"message":"cross-origin data-plane request blocked","type":"invalid_request_error","code":"origin_rejected"}}"#,
        ),
        RouteDecision::Reject426Websocket => {
            // The link WebSocket is tried only with ocx-child's gate open and the Home's "on" applied for
            // the current link; otherwise today's 426, with no network I/O.
            if crate::link_ws_advert::gate_open()
                && let Ok(target) = shared.load_live_target()
                && crate::link_ws_advert::advertised(&target.creds.link_id)
            {
                return crate::link_ws::serve(&mut reader, &mut writer, &req, target.tunnel_port, target.creds);
            }
            crate::link_ws::write_upgrade_required(&mut writer)
        }
        RouteDecision::Reject404 => {
            write_json_response(&mut writer, 404, "Not Found", &[], br#"{"error":"not_found"}"#)
        }
        RouteDecision::RelayData { auth } => {
            relay_request(&mut reader, &mut writer, &req, shared, auth, LINK_RELAY_BODY_MAX_BYTES)
        }
        RouteDecision::RelayManagement => relay_request(
            &mut reader,
            &mut writer,
            &req,
            shared,
            RelayAuthKind::Bearer,
            HUB_RELAY_RESPONSE_BODY_MAX_BYTES,
        ),
    }
}

fn handle_local_readyz<W: Write>(
    writer: &mut W,
    shared: &SharedServerState,
) -> std::io::Result<()> {
    let uptime = shared.started_instant.elapsed().as_secs_f64();
    let pid = std::process::id();
    let port = shared.listen_port;
    #[cfg(unix)]
    if matches!(shared.backing, RelayBacking::Standalone { .. }) {
        let body = serde_json::to_vec(&serde_json::json!({
            "service": "opencodex", "version": OCX_PROTOCOL_COMPAT_VERSION,
            "role": "standalone", "status": "ready", "uptime": uptime,
            "pid": pid, "port": port, "protocolVersion": 1
        }))?;
        return write_json_response(writer, 200, "OK", &[("Cache-Control", "no-store")], &body);
    }
    let Ok(RelayTarget { tunnel_port, creds }) = shared.load_live_target() else {
        let body = serde_json::to_vec(&serde_json::json!({
            "service": "opencodex",
            "version": OCX_PROTOCOL_COMPAT_VERSION,
            "role": "client",
            "status": "pending",
            "uptime": uptime,
            "pid": pid,
            "port": port,
            "protocolVersion": 1,
            "link": { "state": "unavailable", "reason": "link_credential_unavailable" }
        }))
        .unwrap_or_default();
        return write_json_response(
            writer,
            503,
            "Service Unavailable",
            &[("Retry-After", "1"), ("Cache-Control", "no-store")],
            &body,
        );
    };
    match open_authenticated_upstream(tunnel_port, &creds, true) {
        Ok(up) => {
            shared.observe_compression(&up, &creds, tunnel_port);
            if let Some(gen_val) = &up.connection_generation
                && let Ok(mut g) = shared.last_generation.lock()
            {
                *g = Some(gen_val.clone());
            }
            let link_obj = match up.connection_generation {
                Some(g) => serde_json::json!({ "state": "available", "connectionGeneration": g }),
                None => serde_json::json!({ "state": "available" }),
            };
            let body = serde_json::to_vec(&serde_json::json!({
                "service": "opencodex",
                "version": OCX_PROTOCOL_COMPAT_VERSION,
                "role": "client",
                "status": "ready",
                "uptime": uptime,
                "pid": pid,
                "port": port,
                "protocolVersion": 1,
                "link": link_obj,
            }))
            .unwrap_or_default();
            write_json_response(writer, 200, "OK", &[], &body)
        }
        Err(err) => {
            let reason = match err {
                UpstreamError::RelayAuthFailed(_) => "link_auth_failed",
                _ => "home_unreachable",
            };
            let body = serde_json::to_vec(&serde_json::json!({
                "service": "opencodex",
                "version": OCX_PROTOCOL_COMPAT_VERSION,
                "role": "client",
                "status": "pending",
                "uptime": uptime,
                "pid": pid,
                "port": port,
                "protocolVersion": 1,
                "link": { "state": "unavailable", "reason": reason }
            }))
            .unwrap_or_default();
            write_json_response(
                writer,
                503,
                "Service Unavailable",
                &[("Retry-After", "1"), ("Cache-Control", "no-store")],
                &body,
            )
        }
    }
}

fn relay_request(
    client_reader: &mut BufReader<DeadlineStream>,
    client_writer: &mut TcpStream,
    req: &HttpRequestHead,
    shared: &SharedServerState,
    auth_kind: RelayAuthKind,
    response_cap_bytes: u64,
) -> std::io::Result<()> {
    let validated = match validate_and_sanitize_request_headers(&req.headers) {
        Ok(v) => v,
        Err(FramingError::HeadersTooLarge) => {
            return write_json_response(
                client_writer,
                431,
                "Request Header Fields Too Large",
                &[],
                br#"{"error":"link relay request headers too large"}"#,
            );
        }
        Err(_) => {
            return write_json_response(
                client_writer,
                400,
                "Bad Request",
                &[],
                br#"{"error":"link relay request headers refused"}"#,
            );
        }
    };

    let request_framing = if matches!(req.method.as_str(), "GET" | "HEAD") {
        BodyFraming::None
    } else {
        validated.framing
    };
    if let BodyFraming::ContentLength(len) = request_framing
        && len > LINK_RELAY_BODY_MAX_BYTES
    {
        return write_json_response(
            client_writer,
            413,
            "Payload Too Large",
            &[],
            br#"{"error":"link relay request body too large"}"#,
        );
    }
    let expect_continue = match req.header("expect") {
        None => false,
        Some(value) if value.eq_ignore_ascii_case("100-continue") => true,
        Some(_) => {
            return write_json_response(
                client_writer,
                417,
                "Expectation Failed",
                &[],
                br#"{"error":"unsupported link relay expectation"}"#,
            );
        }
    };

    let Ok(RelayTarget { tunnel_port, creds }) = shared.load_live_target() else {
        return write_json_response(
            client_writer,
            503,
            "Service Unavailable",
            &[],
            br#"{"error":"link_credential_unavailable"}"#,
        );
    };

    let req_id = random_hex(16).unwrap_or_else(|_| "00000000000000000000000000000000".to_owned());
    let mut upstream = match open_upload_upstream(tunnel_port, &creds) {
        Ok(u) => u,
        Err(UpstreamError::RelayAuthFailed(_)) => {
            return write_json_response(
                client_writer,
                503,
                "Service Unavailable",
                &[
                    ("Retry-After", "1"),
                    ("x-opencodex-link-request-id", &req_id),
                ],
                br#"{"error":"link relay authentication failed","code":"link_relay_auth_failed"}"#,
            );
        }
        Err(_) => {
            return write_json_response(
                client_writer,
                503,
                "Service Unavailable",
                &[
                    ("Retry-After", "1"),
                    ("x-opencodex-link-request-id", &req_id),
                ],
                br#"{"error":"Home is unreachable over Remote Link","code":"home_unreachable","message":"Home is unreachable over Remote Link"}"#,
            );
        }
    };

    if let Some(gen_val) = &upstream.connection_generation
        && let Ok(mut g) = shared.last_generation.lock()
    {
        *g = Some(gen_val.clone());
    }

    let _ = upstream
        .writer
        .set_read_timeout(Some(HEADER_AND_SSE_TIMEOUT));
    let _ = upstream
        .writer
        .set_write_timeout(Some(HEADER_AND_SSE_TIMEOUT));

    if std::str::from_utf8(creds.raw_token.as_slice()).is_err() {
        return write_json_response(
            client_writer,
            503,
            "Service Unavailable",
            &[],
            br#"{"error":"link_credential_unavailable"}"#,
        );
    }

    let before = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n{LINK_RELAY_SESSION_HEADER}: {}\r\n",
        req.method, req.target, tunnel_port, upstream.nonce
    );
    let mut after = String::new();
    for (k, v) in &validated.sanitized {
        if k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("expect") {
            continue;
        }
        after.push_str(&format!("{k}: {v}\r\n"));
    }
    if expect_continue {
        client_writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        client_writer.flush()?;
    }
    let _ = client_reader
        .get_ref()
        .get_ref()
        .set_read_timeout(Some(HEADER_AND_SSE_TIMEOUT));
    let compress = shared.observe_compression(&upstream, &creds, tunnel_port);
    let prepared =
        match crate::request_compression::prepare(client_reader, req, request_framing, compress) {
            Ok(body) => body,
            Err(_) => {
                return write_json_response(
                    client_writer,
                    400,
                    "Bad Request",
                    &[],
                    br#"{"error":"incomplete link relay upload"}"#,
                );
            }
        };
    let outgoing_framing = if let Some(body) = &prepared {
        if body.compressed {
            after.push_str("Content-Encoding: zstd\r\n");
        }
        BodyFraming::ContentLength(body.bytes.len() as u64)
    } else {
        request_framing
    };
    match outgoing_framing {
        BodyFraming::ContentLength(len) => after.push_str(&format!("Content-Length: {len}\r\n")),
        BodyFraming::Chunked => after.push_str("Transfer-Encoding: chunked\r\n"),
        BodyFraming::None if !matches!(req.method.as_str(), "GET" | "HEAD") => {
            after.push_str("Content-Length: 0\r\n");
        }
        BodyFraming::None => {}
    }
    after.push_str("\r\n");
    let out_head = token_request_head(&before, auth_kind, creds.raw_token.as_slice(), &after);

    if upstream.writer.write_all(out_head.as_slice()).is_err() {
        return write_json_response(
            client_writer, 503, "Service Unavailable",
            &[("Retry-After", "1"), ("x-opencodex-link-request-id", &req_id)],
            br#"{"error":"Home is unreachable over Remote Link","code":"home_unreachable","message":"Home is unreachable over Remote Link"}"#,
        );
    }
    let upload = if let Some(body) = prepared {
        upstream.writer.write_all(&body.bytes)
    } else {
        match request_framing {
            BodyFraming::None => Ok(()),
            BodyFraming::ContentLength(len) => {
                std::io::copy(&mut client_reader.take(len), &mut upstream.writer).and_then(|sent| {
                    if sent == len {
                        Ok(())
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "truncated upload",
                        ))
                    }
                })
            }
            BodyFraming::Chunked => stream_upstream_to_chunked_client(
                client_reader,
                &mut upstream.writer,
                BodyFraming::Chunked,
                Some(LINK_RELAY_BODY_MAX_BYTES),
            ),
        }
    };
    if let Err(error) = upload.and_then(|()| upstream.writer.flush()) {
        // Never finish the upstream body or retry a request whose headers were dispatched.
        let _ = upstream.writer.shutdown(Shutdown::Both);
        let (status, reason) = match error.kind() {
            std::io::ErrorKind::InvalidData if error.to_string() == "body_too_large" => {
                (413, "Payload Too Large")
            }
            std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof => {
                (400, "Bad Request")
            }
            _ => (502, "Bad Gateway"),
        };
        return write_json_response(
            client_writer,
            status,
            reason,
            &[("x-opencodex-link-request-id", &req_id)],
            br#"{"error":"link relay upload failed"}"#,
        );
    }

    let resp_head = match read_response_head(&mut upstream.reader) {
        Ok(h) => h,
        Err(FramingError::HeadersTooLarge) => {
            return write_json_response(
                client_writer,
                502,
                "Bad Gateway",
                &[],
                br#"{"error":"link relay response headers too large"}"#,
            );
        }
        Err(_) => {
            return write_json_response(
                client_writer,
                503,
                "Service Unavailable",
                &[
                    ("Retry-After", "1"),
                    ("x-opencodex-link-request-id", &req_id),
                ],
                br#"{"error":"Home is unreachable over Remote Link","code":"home_unreachable","message":"Home is unreachable over Remote Link"}"#,
            );
        }
    };

    let Ok(up_framing) = response_framing(resp_head.status, &req.method, &resp_head.headers) else {
        return write_json_response(
            client_writer,
            502,
            "Bad Gateway",
            &[],
            br#"{"error":"invalid upstream framing"}"#,
        );
    };

    let is_sse = is_sse_headers(&resp_head.headers);
    if !is_sse
        && let BodyFraming::ContentLength(len) = up_framing
        && len > response_cap_bytes
    {
        return write_json_response(
            client_writer,
            502,
            "Bad Gateway",
            &[],
            br#"{"error":"link relay response body too large"}"#,
        );
    }

    let sanitized_resp = sanitize_response_headers(&resp_head.headers);
    let reason = if resp_head.reason.is_empty() {
        "OK"
    } else {
        resp_head.reason.as_str()
    };

    if req.method == "HEAD"
        || (100..200).contains(&resp_head.status)
        || resp_head.status == 204
        || resp_head.status == 304
    {
        write!(client_writer, "HTTP/1.1 {} {reason}\r\n", resp_head.status)?;
        for (k, v) in &sanitized_resp {
            write!(client_writer, "{k}: {v}\r\n")?;
        }
        write!(client_writer, "Connection: close\r\n\r\n")?;
        return client_writer.flush();
    }

    write!(client_writer, "HTTP/1.1 {} {reason}\r\n", resp_head.status)?;
    for (k, v) in &sanitized_resp {
        write!(client_writer, "{k}: {v}\r\n")?;
    }
    write!(
        client_writer,
        "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )?;
    client_writer.flush()?;

    let cap = if is_sse {
        None
    } else {
        Some(response_cap_bytes)
    };
    let _ = stream_upstream_to_chunked_client(&mut upstream.reader, client_writer, up_framing, cap);
    Ok(())
}

#[cfg(test)]
mod worker_permit_tests {
    use super::*;

    #[test]
    fn a_worker_that_panics_still_returns_its_admission_permit() {
        let sem = Arc::new((Mutex::new(1usize), Condvar::new()));
        let permit = WorkerPermit(Arc::clone(&sem));
        let joined = thread::spawn(move || {
            let _permit = permit;
            panic!("panic injected by a test");
        })
        .join();
        assert!(joined.is_err());
        assert_eq!(*sem.0.lock().unwrap_or_else(|e| e.into_inner()), 0);
    }

    #[test]
    fn a_control_thread_that_panics_still_returns_its_slot() {
        let count = Arc::new(AtomicUsize::new(1));
        let slot = ControlSlot(Arc::clone(&count));
        let joined = thread::spawn(move || {
            let _slot = slot;
            panic!("panic injected by a test");
        })
        .join();
        assert!(joined.is_err());
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
}
