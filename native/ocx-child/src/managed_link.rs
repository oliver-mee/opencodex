//! Read the existing Remote Link connection without claiming any application files.
use crate::platform::{open_regular_key_file, random_hex};
use crate::relay_auth::{is_valid_hex64, is_valid_key_id, is_valid_link_id};
use crate::state::read_verified_link_key;
use serde::Deserialize;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedConfig {
    runtime_role: String,
    #[serde(default = "default_port")]
    port: u16,
    client: Connection,
}

fn default_port() -> u16 {
    crate::DEFAULT_LISTEN_PORT
}

#[cfg(unix)]
pub(crate) fn standalone_port(home: &Path) -> Result<Option<u16>, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Role {
        #[serde(default = "default_port")]
        port: u16,
        #[serde(default)]
        runtime_role: Option<String>,
        #[serde(default, deserialize_with = "present")]
        client: bool,
    }
    let port = if absent(&home.join("config.json")) {
        default_port()
    } else {
        let cfg: Role = read_config(home)?;
        if cfg.client
            || cfg
                .runtime_role
                .as_deref()
                .is_some_and(|r| r != "standalone")
        {
            return Ok(None);
        }
        cfg.port
    };
    if port == 0
        || [
            "service-api-token",
            "service-api-token.prev",
            "client-connect-pending",
            "link/native-enroll.json",
            "link/client-link.json",
            "link/child-initiated.json",
            "child/state.json",
        ]
        .iter()
        .any(|f| !absent(&home.join(f)))
    {
        return Err(
            "standalone enrollment requires a valid port and a disconnected profile".into(),
        );
    }
    verify_disconnect_settled(&home.join("desktop-remote/disconnect.json"))?;
    Ok(Some(port))
}

#[cfg(unix)]
pub(crate) fn standalone_identity(home: &Path, port: u16) -> Result<String, String> {
    let directory = crate::platform::directory_identity(home)?;
    let digest =
        crate::platform::sha256_hex(serde_json::json!([directory, port]).to_string().as_bytes());
    Ok(format!("standalone:{digest}"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Connection {
    transport: String,
    protocol_version: u32,
    token_env: String,
    management_transport: String,
    management_url: String,
    server_url: String,
    connected_at: String,
    #[serde(default)]
    selected_clients: Vec<String>,
    catalog_synced_at: Option<String>,
    api_key_id: String,
    token_fingerprint: String,
    link: Link,
    #[serde(default, deserialize_with = "present")]
    pending_operation: bool,
}

fn present<'de, D: serde::Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(input)?;
    Ok(true)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Link {
    tunnel_port: u16,
    link_id: String,
}

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == ErrorKind::NotFound)
}

#[derive(Clone, PartialEq, serde::Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DisconnectReceipt {
    version: u32,
    pub(crate) owner: ReceiptOwner,
    pub(crate) phase: String,
    pub(crate) token_fingerprint: String,
    #[serde(rename = "keepCatalog")]
    pub(crate) keep_catalog: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "optional_field"
    )]
    pub(crate) desktop_after_fingerprint: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "optional_field"
    )]
    pub(crate) catalog_after: Option<CatalogAfter>,
}

fn optional_field<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

#[derive(Clone, PartialEq, serde::Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReceiptOwner {
    pub(crate) server_url: String,
    pub(crate) api_key_id: String,
    pub(crate) connected_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum CatalogAfter {
    Absent {},
    File { fingerprint: String },
}

pub(crate) fn read_disconnect_receipt(path: &Path) -> Result<Option<DisconnectReceipt>, String> {
    if absent(path) {
        return Ok(None);
    }
    let invalid = "Remote Link disconnect receipt requires reconciliation";
    let mut file = open_regular_key_file(path).map_err(|_| invalid)?;
    let mut raw = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata().map_err(|_| invalid)?.permissions().mode() & 0o077 != 0 {
            return Err(invalid.into());
        }
    }
    file.by_ref()
        .take(64 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| invalid)?;
    if raw.len() > 64 * 1024 {
        return Err(invalid.into());
    }
    let receipt: DisconnectReceipt = serde_json::from_slice(&raw).map_err(|_| invalid)?;
    let owner_origin = url::Url::parse(&receipt.owner.server_url).map_err(|_| invalid)?;
    if receipt.version != 1
        || !matches!(
            receipt.phase.as_str(),
            "prepared"
                | "desktop_restored"
                | "catalog_settled"
                | "removing_token"
                | "token_removed"
                | "clearing_connection"
                | "connection_cleared"
                | "complete"
        )
        || !matches!(owner_origin.scheme(), "http" | "https")
        || owner_origin.origin().ascii_serialization() != receipt.owner.server_url
        || receipt.owner.api_key_id.is_empty()
        || receipt.owner.api_key_id.encode_utf16().count() > 256
        || chrono::DateTime::parse_from_rfc3339(&receipt.owner.connected_at).is_err()
        || !is_valid_hex64(&receipt.token_fingerprint)
        || receipt
            .desktop_after_fingerprint
            .as_deref()
            .is_some_and(|v| !is_valid_hex64(v))
        || matches!(&receipt.catalog_after, Some(CatalogAfter::File { fingerprint }) if !is_valid_hex64(fingerprint))
    {
        return Err(invalid.into());
    }
    Ok(Some(receipt))
}

fn verify_disconnect_settled(path: &Path) -> Result<(), String> {
    if read_disconnect_receipt(path)?.is_some_and(|r| r.phase != "complete") {
        return Err("Remote Link disconnect receipt requires reconciliation".into());
    }
    Ok(())
}

pub(crate) fn handoff(home: &Path) -> Result<crate::relay::ManagedLinkHandoff, String> {
    projection(home).map(|(handoff, _)| handoff)
}

pub(crate) fn read_config<T: serde::de::DeserializeOwned>(home: &Path) -> Result<T, String> {
    // priorCatalog can be a 64 MiB string. Skip it and all unrelated sections while parsing.
    let file = open_regular_key_file(&home.join("config.json"))
        .map_err(|_| "Remote Link config unavailable")?;
    let mut reader = BufReader::new(file);
    if reader
        .fill_buf()
        .map_err(|_| "Remote Link config unreadable")?
        .starts_with(&[0xef, 0xbb, 0xbf])
    {
        reader.consume(3);
    }
    serde_json::from_reader(reader)
        .map_err(|_| "Remote Link config is malformed or incomplete".into())
}

pub(crate) fn projection(
    home: &Path,
) -> Result<(crate::relay::ManagedLinkHandoff, String), String> {
    project_config(home, &read_config(home)?)
}

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ChildSidecar {
    alias: String,
    link_id: String,
    hub_host_key_fingerprint: String,
    peer_listener_port: u16,
    tunnel_port: u16,
}
pub(crate) fn valid_alias(alias: &str) -> bool {
    let bytes = alias.as_bytes();
    bytes.len() <= 253
        && bytes
            .first()
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._@%+:[]-".contains(c))
}

impl ChildSidecar {
    fn read(path: &Path) -> Result<Option<Self>, ()> {
        if absent(path) {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        open_regular_key_file(path)
            .map_err(|_| ())?
            .take(8193)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        Self::parse(&bytes).map(Some)
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.len() > 8192 {
            return Err(());
        }
        let sidecar: Self = serde_json::from_slice(bytes).map_err(|_| ())?;
        let (algorithm, hash) = sidecar.hub_host_key_fingerprint.split_once(':').ok_or(())?;
        if !is_valid_link_id(&sidecar.link_id)
            || sidecar.peer_listener_port == 0
            || sidecar.tunnel_port < 1024
            || !valid_alias(&sidecar.alias)
            || algorithm.is_empty()
            || !algorithm
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            || !(16..=128).contains(&hash.len())
            || !hash
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+/=".contains(&c))
        {
            return Err(());
        }
        Ok(sidecar)
    }
}

#[cfg(unix)]
pub(crate) fn policy_owner(home: &Path) -> Result<(String, String), String> {
    let config: SavedConfig = read_config(home)?;
    check_status_config(home, &config)?;
    let id = config.client.link.link_id;
    let name = ChildSidecar::read(&home.join("link/client-link.json"))
        .ok()
        .flatten()
        .filter(|s| s.link_id == id)
        .map(|s| s.alias)
        .or_else(|| crate::managed_settings::record(home, &id).map(|r| r.document.home.name));
    Ok((
        id,
        name.map_or_else(|| "its Home".to_owned(), |n| format!("Home {n}")),
    ))
}

pub(crate) fn management_refusal(id: &str, home_phrase: &str) -> String {
    format!(
        "This machine is a Remote Link Child managed by {home_phrase} (link {id}). This management command runs on the Home, not on this Child: use the Home's dashboard or run the command there. No request was sent."
    )
}

/// Match stock's local CLI projection when no tunnel supervisor has been observed.
pub(crate) fn link_status(home: &Path) -> Result<serde_json::Value, String> {
    let config: SavedConfig = read_config(home)?;
    check_status_config(home, &config)?;
    let c = config.client;
    let sidecar = ChildSidecar::read(&home.join("link/client-link.json"));
    let identity = match &sidecar {
        Ok(Some(s)) if s.link_id == c.link.link_id => Some(("client-initiated", &s.alias)),
        Ok(None) if absent(&home.join("link/child-initiated.json")) => {
            Some(("hub-initiated", &c.server_url))
        }
        _ => None,
    };
    let child = if sidecar.is_err() {
        serde_json::json!({"alias":"unknown","state":"failed","since":crate::platform::format_iso8601_utc(crate::platform::now_epoch_ms()),"reason":"sidecar_invalid"})
    } else {
        serde_json::json!({"alias":identity.map_or(&c.server_url, |(_,alias)|alias),"state":"idle","since":c.connected_at,"reason":null})
    };
    let links = identity.map(|(direction,alias)| serde_json::json!({
        "id":c.link.link_id,"direction":direction,"tunnelPort":c.link.tunnel_port,
        "alias":alias,"state":"idle","since":c.connected_at,"reason":null,
        "lastApplyAt":null,"runtimeStartedAt":null,"appliedCodexSettingsDigest":null,"reportedAt":null
    })).into_iter().collect::<Vec<_>>();
    Ok(
        serde_json::json!({"role":"child","listener":{"state":"off","port":null},"links":links,"child":child}),
    )
}

fn diagnostic_token(path: &Path, expected: &str) -> &'static str {
    if absent(path) {
        return "missing";
    }
    let Ok(file) = open_regular_key_file(path) else {
        return "unsafe";
    };
    let mut bytes = Vec::new();
    let read = file.take(4097).read_to_end(&mut bytes);
    let secret = crate::platform::SecretBytes::new(bytes);
    if read.is_err() || secret.as_slice().len() > 4096 {
        return "unsafe";
    }
    let Ok(text) = std::str::from_utf8(secret.as_slice()) else {
        return "unsafe";
    };
    let token = text.trim();
    if token.is_empty() {
        "unsafe"
    } else if crate::relay_auth::token_fingerprint_hex(token) == expected {
        "owned"
    } else {
        "changed"
    }
}

#[cfg(unix)]
fn offline_status(home: &Path) -> Result<serde_json::Value, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Role {
        #[serde(default, deserialize_with = "optional_field")]
        runtime_role: Option<serde_json::Value>,
        #[serde(default, deserialize_with = "present")]
        client: bool,
    }
    // Read only the leading schema fields for this diagnostic. A normal client
    // record can also contain a 64 MiB rollback catalog.
    #[derive(Deserialize)]
    struct ClientOrigins {
        client: Origins,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Origins {
        server_url: Option<String>,
        management_url: Option<String>,
        transport: Option<String>,
    }
    let (state, reason) = if absent(&home.join("config.json")) {
        ("disconnected", None)
    } else if let Ok(role) = read_config::<Role>(home) {
        match (role.runtime_role.as_ref().map(|v| v.as_str()), role.client) {
            (Some(Some("client")), false) => (
                "mismatched",
                Some("runtimeRole=client is present without config.json.client"),
            ),
            (None | Some(Some("hub" | "standalone")), true) => (
                "mismatched",
                Some("config.json.client is present without runtimeRole=client"),
            ),
            (None | Some(Some("hub" | "standalone")), false) => ("disconnected", None),
            (Some(Some("client")), true) => {
                let valid_origin = |text: Option<&str>| {
                    text.and_then(|s| url::Url::parse(s).ok()).is_some_and(|u| {
                        matches!(u.scheme(), "https" | "http")
                            && u.host().is_some()
                            && u.username().is_empty()
                            && u.password().is_none()
                            && u.path() == "/"
                            && u.query().is_none()
                            && u.fragment().is_none()
                    })
                };
                let reason = match read_config::<ClientOrigins>(home) {
                    Ok(raw) if !valid_origin(raw.client.server_url.as_deref()) => {
                        "client.serverUrl invalid: remote client mode is disabled until config.json is repaired"
                    }
                    Ok(raw) if !valid_origin(raw.client.management_url.as_deref()) => {
                        "client.managementUrl invalid: remote client mode is disabled until config.json is repaired"
                    }
                    Ok(raw) if matches!(raw.client.transport.as_deref(), None | Some("hub")) => {
                        return Err("this native client supports Remote Link connections".into());
                    }
                    _ => "config.json.client is malformed",
                };
                ("invalid", Some(reason))
            }
            _ => ("invalid", Some("config.json.runtimeRole is invalid")),
        }
    } else {
        ("invalid", Some("config.json is missing or unreadable"))
    };
    verify_disconnect_settled(&home.join("desktop-remote/disconnect.json"))?;
    if !absent(&home.join("service-api-token.prev")) {
        return Err("service token backup requires reconciliation".into());
    }
    let catalog = crate::platform::resolve_codex_home().join("opencodex-catalog.json");
    let mut status = serde_json::json!({
        "state": state, "catalog": crate::catalog_status::file_state(&catalog),
        "token": diagnostic_token(&home.join("service-api-token"), ""), "rotation":"clean"
    });
    if let Some(reason) = reason {
        status["reason"] = reason.into();
    }
    Ok(status)
}

pub(crate) fn connected_status(home: &Path) -> Result<serde_json::Value, String> {
    let config: SavedConfig = match read_config(home) {
        Ok(config) => config,
        #[cfg(unix)]
        Err(_) => return offline_status(home),
        #[cfg(not(unix))]
        Err(e) => return Err(e),
    };
    #[cfg(unix)]
    if config.runtime_role != "client" {
        return offline_status(home);
    }
    check_status_config(home, &config)?;
    let c = &config.client;
    let mut status = serde_json::json!({
        "state":"connected", "transport":c.transport, "serverUrl":c.server_url,
        "managementTransport":c.management_transport, "managementUrl":c.management_url,
        "protocolVersion":c.protocol_version, "apiKeyId":c.api_key_id,
        "link":{"linkId":c.link.link_id,"tunnelPort":c.link.tunnel_port},
        "selectedClients":c.selected_clients, "connectedAt":c.connected_at,
        "token":diagnostic_token(&home.join("service-api-token"), &c.token_fingerprint), "rotation":"clean",
        "linkTunnel":crate::runtime_health::link_tunnel(home, config.port)
    });
    #[cfg(unix)]
    crate::catalog_status::inspect(&mut status);
    if let Some(synced) = &c.catalog_synced_at {
        let stamp = chrono::DateTime::parse_from_rfc3339(synced)
            .map_err(|_| "invalid catalog sync timestamp")?;
        status["catalogSyncedAt"] = synced.clone().into();
        status["catalogAgeSeconds"] =
            (chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()) - stamp.to_utc())
                .num_seconds()
                .max(0)
                .into();
    }
    Ok(status)
}

fn check_status_config(home: &Path, config: &SavedConfig) -> Result<(), String> {
    validate_link_config(home, config)?;
    verify_disconnect_settled(&home.join("desktop-remote/disconnect.json"))
}

fn check_connection(home: &Path, config: &SavedConfig) -> Result<(), String> {
    check_link_config(home, config)?;
    verify_disconnect_settled(&home.join("desktop-remote/disconnect.json"))
}

#[cfg(unix)]
pub(crate) fn prepare_disconnect_receipt(
    home: &Path,
    keep_catalog: bool,
) -> Result<(String, DisconnectReceipt), String> {
    let config: SavedConfig = read_config(home)?;
    check_link_config(home, &config)?;
    let c = config.client;
    Ok((
        c.link.link_id,
        DisconnectReceipt {
            version: 1,
            owner: ReceiptOwner {
                server_url: c.server_url,
                api_key_id: c.api_key_id,
                connected_at: c.connected_at,
            },
            token_fingerprint: c.token_fingerprint,
            phase: "prepared".into(),
            keep_catalog,
            desktop_after_fingerprint: None,
            catalog_after: None,
        },
    ))
}

#[cfg(unix)]
pub(crate) fn verify_disconnect_owner(
    home: &Path,
    receipt: &DisconnectReceipt,
) -> Result<String, String> {
    let config: SavedConfig = read_config(home)?;
    check_link_config(home, &config)?;
    let c = config.client;
    if c.server_url != receipt.owner.server_url
        || c.api_key_id != receipt.owner.api_key_id
        || c.connected_at != receipt.owner.connected_at
        || c.token_fingerprint != receipt.token_fingerprint
    {
        return Err("client_disconnect_owner_changed".into());
    }
    Ok(c.link.link_id)
}

fn check_link_config(home: &Path, config: &SavedConfig) -> Result<(), String> {
    validate_link_config(home, config)?;
    for marker in ["link/client-link.json", "link/child-initiated.json"] {
        if !absent(&home.join(marker)) {
            return Err(format!("Remote Link requires reconciliation of {marker}"));
        }
    }
    Ok(())
}

fn validate_link_config(home: &Path, config: &SavedConfig) -> Result<(), String> {
    let c = &config.client;
    let origin = format!("http://127.0.0.1:{}", c.link.tunnel_port);
    if config.runtime_role != "client"
        || c.transport != "link"
        || c.protocol_version != 1
        || c.token_env != "OPENCODEX_API_AUTH_TOKEN"
        || c.management_transport != "direct"
        || c.server_url.strip_suffix('/').unwrap_or(&c.server_url) != origin
        || c.management_url
            .strip_suffix('/')
            .unwrap_or(&c.management_url)
            != origin
        || chrono::DateTime::parse_from_rfc3339(&c.connected_at).is_err()
        || c.pending_operation
        || config.port == 0
        || config.port == c.link.tunnel_port
        || c.link.tunnel_port < 1024
        || !is_valid_hex64(&c.token_fingerprint)
        || !is_valid_key_id(&c.api_key_id)
        || !is_valid_link_id(&c.link.link_id)
    {
        return Err("Remote Link connection cannot be adopted".into());
    }
    for marker in ["client-connect-pending", "service-api-token.prev"] {
        if !absent(&home.join(marker)) {
            return Err(format!("Remote Link requires reconciliation of {marker}"));
        }
    }
    Ok(())
}

fn project_config(
    home: &Path,
    config: &SavedConfig,
) -> Result<(crate::relay::ManagedLinkHandoff, String), String> {
    check_connection(home, config)?;
    project_validated(home, config)
}

#[cfg(unix)]
pub(crate) type ForegroundProjection = (
    crate::relay::ManagedLinkHandoff,
    String,
    Option<ChildSidecar>,
);

#[cfg(unix)]
pub(crate) fn foreground_projection(home: &Path) -> Result<ForegroundProjection, String> {
    inspect_foreground(home, false)
}

#[cfg(unix)]
pub(crate) fn startup_projection(home: &Path) -> Result<ForegroundProjection, String> {
    inspect_foreground(home, true)
}

#[cfg(unix)]
fn inspect_foreground(home: &Path, allow_old_marker: bool) -> Result<ForegroundProjection, String> {
    inspect_foreground_config(home, &read_config(home)?, allow_old_marker)
}

#[cfg(unix)]
fn inspect_foreground_config(
    home: &Path,
    config: &SavedConfig,
    allow_old_marker: bool,
) -> Result<ForegroundProjection, String> {
    let Some(sidecar) = ChildSidecar::read(&home.join("link/client-link.json"))
        .map_err(|_| "invalid SSH tunnel sidecar")?
    else {
        let (handoff, owner) = project_config(home, config)?;
        return Ok((handoff, owner, None));
    };
    check_status_config(home, config)?;
    let link = &config.client.link;
    if sidecar.link_id != link.link_id || sidecar.tunnel_port != link.tunnel_port {
        return Err("SSH tunnel sidecar differs from the configured link".into());
    }
    if marker_link(home)?.as_deref() != Some(&link.link_id) && !allow_old_marker {
        return Err("child link marker differs from the configured link".into());
    }
    let (handoff, owner) = project_validated(home, config)?;
    let owner =
        crate::platform::sha256_hex(serde_json::json!([owner, sidecar]).to_string().as_bytes());
    Ok((handoff, owner, Some(sidecar)))
}

#[cfg(unix)]
fn marker_link(home: &Path) -> Result<Option<String>, String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Marker {
        link_id: String,
    }
    let Some(bytes) = crate::catalog_sync::read(&home.join("link/child-initiated.json"), 8192)
        .map_err(|_| "child link marker unreadable")?
    else {
        return Ok(None);
    };
    let marker: Marker = serde_json::from_slice(&bytes).map_err(|_| "invalid child link marker")?;
    Ok(Some(marker.link_id))
}

/// Startup has already bound the listener. Recheck the saved link under the config
/// transaction before backfilling its durable identity. Running relays only observe.
#[cfg(unix)]
pub(crate) fn record_startup_marker(
    home: &Path,
    expected_owner: &str,
    expected: &crate::relay::ManagedLinkHandoff,
) -> Result<(), String> {
    if marker_link(home)?.as_deref() == Some(&expected.link_id) {
        return Ok(());
    }
    let _lock = crate::mutation_lock::MutationLock::config(home)?;
    let (handoff, owner, sidecar) = startup_projection(home)?;
    if owner != expected_owner || handoff.listen_port != expected.listen_port || sidecar.is_none() {
        return Err("Remote Link changed during startup".into());
    }
    if marker_link(home)?.as_deref() != Some(&handoff.link_id) {
        let doc = serde_json::json!({"linkId":handoff.link_id});
        crate::platform::write_private_atomic(
            &home.join("link/child-initiated.json"),
            format!("{doc}\n").as_bytes(),
        )?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl ChildSidecar {
    pub(crate) fn ports(&self) -> (u16, u16) {
        (self.tunnel_port, self.peer_listener_port)
    }
    pub(crate) fn joined_home(&self, alias: &str, fingerprint: &str) -> Option<&str> {
        (self.alias == alias && self.hub_host_key_fingerprint == fingerprint)
            .then_some(&self.link_id)
    }
    pub(crate) fn supervise(
        self,
        home: &Path,
        current: impl Fn() -> bool + Send + 'static,
    ) -> Result<crate::ssh_tunnel::supervisor::Supervisor, String> {
        crate::ssh_tunnel::supervisor::Supervisor::start(
            home.into(),
            self.link_id,
            self.alias,
            self.tunnel_port,
            self.peer_listener_port,
            current,
        )
        .map_err(|e| e.to_string())
    }
}

fn project_validated(
    home: &Path,
    config: &SavedConfig,
) -> Result<(crate::relay::ManagedLinkHandoff, String), String> {
    let c = &config.client;
    read_verified_link_key(&home.join("service-api-token"), &c.token_fingerprint)?;
    let origin = format!("http://127.0.0.1:{}", c.link.tunnel_port);
    let identity = serde_json::json!([
        origin,
        origin,
        c.management_transport,
        c.api_key_id,
        c.connected_at,
        c.token_fingerprint,
        c.link.link_id,
        c.link.tunnel_port
    ]);
    let owner = crate::platform::sha256_hex(identity.to_string().as_bytes());
    Ok((
        crate::relay::ManagedLinkHandoff {
            schema: "ocx.full-link-handoff/1".into(),
            generation: random_hex(32)?,
            listen_port: config.port,
            tunnel_port: c.link.tunnel_port,
            link_id: c.link.link_id.clone(),
            api_key_id: c.api_key_id.clone(),
            token_fingerprint: c.token_fingerprint.clone(),
        },
        owner,
    ))
}

#[cfg(unix)]
pub(crate) mod fence {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::sync::Mutex;

    #[derive(PartialEq)]
    struct Stamp {
        dev: u64,
        ino: u64,
        size: u64,
        ctime: i64,
        nanos: i64,
    }
    const FILES: [&str; 6] = [
        "config.json",
        "client-connect-pending",
        "service-api-token.prev",
        "link/client-link.json",
        "link/child-initiated.json",
        "desktop-remote/disconnect.json",
    ];
    fn observe(home: &Path) -> Result<Vec<Option<Stamp>>, &'static str> {
        FILES
            .iter()
            .map(|file| match fs::symlink_metadata(home.join(file)) {
                Ok(m) if m.is_file() => Ok(Some(Stamp {
                    dev: m.dev(),
                    ino: m.ino(),
                    size: m.len(),
                    ctime: m.ctime(),
                    nanos: m.ctime_nsec(),
                })),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                _ => Err("client_state_changed"),
            })
            .collect()
    }
    pub(crate) struct Fence {
        pub(crate) secret: String,
        identity: String,
        observation: Mutex<Option<Vec<Option<Stamp>>>>,
    }
    impl Fence {
        pub(crate) fn new(secret: String, identity: String) -> Self {
            Self {
                secret,
                identity,
                observation: Mutex::new(None),
            }
        }
        pub(crate) fn check(
            &self,
            home: &Path,
            h: &crate::relay::ManagedLinkHandoff,
        ) -> Result<(), &'static str> {
            if !crate::runtime_health::serving(
                &home.join("runtime-port.json"),
                &self.secret,
                &h.generation,
            ) {
                return Err("client_runtime_stopping");
            }
            let mut saved = self
                .observation
                .lock()
                .map_err(|_| "client_state_changed")?;
            let current = observe(home)?;
            if saved.as_ref() != Some(&current) {
                let (latest, id, _) =
                    super::foreground_projection(home).map_err(|_| "client_state_changed")?;
                if id != self.identity
                    || latest.listen_port != h.listen_port
                    || observe(home)? != current
                {
                    return Err("client_state_changed");
                }
                *saved = Some(current);
            }
            Ok(())
        }
    }
}

/// One captured link owner for a sequence of read-only Home projections.
pub(crate) struct HomeRead<'a> {
    home: &'a Path,
    identity: String,
    tunnel_port: u16,
    pub(crate) listen_port: u16,
    creds: crate::relay::RelayCredentials,
    #[cfg(unix)]
    pub(crate) codex_selected: bool,
}
impl<'a> HomeRead<'a> {
    pub(crate) fn open(home: &'a Path) -> Result<Self, String> {
        let config: SavedConfig = read_config(home)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (h, identity, sidecar) = inspect_foreground_config(home, &config, false)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let (h, identity) = project_config(home, &config)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let connector = sidecar
            .map(|s| {
                crate::ssh_tunnel::Existing::new(
                    home,
                    &identity,
                    h.listen_port,
                    &s.link_id,
                    &s.alias,
                    s.tunnel_port,
                    s.peer_listener_port,
                )
                .map(std::sync::Arc::new)
            })
            .transpose()
            .map_err(|e| e.to_string())?;
        let raw_token =
            read_verified_link_key(&home.join("service-api-token"), &h.token_fingerprint)?;
        Ok(Self {
            home,
            identity,
            #[cfg(unix)]
            codex_selected: config.client.selected_clients.iter().any(|s| s == "codex"),
            tunnel_port: h.tunnel_port,
            listen_port: h.listen_port,
            creds: crate::relay::RelayCredentials {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                tunnel: connector.map(|s| s as std::sync::Arc<dyn crate::ssh_tunnel::Connector>),
                raw_token,
                link_id: h.link_id,
                token_fingerprint: h.token_fingerprint,
                api_key_id: h.api_key_id,
            },
        })
    }
    #[cfg(unix)]
    pub(crate) fn api_key_id(&self) -> &str {
        &self.creds.api_key_id
    }
    pub(crate) fn link_id(&self) -> &str {
        &self.creds.link_id
    }
    #[cfg(unix)]
    pub(crate) fn download_catalog(&self) -> Result<Option<Vec<u8>>, String> {
        download_catalog(self.tunnel_port, &self.creds, crate::relay::FETCH_DEADLINE)
    }
    #[cfg(unix)]
    pub(crate) fn fetch_settings(&self) -> crate::managed_settings::Fetch {
        let response = crate::relay::fetch_home_authenticated(
            self.tunnel_port,
            &self.creds,
            "GET",
            crate::relay::HOME_SETTINGS_PATH,
            crate::routes::RelayAuthKind::Bearer,
            None,
            crate::managed_settings::LIMIT,
        );
        crate::managed_settings::Fetch::from_response(
            response.map(|(head, bytes, _)| (head.status, bytes)),
        )
    }
    pub(crate) fn get(&self, path: &'static str, max_bytes: u64) -> Result<Vec<u8>, String> {
        self.get_optional(path, max_bytes)?
            .ok_or_else(|| format!("Home returned HTTP 404 for {path}"))
    }
    pub(crate) fn get_optional(
        &self,
        path: &'static str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let (status, body) = self.read_response(path, max_bytes)?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(format!("Home returned HTTP {status} for {path}"));
        }
        Ok(Some(body))
    }
    pub(crate) fn read_response(
        &self,
        path: &str,
        max_bytes: u64,
    ) -> Result<(u16, Vec<u8>), String> {
        crate::relay::fetch_home_authenticated(
            self.tunnel_port,
            &self.creds,
            "GET",
            path,
            crate::routes::RelayAuthKind::Bearer,
            None,
            max_bytes,
        )
        .map(|(head, bytes, _)| (head.status, bytes))
        .map_err(|_| format!("Home read failed for {path}"))
    }
    #[cfg(unix)]
    pub(crate) fn verify_codex_selected(&self) -> Result<(), String> {
        let config: SavedConfig = read_config(self.home)?;
        if !config.client.selected_clients.iter().any(|s| s == "codex") {
            return Err("Codex is not selected for this client".into());
        }
        let (h, owner, _) = inspect_foreground_config(self.home, &config, false)?;
        self.verify_projection((h, owner))
    }
    pub(crate) fn verify(&self) -> Result<(), String> {
        #[cfg(unix)]
        {
            let (h, owner, _) = foreground_projection(self.home)?;
            self.verify_projection((h, owner))
        }
        #[cfg(not(unix))]
        self.verify_projection(projection(self.home)?)
    }
    fn verify_projection(
        &self,
        (h, current): (crate::relay::ManagedLinkHandoff, String),
    ) -> Result<(), String> {
        if self.identity != current || h.listen_port != self.listen_port {
            return Err("Link changed during Home read".into());
        }
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn download_catalog(
    port: u16,
    creds: &crate::relay::RelayCredentials,
    timeout: std::time::Duration,
) -> Result<Option<Vec<u8>>, String> {
    use crate::relay::UpstreamError;
    match crate::relay::fetch_home_with_limits(
        port,
        creds,
        "GET",
        "/v1/catalog",
        crate::routes::RelayAuthKind::ApiKeyHeader,
        None,
        crate::catalog_sync::MAX_BYTES,
        crate::relay::RequestLimits {
            deadline: Some(std::time::Instant::now() + timeout),
            cancel: None,
        },
    ) {
        Err(UpstreamError::HomeUnreachable(_) | UpstreamError::RelayAuthTimedOut) => Ok(None),
        Err(_) => Err("could not authenticate or read the Home catalog response".into()),
        Ok((head, _, _)) if (500..600).contains(&head.status) => Ok(None),
        Ok((head, _, _)) if head.status != 200 => {
            Err(format!("Home catalog returned HTTP {}", head.status))
        }
        Ok((head, bytes, _)) => {
            let mut types = head
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"));
            let mime = types
                .next()
                .map(|(_, v)| v.split(';').next().unwrap().trim().to_ascii_lowercase())
                .unwrap_or_default();
            if types.next().is_some() || !(mime == "application/json" || mime.ends_with("+json")) {
                return Err("Home catalog response was not JSON".into());
            }
            crate::catalog_status::validate_download(&bytes)?;
            Ok(Some(bytes))
        }
    }
}
