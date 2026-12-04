//! Resume a stock headless disconnect after the Desktop restore phase.
mod file_routes;
mod prepare;
use crate::{
    disconnect_catalog,
    managed_link::{self, CatalogAfter, DisconnectReceipt},
    mutation_lock::MutationLock,
    platform,
};
use serde_json::{Value, json};
use std::{fs, io::ErrorKind, path::Path};

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(e) if e.kind() == ErrorKind::NotFound)
}

fn desktop_library() -> std::path::PathBuf {
    use std::path::PathBuf;
    let setting = |name| {
        std::env::var(name)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    };
    if let Some(path) = setting("OPENCODEX_CLAUDE_DESKTOP_CONFIG_DIR") {
        return path;
    }
    setting("CLAUDE_USER_DATA_DIR")
        .unwrap_or_else(|| {
            let home = platform::resolve_user_home();
            if cfg!(target_os = "macos") {
                home.join("Library/Application Support/Claude-3p")
            } else {
                setting("XDG_CONFIG_HOME")
                    .unwrap_or_else(|| home.join(".config"))
                    .join("Claude-3p")
            }
        })
        .join("configLibrary")
}

// A missing desktop-remote bundle can still have a legacy profile using this link's credential.
fn verify_no_legacy_profile(owner: &str) -> Result<(), String> {
    let library = desktop_library();
    if !absent(&library) && !fs::symlink_metadata(&library).is_ok_and(|m| m.is_dir()) {
        return Err("unsafe Desktop profile library".into());
    }
    let Some(bytes) = crate::catalog_sync::read(&library.join("_meta.json"), 1024 * 1024)? else {
        return Ok(());
    };
    let meta: Value = serde_json::from_slice(&bytes).map_err(|_| "invalid Desktop profile list")?;
    let entries = meta["entries"]
        .as_array()
        .filter(|a| a.len() <= 256)
        .ok_or("invalid Desktop profile list")?;
    let selected = meta
        .get("appliedId")
        .map(|v| v.as_str().ok_or("invalid selected Desktop profile"))
        .transpose()?;
    let mut seen = std::collections::BTreeSet::new();
    let mut total = bytes.len();
    for row in entries {
        let id = row["id"].as_str().ok_or("invalid Desktop profile id")?;
        if id.is_empty()
            || id.len() > 128
            || !id.as_bytes()[0].is_ascii_alphanumeric()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || !seen.insert(id)
            || !row["name"].is_string()
        {
            return Err("invalid Desktop profile list".into());
        }
        let Some(data) =
            crate::catalog_sync::read(&library.join(format!("{id}.json")), 1024 * 1024)?
        else {
            if selected == Some(id) {
                return Err("selected Desktop profile missing".into());
            }
            continue;
        };
        total += data.len();
        if total > 8 * 1024 * 1024 {
            return Err("Desktop profile library exceeds inspection limit".into());
        }
        let profile: Value =
            serde_json::from_slice(&data).map_err(|_| "invalid Desktop profile")?;
        if !profile.is_object() {
            return Err("invalid Desktop profile".into());
        }
        if profile["inferenceProvider"] == "gateway"
            && profile["inferenceCredentialKind"] == "static"
        {
            let url = profile["inferenceGatewayBaseUrl"]
                .as_str()
                .and_then(|s| url::Url::parse(s).ok())
                .ok_or("invalid Desktop gateway origin")?;
            if !profile["inferenceGatewayApiKey"].is_string()
                || !matches!(url.scheme(), "http" | "https")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || !matches!(url.path(), "/" | "/v1" | "/v1/")
            {
                return Err("invalid Desktop gateway credential".into());
            }
            if url.origin().ascii_serialization() == owner {
                return Err("desktop_disconnect_after_state_changed".into());
            }
        }
    }
    if selected.is_some_and(|id| !seen.contains(id)) {
        return Err("invalid selected Desktop profile".into());
    }
    Ok(())
}

fn advance(
    path: &Path,
    receipt: &mut DisconnectReceipt,
    phase: &str,
    after: Option<CatalogAfter>,
) -> Result<(), String> {
    // Stock compares JSON.stringify(catalogAfter) on retry, including member order.
    // Serialize the tagged struct directly so "kind" precedes "fingerprint".
    let mut next = receipt.clone();
    next.phase = phase.into();
    if after.is_some() {
        next.catalog_after = after;
    }
    let mut bytes = serde_json::to_vec_pretty(&next).unwrap();
    bytes.push(b'\n');
    platform::write_checked_app_file(path, &bytes, true, || {
        if managed_link::read_disconnect_receipt(path)?.as_ref() == Some(receipt) {
            Ok(())
        } else {
            Err("client_disconnect_receipt_changed".into())
        }
    })?;
    *receipt = next;
    Ok(())
}

// Preserve every unrelated JSON value verbatim, including numbers outside Rust's native integer range.
fn clear_connection(home: &Path, receipt: &DisconnectReceipt) -> Result<(), String> {
    let path = home.join("config.json");
    let before = crate::catalog_sync::read(&path, 128 * 1024 * 1024)?.ok_or("missing config")?;
    managed_link::verify_disconnect_owner(home, receipt)?;
    let bytes = before.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&before);
    let fields: std::collections::BTreeMap<String, &serde_json::value::RawValue> =
        serde_json::from_slice(bytes).map_err(|_| "invalid client config")?;
    let meta = "configRebaseProvenance";
    let mut deleted = vec!["client".to_string(), "runtimeRole".to_string()];
    let mut write_meta = true;
    if let Some(raw) = fields.get(meta) {
        let value: Value =
            serde_json::from_str(raw.get()).map_err(|_| "invalid rebase provenance")?;
        let keys = value["deletedTopLevelKeys"].as_array();
        write_meta = value["version"] == 1
            && keys
                .is_some_and(|items| items.iter().all(|v| v.as_str().is_some_and(|k| k != meta)));
        if write_meta {
            deleted.extend(
                keys.unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|k| !fields.contains_key(*k))
                    .map(str::to_owned),
            );
        }
    }
    deleted.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    deleted.dedup();
    let provenance =
        serde_json::value::to_raw_value(&json!({"version":1,"deletedTopLevelKeys":deleted}))
            .unwrap();
    let mut fields = fields
        .into_iter()
        .filter(|(k, _)| k != "client" && k != "runtimeRole" && !(write_meta && k == meta))
        .collect::<Vec<_>>();
    fields.sort_by_key(|(_, raw)| raw.get().as_ptr() as usize);
    if write_meta {
        fields.push((meta.to_owned(), &provenance));
    }
    let mut next = String::from("{");
    for (index, (name, raw)) in fields.into_iter().enumerate() {
        if index != 0 {
            next.push(',');
        }
        next.push_str("\n  ");
        next.push_str(&serde_json::to_string(&name).unwrap());
        next.push_str(": ");
        next.push_str(raw.get());
    }
    next.push_str("\n}\n");
    platform::write_checked_app_file(&path, next.as_bytes(), true, || {
        if crate::catalog_sync::read(&path, 128 * 1024 * 1024)?.as_deref() != Some(&before) {
            return Err("client_disconnect_owner_changed".into());
        }
        Ok(())
    })
}

enum Failure {
    Error(String),
    Mismatch(&'static str),
}
impl From<String> for Failure {
    fn from(s: String) -> Self {
        Self::Error(s)
    }
}
impl From<&str> for Failure {
    fn from(s: &str) -> Self {
        Self::Error(s.to_owned())
    }
}

fn disconnected_config(config: &Value) -> bool {
    config.is_object()
        && config.get("client").is_none()
        && matches!(config.get("runtimeRole"), None | Some(Value::String(_)))
        && matches!(
            config["runtimeRole"].as_str(),
            None | Some("standalone" | "hub")
        )
}

// A failed client enrollment can leave a standalone switch record and an uncommitted token.
// Only a valid pending-connect marker for the exact file authenticates removal of that token.
fn cleanup_enrollment_token(home: &Path) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;
    let token = home.join("service-api-token");
    let marker = home.join("client-connect-pending");
    let Some(bytes) = crate::catalog_sync::read(&token, 4096)? else {
        return Ok(false);
    };
    let secret = platform::SecretBytes::new(bytes);
    let text = std::str::from_utf8(secret.as_slice())
        .map_err(|_| "unsafe service token")?
        .trim();
    if text.is_empty() || absent(&marker) {
        return Ok(false);
    }
    let read_marker = || -> Result<String, String> {
        let stat =
            fs::symlink_metadata(&marker).map_err(|_| "pending client connection owner changed")?;
        if !stat.is_file() || stat.nlink() != 1 || stat.len() != 65 {
            return Err("pending client connection owner is unsafe".into());
        }
        let bytes = crate::catalog_sync::read(&marker, 65)?
            .ok_or("pending client connection owner changed")?;
        let value = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.strip_suffix('\n'))
            .filter(|s| crate::relay_auth::is_valid_hex64(s))
            .ok_or("pending client connection owner is malformed")?;
        Ok(value.to_owned())
    };
    let fingerprint = crate::relay_auth::token_fingerprint_hex(text);
    if read_marker()? != fingerprint {
        return Ok(false);
    }
    let current = platform::SecretBytes::new(
        crate::catalog_sync::read(&token, 4096)?.ok_or("client_token_changed")?,
    );
    if current.as_slice() != secret.as_slice() {
        return Err("client_token_changed".into());
    }
    crate::journal::remove_optional_file(&token)?;
    if read_marker()? != fingerprint {
        return Err("pending client connection owner changed".into());
    }
    crate::journal::remove_optional_file(&marker)?;
    Ok(true)
}

fn resume(
    home: &Path,
    keep: bool,
    expected: Option<&str>,
    recover: bool,
) -> Result<Value, Failure> {
    let _attempt = MutationLock::disconnect_attempt()?;
    let backup = prepare::run(home, keep, expected, recover)?;
    let _lifecycle = MutationLock::lifecycle()?;
    let _config = MutationLock::config(home)?;
    let dir = home.join("desktop-remote");
    if !absent(&dir) && !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return Err("client_disconnect_receipt_unsafe".into());
    }
    let path = dir.join("disconnect.json");
    let receipt = managed_link::read_disconnect_receipt(&path).map_err(|_| {
        if expected.is_some() {
            Failure::Mismatch("disconnect_pending")
        } else {
            "client_disconnect_receipt_unsafe".into()
        }
    })?;
    let config: Value = managed_link::read_config(home)?;
    let disconnected = disconnected_config(&config);
    let pending = receipt.as_ref().is_some_and(|r| r.phase != "complete");
    if !disconnected && !pending {
        if let Some(expected) = expected
            && managed_link::handoff(home).is_ok_and(|h| h.link_id != expected)
        {
            return Err(Failure::Mismatch("other_link"));
        }
        return Err("client connection changed after disconnect preparation".into());
    }
    if expected.is_some() && !pending {
        return Err(Failure::Mismatch(
            if absent(&home.join("client-connect-pending")) {
                "disconnected"
            } else {
                "pending_operation"
            },
        ));
    }
    for dir in ["link", "route-intent"] {
        let path = home.join(dir);
        if !absent(&path) && !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
            return Err(format!("unsafe {dir} directory").into());
        }
    }
    if disconnected
        && !pending
        && expected.is_none()
        && !absent(&home.join("link/native-intent-originals.json"))
    {
        for name in [
            "ocx.pid",
            "runtime-port.json",
            "link/client-link.json",
            "link/client-tunnel.pid",
        ] {
            if !absent(&home.join(name)) {
                return Err(
                    format!("disconnect recovery requires reconciliation of {name}").into(),
                );
            }
        }
        let guard = || {
            if !disconnected_config(&managed_link::read_config(home)?)
                || managed_link::read_disconnect_receipt(&path)? != receipt
            {
                return Err("client_connection_changed".into());
            }
            Ok(())
        };
        let mut removed = false;
        if !crate::native_intent::restore(home, guard, || {
            removed = cleanup_enrollment_token(home)?;
            Ok(())
        })? {
            return Err("native intent record changed".into());
        }
        return Ok(
            json!({"restored":true,"tokenRemoved":removed,"catalogRemoved":false,"catalogRestored":false,"apiKeyId":"","restartRequired":false,"nativeIntentOnly":true}),
        );
    }
    let mut receipt = receipt.ok_or("disconnect refused: no recoverable connected state")?;
    let mut link_id = None;
    if disconnected {
        if !matches!(
            receipt.phase.as_str(),
            "clearing_connection" | "connection_cleared" | "complete"
        ) {
            return Err("client_disconnect_owner_changed".into());
        }
    } else {
        let id = managed_link::verify_disconnect_owner(home, &receipt).map_err(|e| {
            if expected.is_some() {
                Failure::Mismatch("disconnect_pending")
            } else {
                Failure::Error(e)
            }
        })?;
        if expected.is_some_and(|s| s != id) {
            return Err(Failure::Mismatch("disconnect_pending"));
        }
        link_id = Some(id);
        if !matches!(
            receipt.phase.as_str(),
            "desktop_restored"
                | "catalog_settled"
                | "removing_token"
                | "token_removed"
                | "clearing_connection"
        ) {
            return Err(
                "disconnect must finish restoring application settings before credential removal"
                    .into(),
            );
        }
    }
    if keep != receipt.keep_catalog {
        return Err("client_disconnect_options_changed".into());
    }
    for name in [
        "client-connect-pending",
        "link/client-link.json",
        "link/child-initiated.json",
        "link/client-tunnel.pid",
        "service-api-token.prev",
        "desktop-remote/state.json",
        "desktop-remote/baseline.json",
        "ocx.pid",
        "runtime-port.json",
    ] {
        if !absent(&home.join(name)) {
            if expected.is_some()
                && matches!(
                    name,
                    "client-connect-pending"
                        | "link/client-link.json"
                        | "link/child-initiated.json"
                )
            {
                return Err(Failure::Mismatch("disconnect_pending"));
            }
            return Err(format!("disconnect recovery requires reconciliation of {name}").into());
        }
    }
    if receipt.desktop_after_fingerprint.is_some() && pending {
        return Err("desktop_disconnect_after_state_changed".into());
    }
    verify_no_legacy_profile(&receipt.owner.server_url)?;
    let catalog = platform::resolve_codex_home().join("opencodex-catalog.json");
    let token = home.join("service-api-token");
    if matches!(
        receipt.phase.as_str(),
        "desktop_restored" | "catalog_settled"
    ) {
        let link = link_id
            .as_deref()
            .ok_or("client_disconnect_owner_changed")?;
        crate::state::read_verified_link_key(&token, &receipt.token_fingerprint)?;
        if receipt.phase == "desktop_restored" {
            let ownership: disconnect_catalog::CatalogOwnership =
                serde::Deserialize::deserialize(&config["client"])
                    .map_err(|_| "invalid catalog ownership record")?;
            ownership.preflight(&catalog, keep)?;
            let after = ownership.settle(&catalog, keep)?;
            advance(&path, &mut receipt, "catalog_settled", Some(after))?;
        }
        disconnect_catalog::verify(
            &catalog,
            receipt
                .catalog_after
                .as_ref()
                .ok_or("client_catalog_changed_during_disconnect")?,
        )?;
        let route = home.join("route-intent/receipt.json");
        if let Some(bytes) = crate::catalog_sync::read(&route, 16 * 1024 * 1024)? {
            let record: Value =
                serde_json::from_slice(&bytes).map_err(|_| "invalid route receipt")?;
            let owner = record["linkId"].as_str().unwrap_or(link);
            if !crate::relay_auth::is_valid_link_id(owner) {
                return Err("invalid route receipt owner".into());
            }
            crate::route_intent::validate_receipt(home, owner, &record)?;
            if record["linkId"] == link {
                crate::journal::remove_optional_file(&route)?;
            }
        }
        let initial = home.join(format!("route-intent/initial-{link}.json"));
        if !absent(&initial) {
            let cleared = json!({"version":1,"linkId":link,"clients":{}});
            platform::write_app_file_atomic(
                &initial,
                &serde_json::to_vec(&cleared).unwrap(),
                true,
            )?;
        }
        for name in [
            "link/home-route-intent.json",
            "link/file-intent-originals.json",
            "route-intent/unapplied.json",
        ] {
            crate::journal::remove_optional_file(&home.join(name))?;
        }
        crate::native_intent::restore(
            home,
            || {
                managed_link::verify_disconnect_owner(home, &receipt)?;
                if managed_link::read_disconnect_receipt(&path)?.as_ref() != Some(&receipt) {
                    return Err("client_disconnect_receipt_changed".into());
                }
                crate::state::read_verified_link_key(&token, &receipt.token_fingerprint)?;
                Ok(())
            },
            || Ok(()),
        )?;
        advance(&path, &mut receipt, "removing_token", None)?;
    }
    let recorded = receipt
        .catalog_after
        .as_ref()
        .ok_or("client_catalog_changed_during_disconnect")?;
    disconnect_catalog::verify(&catalog, recorded)?;
    let restored = matches!(recorded, CatalogAfter::File { .. });
    let mut removed = false;
    if !absent(&token) {
        if disconnected {
            return Err("client_token_changed".into());
        }
        crate::state::read_verified_link_key(&token, &receipt.token_fingerprint)?;
        crate::journal::remove_optional_file(&token)?;
        removed = true;
    }
    if receipt.phase == "removing_token" {
        advance(&path, &mut receipt, "token_removed", None)?;
    }
    if receipt.phase == "token_removed" {
        advance(&path, &mut receipt, "clearing_connection", None)?;
    }
    if !disconnected {
        clear_connection(home, &receipt)?;
    }
    if receipt.phase == "clearing_connection" {
        advance(&path, &mut receipt, "connection_cleared", None)?;
    }
    crate::journal::remove_optional_file(&home.join("hub-management-session.json"))?;
    if !disconnected {
        let _ = crate::journal::remove_optional_file(&home.join("link/home-codex-settings.json"));
    }
    let _ = crate::journal::remove_optional_file(&home.join("hub-state.json"));
    if receipt.phase != "complete" {
        advance(&path, &mut receipt, "complete", None)?;
    }
    let mut result = json!({"restored":true, "tokenRemoved":removed, "catalogRemoved":!keep, "catalogRestored":!keep && restored,
        "apiKeyId":receipt.owner.api_key_id,"restartRequired":receipt.desktop_after_fingerprint.is_some(),
        "homeRevoke":"not_applicable","tunnel":if expected.is_some() {Value::Null} else {json!({"tunnel":"absent"})},"revoke":{"apiKeyId":receipt.owner.api_key_id,"location":"Integrations → API Keys"}});
    if let Some(dir) = backup {
        result["recoveryBackupDir"] = dir;
    }
    Ok(result)
}

pub(crate) fn command(home: &Path, args: &[&str]) -> u8 {
    let mut args = args.iter().copied();
    let (mut json, mut keep, mut link) = (false, false, None);
    let (mut recover, mut yes) = (false, false);
    while let Some(arg) = args.next() {
        match arg {
            "--keep-catalog" if !keep => keep = true,
            "--json" if !json => json = true,
            "--recover-config" if !recover => recover = true,
            "--yes" if !yes => yes = true,
            _ => {
                let id = if arg == "--expect-link" {
                    args.next()
                } else {
                    arg.strip_prefix("--expect-link=")
                };
                if link.is_some() || !id.is_some_and(crate::relay_auth::is_valid_link_id) {
                    eprintln!(
                        "Usage: ocx disconnect [--keep-catalog] [--recover-config --yes] [--json] [--expect-link LINK_ID]"
                    );
                    return 2;
                }
                link = id;
            }
        }
    }
    if recover != yes || (recover && link.is_some()) {
        eprintln!("--recover-config requires --yes and cannot be combined with --expect-link");
        return 2;
    }
    match resume(home, keep, link, recover) {
        Ok(data) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&data).unwrap())
            } else if data["nativeIntentOnly"] == true {
                println!(
                    "Not connected; restored the standalone native switches an interrupted Remote Link enrollment had changed."
                );
                if data["tokenRemoved"] == true {
                    println!("Removed the service token that enrollment left behind.");
                }
            } else {
                println!("Disconnected locally; native Codex state was restored.");
                if let Some(dir) = data["recoveryBackupDir"].as_str() {
                    println!(
                        "Codex recovery snapshot: {}/snapshot.json (private; retained for manual inspection).",
                        crate::managed_cli::terminal_text(dir)
                    );
                }
                if data["restartRequired"] == true {
                    println!(
                        "Fully quit and reopen Claude Desktop; local cleanup cannot revoke an in-memory credential."
                    )
                }
                println!(
                    "The hub key {} is still valid. Revoke it from Integrations → API Keys.",
                    crate::managed_cli::terminal_text(data["apiKeyId"].as_str().unwrap())
                );
            }
            0
        }
        Err(Failure::Mismatch(reason)) => {
            eprintln!("Disconnect refused (child_link_mismatch: {reason}); nothing was changed.");
            eprintln!("{{\"phase\":\"child_link_mismatch\",\"reason\":\"{reason}\"}}");
            5
        }
        Err(Failure::Error(e)) => {
            eprintln!("{e}");
            1
        }
    }
}
