//! Prepare under the lifecycle and config locks; Codex restore acquires its own config lock.
use super::*;
use crate::{
    catalog_sync,
    managed_journal::{self, RestoreMode},
};

fn no_owned_routes(home: &Path, client: &Value, port: Option<u16>) -> Result<(), String> {
    for file in ["route-intent/receipt.json", "link/home-route-intent.json"] {
        if !absent(&home.join(file)) {
            return Err("disconnect requires file route cleanup".into());
        }
    }
    let store = home.join("integrations");
    // An enrollment with no apply yet may safely preserve a pre-existing standalone integration.
    let never_applied = catalog_sync::read(&home.join("route-intent/unapplied.json"), 4096)
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .is_some_and(|v| {
            v.as_object().is_some_and(|o| o.len() == 3)
                && v["version"] == 1
                && v["linkId"] == client["link"]["linkId"]
                && v["connectedAt"] == client["connectedAt"]
        });
    let records = crate::opencode_integration::read_records(&store)?;
    if !never_applied && !records.as_object().unwrap().is_empty() {
        return Err("route ownership exists without a cleanup receipt".into());
    }
    if !never_applied && crate::route_intent::aside_profile_owned(&store)? {
        return Err("Aside route ownership exists without a cleanup receipt".into());
    }
    for id in client["selectedClients"]
        .as_array()
        .ok_or("invalid selected clients")?
    {
        match id.as_str() {
            Some("codex" | "claude") => (),
            Some(id) if never_applied && records.get(id).is_some() => (),
            Some("opencode") => crate::opencode_integration::verify_absent()?,
            Some("aside") => crate::aside_profiles::verify_absent()?,
            Some("droid") => crate::opencode_integration::verify_droid_absent(
                port.ok_or("missing local port for Factory Droid route verification")?,
            )?,
            _ => return Err("selected integration requires file route cleanup".into()),
        }
    }
    Ok(())
}

pub(super) fn run(
    home: &Path,
    keep: bool,
    expected: Option<&str>,
    recover: bool,
) -> Result<Option<Value>, Failure> {
    let path = home.join("desktop-remote/disconnect.json");
    let dir = path.parent().unwrap();
    let (mut receipt, client, selected, applied) = {
        let _l = MutationLock::lifecycle()?;
        let _c = MutationLock::config(home)?;
        if !absent(dir) && !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
            return Err("client_disconnect_receipt_unsafe".into());
        }
        let prior = managed_link::read_disconnect_receipt(&path).map_err(|_| {
            if expected.is_some() {
                Failure::Mismatch("disconnect_pending")
            } else {
                "client_disconnect_receipt_unsafe".into()
            }
        })?;
        if prior
            .as_ref()
            .is_some_and(|r| !matches!(r.phase.as_str(), "complete" | "prepared"))
        {
            return Ok(None);
        }
        let mut config: Value = managed_link::read_config(home)?;
        if disconnected_config(&config) {
            return Ok(None);
        }
        let (id, receipt) = managed_link::prepare_disconnect_receipt(home, keep)?;
        if expected.is_some_and(|s| s != id) {
            return Err(Failure::Mismatch(
                if prior.as_ref().is_some_and(|r| r.phase == "prepared") {
                    "disconnect_pending"
                } else {
                    "other_link"
                },
            ));
        }
        if let Some(r) = prior.as_ref() {
            if r.phase == "complete" && r.owner == receipt.owner {
                return Err("client_disconnect_completed_owner_reappeared".into());
            }
            if r.phase == "prepared" && r != &receipt {
                return Err("client_disconnect_owner_or_options_changed".into());
            }
        }
        if prior.is_none() && !absent(dir) {
            return Err("desktop_disconnect_store_requires_reconciliation".into());
        }
        for name in [
            "ocx.pid",
            "runtime-port.json",
            "link/client-tunnel.pid",
            "desktop-remote/state.json",
            "desktop-remote/baseline.json",
        ] {
            if !absent(&home.join(name)) {
                return Err(format!("disconnect requires reconciliation of {name}").into());
            }
        }
        for name in ["link", "integrations", "route-intent"] {
            let parent = home.join(name);
            if !absent(&parent) && !fs::symlink_metadata(parent).is_ok_and(|m| m.is_dir()) {
                return Err(format!("unsafe {name} directory").into());
            }
        }
        verify_no_legacy_profile(&receipt.owner.server_url)?;
        crate::state::read_verified_link_key(
            &home.join("service-api-token"),
            &receipt.token_fingerprint,
        )?;
        let client = config["client"].take();
        let applied = file_routes::bound(home, &id)?;
        if applied.is_none() {
            let port = config["port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p != 0);
            no_owned_routes(home, &client, port)?;
        }
        let ownership: disconnect_catalog::CatalogOwnership =
            serde::Deserialize::deserialize(&client).map_err(|_| "invalid catalog ownership")?;
        ownership.preflight(
            &platform::resolve_codex_home().join("opencodex-catalog.json"),
            keep,
        )?;
        if prior.as_ref() != Some(&receipt) {
            platform::ensure_private_dir(dir)?;
            let mut bytes = serde_json::to_vec_pretty(&receipt).unwrap();
            bytes.push(b'\n');
            platform::write_checked_app_file(&path, &bytes, true, || {
                if managed_link::read_disconnect_receipt(&path)? != prior {
                    return Err("client_disconnect_receipt_changed".into());
                }
                Ok(())
            })?;
        }
        let selected = client["selectedClients"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "codex");
        (receipt, client, selected, applied)
    };
    let guard = || -> Result<(), String> {
        let config: Value = managed_link::read_config(home)?;
        if config["runtimeRole"] != "client"
            || config["client"] != client
            || managed_link::read_disconnect_receipt(&path)?.as_ref() != Some(&receipt)
        {
            return Err("client_disconnect_owner_changed".into());
        }
        crate::state::read_verified_link_key(
            &home.join("service-api-token"),
            &receipt.token_fingerprint,
        )?;
        Ok(())
    };
    if applied == Some(true) {
        file_routes::cleanup(
            home,
            client["link"]["linkId"].as_str().ok_or("invalid link id")?,
            recover,
            guard,
        )?;
    }
    let key = &receipt.owner.api_key_id;
    let outcome = managed_journal::restore_guarded(
        home,
        if recover {
            RestoreMode::Disconnect(key)
        } else {
            RestoreMode::PreserveEdits
        },
        Some((key, selected)),
        guard,
    );
    let _l = MutationLock::lifecycle()?;
    let _c = MutationLock::config(home)?;
    guard()?;
    let result = match outcome {
        Ok(v) if v["complete"] == true => v,
        other => {
            crate::journal::remove_optional_file(&path)?;
            let _ = fs::remove_dir(dir);
            let reason = other.err().unwrap_or_else(|| "disconnect refused: Codex journal restore was partial; retry ocx disconnect --recover-config --yes".to_owned());
            return Err(reason.into());
        }
    };
    verify_no_legacy_profile(&receipt.owner.server_url)?;
    advance(&path, &mut receipt, "desktop_restored", None)?;
    Ok(result.get("recoveryBackupDir").cloned())
}
