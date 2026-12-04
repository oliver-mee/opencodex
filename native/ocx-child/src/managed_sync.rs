//! Connected full-client sync. The link apply lock spans the Home read and every local apply.
use crate::{
    catalog_sync, cli,
    managed_link::{self, HomeRead},
    mutation_lock::MutationLock,
    native_intent, opencode_integration, route_intent,
};
use serde_json::{Value, json};
use std::path::Path;

#[derive(Clone, Copy)]
pub(crate) enum Overwrite<'a> {
    None,
    All,
    Client(&'a str),
}
impl Overwrite<'_> {
    pub(crate) fn permits(self, id: &str) -> bool {
        match self {
            Self::None => false,
            Self::All => true,
            Self::Client(client) => client == id,
        }
    }
}

pub(crate) fn sync(home: &Path, connection: &HomeRead) -> Result<bool, String> {
    sync_with_options(home, connection, Overwrite::None)
}
fn sync_with_options(
    home: &Path,
    connection: &HomeRead,
    overwrite: Overwrite,
) -> Result<bool, String> {
    let runtime = catalog_sync::runtime(home, connection.listen_port)?;
    let policy = route_intent::sync_policy(home, connection)?;
    let guard = || -> Result<(), String> {
        connection.verify()?;
        if let Some(p) = &policy {
            p.verify_local(home, connection)?;
        } else if !route_intent::local_off(home)?.is_empty() {
            return Err("local route policy changed during sync".into());
        }
        if catalog_sync::runtime(home, connection.listen_port)? != runtime {
            return Err("client runtime changed during sync".into());
        }
        Ok(())
    };
    guard()?;
    if policy
        .as_ref()
        .map_or(connection.codex_selected, |p| p.enabled("codex"))
        && crate::managed_journal::needs_handover(
            &crate::platform::resolve_codex_home(),
            home,
            connection.api_key_id(),
            connection.listen_port,
        )?
        && crate::managed_journal::handover_under_apply(home, connection, guard)? != "adopted"
    {
        return Err("Codex journal changed before sync could adopt it".into());
    }
    let (catalog, settings) =
        catalog_sync::refresh_policy(home, connection, true, policy.as_ref())?;
    let applied_codex = settings.is_some() && crate::platform::resolve_codex_home().is_dir();
    let restart_if_applied = || {
        if applied_codex {
            crate::runtime_health::restart_after_apply(home, connection, runtime.as_deref())
        } else {
            Ok(())
        }
    };
    let apply_selected_codex = |settings| -> Result<(), String> {
        if let Some(source) = settings {
            let selected = || {
                guard()?;
                connection.verify_codex_selected()?;
                #[derive(serde::Deserialize)]
                #[serde(rename_all = "camelCase")]
                struct Config {
                    #[serde(default)]
                    client_integrations: Value,
                }
                if managed_link::read_config::<Config>(home)?.client_integrations["codex"] == false
                {
                    return Err("selected Codex integration is disabled".into());
                }
                Ok(())
            };
            crate::managed_journal::enable_route(home, connection, source, selected)?;
        }
        Ok(())
    };
    let Some(policy) = policy.as_ref() else {
        apply_selected_codex(settings)?;
        crate::catalog_cache::refresh_connected(home, guard)?;
        restart_if_applied()?;
        return Ok(catalog["stale"] == true);
    };
    let needs_roster = route_intent::CLIENTS.iter().any(|id| policy.enabled(id));
    let models = if policy.only_local() {
        None
    } else if needs_roster {
        crate::model_roster::fetch(connection)
            .ok()
            .map(|rows| rows.iter().map(|m| m.export()).collect())
    } else {
        Some(Vec::new())
    };
    let roster_pending = models.is_none();
    {
        let _life = MutationLock::lifecycle()?;
        let _config = MutationLock::config(home)?;
        guard()?;
        let owners = opencode_integration::read_records(&home.join("integrations"))?;
        route_intent::ApplyReceipt::prepare(
            home,
            connection.link_id(),
            "codex",
            policy,
            &owners,
            None,
        )?;
    }
    let mut errors = Vec::new();
    let mut record = |client: &str, result: Result<(), String>| {
        if let Err(reason) = result {
            errors.push(format!("{client}: {reason}"));
        }
    };
    guard()?;
    if policy.applies_to("codex") {
        record(
            "codex",
            native_intent::apply_codex(home, connection, policy, settings),
        );
    } else {
        record("codex", apply_selected_codex(settings));
    }
    if policy.applies_to("claude") && (!roster_pending || !policy.enabled("claude")) {
        guard()?;
        record(
            "claude",
            native_intent::apply_claude(home, connection, policy),
        );
    }
    for id in ["grok", "claude-desktop"] {
        if policy.applies_to(id) && (!roster_pending || !policy.enabled(id)) {
            guard()?;
            record(
                id,
                native_intent::apply_native_state(home, connection, policy, id, models.as_deref()),
            );
        }
    }
    if policy.applies_to("opencode") && (!roster_pending || !policy.enabled("opencode")) {
        guard()?;
        record(
            "opencode",
            opencode_integration::apply_policy(
                home,
                connection,
                policy,
                models.clone(),
                overwrite.permits("opencode"),
            )
            .map(|_| ()),
        );
    }
    crate::catalog_cache::refresh_connected(home, guard)?;
    guard()?;
    {
        let _life = MutationLock::lifecycle()?;
        let _config = MutationLock::config(home)?;
        guard()?;
        route_intent::finish_unowned_files(
            home,
            connection.link_id(),
            policy,
            errors.is_empty(),
            models.as_deref(),
            overwrite,
        )?;
    }
    let receipt = route_intent::read_receipt(home)?;
    for row in receipt["outcomes"]
        .as_array()
        .ok_or("missing sync outcomes")?
    {
        if !matches!(row["outcome"].as_str(), Some("current" | "not_installed")) {
            errors.push(format!(
                "{}: {}",
                row["client"].as_str().unwrap_or("?"),
                row["outcome"].as_str().unwrap_or("unknown")
            ));
        }
    }
    if !errors.is_empty() {
        return Err(errors.join(", "));
    }
    restart_if_applied()?;
    Ok(catalog["stale"] == true || policy.stale())
}

pub(crate) fn command(home: &Path, args: &[String]) -> u8 {
    let mut rest = Vec::new();
    let mut overwrite = false;
    let mut target = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--overwrite-conflict" if !overwrite => overwrite = true,
            flag if target.is_none()
                && (flag == "--overwrite-client" || flag.starts_with("--overwrite-client=")) =>
            {
                target = flag
                    .strip_prefix("--overwrite-client=")
                    .or_else(|| iter.next().map(String::as_str));
                if !target.is_some_and(|id| route_intent::CLIENTS.contains(&id)) {
                    eprintln!("--overwrite-client requires a supported client");
                    return 2;
                }
            }
            _ => rest.push(arg.clone()),
        }
    }
    if target.is_some() && !overwrite {
        eprintln!("--overwrite-client requires --overwrite-conflict");
        return 2;
    }
    let (json_output, link, hub) = match cli::sync_flags(&rest) {
        Ok(flags) => flags,
        Err(code) => return code,
    };
    run(
        home,
        json_output,
        link,
        hub,
        false,
        if overwrite {
            target.map_or(Overwrite::All, Overwrite::Client)
        } else {
            Overwrite::None
        },
    )
}

pub(crate) fn route_command(home: &Path, flags: &[&str]) -> u8 {
    let mut overwrite = false;
    let mut device = None;
    let mut json = false;
    let mut args = flags.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            "--json" if !json => json = true,
            "--overwrite-conflict" if !overwrite => overwrite = true,
            s if (s == "--device" || s.starts_with("--device=")) && device.is_none() => {
                device = s
                    .strip_prefix("--device=")
                    .or_else(|| args.next())
                    .filter(|s| !s.is_empty() && !s.starts_with("--"));
                if device.is_none() {
                    eprintln!("Error: --device requires a value");
                    return 2;
                }
            }
            _ => {
                eprintln!(
                    "Usage: ocx route to sync [--device this|LINK_ID] [--overwrite-conflict] [--json]"
                );
                return 2;
            }
        }
    }
    let link = match managed_link::policy_owner(home) {
        Ok((link, _)) => link,
        Err(e) => {
            eprintln!("Error: {}", crate::managed_cli::terminal_text(&e));
            return 1;
        }
    };
    if device.is_some_and(|d| d != "this" && d != link) {
        eprintln!("Error: A Child can target only --device this or its own link id");
        return 2;
    }
    run(
        home,
        json,
        Some(link),
        None,
        true,
        if overwrite {
            Overwrite::All
        } else {
            Overwrite::None
        },
    )
}

fn run(
    home: &Path,
    json_output: bool,
    link: Option<String>,
    hub: Option<String>,
    route_status: bool,
    overwrite: Overwrite,
) -> u8 {
    let phase = if link.is_some() {
        "child_link_mismatch"
    } else {
        "hub_client_mismatch"
    };
    let pinned = link.is_some() || hub.is_some();
    let refuse = |reason: &str| cli::emit_expectation_mismatch(phase, reason);
    let preflight = |e: String| {
        if pinned {
            refuse(if e == "another writer holds the mutation lock" {
                "pending_operation"
            } else {
                "invalid_state"
            })
        } else {
            eprintln!("{e}");
            1
        }
    };
    let _apply = match MutationLock::link_apply(home) {
        Ok(v) => v,
        Err(e) => return preflight(e),
    };
    let connection = {
        let _life = match MutationLock::lifecycle() {
            Ok(v) => v,
            Err(e) => return preflight(e),
        };
        let _config = match MutationLock::config(home) {
            Ok(v) => v,
            Err(e) => return preflight(e),
        };
        if pinned {
            let receipt =
                managed_link::read_disconnect_receipt(&home.join("desktop-remote/disconnect.json"));
            if receipt.is_err()
                || receipt
                    .ok()
                    .flatten()
                    .is_some_and(|r| r.phase != "complete")
            {
                return refuse("disconnect_pending");
            }
            let config: Value = match managed_link::read_config(home) {
                Ok(v) => v,
                Err(e) => return preflight(e),
            };
            if !config["client"]["pendingOperation"].is_null() {
                return refuse("pending_operation");
            }
            if config["client"].is_null() {
                return refuse(if home.join("client-connect-pending").exists() {
                    "pending_operation"
                } else {
                    "disconnected"
                });
            }
        }
        let conn = match HomeRead::open(home) {
            Ok(conn) => conn,
            Err(e) => return preflight(e),
        };
        if hub.is_some() {
            return refuse("link_client");
        }
        if link.as_deref().is_some_and(|id| id != conn.link_id()) {
            return refuse("other_link");
        }
        conn
    };
    let (state, exit) = match sync_with_options(home, &connection, overwrite) {
        Ok(true) => ("stale", 0),
        Ok(false) => ("synced", 0),
        Err(e) => {
            eprintln!("Connected sync: {}", crate::managed_cli::terminal_text(&e));
            ("failed", 1)
        }
    };
    if route_status {
        if exit != 0 {
            return exit;
        }
        let report = route_intent::bound_status(home, &connection);
        match report {
            Err(e) => {
                eprintln!("Error: {}", crate::managed_cli::terminal_text(&e));
                return 1;
            }
            Ok(mut status) => {
                if state == "stale" && status.get("deferred").is_none() {
                    let clients = status["devices"][0]["clients"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|row| row["applied"] == "stale")
                        .map(|row| &row["client"])
                        .collect::<Vec<_>>();
                    status["deferred"] =
                        json!({"reason":"intent_or_catalog_pending","clients":clients});
                }
                crate::route_cli::print_status(&status, json_output);
                if status.get("deferred").is_some() {
                    eprintln!(
                        "Local route sync is deferred; retry when the Home and Child catalog are available."
                    );
                    return 1;
                }
                return 0;
            }
        }
    }
    if json_output {
        println!(
            "{}",
            json!({"schema":"ocx.sync.fanout/1","home":{"state":state,"exit":exit},"fanout":{"state":"not-applicable","reason":null},"children":[]})
        );
    } else {
        println!("Remote Link client sync: {state}");
    }
    exit
}
