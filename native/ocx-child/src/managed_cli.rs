use crate::{managed_link, platform::resolve_opencodex_home, runtime_health};
use serde_json::{Value, json};

pub(crate) fn terminal_text(value: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for c in value.chars() {
        let n = c as u32;
        match n {
            0..=31 | 127 => write!(out, r"\x{n:02x}").unwrap(),
            128..=159
            | 0x61c
            | 0x200b
            | 0x200e
            | 0x200f
            | 0x2028..=0x202e
            | 0x2060..=0x206f
            | 0xfeff => write!(out, r"\u{n:04x}").unwrap(),
            0xe0000..=0xe007f => write!(out, r"\u{{{n:x}}}").unwrap(),
            _ => out.push(c),
        }
    }
    out
}

fn print_connected(status: &Value) {
    let field = |key: &str| terminal_text(status[key].as_str().unwrap_or_default());
    if status["state"] != "connected" {
        let reason = status["reason"]
            .as_str()
            .map(|s| format!(" ({})", terminal_text(s)))
            .unwrap_or_default();
        println!("Connection: {}{reason}", field("state"));
        return;
    }
    println!("Connection: connected");
    let readiness = match status["readiness"].as_str() {
        Some("ready") => "ready",
        Some("incompatible") => "not ready",
        _ => "unverified",
    };
    let suffix = |reason: &Value| {
        reason
            .as_str()
            .map(|s| format!(" ({})", terminal_text(s)))
            .unwrap_or_default()
    };
    println!(
        "Local Codex CLI: {readiness}{}",
        suffix(&status["readinessReason"])
    );
    let tunnel = &status["linkTunnel"];
    println!(
        "Link tunnel: {}{}",
        tunnel["state"].as_str().unwrap(),
        suffix(&tunnel["reason"])
    );
    println!("Transport: link");
    println!(
        "Link: {} via tunnel port {}",
        status["link"]["linkId"].as_str().unwrap(),
        status["link"]["tunnelPort"]
    );
    println!("Hub: {}", field("serverUrl"));
    println!(
        "Management: {} ({})",
        field("managementUrl"),
        field("managementTransport")
    );
    println!("Protocol: {}", status["protocolVersion"]);
    println!("API key id: {}", field("apiKeyId"));
    println!(
        "Clients: {}",
        status["selectedClients"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .map(terminal_text)
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("Token file: {}", field("token"));
    println!("Key rotation: {}", field("rotation"));
    let age = status["catalogAgeSeconds"]
        .as_i64()
        .map(|n| format!(" ({n}s old)"))
        .unwrap_or_default();
    println!("Catalog: {}{age}", field("catalog"));
}

fn status(args: &[String], mode: &str) -> Result<(), String> {
    if !args.is_empty() && args != ["--json"] {
        return Err("expected [--json]".into());
    }
    let home = resolve_opencodex_home();
    if mode == "link" {
        println!("{}", managed_link::link_status(&home)?);
        return Ok(());
    }
    if mode == "connect" {
        let status = managed_link::connected_status(&home)?;
        if args == ["--json"] {
            println!("{}", serde_json::to_string_pretty(&status).unwrap());
        } else {
            print_connected(&status);
        }
        return Ok(());
    }
    #[cfg(unix)]
    if mode == "config" {
        let (role, port) = match managed_link::standalone_port(&home)? {
            Some(port) => ("standalone", port),
            None => (
                "client",
                managed_link::foreground_projection(&home)?.0.listen_port,
            ),
        };
        println!(
            "{}",
            json!({"runtimeRole":role,"port":port,"ephemeralChild":false})
        );
        return Ok(());
    }
    let handoff = managed_link::handoff(&home)?;
    let port = handoff.listen_port;
    let connection = json!({
        "state":"connected", "transport":"link","protocolVersion":1,"apiKeyId":handoff.api_key_id,
        "serverUrl":format!("http://127.0.0.1:{}",handoff.tunnel_port),
        "link":{"linkId":handoff.link_id,"tunnelPort":handoff.tunnel_port}
    });
    let payload = match mode {
        "config" => json!({"runtimeRole":"client","port":port,"ephemeralChild":false}),
        _ => {
            let observation = runtime_health::observe(&home).and_then(|h| {
                if h.port == port {
                    Ok(h)
                } else {
                    Err("attested runtime listens on a different port".into())
                }
            });
            let health = match &observation {
                Ok(h) => json!({"ok":true,"details":h}),
                Err(error) => json!({"ok":false,"error":error}),
            };
            json!({"schemaVersion":1,"ephemeralChild":false,"runtimeRole":"client","listen":{"hostname":"127.0.0.1","port":port},
                "proxy":{"running":observation.is_ok(),"pid":observation.ok().map(|h|h.pid),"health":health},"connection":connection})
        }
    };
    if args == ["--json"] {
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        println!(
            "Remote Link client on port {port} (Home tunnel port {})",
            handoff.tunnel_port
        );
        if let Some(health) = payload.pointer("/proxy/health") {
            if health["ok"] == true {
                println!("Runtime healthy");
            } else {
                println!(
                    "Runtime unavailable: {}",
                    health["error"].as_str().unwrap_or("unknown")
                );
            }
        }
    }
    Ok(())
}

pub fn run(args: &[String]) -> u8 {
    let parts: Vec<_> = args.iter().map(String::as_str).collect();
    let result = match parts.as_slice() {
        ["--help"] | ["help"] | ["-h"] => {
            println!(
                "OpenCodex headless Remote Link client\n\n  start [--foreground] [--port PORT]\n  ensure\n  stop\n  restart\n  service status [--json]\n  service install|repair|start|stop|restart|upgrade|rollback|uninstall (macOS LaunchAgent)\n  health [--json]\n  ready [--json] [--wait [--timeout SECONDS]]\n  status [--json]\n  connect --link --key-stdin --link-id ID --tunnel-port PORT [--clients LIST] [--no-sync] [--catalog-timeout SECONDS]\n  connect status [--json]\n  disconnect [--keep-catalog] [--recover-config --yes] [--json] [--expect-link LINK_ID]\n  link port [--json]\n  link join ALIAS --probe [--expect-fingerprint SHA256:…] [--json]\n  link join ALIAS --expect-fingerprint SHA256:… [--clients LIST] [--json]\n  link status [--json]\n  link capture start [--minutes 1-60]|stop|status [--json]\n  link diagnostics [--limit N] [--since TIME] [--json]\n  config show [--json]\n  route to status|sync [--device this|LINK_ID] [--json]\n  route to codex|opencode|claude|grok|claude-desktop|aside|pi|prime|omo|gentle-shell|commandcode|zcode|qoder|qoder-cn|workbuddy|workbuddy-ai|cline|t3code|openclaw|raycast|kimi|droid|dsh|kilo|gajae|mcode|omp|hermes off|inherit --local [--device this|LINK_ID] [--json]\n  route inspect --json\n  export --client opencode|pi|omp|gajae|prime|aside|omo|gentle-shell|cline|hermes|mcode|commandcode|kilo|zcode|qoder|qoder-cn|workbuddy|workbuddy-ai|t3code|openclaw|raycast|kimi|droid|dsh [--model-names alias|routed] [--json] [--out PATH] [--force]\n  integration client enable|disable --client CLIENT [--device this] [--json]\n  integration client status --client opencode|pi|prime|omo|gentle-shell|commandcode|zcode|qoder|qoder-cn|workbuddy|workbuddy-ai|cline|t3code|openclaw|raycast|kimi|droid|dsh|kilo|gajae|mcode|omp|hermes [--json]\n  integration client status --client aside [--profile ID] [--json]\n  integration client history [--client CLIENT] [--profile ID] [--json]\n  agent effort|sidecar|guidance|injection status [--json]\n  memory | observe memory [--limit N] [--json]\n  system [status|health|settings|startup health] [--json]\n  models --json\n  sync [--expect-link LINK_ID] [--json]\n  sync-cache [--json]\n  codex [args...]\n  claude [args...]\n  opencode [args...]"
            );
            Ok(())
        }
        #[cfg(unix)]
        ["connect", rest @ ..] if rest.contains(&"--link") => {
            return crate::managed_enroll::command(&resolve_opencodex_home(), rest);
        }
        ["--version"] | ["version"] | ["-V"] => {
            println!("opencodex {}", crate::OCX_PROTOCOL_COMPAT_VERSION);
            Ok(())
        }
        #[cfg(unix)]
        ["start"] | ["start", "--foreground"] => crate::relay::start_managed_foreground(None, true),
        #[cfg(unix)]
        ["start", "--port", raw]
        | ["start", "--foreground", "--port", raw]
        | ["start", "--port", raw, "--foreground"] => raw
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| "expected a service port from 1 to 65535".to_string())
            .and_then(|port| crate::relay::start_managed_foreground(Some(port), true)),
        #[cfg(unix)]
        ["ensure"] => crate::managed_start::command(&resolve_opencodex_home()),
        #[cfg(unix)]
        ["disconnect", tail @ ..] => {
            return crate::managed_disconnect::command(&resolve_opencodex_home(), tail);
        }
        #[cfg(unix)]
        ["restart"] => crate::runtime_health::restart(&resolve_opencodex_home()),
        #[cfg(target_os = "macos")]
        ["service", "status", flags @ ..] => return crate::launchd::status_command(flags),
        #[cfg(target_os = "macos")]
        ["service"] | ["service", "repair"] => {
            crate::launchd::command(&resolve_opencodex_home(), crate::launchd::Action::Repair)
        }
        #[cfg(target_os = "macos")]
        ["service", "install"] => {
            crate::launchd::command(&resolve_opencodex_home(), crate::launchd::Action::Install)
        }
        #[cfg(target_os = "macos")]
        ["service", "upgrade"] => {
            crate::launchd::command(&resolve_opencodex_home(), crate::launchd::Action::Upgrade)
        }
        #[cfg(target_os = "macos")]
        ["service", "rollback"] => {
            crate::launchd::command(&resolve_opencodex_home(), crate::launchd::Action::Rollback)
        }
        #[cfg(target_os = "macos")]
        ["service", "start"] => {
            crate::launchd::command(&resolve_opencodex_home(), crate::launchd::Action::Start)
        }
        #[cfg(target_os = "macos")]
        ["service", "uninstall" | "remove"] => {
            crate::launchd::command(&resolve_opencodex_home(), crate::launchd::Action::Uninstall)
        }
        #[cfg(target_os = "macos")]
        ["service", "stop"] => {
            crate::launchd::command(&resolve_opencodex_home(), crate::launchd::Action::Stop)
        }
        #[cfg(target_os = "macos")]
        ["service", "restart"] => crate::runtime_health::restart_service(&resolve_opencodex_home()),
        ["stop"] => return crate::cli::run_cli(args),
        [
            "agent",
            command @ ("effort" | "sidecar" | "guidance" | "injection"),
            "status",
            flags @ ..,
        ] => return crate::management_read::command(command, flags),
        [
            "agent",
            command @ ("effort" | "sidecar" | "guidance" | "injection"),
        ] => return crate::management_read::command(command, &[]),
        ["memory", tail @ ..] | ["observe", "memory", tail @ ..] => {
            return crate::management_read::command("memory", tail);
        }
        ["system", "health", tail @ ..] => return crate::management_read::command("health", tail),
        ["system", "settings", tail @ ..] => {
            return crate::management_read::command("settings", tail);
        }
        ["system", "startup", "health" | "status", tail @ ..] => {
            return crate::management_read::command("startup", tail);
        }
        ["system", "startup"] => return crate::management_read::command("startup", &[]),
        ["system", "status", tail @ ..] => return crate::management_read::command("status", tail),
        ["system", tail @ ..] if tail.is_empty() || tail == ["--json"] => {
            return crate::management_read::command("status", tail);
        }
        ["health", flags @ ..] => return crate::client_readiness::health(flags),
        ["ready", flags @ ..] => return crate::client_readiness::ready(flags),
        #[cfg(unix)]
        ["export", tail @ ..] => {
            return crate::client_export::command(&resolve_opencodex_home(), tail);
        }
        #[cfg(unix)]
        ["codex", ..] => crate::codex_launcher::launch(&resolve_opencodex_home(), &args[1..]),
        #[cfg(unix)]
        ["claude", ..] => crate::claude::launch(&resolve_opencodex_home(), &args[1..]),
        #[cfg(unix)]
        ["opencode", ..] => crate::opencode::launch(&resolve_opencodex_home(), &args[1..]),
        [
            "integration",
            "client",
            "status" | "show" | "list",
            "--client",
            client @ ("opencode" | "pi" | "prime" | "omo" | "gentle-shell" | "commandcode"
            | "qoder" | "qoder-cn" | "workbuddy" | "workbuddy-ai" | "cline" | "t3code"
            | "openclaw" | "raycast" | "kimi" | "droid" | "dsh" | "zcode" | "kilo"
            | "gajae" | "mcode" | "omp" | "hermes"),
            tail @ ..,
        ] if tail.is_empty() || *tail == ["--json"] => {
            crate::opencode_integration::status(&resolve_opencodex_home(), client).map(|row| {
                if tail.is_empty() {
                    let name = if *client == "opencode" {
                        "OpenCode"
                    } else {
                        client
                    };
                    println!("{name}: {}", row["state"].as_str().unwrap());
                } else {
                    println!("{}", serde_json::to_string_pretty(&row).unwrap());
                }
            })
        }
        #[cfg(unix)]
        ["sync", ..] => return crate::managed_sync::command(&resolve_opencodex_home(), &args[1..]),
        #[cfg(unix)]
        ["sync-cache", tail @ ..] if tail.is_empty() || *tail == ["--json"] => {
            return crate::catalog_cache::command(&resolve_opencodex_home(), !tail.is_empty());
        }
        #[cfg(unix)]
        ["internal", "restore-codex-journal", "--json"]
        | [
            "internal",
            "restore-codex-journal",
            "--preserve-config-edits",
            "--json",
        ] => crate::managed_journal::restore(
            &resolve_opencodex_home(),
            if parts.contains(&"--preserve-config-edits") {
                crate::managed_journal::RestoreMode::PreserveEdits
            } else {
                crate::managed_journal::RestoreMode::Plain
            },
        )
        .map(|result| println!("{result}")),
        #[cfg(unix)]
        [
            "internal",
            "restore-codex-journal",
            "--recover-client",
            key,
            "--json",
        ] => crate::managed_journal::restore(
            &resolve_opencodex_home(),
            crate::managed_journal::RestoreMode::Disconnect(key),
        )
        .map(|result| println!("{result}")),
        #[cfg(unix)]
        ["internal", "handover-codex-journal", "--json"] => {
            crate::managed_journal::handover(&resolve_opencodex_home())
                .map(|outcome| println!("{}", json!({"outcome":outcome})))
        }
        #[cfg(unix)]
        ["internal", "sync-catalog", "--json"] => {
            crate::catalog_sync::refresh(&resolve_opencodex_home()).map(|v| println!("{v}"))
        }
        #[cfg(unix)]
        ["internal", "reconcile-opencode", "--json"] => {
            crate::opencode_integration::reconcile(&resolve_opencodex_home())
                .map(|row| println!("{}", row))
        }
        #[cfg(unix)]
        ["integration", "client", "history" | "journal", flags @ ..] => {
            return crate::integration_history::command(&resolve_opencodex_home(), flags);
        }
        #[cfg(unix)]
        [
            "integration",
            "client",
            "status" | "show" | "list",
            "--client",
            "aside",
            flags @ ..,
        ] => (|| -> Result<(), String> {
            let profile = aside_profile(flags, false)?;
            let result =
                crate::opencode_integration::aside_status(&resolve_opencodex_home(), profile)?;
            if flags.contains(&"--json") {
                println!("{}", serde_json::to_string_pretty(&result).unwrap());
            } else {
                for row in result["profiles"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or(std::slice::from_ref(&result))
                {
                    println!(
                        "Aside profile {}: {}",
                        row["profileId"],
                        row["state"].as_str().unwrap()
                    );
                }
            }
            Ok(())
        })(),
        #[cfg(unix)]
        ["integration", "client", "restore", "--op", id, flags @ ..] => aside_profile(flags, true)
            .and_then(|profile| {
                crate::opencode_integration::restore(
                    &resolve_opencodex_home(),
                    id,
                    flags.contains(&"--confirm-drift"),
                    profile,
                )
            })
            .map(|v| println!("{}", v)),
        ["models", "--json"] => crate::managed_link::HomeRead::open(&resolve_opencodex_home())
            .and_then(|c| crate::model_roster::fetch(&c))
            .map(|rows| println!("{}", serde_json::to_string(&rows).unwrap())),
        #[cfg(unix)]
        [
            "integration",
            "client",
            action @ ("enable" | "disable"),
            flags @ ..,
        ] => {
            let mut client = None;
            let mut rest = Vec::new();
            let mut args = flags.iter().copied();
            while let Some(flag) = args.next() {
                if flag == "--client" || flag.starts_with("--client=") {
                    let value = flag.strip_prefix("--client=").or_else(|| args.next());
                    if client.is_some() || value.is_none_or(|s| s.is_empty() || s.starts_with("--"))
                    {
                        eprintln!("Error: expected a single --client <id>");
                        return 2;
                    }
                    client = value;
                } else {
                    rest.push(flag.to_owned());
                }
            }
            let Some(id) = client else {
                eprintln!("Error: --client <id> is required");
                return 2;
            };
            let mut route = vec![
                "route".into(),
                "to".into(),
                id.into(),
                if *action == "enable" {
                    "on".into()
                } else {
                    "off".into()
                },
            ];
            route.extend(rest);
            return run(&route);
        }
        #[cfg(unix)]
        [
            "route",
            "to",
            client,
            action @ ("on" | "off" | "inherit"),
            flags @ ..,
        ] if !flags.contains(&"--local") => {
            return crate::route_cli::home_change(&resolve_opencodex_home(), client, action, flags);
        }
        #[cfg(unix)]
        ["route", "to", "sync", flags @ ..] => {
            return crate::managed_sync::route_command(&resolve_opencodex_home(), flags);
        }
        ["route", "to", "status", flags @ ..]
        | [
            "route",
            "to",
            "opencode" | "claude" | "codex" | "grok" | "claude-desktop" | "aside" | "pi" | "prime"
            | "omo" | "gentle-shell" | "commandcode" | "qoder" | "qoder-cn" | "workbuddy"
            | "workbuddy-ai" | "cline" | "t3code" | "openclaw" | "raycast" | "kimi" | "droid"
            | "dsh" | "zcode" | "kilo" | "gajae" | "mcode" | "omp" | "hermes",
            "off" | "inherit",
            flags @ ..,
        ] => {
            let update = parts[2] != "status";
            let mut local = false;
            let mut args = flags.iter().copied();
            let mut json = false;
            let mut device = None;
            while let Some(arg) = args.next() {
                match arg {
                    "--json" => json = true,
                    "--local" if update => local = true,
                    "--device" if device.is_none() => match args.next() {
                        Some(value) if !value.starts_with('-') => device = Some(value),
                        _ => {
                            eprintln!("--device requires this or the local link id");
                            return 1;
                        }
                    },
                    _ => {
                        eprintln!("expected --device this|LINK_ID or --json");
                        return 1;
                    }
                }
            }
            if update && !local {
                eprintln!(
                    "A connected child can change its own opt-out with --local. Run Home policy changes on the Home."
                );
                return 1;
            }
            let home = resolve_opencodex_home();
            let apply = || -> Result<(), String> {
                if update {
                    #[cfg(unix)]
                    {
                        let connection = crate::managed_link::HomeRead::open(&home)?;
                        let _apply = crate::mutation_lock::MutationLock::link_apply(&home)?;
                        crate::route_intent::set_local_off(
                            &home,
                            parts[2],
                            parts[3] == "off",
                            device,
                            &connection,
                        )?;
                        if parts[2] == "codex" {
                            crate::native_intent::reconcile_codex(&home, &connection)?;
                        } else if parts[2] == "claude" {
                            crate::native_intent::reconcile_claude(&home, &connection)?;
                        } else if parts[2] == "opencode" {
                            crate::opencode_integration::reconcile_bound(&home, &connection)?;
                        } else if matches!(
                            parts[2],
                            "pi" | "prime"
                                | "aside"
                                | "omo"
                                | "gentle-shell"
                                | "commandcode"
                                | "qoder"
                                | "qoder-cn"
                                | "workbuddy"
                                | "workbuddy-ai"
                                | "cline"
                                | "t3code"
                                | "openclaw"
                                | "raycast"
                                | "kimi"
                                | "droid"
                                | "dsh"
                                | "zcode"
                                | "kilo"
                                | "gajae"
                                | "mcode"
                                | "omp"
                                | "hermes"
                        ) {
                            crate::opencode_integration::reconcile_provider_bound(
                                &home,
                                &connection,
                                parts[2],
                            )?;
                        } else {
                            let id = if parts[2] == "grok" {
                                "grok"
                            } else {
                                "claude-desktop"
                            };
                            let policy =
                                crate::route_intent::load_policy(&home, &connection, Some(id))?;
                            crate::native_intent::apply_native_state(
                                &home,
                                &connection,
                                &policy,
                                id,
                                None,
                            )?;
                        }
                    }
                    #[cfg(not(unix))]
                    return Err("local route changes require a POSIX client".into());
                }
                Ok(())
            };
            apply()
                .and_then(|()| crate::route_intent::saved_status(&home))
                .and_then(|status| {
                    if let Some(id) = device
                        && id != "this"
                        && status["devices"][0]["id"] != id
                    {
                        return Err("a Child can target only this device or its own link id".into());
                    }
                    crate::route_cli::print_status(&status, json);
                    Ok(())
                })
        }
        ["route", "inspect", "--json"] => crate::route_intent::inspect(&resolve_opencodex_home())
            .map(|policy| println!("{}", serde_json::to_string_pretty(&policy).unwrap())),
        ["status", ..] => status(&args[1..], "status"),
        ["connect", "status", ..] => status(&args[2..], "connect"),
        #[cfg(unix)]
        ["help", "link", "capture", tail @ ..] => {
            return crate::link_capture::help(tail);
        }
        #[cfg(unix)]
        ["link", "capture", tail @ ..] => {
            return crate::link_capture::command(&resolve_opencodex_home(), tail);
        }
        #[cfg(unix)]
        ["link", "diagnostics", tail @ ..] => {
            return crate::link_diagnostics::command(&resolve_opencodex_home(), tail);
        }
        ["link", "port"] | ["link", "port", "--json"] => {
            std::net::TcpListener::bind(("127.0.0.1", 0))
                .and_then(|socket| socket.local_addr())
                .map(|address| println!("{}", json!({"port":address.port()})))
                .map_err(|e| format!("failed to allocate loopback port: {e}"))
        }
        ["link", "port", ..] => {
            eprintln!("Usage: ocx link port [--json]");
            return 2;
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        ["link", "join", args @ ..] => return crate::ssh_tunnel::join::command(args),
        ["link", "status", ..] => status(&args[2..], "link"),
        ["config", "show", ..] => status(&args[2..], "config"),
        _ => Err("unknown command; see ocx --help".into()),
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

#[cfg(unix)]
fn aside_profile(flags: &[&str], restore: bool) -> Result<Option<u64>, String> {
    let mut profile = None;
    let mut explicit = false;
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        match flag {
            "--json" => (),
            "--confirm-drift" if restore => (),
            "--client" if restore && !explicit && flags.next() == Some("aside") => explicit = true,
            "--profile" if profile.is_none() => {
                let id = flags.next().ok_or("--profile requires an account ID")?;
                profile = Some(
                    id.parse::<u64>()
                        .ok()
                        .filter(|n| *n < 1 << 53 && n.to_string() == id)
                        .ok_or("invalid Aside profile ID")?,
                );
            }
            _ => return Err(format!("unsupported integration option {flag}")),
        }
    }
    if restore && profile.is_some() && !explicit {
        return Err("--profile requires --client aside".into());
    }
    Ok(profile)
}
