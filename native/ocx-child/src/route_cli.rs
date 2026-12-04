//! Operator-facing route status and Home-owned policy changes on a linked Child.
use crate::managed_cli::terminal_text;
#[cfg(unix)]
use crate::{managed_link, route_intent};
use serde_json::Value;
#[cfg(unix)]
use std::path::Path;

pub(crate) fn print_status(status: &Value, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(status).unwrap());
        return;
    }
    println!("DEVICE  CLIENT  INTENT  SOURCE  APPLIED  TARGET");
    for device in status["devices"].as_array().into_iter().flatten() {
        let name = device["alias"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or(device["id"].as_str())
            .unwrap_or("-");
        for row in device["clients"].as_array().into_iter().flatten() {
            let mut fields = vec![terminal_text(name)];
            fields.extend(
                ["client", "intent", "source", "applied", "target"]
                    .map(|k| terminal_text(row[k].as_str().unwrap_or("-"))),
            );
            println!("{}", fields.join("  "));
        }
    }
    if let Some(rows) = status["deferred"]["clients"].as_array() {
        let clients = rows
            .iter()
            .filter_map(Value::as_str)
            .map(terminal_text)
            .collect::<Vec<_>>()
            .join(", ");
        let detail = if clients.is_empty() {
            String::new()
        } else {
            format!(" ({clients})")
        };
        println!(
            "Local reconciliation deferred: Home intent or the Child catalog is unavailable{detail}."
        );
    }
}

#[cfg(unix)]
pub(crate) fn home_change(home: &Path, client: &str, action: &str, flags: &[&str]) -> u8 {
    fn run(home: &Path, client: &str, action: &str, flags: &[&str]) -> Result<(), (u8, String)> {
        let mut device = None;
        let mut models = None;
        let mut accounts = None;
        let mut overwrite = false;
        let mut json = false;
        let mut iter = flags.iter().copied();
        while let Some(arg) = iter.next() {
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg, None), |(f, v)| (f, Some(v)));
            match flag {
                "--json" if inline.is_none() && !json => json = true,
                "--overwrite-conflict" if inline.is_none() && !overwrite => overwrite = true,
                "--device" | "--model-names" | "--accounts" => {
                    let slot = match flag {
                        "--device" => &mut device,
                        "--model-names" => &mut models,
                        _ => &mut accounts,
                    };
                    if slot.is_some() {
                        return Err((2, format!("{flag} was given more than once")));
                    }
                    *slot = Some(
                        inline
                            .or_else(|| iter.next())
                            .filter(|s| !s.is_empty() && !s.starts_with("--"))
                            .ok_or_else(|| (2, format!("{flag} requires a value")))?,
                    );
                }
                _ => return Err((2, "unexpected route option".into())),
            }
        }
        if !route_intent::CLIENTS.contains(&client) || !matches!(action, "on" | "off" | "inherit") {
            return Err((
                2,
                "Expected a supported client and on, off or inherit".into(),
            ));
        }
        if action == "inherit" && device.is_none() {
            return Err((2, "inherit requires --device or --local".into()));
        }
        if overwrite && action != "on" {
            return Err((2, "--overwrite-conflict applies only to on or sync".into()));
        }
        if models.is_some_and(|m| {
            action != "on"
                || !matches!(client, "hermes" | "commandcode")
                || !matches!(m, "alias" | "routed")
        }) {
            return Err((
                2,
                "--model-names requires hermes or commandcode on and alias or routed".into(),
            ));
        }
        let mut options = String::new();
        if let Some(value) = accounts {
            if client != "aside" || action != "on" {
                return Err((2, "--accounts requires aside on".into()));
            }
            let ids = value.split(',').map(str::trim).collect::<Vec<_>>();
            if !matches!(value, "all" | "none")
                && (ids.len() > 128
                    || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len()
                    || ids.iter().any(|id| {
                        id.is_empty()
                            || id.len() > 128
                            || matches!(*id, "all" | "none")
                            || !id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
                            || (id.len() > 1
                                && id.starts_with(['u', 'U'])
                                && id[1..].bytes().all(|b| b.is_ascii_digit()))
                    }))
            {
                return Err((
                    2,
                    "--accounts requires all, none, or unique Aside userIds (not u/N slots)".into(),
                ));
            }
            options.push_str(&format!(" --accounts {}", ids.join(",")));
        }
        if let Some(m) = models {
            options.push_str(&format!(" --model-names {m}"));
        }
        if overwrite {
            options.push_str(" --overwrite-conflict");
        }
        let (id, phrase) = managed_link::policy_owner(home).map_err(|e| (1, e))?;
        if device.is_some_and(|d| d != "this" && d != id) {
            return Err((
                2,
                "A Child can target only --device this or its own link id".into(),
            ));
        }
        eprintln!(
            "Error: {}",
            terminal_text(&managed_link::management_refusal(&id, &phrase))
        );
        eprintln!("Run on the Home: ocx route to {client} {action} --device {id}{options}");
        Ok(())
    }
    match run(home, client, action, flags) {
        Ok(()) => 5,
        Err((code, msg)) => {
            eprintln!("Error: {}", terminal_text(&msg));
            code
        }
    }
}
