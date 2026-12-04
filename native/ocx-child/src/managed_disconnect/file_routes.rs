//! Retire the Link's owned file contributions before restoring Codex.
use super::*;
use crate::{catalog_sync, opencode_integration as opencode, route_intent};
use std::collections::BTreeMap;

pub(super) fn bound(home: &Path, link: &str) -> Result<Option<bool>, String> {
    if absent(&home.join("route-intent/receipt.json")) {
        return Ok(None);
    }
    let record = route_intent::read_receipt(home)?;
    route_intent::validate_receipt(home, link, &record)?;
    Ok(Some(record.get("linkId").is_some()))
}

fn standalone(home: &Path, link: &str) -> Result<BTreeMap<String, Value>, String> {
    let Some(bytes) = catalog_sync::read(&home.join("link/file-intent-originals.json"), 16 * 1024)?
    else {
        return Ok(BTreeMap::new());
    };
    let record: Value =
        serde_json::from_slice(&bytes).map_err(|_| "invalid original file integration record")?;
    let owner = record["linkId"]
        .as_str()
        .filter(|s| crate::relay_auth::is_valid_link_id(s))
        .ok_or("invalid original file integration record")?;
    let clients = record["clients"]
        .as_object()
        .ok_or("invalid original file integration record")?;
    if !record.as_object().is_some_and(|o| o.len() == 3)
        || record["version"] != 1
        || !clients.iter().all(|(id, v)| {
            route_intent::CLIENTS.contains(&id.as_str())
                && !matches!(
                    id.as_str(),
                    "codex" | "claude" | "claude-desktop" | "grok" | "aside"
                )
                && v.as_object().is_some_and(|o| {
                    o.iter().all(|(k, v)| {
                        k == "modelNames" && matches!(v.as_str(), Some("alias" | "routed"))
                    })
                })
        })
    {
        return Err("invalid original file integration record".into());
    }
    let off = route_intent::local_off(home)?;
    Ok(clients
        .iter()
        .filter(|(id, _)| owner == link && !off.contains(*id))
        .map(|(id, settings)| (id.clone(), settings.clone()))
        .collect())
}

fn persist(path: &Path, receipt: &Value) -> Result<(), String> {
    let bytes = serde_json::to_vec(receipt).map_err(|e| e.to_string())?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("route receipt too large".into());
    }
    platform::write_app_file_atomic(path, &bytes, true)
}

pub(super) fn cleanup(
    home: &Path,
    link: &str,
    recover: bool,
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    opencode::with_target_lock(
        home,
        standalone(home, link)?.contains_key("opencode"),
        |locked| {
            let _lifecycle = MutationLock::lifecycle()?;
            let _config = MutationLock::config(home)?;
            guard()?;
            let old = route_intent::read_receipt(home)?;
            route_intent::validate_receipt(home, link, &old)?;
            if old["linkId"] != link {
                return Err("route receipt owner changed".into());
            }
            let store = home.join("integrations");
            let owners = opencode::read_records(&store)?;
            let keep = standalone(home, link)?;
            if keep.keys().any(|id| {
                !matches!(
                    id.as_str(),
                    "opencode"
                        | "aside"
                        | "pi"
                        | "prime"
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
                ) && owners.get(id).is_none()
            }) {
                return Err("standalone file integration needs to be reapplied".into());
            }
            if owners.as_object().unwrap().keys().any(|id| {
                !matches!(
                    id.as_str(),
                    "opencode"
                        | "aside"
                        | "pi"
                        | "prime"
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
                ) && !keep.contains_key(id)
            }) {
                return Err("disconnect requires another owned file integration adapter".into());
            }
            let mut receipt = route_intent::disconnect_receipt(home, link, &old)?;
            let path = home.join("route-intent/receipt.json");
            persist(&path, &receipt)?;
            let models = old["models"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let result = if keep.contains_key("opencode") {
                opencode::restore_standalone(home, locked, models)
            } else {
                opencode::disable_owned(home, locked, recover.then_some(models))
            };
            let mut provider_failure = None;
            for row in receipt["outcomes"].as_array_mut().unwrap() {
                match row["client"].as_str() {
                    Some("codex" | "claude" | "grok" | "claude-desktop") => continue,
                    Some("opencode") => {
                        row["target"] = json!(opencode::target());
                        if let Err(e) = &result {
                            row["message"] = e.clone().into();
                            row["outcome"] = if e.starts_with("OpenCode conflict:") {
                                "conflict"
                            } else {
                                "failed"
                            }
                            .into();
                            continue;
                        }
                    }
                    Some("aside") => {
                        guard()?;
                        match crate::aside_profiles::apply(
                            home,
                            false,
                            &Value::String("none".into()),
                            Some(models),
                            false,
                            recover,
                        ) {
                            Ok(outcome) if outcome["outcome"] == "current" => {}
                            result => {
                                let (outcome, message) = match result {
                                    Ok(row) => (
                                        row["outcome"].clone(),
                                        row["message"]
                                            .as_str()
                                            .unwrap_or("Aside route cleanup failed")
                                            .to_owned(),
                                    ),
                                    Err(message) => ("failed".into(), message),
                                };
                                row["outcome"] = outcome;
                                row["message"] = message.clone().into();
                                provider_failure.get_or_insert(message);
                                continue;
                            }
                        }
                    }
                    Some(
                        id @ ("pi" | "prime" | "omo" | "gentle-shell" | "commandcode" | "qoder"
                        | "qoder-cn" | "workbuddy" | "workbuddy-ai" | "cline" | "t3code"
                        | "openclaw" | "raycast" | "kimi" | "droid" | "dsh" | "zcode"
                        | "kilo" | "gajae" | "mcode" | "omp" | "hermes"),
                    ) => {
                        let pending = store.join(format!("native-{id}-pending.json"));
                        if keep.contains_key(id)
                            || owners.get(id).is_some()
                            || pending.try_exists().map_err(|e| e.to_string())?
                        {
                            guard()?;
                            let result = if keep.contains_key(id) {
                                opencode::restore_provider_standalone(
                                    home,
                                    id,
                                    models,
                                    keep[id]["modelNames"].as_str(),
                                )
                            } else {
                                opencode::disconnect_provider(home, id, recover.then_some(models))
                            };
                            if let Err(message) = result {
                                row["outcome"] = if message.contains(" conflict:") {
                                    "conflict"
                                } else {
                                    "failed"
                                }
                                .into();
                                row["message"] = message.clone().into();
                                provider_failure.get_or_insert(message);
                                continue;
                            }
                        }
                    }
                    _ => (),
                }
                row["outcome"] = "current".into();
            }
            guard()?;
            persist(&path, &receipt)?;
            result?;
            if let Some(message) = provider_failure {
                return Err(message);
            }
            crate::native_intent::cleanup_grok(&guard)?;
            crate::claude_agents::clear_managed()?;
            guard()
        },
    )
}
