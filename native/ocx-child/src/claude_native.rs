//! Resolve saved Claude picker choices for a launch with routing disabled.
use crate::claude_context::{desktop_alias, label};
use chrono::{Datelike, NaiveDate};
use serde_json::Value;
use std::{collections::HashSet, env, fs, io::ErrorKind, path::Path, process::Command};

struct Selectors<'a> {
    providers: &'a Value,
    native: HashSet<String>,
}

fn profile_slot(alias: &str) -> Option<String> {
    let digits = alias.strip_prefix("claude-opus-4-8-")?;
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let date = NaiveDate::parse_from_str(digits, "%Y%m%d").ok()?;
    if !(2026..=2035).contains(&date.year()) {
        return None;
    }
    let slot = (date - NaiveDate::from_ymd_opt(2026, 1, 1)?).num_days() as u32;
    [slot / 1296, (slot / 36) % 36, slot % 36]
        .into_iter()
        .map(|v| char::from_digit(v, 36))
        .collect()
}

impl<'a> Selectors<'a> {
    fn new(providers: &'a Value, config: &Value) -> Self {
        let mut native = HashSet::new();
        let mut proxy = HashSet::new();
        if let Some(rows) = config
            .pointer("/desktopProfile/assignments")
            .and_then(Value::as_object)
        {
            for (route, binding) in rows {
                if let Some((provider, model)) = route.split_once('/') {
                    if provider == "anthropic" && model.starts_with("claude-") {
                        native.insert(model.to_owned());
                        continue;
                    }
                    let derived = desktop_alias(provider, model);
                    proxy.insert(derived.replacen("claude-opus-4-8-", "claude-opus-4-", 1));
                    proxy.insert(derived);
                    if let Some(alias) = binding["alias"].as_str() {
                        proxy.insert(alias.to_owned());
                        if let Some(slot) = profile_slot(alias) {
                            proxy.insert(format!("claude-fable-5-p{slot}"));
                            proxy.insert(format!("claude-opus-4-8-p{slot}"));
                        }
                    }
                }
            }
        }
        let anthropic = &providers["anthropic"];
        let lists = ["models", "selectedModels", "retainModels"]
            .into_iter()
            .filter_map(|k| anthropic[k].as_array())
            .flatten()
            .filter_map(Value::as_str);
        for id in anthropic["defaultModel"].as_str().into_iter().chain(lists) {
            if id.starts_with("claude-")
                && !proxy.contains(id)
                && !proxy.contains(id.strip_suffix("--fast").unwrap_or(id))
            {
                native.insert(id.to_owned());
            }
        }
        Self { providers, native }
    }

    fn proxy_only(&self, value: &str) -> bool {
        let value = value.trim();
        let id = value.strip_suffix("[1m]").unwrap_or(value);
        if self.native.contains(id) {
            return false;
        }
        let base = id.strip_suffix("--fast").unwrap_or(id);
        let code = |text: &str| {
            text.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        };
        let hash = ["claude-opus-4-8-", "claude-opus-4-"].iter().any(|prefix| {
            base.strip_prefix(prefix)
                .is_some_and(|s| s.len() == 3 && s.as_bytes()[0].is_ascii_lowercase() && code(s))
        });
        let profile = ["claude-fable-5-p", "claude-opus-4-8-p"]
            .iter()
            .any(|prefix| {
                base.strip_prefix(prefix)
                    .is_some_and(|s| s.len() == 3 && code(s))
            });
        hash || profile
            || ["ocx-claude-", "ocx-claude2-", "claude-ocx-", "claude-ocx2-"]
                .iter()
                .any(|s| id.starts_with(s))
            || id
                .split_once('/')
                .is_some_and(|(p, _)| !p.is_empty() && self.providers.get(p).is_some())
    }
}

pub(crate) fn configure(
    cmd: &mut Command,
    providers: &Value,
    config: &Value,
    dir: &Path,
    args: &[String],
) {
    let selectors = Selectors::new(providers, config);
    for key in [
        "ANTHROPIC_MODEL",
        "ANTHROPIC_DEFAULT_OPUS_MODEL",
        "ANTHROPIC_DEFAULT_SONNET_MODEL",
        "ANTHROPIC_DEFAULT_FABLE_MODEL",
        "ANTHROPIC_DEFAULT_HAIKU_MODEL",
        "ANTHROPIC_SMALL_FAST_MODEL",
    ] {
        if let Ok(v) = env::var(key)
            && selectors.proxy_only(&v)
        {
            cmd.env_remove(key);
            let name = format!("{key}_NAME");
            if key.starts_with("ANTHROPIC_DEFAULT_")
                && let Some(owned) = label(v.trim())
                && env::var(&name).as_deref() == Ok(&owned)
            {
                cmd.env_remove(name);
            }
        }
    }
    if args
        .iter()
        .any(|a| a == "--model" || a.starts_with("--model="))
    {
        return;
    }
    let path = dir.join("settings.json");
    let text = match fs::read(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(_) => {
            eprintln!("Could not read Claude Code settings for the saved model check.");
            return;
        }
    };
    let Ok(settings) = serde_json::from_slice::<Value>(&text) else {
        eprintln!("Claude Code settings contain invalid JSON. Skipping the saved model check.");
        return;
    };
    if settings["model"]
        .as_str()
        .is_some_and(|m| selectors.proxy_only(m))
    {
        if let Some(fallback) = config["model"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !selectors.proxy_only(s))
        {
            cmd.args(["--model", fallback]);
            eprintln!(
                "The saved Claude model requires OpenCodex. Using {fallback} for this native session."
            );
        } else {
            eprintln!(
                "The saved Claude model requires OpenCodex. Use --model to select a native model."
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn declarations_and_retired_profile_names_resolve_without_a_server_catalog() {
        let providers = json!({"anthropic":{"retainModels":["claude-opus-4-abc","claude-opus-4-8-p000"]},"mine":{}});
        let profile = json!({"desktopProfile":{"assignments":{
            "mine/model":{"alias":"claude-opus-4-8-20260101"},
            "anthropic/claude-fable-5-p777":{"alias":"claude-fable-5-p777"}
        }}});
        let s = Selectors::new(&providers, &profile);
        for proxy in [
            "mine/model",
            "claude-ocx2-mine--a~sb[1m]",
            "claude-opus-4-8-p000",
            "claude-fable-5-p000--fast",
        ] {
            assert!(s.proxy_only(proxy), "{proxy}");
        }
        for native in [
            "claude-opus-4-abc",
            "claude-fable-5-p777",
            "external/model",
            "claude-sonnet-4-5",
        ] {
            assert!(!s.proxy_only(native), "{native}");
        }
        assert_eq!(
            profile_slot("claude-opus-4-8-20260101").as_deref(),
            Some("000")
        );
        assert!(profile_slot("claude-opus-4-8-20260229").is_none());
    }
}
