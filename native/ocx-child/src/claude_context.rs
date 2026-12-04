//! Connected Claude Code model slots and accounting from the installed Codex catalog.
use crate::platform::{resolve_codex_home, sha256_hex};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::HashMap, env, fs::File, io::BufReader, process::Command};

pub(crate) fn desktop_alias(provider: &str, model: &str) -> String {
    if provider == "anthropic" && model.starts_with("claude-") {
        return model.to_owned();
    }
    let hex = sha256_hex(format!("{provider}/{model}").as_bytes());
    let n = u32::from_str_radix(&hex[..8], 16).unwrap() % 33696;
    let digit = |v| char::from_digit(v, 36).unwrap();
    format!(
        "claude-opus-4-8-{}{}{}",
        char::from(b'a' + (n / 1296) as u8),
        digit(n % 1296 / 36),
        digit(n % 36)
    )
}

#[derive(Deserialize)]
struct Catalog {
    models: Vec<Value>,
}
pub(crate) fn context_windows() -> HashMap<String, u64> {
    let mut windows = HashMap::new();
    let Ok(f) = File::open(resolve_codex_home().join("opencodex-catalog.json")) else {
        return windows;
    };
    let Ok(catalog) = serde_json::from_reader::<_, Catalog>(BufReader::new(f)) else {
        return windows;
    };
    for row in catalog.models {
        let (Some(slug), Some(size)) = (row["slug"].as_str(), row["context_window"].as_u64())
        else {
            continue;
        };
        if size == 0 || slug.is_empty() {
            continue;
        }
        let (p, m) = slug.split_once('/').unwrap_or(("native", slug));
        windows.entry(slug.to_owned()).or_insert(size);
        windows.entry(desktop_alias(p, m)).or_insert(size);
        if p.is_empty()
            || m.is_empty()
            || p.contains("--")
            || (p == "native" && (m.contains("--") || slug.contains('/')))
        {
            continue;
        }
        let escaped = m.contains(['~', '/']);
        let model = m.replace('~', "~t").replace('/', "~s");
        let prefix = if escaped {
            "ocx-claude2-"
        } else {
            "ocx-claude-"
        };
        windows
            .entry(format!("{prefix}{p}--{model}"))
            .or_insert(size);
    }
    windows
}
fn current(id: &str) -> String {
    for (legacy, new) in [
        ("claude-ocx2-", "ocx-claude2-"),
        ("claude-ocx-", "ocx-claude-"),
    ] {
        if let Some(rest) = id.strip_prefix(legacy) {
            return format!("{new}{rest}");
        }
    }
    id.to_owned()
}
pub(crate) fn label(value: &str) -> Option<String> {
    let marked = value.to_ascii_lowercase().ends_with("[1m]");
    let id = if marked {
        &value[..value.len() - 4]
    } else {
        value
    };
    let (rest, escaped) = if let Some(rest) = id.strip_prefix("ocx-claude2-") {
        (rest, true)
    } else {
        (id.strip_prefix("ocx-claude-")?, false)
    };
    let (provider, model) = rest.split_once("--")?;
    if provider.is_empty() || model.is_empty() {
        return None;
    }
    let model = if escaped {
        model.replace("~s", "/").replace("~t", "~")
    } else {
        model.to_owned()
    };
    let provider = if provider == "native" && model.starts_with("claude-") {
        "anthropic"
    } else {
        provider
    };
    Some(format!(
        "{model} ({provider}){}",
        if marked { " · 1M" } else { "" }
    ))
}
fn version_supports_fable() -> bool {
    let Ok(out) = Command::new("claude").arg("--version").output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<u32> = text
        .split_whitespace()
        .next()
        .unwrap_or("")
        .split('.')
        .filter_map(|p| p.parse().ok())
        .collect();
    out.status.success() && parts.len() == 3 && parts.as_slice() >= &[2, 1, 290]
}
pub(crate) fn apply(cmd: &mut Command, c: &Value) {
    let windows = context_windows();
    let max = c["maxContextTokens"].as_f64().filter(|v| *v > 0.);
    let accounting_200k = c["contextAccounting"] == "200k";
    if let Some(v) = max {
        super::claude::set_default(
            cmd,
            "CLAUDE_CODE_MAX_CONTEXT_TOKENS",
            &v.floor().to_string(),
        );
    }
    let compact = if accounting_200k || c["autoContext"] == false || max.is_some() {
        None
    } else if let Some(v) = env::var("CLAUDE_CODE_AUTO_COMPACT_WINDOW")
        .ok()
        .filter(|s| !s.is_empty())
    {
        v.trim()
            .parse::<u64>()
            .ok()
            .filter(|n| (100_000..=1_000_000).contains(n))
    } else {
        Some(
            c["autoCompactWindow"]
                .as_u64()
                .filter(|n| (100_000..=1_000_000).contains(n))
                .unwrap_or(829800),
        )
    };
    if let Some(v) = compact {
        super::claude::set_default(cmd, "CLAUDE_CODE_AUTO_COMPACT_WINDOW", &v.to_string());
    }
    let marks = |s: &str| {
        windows.get(s).is_some_and(|&n| {
            !accounting_200k && (n >= 1_000_000 || compact.is_some_and(|w| n > 200_000 && n >= w))
        })
    };
    let tier = &c["tierModels"];
    let fable = if tier["fable"].is_null()
        && !accounting_200k
        && windows.contains_key("claude-fable-5-2")
        && version_supports_fable()
    {
        "claude-fable-5-2"
    } else {
        "claude-fable-5-1"
    };
    let haiku = tier["haiku"].as_str().or(c["smallFastModel"].as_str());
    for (key, value, native) in [
        ("ANTHROPIC_MODEL", c["model"].as_str(), ""),
        (
            "ANTHROPIC_DEFAULT_OPUS_MODEL",
            tier["opus"].as_str(),
            "claude-opus-5-5",
        ),
        (
            "ANTHROPIC_DEFAULT_SONNET_MODEL",
            tier["sonnet"].as_str(),
            "claude-sonnet-5-5",
        ),
        (
            "ANTHROPIC_DEFAULT_FABLE_MODEL",
            tier["fable"].as_str(),
            fable,
        ),
        ("ANTHROPIC_DEFAULT_HAIKU_MODEL", haiku, ""),
        ("ANTHROPIC_SMALL_FAST_MODEL", haiku, ""),
    ] {
        let Some(value) = value
            .or_else(|| marks(native).then_some(native))
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if env::var_os(key).is_some_and(|s| !s.is_empty()) {
            continue;
        }
        let mut selector = current(value);
        if !selector.to_ascii_lowercase().ends_with("[1m]") && marks(&selector) {
            selector.push_str("[1m]");
        }
        cmd.env(key, &selector);
        if key.starts_with("ANTHROPIC_DEFAULT_")
            && let Some(name) = label(&selector)
        {
            super::claude::set_default(cmd, &format!("{key}_NAME"), &name);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_and_escaped_tier_labels() {
        assert_eq!(
            label(&current("claude-ocx2-provider--a~sb~ts[1m]")).as_deref(),
            Some("a/b~s (provider) · 1M")
        );
        assert_eq!(
            label("ocx-claude-native--claude-opus").as_deref(),
            Some("claude-opus (anthropic)")
        );
        assert!(label("native/openai").is_none());
    }
}
