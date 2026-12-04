//! Maintain the generated Claude agent definitions for a connected Home.
use crate::{
    claude_context::{context_windows, desktop_alias},
    managed_link::HomeRead,
    platform,
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io::ErrorKind,
    path::Path,
};

const MARKER: &str = "<!-- generated-by: opencodex -->";
const NOTE: &str = r#"NOTE: this agent's real model is pinned by the opencodex proxy — the `model` argument is ignored. Pass model: "haiku" as a placeholder (or omit it); routing is unaffected either way."#;

fn safe_model(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/@+[]~-".contains(&b))
}
fn alias(provider: &str, id: &str) -> String {
    if provider == "anthropic" && id.starts_with("claude-") {
        return id.to_owned();
    }
    if provider.is_empty() || provider.contains("--") || (provider == "native" && id.contains("--"))
    {
        return desktop_alias(provider, id);
    }
    let escaped = id.contains(['/', '~']);
    format!(
        "ocx-claude{}-{provider}--{}",
        if escaped { "2" } else { "" },
        id.replace('~', "~t").replace('/', "~s")
    )
}
fn marked(s: &str, windows: &HashMap<String, u64>, cc: &Value, native_anthropic: bool) -> String {
    let explicit = s.to_ascii_lowercase().ends_with("[1m]");
    let bare = if explicit { &s[..s.len() - 4] } else { s };
    let Some(&size) = windows
        .get(s)
        .or_else(|| windows.get(&format!("{bare}[1m]")))
        .or_else(|| windows.get(bare))
    else {
        return s.to_owned();
    };
    if (explicit || cc["contextAccounting"] != "200k")
        && (size >= 1_000_000 || (!native_anthropic && size >= 829800))
    {
        format!("{bare}[1m]")
    } else {
        bare.into()
    }
}
fn bare(s: &str) -> &str {
    if s.to_ascii_lowercase().ends_with("[1m]") {
        &s[..s.len() - 4]
    } else {
        s
    }
}

fn identity(s: &str) -> String {
    for (prefix, escaped) in [
        ("ocx-claude-", false),
        ("claude-ocx-", false),
        ("ocx-claude2-", true),
        ("claude-ocx2-", true),
    ] {
        if let Some((provider, model)) = s
            .strip_prefix(prefix)
            .and_then(|rest| rest.split_once("--"))
        {
            let id = if escaped {
                model.replace("~s", "/").replace("~t", "~")
            } else {
                model.to_owned()
            };
            return if provider == "native" {
                id
            } else {
                format!("{provider}/{id}")
            };
        }
    }
    s.strip_prefix("native/").unwrap_or(s).to_owned()
}

pub(crate) fn force_model(
    cc: &Value,
    disabled: &[String],
    exposed: &[String],
    windows: &HashMap<String, u64>,
) -> Option<String> {
    let entry = cc["subagentModelForce"]
        .as_str()
        .filter(|s| safe_model(s))?;
    let (p, id) = entry.split_once('/').unwrap_or(("native", entry));
    let selector = alias(p, id);
    let wanted = identity(bare(&selector));
    let matches = |s: &str| {
        let target = identity(bare(s));
        target == wanted || (p == "anthropic" && target.strip_prefix("anthropic/") == Some(&wanted))
    };
    if disabled.iter().any(|s| matches(s)) || !exposed.iter().any(|s| matches(s)) {
        return None;
    }
    let real_anthropic = bare(&selector).starts_with("claude-") && p == "anthropic";
    let exact = bare(&selector) != selector && exposed.iter().any(|s| bare(s) != s && matches(s));
    let target = if exact {
        selector.clone()
    } else {
        if bare(&selector) != selector
            && !windows.contains_key(&selector)
            && !windows.contains_key(bare(&selector))
        {
            return None;
        }
        let target = marked(&selector, windows, cc, real_anthropic);
        if bare(&selector) != selector && bare(&target) == target {
            return None;
        }
        target
    };
    if real_anthropic {
        Some(format!(
            "{}{}",
            alias("native", bare(&target)),
            if bare(&target) != target { "[1m]" } else { "" }
        ))
    } else {
        Some(target)
    }
}
fn quoted(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}
fn render(name: &str, model: &str, description: &str, cc: &Value, native: bool) -> String {
    let mut lines = vec![
        "---".into(),
        format!("name: {}", quoted(name)),
        format!("description: {}", quoted(description)),
        format!("model: {}", quoted(model)),
    ];
    let effort = cc["subagentEffort"]
        .as_str()
        .filter(|s| matches!(*s, "low" | "medium" | "high" | "xhigh" | "max"));
    if let Some(e) = effort {
        lines.push(format!("effort: {}", quoted(e)))
    }
    lines.extend([
        "---".into(),
        String::new(),
        MARKER.into(),
        format!("<!-- ocx-route: {model} -->"),
    ]);
    if let Some(e) = effort {
        lines.push(format!("<!-- ocx-effort: {e} -->"))
    }
    lines.extend([
        String::new(),
        format!(
            "You are a delegated worker running on `{model}` through the local opencodex proxy."
        ),
        format!(
            "IDENTITY: your ACTUAL underlying model is `{model}` — the opencodex proxy routes this"
        ),
        "session there regardless of what model name the Claude Code harness displays or claims."
            .into(),
        "If asked which model you are, answer with the id above; do not guess a Claude model name."
            .into(),
    ]);
    if !native {
        let mut seen = BTreeSet::new();
        let default = vec![Value::String("claude-api".into())];
        let names: Vec<_> = cc["blockedSkills"]
            .as_array()
            .unwrap_or(&default)
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty() && seen.insert(s.clone()))
            .map(|s| {
                quoted(&s)
                    .replace('`', "\\u0060")
                    .replace('<', "\\u003c")
                    .replace('>', "\\u003e")
            })
            .collect();
        if !names.is_empty() {
            lines.extend([String::new(),format!("Do not invoke blocked Claude Code skills: {}.",names.join(", ")),"Their document bundles are intentionally omitted for routed models; continue without loading them.".into()]);
        }
    }
    lines.extend([
        String::new(),
        "Complete the dispatched task directly and report results concisely. This file is".into(),
        "auto-generated by opencodex (`ocx claude`) from the featured subagent roster —".into(),
        "manual edits will be overwritten; remove the model from the roster to drop it.".into(),
        String::new(),
    ]);
    lines.join("\n")
}
fn definitions(roster: &[String], cc: &Value, dir: &Path) -> BTreeMap<String, String> {
    let windows = context_windows();
    let mut defs = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for entry in roster
        .iter()
        .take(5)
        .map(|s| s.trim())
        .filter(|s| safe_model(s))
    {
        let (p, id) = entry.split_once('/').unwrap_or(("native", entry));
        if id.is_empty() {
            continue;
        }
        let selector = alias(p, id);
        if !seen.insert(selector.to_ascii_lowercase()) {
            continue;
        }
        let native = selector.starts_with("claude-") && p == "anthropic";
        let model = marked(&selector, &windows, cc, native);
        let slug = id
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        let base = format!("ocx-{}", if slug.is_empty() { "model" } else { &slug });
        let mut name = base.clone();
        for n in 2.. {
            if !defs.contains_key(&format!("{name}.md")) {
                break;
            }
            name = format!("{base}-{n}");
        }
        let desc = format!(
            "Delegate work to {id} ({p}) via opencodex routing. General-purpose worker/explorer on that model. {NOTE}"
        );
        defs.insert(
            format!("{name}.md"),
            render(
                &name,
                &model,
                &desc,
                cc,
                native && cc["nativePassthrough"] != false && cc["modelMap"][&selector].is_null(),
            ),
        );
    }
    let settings: Option<Value> = fs::File::open(dir.join("settings.json"))
        .ok()
        .and_then(|f| serde_json::from_reader(f).ok());
    if let Some(s) = settings
        .as_ref()
        .and_then(|v| v["model"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| cc["model"].as_str().map(str::trim))
        .filter(|s| safe_model(s))
    {
        let native = s.starts_with("claude-") && !s.starts_with("claude-ocx") && !s.contains('/');
        let model = marked(s, &windows, cc, native);
        let desc = format!(
            "Self-clone: delegate to your default main model ({model}), synced from the /model picker at launch. {NOTE}"
        );
        defs.insert(
            "ocx-self.md".into(),
            render(
                "ocx-self",
                &model,
                &desc,
                cc,
                native && cc["nativePassthrough"] != false && cc["modelMap"][s].is_null(),
            ),
        );
    }
    defs
}

fn owned(path: &Path) -> std::io::Result<bool> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(false);
    }
    Ok(fs::read_to_string(path)?.contains(MARKER))
}
fn sync(dir: &Path, defs: &BTreeMap<String, String>) -> Result<(), String> {
    let dir = dir.join("agents");
    match fs::symlink_metadata(&dir) {
        Ok(m) if !m.is_dir() => {
            return Err("Claude agents directory is not a regular directory".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound && defs.is_empty() => return Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    }
    for (name, body) in defs {
        let path = dir.join(name);
        match owned(&path) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        platform::write_regular_atomic(&path, body.as_bytes())?;
    }
    for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with("ocx-")
            && name.ends_with(".md")
            && !defs.contains_key(name)
            && owned(&entry.path()).unwrap_or(false)
        {
            fs::remove_file(entry.path()).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub(crate) fn clear_managed() -> Result<(), String> {
    sync(&crate::claude::config_dir(), &BTreeMap::new())
}

pub(crate) fn refresh(connection: &HomeRead, cc: &Value, dir: &Path) -> Result<(), String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Hub {
        schema_version: u32,
        runtime_role: String,
        subagent_models: Vec<String>,
    }
    let defs = if cc["injectAgents"] == false {
        BTreeMap::new()
    } else {
        let bytes = connection.get("/v1/hub-state", 65536)?;
        let state: Hub = serde_json::from_slice(&bytes).map_err(|_| "invalid Home roster")?;
        if state.schema_version != 1
            || state.runtime_role != "hub"
            || state.subagent_models.len() > 32
        {
            return Err("invalid Home roster".into());
        }
        definitions(&state.subagent_models, cc, dir)
    };
    let _lifecycle = crate::mutation_lock::MutationLock::lifecycle()?;
    connection.verify()?;
    sync(dir, &defs)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn force_requires_exposure_and_an_authoritative_marker() {
        let cc = serde_json::json!({"subagentModelForce":"p/m[1m]"});
        let exposed = vec!["ocx-claude-p--m".into()];
        let mut windows = HashMap::new();
        assert!(force_model(&cc, &[], &exposed, &windows).is_none());
        windows.insert("ocx-claude-p--m".into(), 1_000_000);
        assert_eq!(
            force_model(&cc, &[], &exposed, &windows).as_deref(),
            Some("ocx-claude-p--m[1m]")
        );
        assert!(force_model(&cc, &["p/m".into()], &exposed, &windows).is_none());
        assert!(force_model(&cc, &[], &[], &windows).is_none());
    }
    #[test]
    fn refreshing_and_clearing_preserve_user_files_and_symlinks() {
        let root = std::env::temp_dir().join(platform::random_hex(12).unwrap());
        let dir = root.join("agents");
        fs::create_dir_all(&dir).unwrap();
        let user = dir.join("ocx-user.md");
        let link = dir.join("ocx-link.md");
        fs::write(&user, "private user agent").unwrap();
        std::os::unix::fs::symlink(&user, &link).unwrap();
        fs::write(dir.join("other.md"), MARKER).unwrap();
        fs::write(dir.join("ocx-stale.md"), MARKER).unwrap();
        let mut defs = BTreeMap::new();
        for name in ["ocx-current.md", "ocx-link.md", "ocx-user.md"] {
            defs.insert(name.into(), format!("{MARKER}\nfirst"));
        }
        sync(&root, &defs).unwrap();
        assert!(!dir.join("ocx-stale.md").exists());
        defs.insert("ocx-current.md".into(), format!("{MARKER}\nupdated"));
        sync(&root, &defs).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("ocx-current.md")).unwrap(),
            format!("{MARKER}\nupdated")
        );
        sync(&root, &BTreeMap::new()).unwrap();
        assert!(!dir.join("ocx-current.md").exists());
        assert_eq!(fs::read_to_string(&user).unwrap(), "private user agent");
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(dir.join("other.md").exists());
        fs::remove_dir_all(root).unwrap();
    }
}
