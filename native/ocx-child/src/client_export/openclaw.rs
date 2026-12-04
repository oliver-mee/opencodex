use super::{normalize_directory, qoder::sorted_catalog};
use crate::route_installation::absolute;
use serde_json::{Value, json};
use std::{
    env,
    path::{Path, PathBuf},
};

pub(crate) struct Target {
    pub directory: PathBuf,
    pub config: PathBuf,
}

fn setting(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn configured_path(name: &str, home: &Path) -> Result<Option<PathBuf>, String> {
    setting(name).map(|value| {
        absolute(&value,home).map(|path| {
            if value.starts_with('~') { normalize_directory(&path) } else { path }
        }).ok_or_else(|| {
            format!(r#"{name} must be an absolute path or start with ~; "{value}" depends on the working directory, so opencodex and the client would disagree about which file it names."#)
        })
    }).transpose()
}

fn effective_home(home: &Path) -> Result<PathBuf, String> {
    Ok(configured_path("OPENCLAW_HOME", home)?.unwrap_or_else(|| home.to_owned()))
}

pub(super) fn destination(home: &Path) -> Result<PathBuf, String> {
    if let Some(path) = configured_path("OPENCLAW_CONFIG_PATH", &effective_home(home)?)? {
        return Ok(path);
    }
    Ok(Target::resolve(home)?.config)
}

impl Target {
    pub(crate) fn resolve(home: &Path) -> Result<Self, String> {
        let home = effective_home(home)?;
        let state = configured_path("OPENCLAW_STATE_DIR", &home)?;
        let profile = setting("OPENCLAW_PROFILE").filter(|p| !p.eq_ignore_ascii_case("default"));
        let modern = home.join(".openclaw");
        let legacy = home.join(".clawdbot");
        let scoped = state.is_some() || profile.is_some();
        let directory = state
            .or_else(|| {
                profile.map(|name| normalize_directory(&home.join(format!(".openclaw-{name}"))))
            })
            .unwrap_or_else(|| {
                if modern.exists() || !legacy.exists() {
                    modern.clone()
                } else {
                    legacy.clone()
                }
            });
        let config = if let Some(config) = configured_path("OPENCLAW_CONFIG_PATH", &home)? {
            config
        } else {
            let mut candidates = Vec::new();
            for root in if scoped {
                vec![&directory]
            } else {
                vec![&modern, &legacy]
            } {
                candidates.extend([
                    normalize_directory(&root.join("openclaw.json")),
                    normalize_directory(&root.join("clawdbot.json")),
                ]);
            }
            candidates
                .iter()
                .find(|path| path.exists())
                .unwrap_or(&candidates[0])
                .to_owned()
        };
        Ok(Self { directory, config })
    }
}

pub(super) const KEY: &str = "${OPENCODEX_OPENCLAW_API_KEY}";

pub(super) fn document<'a>(
    base_url: &str,
    needs_header: bool,
    models: impl IntoIterator<Item = &'a Value>,
) -> Value {
    let rows: Vec<_> = sorted_catalog(models)
        .into_iter()
        .filter_map(|(id, model)| {
            let provider = if model["native"] == true {
                "native"
            } else {
                model["provider"].as_str().unwrap_or("routed")
            };
            let label = model["displayName"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or(model["id"].as_str())
                .unwrap_or(&id);
            let name = format!("{label} ({provider})");
            if id.contains("${") || name.contains("${") {
                return None;
            }
            let mut row = json!({"id":id,"name":name});
            if let Some(context) = model["contextWindow"].as_u64().filter(|n| *n > 0) {
                row["contextWindow"] = context.into();
            }
            let mut input = Vec::new();
            for modality in model["inputModalities"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if matches!(modality, "text" | "image" | "audio" | "video")
                    && !input.contains(&modality)
                {
                    input.push(modality);
                }
            }
            if !input.is_empty() {
                row["input"] = json!(input);
            }
            Some(row)
        })
        .collect();
    let mut provider =
        json!({"baseUrl":base_url,"apiKey":KEY,"api":"openai-completions","models":rows});
    if needs_header {
        provider["headers"] = json!({"x-opencodex-api-key":KEY});
    }
    json!({"models":{"mode":"merge","providers":{"opencodex":provider}}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_text_cannot_become_an_openclaw_env_lookup() {
        let models = [
            json!({"namespaced":"p/model","provider":"p","id":"model","inputModalities":["video","audio","video"]}),
            json!({"namespaced":"p/${SECRET}","provider":"p","id":"other"}),
            json!({"namespaced":"p/other","provider":"p","id":"other","displayName":"${SECRET}"}),
        ];
        let doc = document("http://host:10100/v1", true, &models);
        let provider = &doc["models"]["providers"]["opencodex"];
        assert_eq!(
            provider["models"],
            json!([{"id":"p/model","name":"model (p)","input":["video","audio"]}])
        );
        assert_eq!(provider["headers"]["x-opencodex-api-key"], KEY);
        assert_eq!(provider["apiKey"], KEY);
    }
}
