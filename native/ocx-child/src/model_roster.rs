//! Preserve Home model metadata while resolving its public aliases to confirmed routes.
use crate::managed_link::HomeRead;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
const EFFORTS: &[&str] = &[
    "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra",
];
#[derive(Deserialize)]
struct Roster {
    data: Vec<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComboCatalog {
    version: u32,
    combos: Vec<Combo>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Combo {
    public_id: String,
    combo_id: String,
}
fn identifier(s: &str, limit: usize) -> bool {
    !s.is_empty()
        && s.trim() == s
        && s.encode_utf16().count() <= limit
        && !s.chars().any(|c| c.is_ascii_control())
}
fn combo_map(raw: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let doc: ComboCatalog =
        serde_json::from_slice(raw).map_err(|_| "invalid Home combo catalog")?;
    if doc.version != 1 || doc.combos.len() > 4096 {
        return Err("invalid Home combo catalog".into());
    }
    let mut ids = BTreeMap::new();
    for c in doc.combos {
        if !identifier(&c.public_id, 512)
            || !c
                .combo_id
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || c.combo_id.len() > 64
            || !c
                .combo_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || ids.insert(c.public_id, c.combo_id).is_some()
        {
            return Err("invalid Home combo identity".into());
        }
    }
    Ok(ids)
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Model {
    pub(crate) selector: String,
    pub(crate) provider: String,
    pub(crate) model_id: String,
    pub(crate) native: bool,
    pub(crate) row: Value,
}
impl Model {
    /// The Home wire row carries more data than the portable route receipt.
    pub(crate) fn export(&self) -> Value {
        use serde_json::json;
        let row = &self.row;
        let caps = &row["capabilities"];
        let mut model =
            json!({"namespaced": self.selector, "provider":self.provider,"id":self.model_id});
        if self.native {
            model["native"] = true.into();
        }
        let positive = |v: &Value| v.as_u64().filter(|&n| n > 0 && n <= 9_007_199_254_740_991);
        if let Some(n) = positive(&row["context_window"])
            .or_else(|| positive(&row["context_length"]))
            .or_else(|| positive(&caps["context_length"]))
        {
            model["contextWindow"] = n.into();
        }
        if let Some(n) =
            positive(&row["max_output_tokens"]).or_else(|| positive(&caps["max_output_tokens"]))
        {
            model["maxTokens"] = n.into();
        }
        let mut input = Vec::new();
        for value in caps["input_modalities"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if matches!(value, "text" | "image" | "video" | "audio") && !input.contains(&value) {
                input.push(value);
            }
        }
        if !input.is_empty() {
            model["inputModalities"] = json!(input);
        }
        for (wire, key) in [
            ("supports_reasoning", "supportsReasoning"),
            ("supports_thinking_toggle", "supportsThinkingToggle"),
            ("supports_reasoning_effort", "supportsReasoningEffort"),
            ("default_thinking_enabled", "defaultThinkingEnabled"),
        ] {
            if let Some(v) = caps[wire].as_bool() {
                model[key] = v.into();
            }
        }
        let declared = |v: &Value| -> Vec<&'static str> {
            EFFORTS
                .iter()
                .copied()
                .filter(|e| {
                    v.as_array().is_some_and(|a| {
                        a.iter()
                            .any(|x| x.as_str().or(x["value"].as_str()) == Some(*e))
                    })
                })
                .collect()
        };
        let mut efforts = declared(&row["reasoning_efforts"]);
        if efforts.is_empty() {
            efforts = declared(&caps["reasoning_effort"]);
        }
        if !efforts.is_empty() {
            let default = row["reasoning_effort"]
                .as_str()
                .filter(|e| EFFORTS.contains(e))
                .or_else(|| {
                    row["reasoning_efforts"]
                        .as_array()?
                        .iter()
                        .find(|x| x["default"] == true && x["value"].is_string())?["value"]
                        .as_str()
                });
            if let Some(value) = default.filter(|e| efforts.contains(e)) {
                model["defaultReasoningEffort"] = value.into();
            }
            model["reasoningEfforts"] = json!(efforts);
        }
        model
    }
}
pub(crate) fn fetch(conn: &HomeRead<'_>) -> Result<Vec<Model>, String> {
    let roster: Roster = serde_json::from_slice(&conn.get("/v1/models", 8 * 1024 * 1024)?)
        .map_err(|_| "invalid Home model roster")?;
    let combos = if roster.data.iter().any(|row| row["is_combo"] == true) {
        combo_map(&conn.get("/v1/link-management/route-catalog", 1024 * 1024)?)?
    } else {
        BTreeMap::new()
    };
    let mut seen = BTreeSet::new();
    let mut models = Vec::new();
    for row in roster.data {
        let selector = row["id"]
            .as_str()
            .filter(|s| identifier(s, 4096))
            .ok_or("invalid Home model selector")?;
        if !seen.insert(selector.to_owned()) {
            return Err("duplicate Home model selector".into());
        }
        let (provider, id, native) = if row["is_combo"] == true {
            let id = match combos.get(selector) {
                Some(id) => id,
                None => {
                    let base = selector
                        .rsplit_once("--")
                        .filter(|(base, suffix)| {
                            !base.is_empty()
                                && (*suffix == "fast"
                                    || (*suffix != "none" && EFFORTS.contains(suffix)))
                        })
                        .ok_or("unverified Home combo identity")?
                        .0;
                    let Some(id) = combos.get(base) else {
                        continue;
                    };
                    id
                }
            };
            ("combo", id.as_str(), false)
        } else {
            let canonical = match row.get("native_id") {
                None => selector,
                Some(v) => v
                    .as_str()
                    .filter(|s| identifier(s, 4096))
                    .ok_or("invalid Home canonical model")?,
            };
            match canonical.split_once('/') {
                Some((provider, id)) if !provider.is_empty() && !id.is_empty() => {
                    (provider, id, false)
                }
                None if row["owned_by"] == "openai" => ("openai", canonical, true),
                _ => return Err("Home model lacks a canonical route identity".into()),
            }
        };
        models.push(Model {
            selector: selector.into(),
            provider: provider.into(),
            model_id: id.into(),
            native,
            row,
        });
    }
    conn.verify()?;
    Ok(models)
}

#[cfg(test)]
mod export_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn route_receipt_projects_only_valid_served_capabilities() {
        let model = Model {
            selector: "alias".into(),
            provider: "openai".into(),
            model_id: "model".into(),
            native: true,
            row: json!({"context_window":0,"context_length":16384,"max_output_tokens":-1,
            "reasoning_efforts":["invalid"],"reasoning_effort":"high",
            "capabilities":{"max_output_tokens":4096,"supports_reasoning":true,"supports_thinking_toggle":false,
              "input_modalities":["pdf","audio","audio","text"],"reasoning_effort":["high","minimal","high"],
              "supports_tools":true,"default_thinking_enabled":"no"}}),
        };
        assert_eq!(
            model.export(),
            json!({"namespaced":"alias","provider":"openai","id":"model","native":true,
          "contextWindow":16384,"maxTokens":4096,"inputModalities":["audio","text"],"reasoningEfforts":["minimal","high"],
          "supportsReasoning":true,"supportsThinkingToggle":false,"defaultReasoningEffort":"high"})
        );
    }
}
