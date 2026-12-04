//! Native-format exports for apps that read YAML provider files. The CLI's --json output is its JSON equivalent.
use serde_json::{Value, json};
use std::fmt::Write;

use crate::opencode_integration::yaml::yaml_key;

fn model_rows(entries: &serde_json::Map<String, Value>) -> Vec<(&String, &Value)> {
    // JavaScript enumerates canonical array indices before all other model selectors.
    let index = |s: &str| {
        s.parse::<u32>()
            .ok()
            .filter(|n| *n != u32::MAX && n.to_string() == s)
    };
    let mut rows = entries.iter().collect::<Vec<_>>();
    rows.sort_by(|(a, _), (b, _)| match (index(a), index(b)) {
        (Some(i), Some(j)) => i.cmp(&j),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        _ => a.encode_utf16().cmp(b.encode_utf16()),
    });
    rows
}

pub(super) fn hermes(port: u16, models: &[Value]) -> (Value, String) {
    let base = format!("http://127.0.0.1:{port}/v1");
    let key_ref = "${OPENCODEX_HERMES_API_KEY}";
    let mut entries = serde_json::Map::new();
    for model in models {
        let Some(id) = model["namespaced"].as_str().filter(|s| !s.contains("${")) else {
            continue;
        };
        let meta = model["inputModalities"]
            .as_array()
            .filter(|a| !a.is_empty())
            .map_or_else(
                || json!({}),
                |a| json!({"supports_vision":a.iter().any(|m|m=="image")}),
            );
        entries.entry(id).or_insert(meta);
    }
    let rows = model_rows(&entries);
    let mut yaml = format!(
        "providers:\n  opencodex:\n    api: \"{base}\"\n    api_key: \"{key_ref}\"\n    api_mode: chat_completions\n    session_affinity_header: session-id\n    discover_models: false\n    models:"
    );
    if rows.is_empty() {
        yaml.push_str(" {}\n");
    } else {
        yaml.push('\n');
        for (id, meta) in rows {
            let key = yaml_key(id);
            if let Some(vision) = meta["supports_vision"].as_bool() {
                writeln!(yaml, "      {key}:\n        supports_vision: {vision}").unwrap();
            } else {
                writeln!(yaml, "      {key}: {{}}").unwrap();
            }
        }
    }
    let doc = json!({"providers":{"opencodex":{"api":base,"api_key":key_ref,"api_mode":"chat_completions","session_affinity_header":"session-id","discover_models":false,"models":entries}}});
    (doc, yaml)
}

pub(super) fn mcode(port: u16, models: &[Value]) -> (Value, String) {
    let base = format!("http://127.0.0.1:{port}");
    let mut entries = serde_json::Map::new();
    for model in models {
        let Some(id) = model["namespaced"].as_str() else {
            continue;
        };
        let mut entry = json!({});
        if let Some(context) = model["contextWindow"].as_u64().filter(|n| *n > 0) {
            entry["limit"] = json!({"context":context});
        }
        if let Some(declared) = model["reasoningEfforts"].as_array() {
            let levels = ["minimal", "low", "medium", "high", "xhigh", "max", "ultra"]
                .into_iter()
                .filter(|level| declared.iter().any(|v| v == level))
                .collect::<Vec<_>>();
            if !levels.is_empty() {
                entry["thinking"] = json!({"effortOptions":levels});
            }
        }
        entries.entry(id).or_insert(entry);
    }
    let mut yaml = format!(
        "custom_provider:\n  opencodex:\n    name: OpenCodex\n    kind: custom\n    enabled: true\n    api: anthropic-messages\n    options:\n      apiKey: opencodex-loopback\n      baseURL: \"{base}\"\n      authMode: api-key\n    models:"
    );
    if entries.is_empty() {
        yaml.push_str(" {}\n");
    } else {
        yaml.push('\n');
    }
    for (id, entry) in model_rows(&entries) {
        write!(yaml, "      {}:", yaml_key(id)).unwrap();
        if entry.as_object().unwrap().is_empty() {
            yaml.push_str(" {}\n");
            continue;
        }
        yaml.push('\n');
        if let Some(ctx) = entry["limit"]["context"].as_u64() {
            writeln!(yaml, "        limit:\n          context: {ctx}").unwrap();
        }
        if let Some(levels) = entry["thinking"]["effortOptions"].as_array() {
            yaml.push_str("        thinking:\n          effortOptions:\n");
            for level in levels {
                writeln!(yaml, "            - {}", level.as_str().unwrap()).unwrap();
            }
        }
    }
    let doc = json!({"custom_provider":{"opencodex":{"name":"OpenCodex","kind":"custom","enabled":true,"api":"anthropic-messages","options":{"apiKey":"opencodex-loopback","baseURL":base,"authMode":"api-key"},"models":entries}}});
    (doc, yaml)
}

pub(super) fn agent_models(client: &str, port: u16, models: &[Value]) -> (Value, String) {
    let base = format!("http://127.0.0.1:{port}/v1");
    let omp = client == "omp";
    let connection = if omp {
        "    api: openai-completions\n    apiKey: opencodex-loopback"
    } else {
        "    apiKey: opencodex-loopback\n    api: openai-completions"
    };
    let mut yaml =
        format!("providers:\n  opencodex:\n    baseUrl: \"{base}\"\n{connection}\n    models:");
    let mut rows = Vec::new();
    let mut sorted: Vec<_> = models
        .iter()
        .filter_map(|m| Some((m["namespaced"].as_str()?, m)))
        .collect();
    sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    sorted.dedup_by_key(|(id, _)| *id);
    for (selector, model) in sorted {
        let Some((label, input)) = super::label_and_inputs(model) else {
            continue;
        };
        let mut row = json!({"id":selector,"name":label,"input":input});
        write!(
            yaml,
            "\n      - id: {}\n        name: {}\n        input:",
            yaml_key(selector),
            yaml_key(&label)
        )
        .unwrap();
        for kind in input {
            write!(yaml, "\n          - {kind}").unwrap();
        }
        let native_openai = model["native"] == true && model["provider"] == "openai";
        if omp && native_openai {
            row["api"] = "openai-responses".into();
            yaml.push_str("\n        api: openai-responses");
        }
        if let Some(context) = model["contextWindow"].as_u64().filter(|n| *n > 0) {
            let max = crate::model_output_limits::output_budget(context, model);
            row["contextWindow"] = context.into();
            row["maxTokens"] = max.into();
            write!(
                yaml,
                "\n        contextWindow: {context}\n        maxTokens: {max}"
            )
            .unwrap();
        }
        let levels = ["minimal", "low", "medium", "high", "xhigh", "max"];
        let declared = model["reasoningEfforts"].as_array();
        let mut efforts = Vec::new();
        if omp {
            for value in declared.into_iter().flatten().filter_map(Value::as_str) {
                let normalized = value.trim().to_ascii_lowercase();
                if let Some(&level) = levels.iter().find(|level| **level == normalized)
                    && !efforts.contains(&level)
                {
                    efforts.push(level);
                }
            }
        } else {
            efforts.extend(levels.into_iter().filter(|level| {
                declared.map_or(native_openai && *level != "minimal", |list| {
                    list.iter().any(|entry| entry == level)
                })
            }));
        }
        if let (Some(min), Some(max)) = (efforts.first(), efforts.last()) {
            yaml.push_str("\n        reasoning: true\n        thinking:\n          mode: effort");
            row["reasoning"] = true.into();
            if omp {
                row["thinking"] = json!({"mode":"effort","efforts":efforts});
                yaml.push_str("\n          efforts:");
            } else {
                row["thinking"] =
                    json!({"mode":"effort","minLevel":min,"maxLevel":max,"levels":efforts});
                write!(
                    yaml,
                    "\n          minLevel: {min}\n          maxLevel: {max}\n          levels:"
                )
                .unwrap();
            }
            for level in &efforts {
                write!(yaml, "\n            - {level}").unwrap();
            }
            if !omp {
                row["compat"] = json!({"supportsReasoningEffort":true});
                yaml.push_str("\n        compat:\n          supportsReasoningEffort: true");
            } else if let Some(default) = model["defaultReasoningEffort"]
                .as_str()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| efforts.contains(&s.as_str()))
            {
                write!(yaml, "\n          defaultLevel: {default}").unwrap();
                row["thinking"]["defaultLevel"] = default.into();
            }
        }
        rows.push(row);
    }
    if rows.is_empty() {
        yaml.push_str(" []");
    }
    yaml.push('\n');
    (
        json!({"providers":{"opencodex":{"baseUrl":base,"api":"openai-completions","apiKey":"opencodex-loopback","models":rows}}}),
        yaml,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reasoning_fields_follow_each_agents_schema() {
        let base = json!({"namespaced":"test","provider":"openai","id":"base","native":true});
        let export = |client, row| {
            agent_models(client, 8080, &[row]).0["providers"]["opencodex"]["models"][0].clone()
        };
        let omp = export("omp", base.clone());
        let gajae = export("gajae", base.clone());
        assert!(omp.get("thinking").is_none());
        assert_eq!(
            gajae["thinking"]["levels"],
            json!(["low", "medium", "high", "xhigh", "max"])
        );
        let mut row = base;
        row["reasoningEfforts"] = json!([]);
        assert!(export("gajae", row.clone()).get("thinking").is_none());
        row["reasoningEfforts"] = json!(["none", "high", "minimal", "high", "ultra"]);
        row["defaultReasoningEffort"] = " high ".into();
        assert_eq!(
            export("omp", row.clone())["thinking"],
            json!({"mode":"effort","efforts":["high","minimal"],"defaultLevel":"high"})
        );
        assert_eq!(
            export("gajae", row)["thinking"],
            json!({"mode":"effort","levels":["minimal","high"],"minLevel":"minimal","maxLevel":"high"})
        );
    }
}
