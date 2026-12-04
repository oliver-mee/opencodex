use crate::integration_json::Document;
use serde_json::{Value, json};

pub(super) fn document<'a>(origin: &str, models: impl IntoIterator<Item = &'a Value>) -> Value {
    let custom_models: Vec<_> = super::qoder::sorted_catalog(models).into_iter().map(|(slug, model)| {
        let name = model["displayName"].as_str().filter(|s| !s.is_empty()).unwrap_or(&slug);
        let mut row = json!({"slug":slug,"name":name});
        if model["supportsReasoningEffort"] != false {
            let options: Vec<_> = model["reasoningEfforts"].as_array().into_iter().flatten()
                .filter_map(|effort| {
                    let id = effort.as_str()?;
                    let label = match id {
                        "low" => "Low", "medium" => "Medium", "high" => "High",
                        "xhigh" => "Extra High", "max" => "Max", _ => return None,
                    };
                    let mut option = json!({"id":id,"label":label});
                    if model["defaultReasoningEffort"] == id {
                        option["isDefault"] = true.into();
                    }
                    Some(option)
                }).collect();
            if !options.is_empty() {
                row["capabilities"] = json!({
                    "optionDescriptors":[{"id":"effort","label":"Reasoning","type":"select","options":options}]
                });
            }
        }
        row
    }).collect();
    let environment: Vec<_> = [
        ("ANTHROPIC_BASE_URL", origin),
        ("ANTHROPIC_AUTH_TOKEN", "opencodex-proxy"),
        ("ANTHROPIC_API_KEY", ""),
        ("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "1"),
    ]
    .into_iter()
    .map(|(name, value)| json!({"name":name,"value":value,"sensitive":false}))
    .collect();
    json!({"providerInstances":{"opencodex":{"driver":"claudeAgent","displayName":"opencodex",
        "accentColor":"#a6a6a6","environment":environment,"config":{"customModels":custom_models}}}})
}

// Stock fingerprints use the serializer's insertion order at each schema object.
pub(crate) fn ordered_provider(value: &Value) -> Document {
    match value {
        Value::Object(fields) => {
            let order = [
                "driver",
                "displayName",
                "accentColor",
                "environment",
                "config",
                "customModels",
                "slug",
                "id",
                "label",
                "type",
                "name",
                "value",
                "sensitive",
                "capabilities",
                "optionDescriptors",
                "options",
                "isDefault",
            ];
            Document::Object(
                order
                    .into_iter()
                    .filter_map(|key| Some((key.into(), ordered_provider(fields.get(key)?))))
                    .collect(),
            )
        }
        Value::Array(rows) => Document::Array(rows.iter().map(ordered_provider).collect()),
        _ => Document::Scalar(value.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_only_efforts_claude_accepts_and_keeps_the_declared_default() {
        let models = [
            json!({"namespaced":"local/a","reasoningEfforts":["none","low","xhigh","ultra"],
                "defaultReasoningEffort":"xhigh","fastRowAvailable":true}),
            json!({"namespaced":"local/b","reasoningEfforts":["max"],"supportsReasoningEffort":false}),
        ];
        let doc = document("http://127.0.0.1:10100", &models);
        let rows = doc["providerInstances"]["opencodex"]["config"]["customModels"]
            .as_array()
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1]["slug"], "local/a--fast");
        assert_eq!(
            rows[0]["capabilities"]["optionDescriptors"][0]["options"],
            json!([{"id":"low","label":"Low"},{"id":"xhigh","label":"Extra High","isDefault":true}])
        );
        assert!(rows[2].get("capabilities").is_none());
    }
}
