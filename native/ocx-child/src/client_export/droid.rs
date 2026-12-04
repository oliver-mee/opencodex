use serde_json::{Value, json};

pub(super) fn document<'a>(
    base_url: &str,
    models: impl IntoIterator<Item = &'a Value>,
) -> Result<Value, String> {
    let models = super::qoder::sorted_catalog(models);
    let has_catalog = !models.is_empty();
    let rows: Vec<_> = models
        .into_iter()
        .filter_map(|(id, model)| {
            let name = format!("OpenCodex: {}", super::raycast::label(&id, model));
            if id.is_empty() || id.contains([',', ']']) || name.contains([',', ']']) {
                return None;
            }
            let image = model["inputModalities"]
                .as_array()
                .is_some_and(|a| a.iter().any(|s| s == "image"));
            Some(json!({"model":id,"displayName":name,"baseUrl":base_url,
            "provider":"generic-chat-completion-api","noImageSupport":!image}))
        })
        .collect();
    if has_catalog && rows.is_empty() {
        return Err("Factory Droid has no addressable models in the selected catalog".into());
    }
    Ok(json!({"customModels":rows}))
}
