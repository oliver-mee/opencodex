//! Resolve the output budget when a client schema requires one for a known context window.
mod data;
use serde_json::Value;

pub(crate) fn output_budget(context: u64, model: &Value) -> u64 {
    known_output_budget(context, model).unwrap_or(32_000.min(context))
}

pub(crate) fn known_output_budget(context: u64, model: &Value) -> Option<u64> {
    let limit = model["maxTokens"].as_u64().filter(|&n| n > 0).or_else(|| {
        let provider = model["provider"].as_str()?;
        let aliases = data::PROVIDER_ALIASES;
        let alias = |name: &str| aliases.binary_search_by_key(&name, |&(k, _)| k).ok();
        let provider = alias(provider)
            .or_else(|| alias(&provider.to_ascii_lowercase()))
            .map_or(provider, |i| aliases[i].1);
        let id = model["id"]
            .as_str()
            .or_else(|| model["namespaced"].as_str())?;
        let rows = data::OUTPUT_LIMITS;
        rows.binary_search_by_key(&(provider, id), |&(p, id, _)| (p, id))
            .ok()
            .map(|i| rows[i].2)
    });
    limit.map(|limit| limit.min(context))
}

#[cfg(unix)]
pub(crate) fn presentation_label(slug: &str, native: bool) -> Option<&'static str> {
    let find = |labels: &'static [(&str, &str)]| {
        labels
            .binary_search_by_key(&slug, |&(id, _)| id)
            .ok()
            .map(|i| labels[i].1)
    };
    find(data::CURSOR_LABELS).or_else(|| native.then(|| find(data::NATIVE_LABELS)).flatten())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn uses_served_limit_then_exact_metadata_then_schema_default() {
        let mut row = json!({"provider":"ANTHROPIC-KEY","id":"claude-3-5-sonnet-20240620"});
        assert_eq!(output_budget(200_000, &row), 8192);
        assert_eq!(output_budget(4000, &row), 4000);
        row["maxTokens"] = 12345.into();
        assert_eq!(output_budget(200_000, &row), 12345);
        assert_eq!(
            output_budget(
                200_000,
                &json!({"provider":"unknown","id":"claude-3-5-sonnet-20240620"})
            ),
            32000
        );
    }
}
