//! Three-way restoration of stock OCX-owned TOML spans. User text outside a
//! replacement is copied verbatim, including comments, BOM and line endings.
use crate::toml_surgeon::{
    self as toml, is_ocx_routing_marker_line, mark_structural_lines, parse_key_value_line,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};
use toml_edit::{Document, Item, Value as TomlValue};

const ROOT: [&str; 5] = [
    "openai_base_url",
    "experimental_realtime_ws_base_url",
    "model_catalog_json",
    "model_provider",
    "web_search",
];
const TABLES: [&str; 2] = ["model_providers", "profiles"];

fn scalar(v: &TomlValue) -> Value {
    match v {
        TomlValue::String(s) => s.value().clone().into(),
        TomlValue::Integer(n) => (*n.value()).into(),
        TomlValue::Boolean(b) => (*b.value()).into(),
        TomlValue::Float(f) => json!(["float", f.value().to_bits()]),
        TomlValue::Datetime(d) => json!(["datetime", d.value().to_string()]),
        TomlValue::Array(a) => json!(["array", a.iter().map(scalar).collect::<Vec<_>>()]),
        TomlValue::InlineTable(t) => {
            Value::Object(t.iter().map(|(k, v)| (k.into(), scalar(v))).collect())
        }
    }
}
fn semantic(v: &Item) -> Value {
    match v {
        Item::Value(v) => scalar(v),
        Item::Table(t) => Value::Object(t.iter().map(|(k, v)| (k.into(), semantic(v))).collect()),
        Item::ArrayOfTables(ts) => json!([
            "array",
            ts.iter()
                .map(|t| Value::Object(t.iter().map(|(k, v)| (k.into(), semantic(v))).collect()))
                .collect::<Vec<_>>()
        ]),
        Item::None => Value::Null,
    }
}

struct Span {
    key: String,
    start: usize,
    end: usize,
    text: String,
    value: Value,
}
struct Fields<'a> {
    bom: &'a str,
    lines: Vec<&'a str>,
    spans: Vec<Span>,
    structural: Vec<bool>,
}
impl<'a> Fields<'a> {
    fn parse(input: &'a str) -> Option<Self> {
        let (bom, text) = input
            .strip_prefix('\u{feff}')
            .map_or(("", input), |s| ("\u{feff}", s));
        let doc = Document::parse(text).ok()?;
        let lines: Vec<_> = text.split_inclusive('\n').collect();
        let (structural, _) = mark_structural_lines(&lines);
        let headers: Vec<_> = (0..lines.len())
            .filter(|i| structural[*i] && lines[*i].trim_start().starts_with('['))
            .collect();
        let mut spans = Vec::new();
        let root_end = headers.first().copied().unwrap_or(lines.len());
        for i in 0..root_end {
            if !structural[i] {
                continue;
            }
            let Some((key, _)) = parse_key_value_line(lines[i]) else {
                continue;
            };
            if !ROOT.contains(&key.as_str()) {
                continue;
            }
            let end = (i + 1..root_end)
                .find(|idx| structural[*idx])
                .unwrap_or(root_end);
            let source = lines[i..end].concat();
            let text = source
                .strip_suffix("\r\n")
                .or_else(|| source.strip_suffix('\n'))
                .unwrap_or(&source)
                .to_owned();
            spans.push(Span {
                value: semantic(doc.get(&key)?),
                key,
                start: i,
                end,
                text,
            });
        }
        for (index, &start) in headers.iter().enumerate() {
            let header = Document::parse(lines[start]).ok()?;
            for name in TABLES {
                let Some(owned) = header.get(name).and_then(|v| v.get("opencodex")) else {
                    continue;
                };
                if !owned.as_table()?.is_empty() {
                    return None;
                }
                let mut end = headers.get(index + 1).copied().unwrap_or(lines.len());
                if end < lines.len()
                    && end > start + 1
                    && structural[end - 1]
                    && is_ocx_routing_marker_line(lines[end - 1])
                {
                    end -= 1;
                }
                let text = lines[start..end].concat();
                let table = Document::parse(text.as_str()).ok()?;
                let value = semantic(table.get(name)?.get("opencodex")?);
                // Inline or dotted definitions outside the explicit block cannot
                // be restored independently. Do not drop ownership evidence.
                if value != semantic(doc.get(name)?.get("opencodex")?) {
                    return None;
                }
                spans.push(Span {
                    key: format!("{name}.opencodex"),
                    start,
                    end,
                    text,
                    value,
                });
            }
        }
        if TABLES.iter().any(|n| {
            doc.get(n).and_then(|v| v.get("opencodex")).is_some()
                && !spans.iter().any(|s| s.key == format!("{n}.opencodex"))
        }) {
            return None;
        }
        Some(Self {
            bom,
            lines,
            spans,
            structural,
        })
    }
    fn get(&self, key: &str) -> Option<&Span> {
        self.spans.iter().find(|s| s.key == key)
    }
}

pub(super) fn provider_at_endpoint(main: &Document<String>, j: &Value, endpoint: &str) -> bool {
    let field = "model_providers.opencodex";
    let live = main.get("model_providers").and_then(|t| t.get("opencodex"));
    let snapshot = &j["injectedConfigFields"][field];
    let Some(table) = live else {
        return snapshot.is_null();
    };
    if table.get("base_url").and_then(|v| v.as_str()) != Some(endpoint) {
        return false;
    }
    snapshot
        .as_str()
        .and_then(|s| Document::parse(s).ok())
        .and_then(|d| d.get("model_providers")?.get("opencodex").map(semantic))
        .is_some_and(|old| normalized_provider(&old) == normalized_provider(&semantic(table)))
}

fn normalized_provider(value: &Value) -> Option<serde_json::Map<String, Value>> {
    let mut object = value.as_object()?.clone();
    if object.get("capabilities") == Some(&json!({"cyber_access_programs":true})) {
        object.remove("capabilities");
    }
    Some(object)
}

pub(super) fn initial_fields(content: &str, owns_search: bool) -> Result<Value, String> {
    let fields = Fields::parse(content).ok_or("Codex injected fields could not be captured")?;
    let mut value =
        json!({"model_provider":null,"model_providers.opencodex":null,"profiles.opencodex":null});
    for k in [
        "openai_base_url",
        "experimental_realtime_ws_base_url",
        "model_catalog_json",
        "web_search",
    ] {
        if k == "web_search" && !owns_search {
            continue;
        }
        value[k] = json!(fields.get(k).ok_or("missing injected field")?.text);
    }
    Ok(value)
}

fn same_catalog(config: &Path, a: &str, b: &str) -> bool {
    let (Some(a), Some(b)) = (
        toml::resolve_catalog_binding(a, config),
        toml::resolve_catalog_binding(b, config),
    ) else {
        return false;
    };
    a == b
        || (a.file_name() == b.file_name()
            && a.parent()
                .and_then(|p| p.canonicalize().ok())
                .is_some_and(|p| b.parent().and_then(|q| q.canonicalize().ok()) == Some(p)))
}
fn matches(config: &Path, k: &str, a: Option<&Value>, b: Option<&Value>) -> bool {
    if a == b {
        return true;
    }
    if k == "model_catalog_json"
        && let (Some(a), Some(b)) = (a.and_then(Value::as_str), b.and_then(Value::as_str))
    {
        return !a.is_empty() && !b.is_empty() && same_catalog(config, a, b);
    }
    if k == "model_providers.opencodex" {
        return a
            .and_then(normalized_provider)
            .is_some_and(|p| Some(p) == b.and_then(normalized_provider));
    }
    false
}

/// Keep the provider used by paginated threads when returning the root config to native.
pub(super) fn retain_history_provider(
    path: &Path,
    current: &[u8],
    restored: &[u8],
) -> Result<Vec<u8>, String> {
    fn block(text: &str) -> Result<Option<(Value, String)>, String> {
        let text = text.trim_start_matches('\u{feff}');
        let doc = Document::parse(text).map_err(|_| "invalid provider TOML")?;
        let Some(provider) = doc.get("model_providers").and_then(|v| v.get("opencodex")) else {
            return Ok(None);
        };
        let lines: Vec<_> = text.split_inclusive('\n').collect();
        let (structural, _) = mark_structural_lines(&lines);
        let mut selected = vec![false; lines.len()];
        let mut inside = false;
        for (i, line) in lines.iter().enumerate() {
            if structural[i] && line.trim_start().starts_with('[') {
                let header = Document::parse(*line).map_err(|_| "invalid provider header")?;
                inside = header
                    .get("model_providers")
                    .and_then(|v| v.get("opencodex"))
                    .is_some_and(Item::is_table);
                if inside && i > 0 && structural[i - 1] && is_ocx_routing_marker_line(lines[i - 1])
                {
                    selected[i - 1] = true
                }
            }
            selected[i] = inside;
        }
        let mut captured: Vec<_> = lines
            .iter()
            .enumerate()
            .filter(|(i, _)| selected[*i])
            .collect();
        while captured
            .last()
            .is_some_and(|(i, line)| structural[*i] && line.trim().is_empty())
        {
            captured.pop();
        }
        let mut body: String = captured.into_iter().map(|(_, line)| *line).collect();
        let parsed =
            Document::parse(body.as_str()).map_err(|_| "invalid retained provider block")?;
        let value = semantic(provider);
        if !value.is_object()
            || parsed
                .get("model_providers")
                .and_then(|v| v.get("opencodex"))
                .map(semantic)
                != Some(value.clone())
        {
            return Err("Codex history retention requires an explicit provider table".into());
        }
        if !body.ends_with('\n') {
            body.push('\n');
        }
        Ok(Some((value, body)))
    }
    let live = std::str::from_utf8(current).map_err(|_| "invalid Codex config")?;
    let original = std::str::from_utf8(restored).map_err(|_| "invalid Codex snapshot")?;
    let (value, body) = block(live)?.ok_or("Codex history requires a missing provider table")?;
    if let Some((prior, _)) = block(original)? {
        if !matches(
            path,
            "model_providers.opencodex",
            Some(&value),
            Some(&prior),
        ) {
            return Err(
                "restored Codex config already defines a different history provider".into(),
            );
        }
        return Ok(restored.to_vec());
    }
    let mut text = toml::apply_eol(original, "\n");
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('\n');
    text.push_str(&toml::apply_eol(&body, "\n"));
    Document::parse(text.trim_start_matches('\u{feff}'))
        .map_err(|_| "invalid retained provider config")?;
    Ok(toml::apply_eol(&text, toml::dominant_eol(original)).into_bytes())
}

fn strip_defaults(text: &str, record: &Value) -> Option<String> {
    use toml::{MANAGED_AGENTS_TABLE_MARKER as TABLE, MANAGED_SUBAGENT_DEFAULT_MARKER as DEFAULT};
    let lines: Vec<_> = text.split_inclusive('\n').collect();
    let (structural, _) = mark_structural_lines(&lines);
    let marked = |i: usize, m: &str| structural[i] && lines[i].trim() == m;
    if !(0..lines.len()).any(|i| marked(i, DEFAULT) || marked(i, TABLE)) {
        return Some(text.to_owned());
    }
    let doc = Document::parse(text.trim_start_matches('\u{feff}')).ok()?;
    let table = doc.get("agents")?.as_table()?;
    let header = lines.iter().enumerate().position(|(i, l)| {
        structural[i] && toml::parse_simple_table_name(l).as_deref() == Some("agents")
    })?;
    let end = (header + 1..lines.len())
        .find(|i| structural[*i] && lines[*i].trim_start().starts_with('['))
        .unwrap_or(lines.len());
    let mut remove = vec![false; lines.len()];
    for i in 0..lines.len() {
        if marked(i, TABLE) {
            if i + 1 != header {
                return None;
            }
            remove[i] = true;
        }
        if !marked(i, DEFAULT) {
            continue;
        }
        if i <= header || i + 1 >= end {
            return None;
        }
        let (key, _) = parse_key_value_line(lines[i + 1])?;
        if !matches!(
            key.as_str(),
            "default_subagent_model" | "default_subagent_reasoning_effort"
        ) {
            return None;
        }
        let current = table.get(&key)?.as_str()?;
        remove[i] = true;
        if record[&key].as_str().is_some_and(|s| s != current) {
            continue;
        }
        toml::parse_single_line_string_assignment(lines[i + 1], &key).ok()??;
        remove[i + 1] = true;
    }
    if header > 0
        && marked(header - 1, TABLE)
        && (header + 1..end).all(|i| remove[i] || lines[i].trim().is_empty())
    {
        remove[header..end].fill(true);
    }
    Some(
        lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| (!remove[i]).then_some(*l))
            .collect(),
    )
}

pub(super) fn restore(
    config: &Path,
    current: &[u8],
    original: &[u8],
    j: &Value,
    raw_journal: &[u8],
    recovery: bool,
) -> Option<Vec<u8>> {
    let text = strip_defaults(
        std::str::from_utf8(current).ok()?,
        &j["injectedSubagentDefaults"],
    )?;
    let now = Fields::parse(&text)?;
    let before = Fields::parse(std::str::from_utf8(original).ok()?)?;
    let replaced = j["replacedRootWebSearch"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(Fields::parse);
    let replaced = match replaced {
        Some(r) => Some(r?),
        None => None,
    };
    let replaced = match replaced.as_ref() {
        Some(f) => Some(f.get("web_search")?),
        None => None,
    };
    let binding = j.get("injectedCatalogBinding");
    let owned = match binding {
        Some(v) => v.as_str().filter(|s| !s.is_empty()),
        None => j["injectedCatalogPath"]
            .as_str()
            .filter(|s| same_catalog(config, s, "opencodex-catalog.json")),
    };
    let catalog = now.get("model_catalog_json");
    let can_catalog = owned.is_some_and(|s| {
        binding.is_some()
            || catalog.is_none_or(|c| c.value.as_str().is_some_and(|v| same_catalog(config, v, s)))
    });
    let mut expected = BTreeMap::new();
    let mut order = Vec::new();
    if let Some(fields) = j["injectedConfigFields"].as_object() {
        // Stock prepends missing root fields in the insertion order of its journal.
        #[derive(serde::Deserialize)]
        struct Capture<'a> {
            #[serde(rename = "injectedConfigFields", borrow)]
            fields: &'a serde_json::value::RawValue,
        }
        let capture: Capture = serde_json::from_slice(raw_journal).ok()?;
        let crate::integration_json::Document::Object(entries) =
            crate::integration_json::Document::parse(capture.fields.get().as_bytes()).ok()?
        else {
            return None;
        };
        for (key, _) in entries {
            let text = fields.get(&key)?;
            if key == "model_catalog_json" && !can_catalog {
                continue;
            }
            let value = if text.is_null() {
                None
            } else {
                Some(Fields::parse(text.as_str()?)?.get(&key)?.value.clone())
            };
            order.push(key.clone());
            expected.insert(key, value);
        }
    } else {
        for (key, val) in [
            ("openai_base_url", j["injectedOpenaiBaseUrl"].as_str()),
            (
                "experimental_realtime_ws_base_url",
                j["injectedRealtimeWsBaseUrl"].as_str(),
            ),
            ("model_catalog_json", owned),
            ("web_search", j["injectedRootWebSearch"].as_str()),
        ] {
            if let Some(val) = val {
                order.push(key.into());
                expected.insert(key.into(), Some(val.into()));
            }
        }
        if now
            .get("model_provider")
            .is_some_and(|f| f.value == "opencodex")
        {
            order.push("model_provider".into());
            expected.insert("model_provider".into(), Some("opencodex".into()));
        }
    }
    for k in ["openai_base_url", "experimental_realtime_ws_base_url"] {
        if let Some(f) = now.get(k)
            && let Some(v) = f.value.as_str()
            && j["injectedRootHistory"][k].as_array().is_some_and(|a| {
                a.iter()
                    .rev()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .take(8)
                    .any(|s| s == v)
            })
        {
            expected.insert(k.into(), Some(f.value.clone()));
        }
    }
    if recovery {
        for span in &now.spans {
            if span.key != "web_search"
                && span.start > 0
                && now.structural[span.start - 1]
                && is_ocx_routing_marker_line(now.lines[span.start - 1])
            {
                expected
                    .entry(span.key.clone())
                    .or_insert_with(|| Some(span.value.clone()));
            }
        }
    }
    let eol = if now
        .lines
        .iter()
        .find(|l| l.ends_with('\n'))
        .is_some_and(|l| l.ends_with("\r\n"))
    {
        "\r\n"
    } else {
        "\n"
    };
    let mut prepend = String::from(now.bom);
    let mut append = String::new();
    let mut edits = BTreeMap::new();
    for key in now.spans.iter().map(|s| s.key.as_str()).chain(
        order
            .iter()
            .map(String::as_str)
            .filter(|k| now.get(k).is_none()),
    ) {
        if key == "model_catalog_json" && !can_catalog {
            continue;
        }
        let present = now.get(key);
        let prior = if key == "web_search" {
            replaced.or_else(|| before.get(key))
        } else {
            before.get(key)
        };
        let a = present.map(|s| &s.value);
        let b = prior.map(|s| &s.value);
        if a == b {
            continue;
        }
        let injected = match expected.get(key) {
            Some(v) => v.as_ref(),
            None if key == "web_search" => continue,
            None => return None,
        };
        if injected == b {
            continue;
        }
        if !matches(config, key, a, injected) {
            if key == "web_search" {
                continue;
            }
            if !recovery {
                return None;
            }
        }
        let mut replacement = String::new();
        if let Some(prior) = prior {
            replacement = prior.text.replace("\r\n", "\n").replace('\n', eol);
            if !replacement.ends_with('\n') {
                replacement.push_str(eol);
            }
        }
        if let Some(s) = present {
            let mut i = s.start;
            if i > 0 && now.structural[i - 1] && is_ocx_routing_marker_line(now.lines[i - 1]) {
                i -= 1;
            }
            edits.insert(i, (s.end, replacement));
        } else if key.contains('.') {
            append += &replacement;
        } else {
            prepend += &replacement;
        }
    }
    let mut out = prepend;
    let mut i = 0;
    while i < now.lines.len() {
        if let Some((end, s)) = edits.remove(&i) {
            out += &s;
            i = end;
        } else {
            out += now.lines[i];
            i += 1;
        }
    }
    if !append.is_empty() {
        if !out.ends_with('\n') {
            out += eol;
        }
        out += &append;
    }
    Some(out.into_bytes())
}
