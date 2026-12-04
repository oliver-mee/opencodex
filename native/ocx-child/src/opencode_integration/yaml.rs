//! Stock OCX reads YAML into JavaScript values and emits block-style YAML.
use crate::integration_json::{Document, ordered};
use saphyr::{Scalar, ScalarStyle, Yaml, YamlLoader};
use serde_json::Value;
use std::fmt::Write;

pub(crate) fn yaml_key(s: &str) -> String {
    let b = s.as_bytes();
    let plain = b
        .first()
        .is_some_and(|c| c.is_ascii_alphabetic() || b"_./".contains(c))
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_./-".contains(c))
        && !(b[0] == b'.' && b.get(1).is_some_and(u8::is_ascii_digit))
        && !matches!(
            s.to_ascii_lowercase().as_str(),
            "null" | "true" | "false" | "yes" | "no" | "on" | "off" | ".nan" | ".inf"
        );
    if plain {
        s.to_owned()
    } else {
        serde_json::to_string(s).unwrap()
    }
}

pub(super) fn parse(bytes: &[u8]) -> Result<Document, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid YAML encoding")?;
    if text.trim().is_empty() {
        return Ok(Document::Object(vec![]));
    }
    let mut loader = YamlLoader::<Yaml>::default();
    loader.early_parse(false);
    loader.allow_duplicate_keys(true);
    saphyr_parser::Parser::new_from_str(text)
        .load(&mut loader, true)
        .map_err(|_| "invalid YAML")?;
    if loader.error().is_some() {
        return Err("invalid YAML configuration".into());
    }
    let mut docs = loader.into_documents();
    match docs.len() {
        0 => Ok(Document::Scalar(Value::Null)),
        1 => node(docs.pop().unwrap()),
        _ => Err("expected one YAML document".into()),
    }
}

fn scalar(
    text: std::borrow::Cow<'_, str>,
    style: ScalarStyle,
    tag: Option<&saphyr::Tag>,
) -> Result<Value, String> {
    if style != ScalarStyle::Plain
        || tag.is_some_and(|t| {
            !t.is_yaml_core_schema()
                || !matches!(t.suffix.as_str(), "int" | "bool" | "float" | "null")
        })
    {
        return Ok(text.into_owned().into());
    }
    let unsigned = text.trim_start_matches(['-', '+']);
    if let Some((digits, radix)) = unsigned
        .strip_prefix("0x")
        .map(|v| (v, 16))
        .or_else(|| unsigned.strip_prefix("0o").map(|v| (v, 8)))
        && !digits.is_empty()
        && digits.chars().all(|c| c.is_digit(radix))
        && text.len() - unsigned.len() <= 1
    {
        let n = i128::from_str_radix(digits, radix).map_err(|_| "lossy YAML integer")?;
        let token = if text.starts_with('-') { -n } else { n };
        return Document::parse(token.to_string().as_bytes()).map(|d| d.value());
    }
    match Scalar::parse_from_cow_and_metadata(text, style, None).ok_or("invalid YAML scalar")? {
        Scalar::Null => Ok(Value::Null),
        Scalar::Boolean(b) => Ok(b.into()),
        Scalar::Integer(n) => Document::parse(n.to_string().as_bytes()).map(|d| d.value()),
        Scalar::FloatingPoint(n) => serde_json::Number::from_f64(n.into_inner())
            .map(Value::Number)
            .ok_or_else(|| "nonfinite YAML number".into()),
        Scalar::String(s) => Ok(s.into_owned().into()),
    }
}

fn node(value: Yaml<'_>) -> Result<Document, String> {
    match value {
        Yaml::Mapping(map) => {
            let mut entries = Vec::with_capacity(map.len());
            let mut positions = std::collections::HashMap::with_capacity(map.len());
            let mut insert = |key: String, value: Document, from_merge: bool| match positions
                .entry(key.clone())
            {
                std::collections::hash_map::Entry::Vacant(i) => {
                    i.insert(entries.len());
                    entries.push((key, value));
                }
                std::collections::hash_map::Entry::Occupied(i) if !from_merge => {
                    entries[*i.get()] = (key, value);
                }
                _ => {}
            };
            for (key, value) in map {
                let key = match node(key)? {
                    Document::Scalar(Value::String(s)) => s,
                    d @ Document::Scalar(_) => d.stringify(false),
                    _ => return Err("complex YAML mapping key".into()),
                };
                let value = node(value)?;
                if key == "<<" {
                    let sources = match value {
                        map @ Document::Object(_) => vec![map],
                        Document::Array(maps) => maps,
                        other => {
                            insert(key, other, false);
                            continue;
                        }
                    };
                    for source in sources {
                        if let Document::Object(props) = source {
                            for (name, v) in props {
                                insert(name, v, true);
                            }
                        }
                    }
                } else {
                    insert(key, value, false);
                }
            }
            Ok(Document::Object(entries))
        }
        Yaml::Sequence(rows) => rows
            .into_iter()
            .map(node)
            .collect::<Result<_, _>>()
            .map(Document::Array),
        Yaml::Representation(s, style, tag) => {
            scalar(s, style, tag.as_deref()).map(Document::Scalar)
        }
        Yaml::Tagged(_, value) => node(*value),
        _ => Err("unsupported YAML value".into()),
    }
}

fn inline(doc: &Document) -> Option<String> {
    match doc {
        Document::Scalar(Value::String(s)) => Some(yaml_key(s)),
        Document::Scalar(_) => Some(doc.stringify(false)),
        Document::Object(v) if v.is_empty() => Some("{}".into()),
        Document::Array(v) if v.is_empty() => Some("[]".into()),
        _ => None,
    }
}
fn member(out: &mut String, key: &str, v: &Document, indent: usize) {
    write!(out, "{}:", yaml_key(key)).unwrap();
    if let Some(s) = inline(v) {
        writeln!(out, " {s}").unwrap();
    } else {
        out.push('\n');
        lines(out, v, indent + 2);
    }
}
fn lines(out: &mut String, d: &Document, indent: usize) {
    let pad = " ".repeat(indent);
    if let Some(s) = inline(d) {
        writeln!(out, "{pad}{s}").unwrap();
        return;
    }
    match d {
        Document::Object(rows) => {
            for (k, v) in ordered(rows, false) {
                out.push_str(&pad);
                member(out, k, v, indent);
            }
        }
        Document::Array(rows) => {
            for row in rows {
                write!(out, "{pad}-").unwrap();
                if let Some(s) = inline(row) {
                    writeln!(out, " {s}").unwrap();
                } else if let Document::Object(props) = row {
                    for (i, (k, v)) in ordered(props, false).into_iter().enumerate() {
                        if i == 0 {
                            out.push(' ');
                        } else {
                            write!(out, "{pad}  ").unwrap();
                        }
                        member(out, k, v, indent + 2);
                    }
                } else {
                    out.push('\n');
                    lines(out, row, indent + 2);
                }
            }
        }
        Document::Scalar(_) => unreachable!(),
    }
}
pub(super) fn render_member(key: &str, value: &Document, indent: usize) -> String {
    let mut out = " ".repeat(indent);
    member(&mut out, key, value, indent);
    out
}

pub(crate) fn render(doc: &Document) -> String {
    let mut out = String::new();
    lines(&mut out, doc, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_user_scalars_keys_and_merge_precedence() {
        let input = b"defaults: &d {enabled: true, cost: 008}\nlist: [{<<: [*d, {cost: 3}], enabled: false, label: '008'}]\nkeys: {12: true, 03: false}\n";
        let doc = parse(input).unwrap();
        assert_eq!(
            doc.value(),
            serde_json::json!({"defaults":{"enabled":true,"cost":8},"list":[{"enabled":false,"cost":8,"label":"008"}],"keys":{"3":false,"12":true}})
        );
        assert_eq!(
            render(&doc),
            "defaults:\n  enabled: true\n  cost: 8\nlist:\n  - enabled: false\n    cost: 8\n    label: \"008\"\nkeys:\n  \"3\": false\n  \"12\": true\n"
        );
    }
}
