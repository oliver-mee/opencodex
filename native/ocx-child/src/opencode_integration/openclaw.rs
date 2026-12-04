//! OpenClaw owns a JSON5 provider block nested under models.providers.
use super::{Document, ProviderChange, Value, fingerprint, json};
use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use std::{collections::HashSet, fmt};

enum Node {
    Object(Vec<(String, Node)>),
    Array(Vec<Node>),
    Number(f64),
    Scalar(Value),
}

struct ReadNode(usize);

impl<'de> serde::Deserialize<'de> for Node {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        ReadNode(0).deserialize(input)
    }
}

impl<'de> DeserializeSeed<'de> for ReadNode {
    type Value = Node;
    fn deserialize<D: serde::Deserializer<'de>>(self, input: D) -> Result<Node, D::Error> {
        if self.0 >= 128 {
            return Err(D::Error::custom("JSON5 nesting too deep"));
        }
        input.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for ReadNode {
    type Value = Node;
    fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.write_str("a JSON5 value")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Node, A::Error> {
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        while let Some(key) = input.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(A::Error::custom("duplicate JSON5 member"));
            }
            members.push((key, input.next_value_seed(ReadNode(self.0 + 1))?));
        }
        Ok(Node::Object(members))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Node, A::Error> {
        let mut members = Vec::new();
        while let Some(value) = input.next_element_seed(ReadNode(self.0 + 1))? {
            members.push(value);
        }
        Ok(Node::Array(members))
    }
    fn visit_f64<E: Error>(self, value: f64) -> Result<Node, E> {
        Ok(Node::Number(value))
    }
    fn visit_i64<E: Error>(self, value: i64) -> Result<Node, E> {
        self.visit_f64(value as f64)
    }
    fn visit_u64<E: Error>(self, value: u64) -> Result<Node, E> {
        self.visit_f64(value as f64)
    }
    fn visit_str<E: Error>(self, value: &str) -> Result<Node, E> {
        Ok(Node::Scalar(value.into()))
    }
    fn visit_bool<E: Error>(self, value: bool) -> Result<Node, E> {
        Ok(Node::Scalar(value.into()))
    }
    fn visit_unit<E: Error>(self) -> Result<Node, E> {
        Ok(Node::Scalar(Value::Null))
    }
}

fn empty_object() -> Node {
    Node::Object(Vec::new())
}

impl Node {
    fn members(&self) -> Option<&[(String, Node)]> {
        match self {
            Self::Object(rows) => Some(rows),
            _ => None,
        }
    }
    fn fields(&mut self) -> &mut Vec<(String, Node)> {
        let Self::Object(rows) = self else {
            unreachable!("validated OpenClaw object")
        };
        rows
    }
    fn get(&self, key: &str) -> Option<&Self> {
        self.members()?
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, v)| v)
    }
    fn child(&mut self, key: &str) -> &mut Self {
        let fields = self.fields();
        let index = fields
            .iter()
            .position(|(name, _)| name == key)
            .unwrap_or_else(|| {
                fields.push((key.to_owned(), empty_object()));
                fields.len() - 1
            });
        &mut fields[index].1
    }
    fn remove(&mut self, key: &str) {
        self.fields().retain(|(name, _)| name != key);
    }
    fn block(&self) -> Option<&Self> {
        self.get("models")?.get("providers")?.get("opencodex")
    }
    fn to_json(&self) -> Document {
        match self {
            Self::Object(rows) => {
                Document::Object(rows.iter().map(|(k, v)| (k.clone(), v.to_json())).collect())
            }
            Self::Array(rows) => Document::Array(rows.iter().map(Self::to_json).collect()),
            Self::Number(value) => Document::Scalar(json!(value)),
            Self::Scalar(value) => Document::Scalar(value.clone()),
        }
    }
}

fn parse(bytes: &[u8]) -> Result<Node, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "OpenClaw settings must be UTF-8")?;
    if text.trim().is_empty() {
        return Ok(empty_object());
    }
    json5::from_str(text).map_err(|_| "invalid OpenClaw JSON5".into())
}

fn quote(text: &str, out: &mut String) {
    use std::fmt::Write as _;
    out.push('\'');
    for c in text.chars() {
        match c {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\x0b' => out.push_str("\\v"),
            c if c <= '\x1f' || matches!(c, '\u{2028}' | '\u{2029}') => {
                write!(out, "\\u{:04x}", u32::from(c)).unwrap();
            }
            c => out.push(c),
        }
    }
    out.push('\'');
}

fn render(node: &Node, depth: usize, out: &mut String) {
    let indent = |out: &mut String, depth| out.extend(std::iter::repeat_n(' ', depth * 2));
    match node {
        Node::Object(rows) => {
            out.push('{');
            if !rows.is_empty() {
                out.push('\n');
                let mut ordered: Vec<_> = rows.iter().collect();
                ordered.sort_by_key(|(key, _)| {
                    key.parse::<u32>()
                        .ok()
                        .filter(|index| *index != u32::MAX && index.to_string() == *key)
                        .unwrap_or(u32::MAX)
                });
                for (key, value) in ordered {
                    indent(out, depth + 1);
                    let start =
                        |byte: u8| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$');
                    if key.as_bytes().first().is_some_and(|&b| start(b))
                        && key.bytes().all(|b| start(b) || b.is_ascii_digit())
                    {
                        out.push_str(key);
                    } else {
                        quote(key, out);
                    }
                    out.push_str(": ");
                    render(value, depth + 1, out);
                    out.push_str(",\n");
                }
                indent(out, depth);
            }
            out.push('}');
        }
        Node::Array(rows) => {
            out.push('[');
            if !rows.is_empty() {
                out.push('\n');
                for value in rows {
                    indent(out, depth + 1);
                    render(value, depth + 1, out);
                    out.push_str(",\n");
                }
                indent(out, depth);
            }
            out.push(']');
        }
        Node::Number(n) if n.is_nan() => out.push_str("NaN"),
        Node::Number(n) if n.is_infinite() => out.push_str(if n.is_sign_negative() {
            "-Infinity"
        } else {
            "Infinity"
        }),
        Node::Number(n) if *n == 0.0 && n.is_sign_negative() => out.push_str("-0"),
        Node::Scalar(Value::String(text)) => quote(text, out),
        _ => out.push_str(&node.to_json().stringify(false)),
    }
}

fn from_generated(value: &Value) -> Node {
    match value {
        Value::Object(fields) => {
            let order = [
                "models",
                "mode",
                "providers",
                "opencodex",
                "baseUrl",
                "apiKey",
                "api",
                "id",
                "name",
                "contextWindow",
                "input",
                "headers",
                "x-opencodex-api-key",
            ];
            let mut rows: Vec<_> = fields.iter().collect();
            rows.sort_by_key(|(key, _)| {
                // The provider's models array follows connection settings. The document's models object is its root.
                if key.as_str() == "models" && value["models"].is_array() {
                    7
                } else {
                    let rank = order
                        .iter()
                        .position(|k| *k == key.as_str())
                        .unwrap_or(order.len());
                    if rank >= 7 { rank + 1 } else { rank }
                }
            });
            Node::Object(
                rows.into_iter()
                    .map(|(key, v)| (key.clone(), from_generated(v)))
                    .collect(),
            )
        }
        Value::Array(rows) => Node::Array(rows.iter().map(from_generated).collect()),
        _ => Node::Scalar(value.clone()),
    }
}

fn path() -> Value {
    json!([["models", "providers", "opencodex"]])
}

fn block_hash(block: &Node, semantic: bool) -> String {
    fingerprint(format!("[[{},{}]]", path()[0], block.to_json().stringify(semantic)).as_bytes())
}

pub(super) fn valid_paths(owner: &Value) -> bool {
    owner["fragmentPaths"] == path()
        && owner["createdContainers"].as_array().is_none_or(|rows| {
            rows.iter()
                .all(|row| matches!(row.as_str(), Some("models" | "models\0providers")))
        })
}

type State = (&'static str, Option<&'static str>);

fn classification(doc: &Node, raw: &[u8], owner: Option<&Value>, desired: &Value) -> State {
    if doc.members().is_none()
        || doc.get("models").is_some_and(|v| v.members().is_none())
        || doc
            .get("models")
            .and_then(|v| v.get("providers"))
            .is_some_and(|v| v.members().is_none())
    {
        return ("unsafe", Some("blocked-container"));
    }
    let Some(block) = doc.block() else {
        return ("absent", None);
    };
    let Some(owner) = owner.filter(|r| valid_paths(r)) else {
        return ("conflict", Some("unowned-key"));
    };
    if owner["fileFingerprint"] != fingerprint(raw)
        || (owner["blockFingerprint"] != block_hash(block, false)
            && owner["semanticBlockFingerprint"] != block_hash(block, true))
    {
        return ("conflict", Some("foreign-edit"));
    }
    let expected = desired["models"]["providers"].get("opencodex");
    if expected
        .is_some_and(|value| block_hash(&from_generated(value), true) == block_hash(block, true))
    {
        ("current", None)
    } else {
        ("stale", None)
    }
}

pub(super) fn classify(raw: &[u8], owner: Option<&Value>, desired: &Value) -> State {
    parse(raw).map_or(("unsafe", Some("unparseable")), |doc| {
        classification(&doc, raw, owner, desired)
    })
}

pub(super) fn merge(
    raw: &[u8],
    owner: Option<&Value>,
    desired: Option<&Value>,
) -> Result<ProviderChange, String> {
    let mut doc = parse(raw)?;
    if let Some(owner) = owner.filter(|_| doc.block().is_some()) {
        doc.child("models").child("providers").remove("opencodex");
        let owned = &owner["createdContainers"];
        let models = doc.child("models");
        if models.child("providers").fields().is_empty()
            && owned
                .as_array()
                .is_some_and(|a| a.contains(&json!("models\0providers")))
        {
            models.remove("providers");
        }
        if models.fields().is_empty()
            && owned
                .as_array()
                .is_some_and(|a| a.contains(&json!("models")))
        {
            doc.remove("models");
        }
    }
    let record = if let Some(desired) = desired {
        let mut created = Vec::new();
        if doc.get("models").is_none() {
            created.push("models");
        }
        let models = doc.child("models");
        if models.get("providers").is_none() {
            created.push("models\0providers");
        }
        let value = from_generated(&desired["models"]["providers"]["opencodex"]);
        let record = json!({"fragmentPaths":path(),"createdContainers":created,
            "blockFingerprint":block_hash(&value,false),"semanticBlockFingerprint":block_hash(&value,true)});
        *models.child("providers").child("opencodex") = value;
        record
    } else {
        Value::Null
    };
    let mut out = String::new();
    render(&doc, 0, &mut out);
    out.push('\n');
    Ok(ProviderChange {
        bytes: out.into_bytes(),
        record,
    })
}

pub(crate) fn export_text(desired: &Value) -> String {
    let mut out = String::new();
    render(&from_generated(desired), 0, &mut out);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_numbers_are_current_against_the_generated_catalog() {
        let desired = json!({"models":{"providers":{"opencodex":{
            "baseUrl":"http://127.0.0.1:10000/v1","api":"openai-completions",
            "models":[{"id":"fixture","contextWindow":8192}]
        }}}});
        let change = merge(b"{}", None, Some(&desired)).unwrap();
        let mut record = change.record;
        record["fileFingerprint"] = fingerprint(&change.bytes).into();
        assert_eq!(
            classify(&change.bytes, Some(&record), &desired),
            ("current", None)
        );
    }

    #[test]
    fn json5_rejects_ambiguous_members_and_keeps_special_values() {
        assert!(parse(br#"{a:1,"a":2}"#).is_err());
        assert!(parse(b"{a:{}} trailing").is_err());
        let bytes = b"{personal:[Infinity,-Infinity,NaN,0x10,'single quotes',],}";
        let input = parse(bytes).unwrap();
        let mut rendered = String::new();
        render(&input, 0, &mut rendered);
        assert!(rendered.contains("Infinity,\n    -Infinity,\n    NaN,\n    16,"));
        assert!(parse(rendered.as_bytes()).is_ok());
    }
}
