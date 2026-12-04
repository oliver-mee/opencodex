//! OCX fingerprints use JavaScript stringification, including numeric property order.
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, value::RawValue};
use std::collections::HashSet;
use std::fmt;

#[derive(Clone)]
pub(crate) enum Document {
    Scalar(Value),
    Array(Vec<Document>),
    Object(Vec<(String, Document)>),
}
pub(crate) struct Members<'a>(pub(crate) Vec<(String, &'a RawValue)>);
// Unchanged values, including large rollback catalogs and numeric literals, remain verbatim.
pub(crate) fn patch(
    members: Members<'_>,
    mut edits: std::collections::BTreeMap<&str, Option<&RawValue>>,
) -> String {
    let mut text = String::from("{");
    let mut append = |key: &str, raw: &RawValue| {
        if text.len() > 1 {
            text.push(',');
        }
        text.push_str(&serde_json::to_string(key).unwrap());
        text.push(':');
        text.push_str(raw.get());
    };
    for (key, raw) in members.0 {
        if let Some(value) = edits.remove(key.as_str()).unwrap_or(Some(raw)) {
            append(&key, value)
        }
    }
    for (key, value) in edits {
        if let Some(raw) = value {
            append(key, raw)
        }
    }
    text.push('}');
    text
}

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Members<'de>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut members = Vec::new();
                let mut seen = HashSet::new();
                while let Some((k, v)) = a.next_entry::<String, &RawValue>()? {
                    if !seen.insert(k.clone()) {
                        return Err(serde::de::Error::custom("duplicate JSON member"));
                    }
                    members.push((k, v));
                }
                Ok(Members(members))
            }
        }
        d.deserialize_map(V)
    }
}
impl Document {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self::Object(Vec::new()));
        }
        let raw: &RawValue = serde_json::from_slice(bytes).map_err(|_| "invalid JSON")?;
        Self::node(raw, 0)
    }
    fn node(raw: &RawValue, depth: u16) -> Result<Self, String> {
        if depth > 1000 {
            return Err("excessive JSON nesting".into());
        }
        let s = raw.get();
        match s.as_bytes()[0] {
            b'{' => {
                let Members(rows) =
                    serde_json::from_str(s).map_err(|_| "invalid or duplicate JSON member")?;
                let rows = rows
                    .into_iter()
                    .map(|(k, v)| Ok((k, Self::node(v, depth + 1)?)))
                    .collect::<Result<_, String>>()?;
                Ok(Self::Object(rows))
            }
            b'[' => {
                let arr: Vec<&RawValue> =
                    serde_json::from_str(s).map_err(|_| "invalid JSON array")?;
                Ok(Self::Array(
                    arr.into_iter()
                        .map(|v| Self::node(v, depth + 1))
                        .collect::<Result<_, _>>()?,
                ))
            }
            _ => {
                let val: Value = serde_json::from_str(s).map_err(|_| "invalid JSON scalar")?;
                if let Some(n) = val.as_f64() {
                    let mantissa = s.split(['e', 'E']).next().unwrap();
                    if n == 0.
                        && (s.starts_with('-')
                            || mantissa.bytes().any(|b| matches!(b, b'1'..=b'9')))
                    {
                        return Err("lossy JSON number".into());
                    }
                    if !s.contains(['.', 'e', 'E'])
                        && s.trim_start_matches('-').len() >= 16
                        && format!("{n:.0}") != s
                    {
                        return Err("lossy JSON integer".into());
                    }
                }
                Ok(Self::Scalar(val))
            }
        }
    }
    pub(crate) fn object_child(&mut self, key: &str) -> Result<&mut Self, String> {
        let Self::Object(rows) = self else {
            return Err("invalid document root".into());
        };
        let index = rows
            .iter()
            .position(|(name, _)| name == key)
            .unwrap_or_else(|| {
                rows.push((key.to_owned(), Self::Object(vec![])));
                rows.len() - 1
            });
        Ok(&mut rows[index].1)
    }
    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(rows) => rows.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub(crate) fn value(&self) -> Value {
        match self {
            Self::Scalar(v) => v.clone(),
            Self::Array(arr) => Value::Array(arr.iter().map(Self::value).collect()),
            Self::Object(rows) => {
                Value::Object(rows.iter().map(|(k, v)| (k.clone(), v.value())).collect())
            }
        }
    }
    pub(crate) fn stringify(&self, sorted: bool) -> String {
        match self {
            Self::Scalar(v) => {
                if let Some(n) = v.as_f64() {
                    ryu_js::Buffer::new().format(n).to_owned()
                } else {
                    v.to_string()
                }
            }
            Self::Array(arr) => format!(
                "[{}]",
                arr.iter()
                    .map(|v| v.stringify(sorted))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Self::Object(rows) => {
                let rows = ordered(rows, sorted);
                format!(
                    "{{{}}}",
                    rows.into_iter()
                        .map(|(k, v)| format!(
                            "{}:{}",
                            serde_json::to_string(k).unwrap(),
                            v.stringify(sorted)
                        ))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            }
        }
    }
}

pub(crate) fn ordered(rows: &[(String, Document)], sorted: bool) -> Vec<&(String, Document)> {
    fn array_index(s: &str) -> Option<u32> {
        let n = s.parse::<u32>().ok()?;
        (n != u32::MAX && n.to_string() == s).then_some(n)
    }
    let mut rows: Vec<_> = rows.iter().collect();
    rows.sort_by(|(a, _), (b, _)| match (array_index(a), array_index(b)) {
        (Some(i), Some(j)) => i.cmp(&j),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        _ if sorted => a.encode_utf16().cmp(b.encode_utf16()),
        _ => std::cmp::Ordering::Equal,
    });
    rows
}

impl serde::Serialize for Document {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeMap};
        match self {
            Self::Object(rows) => {
                let mut map = s.serialize_map(Some(rows.len()))?;
                for (k, v) in ordered(rows, false) {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
            Self::Array(items) => items.serialize(s),
            Self::Scalar(v) if v.is_number() => RawValue::from_string(self.stringify(false))
                .map_err(S::Error::custom)?
                .serialize(s),
            Self::Scalar(v) => v.serialize(s),
        }
    }
}

/// Serialize a merge in the source object's order. New members follow existing members.
pub(crate) struct Merged<'a>(pub &'a Value, pub Option<&'a Document>);
impl serde::Serialize for Merged<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match (self.0, self.1) {
            (Value::Object(next), Some(Document::Object(original))) => {
                let mut map = s.serialize_map(Some(next.len()))?;
                let mut seen = HashSet::new();
                for (k, old) in original {
                    if let Some(v) = next.get(k) {
                        map.serialize_entry(k, &Merged(v, Some(old)))?;
                        seen.insert(k);
                    }
                }
                for (k, v) in next {
                    if !seen.contains(k) {
                        map.serialize_entry(k, v)?;
                    }
                }
                map.end()
            }
            (Value::Array(next), Some(Document::Array(original))) => {
                let mut seq = s.serialize_seq(Some(next.len()))?;
                for (i, v) in next.iter().enumerate() {
                    seq.serialize_element(&Merged(v, original.get(i)))?;
                }
                seq.end()
            }
            _ => self.0.serialize(s),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn js_number_and_member_order() {
        let d = Document::parse(br#"{"z":1e-6,"20":2,"3":3,"a":1e21}"#).unwrap();
        assert_eq!(
            d.stringify(false),
            r#"{"3":3,"20":2,"z":0.000001,"a":1e+21}"#
        );
        assert_eq!(
            d.stringify(true),
            r#"{"3":3,"20":2,"a":1e+21,"z":0.000001}"#
        );
        for s in [r#"{"x":1,"\u0078":2}"#, "-0", "9007199254740993", "1e-900"] {
            assert!(Document::parse(s.as_bytes()).is_err());
        }
    }
}
