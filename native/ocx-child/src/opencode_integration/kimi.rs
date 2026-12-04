//! Kimi owns a provider and individual model tables. The rest of its TOML stays byte-for-byte.
use super::{Document, Value, fingerprint, json};
use crate::toml_surgeon::{
    apply_eol, dominant_eol, mark_structural_lines, strip_inline_comment, toml_escape_basic_string,
};
use std::collections::BTreeSet;
use toml_edit::{Document as Toml, Item, Value as TomlValue};

type TablePath = (String, String);
type State = (&'static str, Option<&'static str>);

pub(super) fn parse(text: &str) -> Result<Toml<&str>, String> {
    Toml::parse(text).map_err(|_| "invalid Kimi Code TOML".into())
}

fn owned_path(key: &TablePath) -> bool {
    (key.0 == "providers" && key.1 == "opencodex")
        || (key.0 == "models"
            && key.1.starts_with("opencodex/")
            && key.1.len() > "opencodex/".len())
}

pub(super) fn recorded(owner: &Value) -> Option<BTreeSet<TablePath>> {
    let paths = owner["fragmentPaths"].as_array()?;
    let keys: BTreeSet<_> = paths
        .iter()
        .map(|path| {
            let [root, key] = path.as_array()?.as_slice() else {
                return None;
            };
            let pair = (root.as_str()?.to_owned(), key.as_str()?.to_owned());
            owned_path(&pair).then_some(pair)
        })
        .collect::<Option<_>>()?;
    (keys.len() == paths.len() && keys.contains(&("providers".into(), "opencodex".into())))
        .then_some(keys)
}

fn fragments(desired: &Value) -> Vec<(TablePath, &Value)> {
    let mut pairs = Vec::new();
    if let Some(provider) = desired["providers"].get("opencodex") {
        pairs.push((("providers".into(), "opencodex".into()), provider));
    }
    if let Some(models) = desired["models"].as_object() {
        let mut models: Vec<_> = models.iter().collect();
        models.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        for (name, value) in models {
            pairs.push((("models".into(), name.clone()), value));
        }
    }
    pairs
}

fn item<'a>(doc: &'a Toml<&str>, path: &TablePath) -> Option<&'a Item> {
    doc.get(&path.0)?.as_table()?.get(&path.1)
}

fn json_scalar(value: &TomlValue) -> Option<Document> {
    Some(match value {
        TomlValue::String(s) => Document::Scalar(s.value().clone().into()),
        TomlValue::Boolean(b) => Document::Scalar((*b.value()).into()),
        TomlValue::Integer(n) => Document::Scalar((*n.value()).into()),
        TomlValue::Float(n) => Document::Scalar(serde_json::Number::from_f64(*n.value())?.into()),
        TomlValue::Array(rows) => {
            Document::Array(rows.iter().map(json_scalar).collect::<Option<_>>()?)
        }
        TomlValue::InlineTable(table) => Document::Object(
            table
                .iter()
                .map(|(key, val)| Some((key.to_owned(), json_scalar(val)?)))
                .collect::<Option<_>>()?,
        ),
        _ => return None,
    })
}

fn observed(item: &Item) -> Option<Document> {
    match item {
        Item::Table(table) => Some(Document::Object(
            table
                .iter()
                .map(|(key, value)| Some((key.to_owned(), observed(value)?)))
                .collect::<Option<_>>()?,
        )),
        Item::Value(v) => json_scalar(v),
        _ => None,
    }
}

fn hash(doc: &Toml<&str>, keys: &BTreeSet<TablePath>, semantic: bool) -> Option<String> {
    let mut keys: Vec<_> = keys.iter().collect();
    keys.sort_by(|(a, b), (c, d)| {
        a.cmp(c)
            .then_with(|| b.encode_utf16().cmp(d.encode_utf16()))
    });
    let entries = keys
        .into_iter()
        .map(|key| {
            Some(format!(
                "[{},{}]",
                json!(key),
                observed(item(doc, key)?)?.stringify(semantic)
            ))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(fingerprint(format!("[{}]", entries.join(",")).as_bytes()))
}

pub(super) fn classify(doc: &Toml<&str>, owner: Option<&Value>, desired: &Value) -> State {
    if ["providers", "models"]
        .into_iter()
        .any(|key| doc.get(key).is_some_and(|v| !v.is_table()))
    {
        return ("unsafe", Some("blocked-container"));
    }
    let desired = fragments(desired);
    let old = owner.and_then(recorded);
    let wanted_keys: BTreeSet<_> = desired.iter().map(|(p, _)| p.clone()).collect();
    if old
        .iter()
        .flatten()
        .chain(wanted_keys.iter())
        .all(|path| item(doc, path).is_none())
    {
        return ("absent", None);
    }
    let (Some(owner), Some(old)) = (owner, old) else {
        return ("conflict", Some("unowned-key"));
    };
    if wanted_keys
        .difference(&old)
        .any(|key| item(doc, key).is_some())
    {
        return ("conflict", Some("unowned-key"));
    }
    if !(hash(doc, &old, false).is_some_and(|v| owner["blockFingerprint"] == v)
        || hash(doc, &old, true).is_some_and(|v| owner["semanticBlockFingerprint"] == v))
    {
        return ("conflict", Some("foreign-edit"));
    }
    if old == wanted_keys
        && desired.iter().all(|(path, expected)| {
            item(doc, path)
                .and_then(observed)
                .is_some_and(|value| value.value() == **expected)
        })
    {
        ("current", None)
    } else {
        ("stale", None)
    }
}

fn header(line: &str) -> Option<Vec<String>> {
    if !line.trim_start().starts_with('[') {
        return None;
    }
    let parsed = parse(line.trim()).ok()?;
    let mut cursor = parsed.as_table();
    let mut keys = Vec::new();
    while let Some((key, item)) = cursor.iter().next() {
        keys.push(key.to_owned());
        if let Some(next) = item.as_table() {
            cursor = next;
        } else {
            break;
        }
    }
    Some(keys)
}

pub(super) fn merge(
    text: &str,
    doc: &Toml<&str>,
    owner: Option<&Value>,
    desired: Option<&Value>,
) -> Result<super::ProviderChange, String> {
    use crate::client_export::kimi::{MODEL_FIELDS, PROVIDER_FIELDS, table};
    let wanted = desired.map(fragments).unwrap_or_default();
    let mut replace = owner.and_then(recorded).unwrap_or_default();
    let new_keys: BTreeSet<_> = wanted.iter().map(|(key, _)| key.clone()).collect();
    replace.extend(new_keys.iter().cloned());
    let prior_created = owner.and_then(|r| r["createdContainers"].as_array());
    let mut prune = BTreeSet::new();
    let mut created = Vec::new();
    for root in ["providers", "models"] {
        let personal = doc.get(root).and_then(Item::as_table).is_some_and(|t| {
            t.iter()
                .any(|(key, _)| !replace.contains(&(root.to_owned(), key.to_owned())))
        });
        let owned_root =
            prior_created.is_some_and(|v| v.iter().any(|name| name == root)) && !personal;
        let is_wanted = new_keys.iter().any(|(group, _)| group == root);
        if owned_root && !is_wanted {
            prune.insert(root);
        }
        if is_wanted && (owned_root || doc.get(root).is_none()) {
            created.push(root);
        }
    }
    let lines: Vec<_> = text.split_inclusive('\n').collect();
    let (structural, _) = mark_structural_lines(&lines);
    let headings: Vec<_> = lines
        .iter()
        .zip(structural)
        .map(|(line, active)| active.then(|| header(line)).flatten())
        .collect();
    let mut dropped = BTreeSet::new();
    let mut first = None;
    let mut found = BTreeSet::new();
    for (i, keys) in headings.iter().enumerate() {
        let Some(keys) = keys else { continue };
        if let [root] = keys.as_slice()
            && prune.contains(root.as_str())
            && strip_inline_comment(lines[i]).trim_end() == lines[i].trim_end()
        {
            dropped.insert(i);
            if i > 0 && lines[i - 1].trim().is_empty() {
                dropped.insert(i - 1);
            }
        }
        let [root, key] = keys.as_slice() else {
            continue;
        };
        let path = (root.clone(), key.clone());
        if !replace.contains(&path) {
            continue;
        }
        if !item(doc, &path)
            .and_then(Item::as_table)
            .is_some_and(|t| !t.is_dotted() && !t.is_implicit())
        {
            return Err("Kimi Code cannot safely edit this table layout".into());
        }
        found.insert(path);
        let mut end = (i + 1..lines.len())
            .find(|&j| headings[j].is_some())
            .unwrap_or(lines.len());
        while end > i + 1
            && (lines[end - 1].trim().is_empty() || lines[end - 1].trim_start().starts_with('#'))
        {
            end -= 1;
        }
        if lines[i..end]
            .iter()
            .any(|line| strip_inline_comment(line).trim_end() != line.trim_end())
        {
            return Err("Kimi Code table contains a comment that the write would discard".into());
        }
        first.get_or_insert(i);
        dropped.extend(i..end);
        if i > 0 && lines[i - 1].trim().is_empty() {
            dropped.insert(i - 1);
        }
    }
    if replace
        .iter()
        .any(|path| item(doc, path).is_some() && !found.contains(path))
    {
        return Err("Kimi Code cannot safely edit an inline or dotted table".into());
    }
    let insert = first.unwrap_or(lines.len());
    let eol = dominant_eol(text);
    let blocks = wanted
        .iter()
        .map(|((root, key), value)| {
            let (path, fields) = if root == "providers" {
                ("providers.opencodex".to_owned(), PROVIDER_FIELDS)
            } else {
                (
                    format!("models.{}", toml_escape_basic_string(key)),
                    MODEL_FIELDS,
                )
            };
            table(&path, value, fields)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let head: String = lines[..insert]
        .iter()
        .enumerate()
        .filter(|(i, _)| !dropped.contains(i))
        .map(|(_, s)| *s)
        .collect();
    let tail: String = lines[insert..]
        .iter()
        .enumerate()
        .filter(|(i, _)| !dropped.contains(&(i + insert)))
        .map(|(_, s)| *s)
        .collect();
    let mut next = head;
    if !blocks.is_empty() {
        if !next.is_empty() {
            if !next.ends_with('\n') {
                next.push_str(eol);
            }
            next.push_str(eol);
        }
        next.push_str(&apply_eol(&blocks, eol));
    }
    next.push_str(&tail);
    if desired.is_none()
        && !next.is_empty()
        && next.ends_with(eol)
        && owner.is_some_and(|r| {
            r["sourceMissingTrailingNewlineFingerprint"]
                == fingerprint(&next.as_bytes()[..next.len() - eol.len()])
        })
    {
        next.truncate(next.len() - eol.len());
    }
    let verified = parse(&next)?;
    if replace
        .difference(&new_keys)
        .any(|key| item(&verified, key).is_some())
        || wanted.iter().any(|(key, value)| {
            item(&verified, key)
                .and_then(observed)
                .is_none_or(|v| v.value() != **value)
        })
    {
        return Err("Kimi Code update would not match the managed tables".into());
    }
    let record = if desired.is_some() {
        let mut row = json!({"fragmentPaths":wanted.iter().map(|(key,_)|key).collect::<Vec<_>>(),
            "createdContainers":created,"blockFingerprint":hash(&verified,&new_keys,false),
            "semanticBlockFingerprint":hash(&verified,&new_keys,true)});
        if let Some(fingerprint) =
            owner.and_then(|r| r.get("sourceMissingTrailingNewlineFingerprint"))
        {
            row["sourceMissingTrailingNewlineFingerprint"] = fingerprint.clone();
        } else if owner.is_none() && !text.is_empty() && !text.ends_with('\n') {
            row["sourceMissingTrailingNewlineFingerprint"] = fingerprint(text.as_bytes()).into();
        }
        row
    } else {
        Value::Null
    };
    Ok(super::ProviderChange {
        bytes: next.into_bytes(),
        record,
    })
}
