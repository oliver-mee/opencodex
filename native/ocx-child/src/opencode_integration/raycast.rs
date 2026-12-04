//! Raycast owns a single provider row in a block-style YAML sequence.
use super::{Document, ProviderChange, Value, fingerprint, json, yaml};

const ID: &str = "opencodex";

fn path(id: &str) -> Value {
    json!(["providers", format!("[id={id}]")])
}

fn recorded_id(owner: &Value) -> Option<&str> {
    let paths = owner["fragmentPaths"].as_array()?;
    if paths.len() != 1 {
        return None;
    }
    let parts = paths[0].as_array()?;
    if parts.len() != 2
        || parts[0] != "providers"
        || owner["createdContainers"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v != "providers"))
    {
        return None;
    }
    parts[1]
        .as_str()?
        .strip_prefix("[id=")?
        .strip_suffix(']')
        .filter(|id| !id.is_empty() && !id.contains(']'))
}

pub(super) fn valid_paths(owner: &Value) -> bool {
    recorded_id(owner).is_some()
}

fn rows(doc: &Document) -> Result<&[Document], &'static str> {
    if !matches!(doc, Document::Object(_)) {
        return Err("blocked-container");
    }
    match doc.get("providers") {
        None => Ok(&[]),
        Some(Document::Array(rows)) => Ok(rows),
        _ => Err("blocked-container"),
    }
}

fn id(row: &Document) -> Option<&str> {
    match row.get("id")? {
        Document::Scalar(value) => value.as_str(),
        _ => None,
    }
}

fn observed<'a>(
    rows: &'a [Document],
    selector: &str,
) -> Result<Option<&'a Document>, &'static str> {
    let mut matches = rows.iter().filter(|row| id(row) == Some(selector));
    let first = matches.next();
    if matches.next().is_some() {
        Err("ambiguous-selector")
    } else {
        Ok(first)
    }
}

fn hash(row: &Document, selector: &str, sorted: bool) -> String {
    fingerprint(format!("[[{},{}]]", path(selector), row.stringify(sorted)).as_bytes())
}

type State = (&'static str, Option<&'static str>);

pub(super) fn classify(
    doc: &Document,
    raw: &[u8],
    owner: Option<&Value>,
    desired: &Value,
) -> State {
    let rows = match rows(doc) {
        Ok(v) => v,
        Err(e) => return ("unsafe", Some(e)),
    };
    let wanted = match observed(rows, ID) {
        Ok(v) => v,
        Err(e) => return ("unsafe", Some(e)),
    };
    let owned = owner.and_then(recorded_id);
    let row = match owned {
        Some(selector) if selector != ID => match observed(rows, selector) {
            Ok(v) => v,
            Err(e) => return ("unsafe", Some(e)),
        },
        _ => wanted,
    };
    if row.is_none() && wanted.is_none() {
        return ("absent", None);
    }
    let (Some(owner), Some(selector), Some(row)) = (owner, owned, row) else {
        return ("conflict", Some("unowned-key"));
    };
    if selector != ID && wanted.is_some() {
        return ("conflict", Some("unowned-key"));
    }
    if owner["fileFingerprint"] != fingerprint(raw)
        || (owner["blockFingerprint"] != hash(row, selector, false)
            && owner["semanticBlockFingerprint"] != hash(row, selector, true))
    {
        return ("conflict", Some("foreign-edit"));
    }
    if selector == ID
        && desired["providers"]
            .as_array()
            .and_then(|r| r.first())
            .is_some_and(|expected| {
                row.stringify(true)
                    == Document::parse(expected.to_string().as_bytes())
                        .unwrap()
                        .stringify(true)
            })
    {
        ("current", None)
    } else {
        ("stale", None)
    }
}

pub(super) fn merge(
    mut doc: Document,
    owner: Option<&Value>,
    desired: Option<&Document>,
) -> Result<ProviderChange, String> {
    let generated = desired
        .map(|doc| observed(rows(doc)?, ID)?.ok_or("missing generated Raycast provider"))
        .transpose()?;
    let previous = owner.and_then(recorded_id);
    let mut providers = rows(&doc)?.to_vec();
    if let Some(previous) = previous {
        providers.retain(|row| id(row) != Some(previous));
    }
    let created = doc.get("providers").is_none()
        || (providers.is_empty()
            && owner
                .and_then(|r| r["createdContainers"].as_array())
                .is_some_and(|a| a.contains(&json!("providers"))));
    let record = if let Some(row) = generated {
        if let Some(index) = providers.iter().position(|v| id(v) == Some(ID)) {
            providers[index] = row.clone();
        } else {
            providers.push(row.clone());
        }
        json!({"fragmentPaths":[path(ID)],"createdContainers":if created {json!(["providers"])} else {json!([])},
            "blockFingerprint":hash(row,ID,false),"semanticBlockFingerprint":hash(row,ID,true)})
    } else {
        Value::Null
    };
    if providers.is_empty() && created {
        if let Document::Object(fields) = &mut doc {
            fields.retain(|(key, _)| key != "providers");
        }
    } else {
        *doc.object_child("providers")? = Document::Array(providers);
    }
    Ok(ProviderChange {
        bytes: yaml::render(&doc).into_bytes(),
        record,
    })
}
