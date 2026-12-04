//! Edit only the string tokens Grok resolves through its model table.
use std::{collections::BTreeMap, ops::Range};
use toml_edit::{Document, Item};

const PATHS: &[&[&str]] = &[
    &["models", "default"],
    &["models", "web_search"],
    &["models", "session_summary"],
    &["models", "image_description"],
    &["models", "prompt_suggestion"],
    &["ui", "fork_secondary_model"],
    &["subagents", "models", "*"],
    &["subagents", "roles", "*", "model"],
    &["subagents", "personas", "*", "model"],
    &["auto_mode", "classifier_model"],
    &["goal", "planner_model", "model"],
    &["goal", "strategist_model", "model"],
    &["goal", "skeptic_models", "*", "model"],
];

fn aliases(text: &str) -> Result<BTreeMap<String, String>, String> {
    let doc = Document::parse(text).map_err(|_| "invalid Grok model table")?;
    Ok(doc
        .get("model")
        .and_then(Item::as_table_like)
        .into_iter()
        .flat_map(|t| t.iter())
        .filter_map(|(alias, table)| {
            Some((alias.to_owned(), table.get("model")?.as_str()?.to_owned()))
        })
        .collect())
}

fn collect<'a>(item: &'a Item, path: &[&str], found: &mut Vec<&'a Item>) {
    match path.split_first() {
        None if item.as_str().is_some() => found.push(item),
        Some((&"*", tail)) => {
            if let Some(table) = item.as_table_like() {
                for (_, v) in table.iter() {
                    collect(v, tail, found);
                }
            } else {
                let mut at = 0;
                while let Some(v) = item.get(at) {
                    collect(v, tail, found);
                    at += 1;
                }
            }
        }
        Some((key, tail)) => {
            if let Some(v) = item.get(*key) {
                collect(v, tail, found);
            }
        }
        _ => (),
    }
}

fn assignment(text: &str, span: Range<usize>) -> Option<Range<usize>> {
    let start = text[..span.start].rfind('\n').map_or(0, |n| n + 1);
    let lhs = text[start..span.start].trim_end().strip_suffix('=')?.trim();
    toml_edit::Key::parse(lhs).ok()?;
    let end = text[span.end..]
        .find('\n')
        .map_or(text.len(), |n| span.end + n + 1);
    let tail = text[span.end..end].trim();
    (tail.is_empty() || tail.starts_with('#')).then_some(start..end)
}

pub(super) fn migrate(mut text: String, before: &str, after: &str) -> Result<String, String> {
    let old = aliases(before)?;
    let current = aliases(after)?;
    let survivors: BTreeMap<_, _> = current
        .iter()
        .map(|(alias, id)| (id, alias.as_str()))
        .collect();
    let moves: BTreeMap<_, _> = old
        .iter()
        .filter(|(name, id)| current.get(*name) != Some(*id))
        .map(|(name, id)| (name.as_str(), survivors.get(id).copied()))
        .collect();
    if moves.is_empty() {
        return Ok(text);
    }
    let doc = Document::parse(text.as_str())
        .map_err(|_| "invalid Grok config before reference migration")?;
    let mut edits = BTreeMap::new();
    for path in PATHS {
        let mut refs = Vec::new();
        collect(doc.as_item(), path, &mut refs);
        let remove_group = path[0] == "goal"
            && !refs.is_empty()
            && refs
                .iter()
                .all(|v| moves.get(v.as_str().unwrap()) == Some(&None));
        for node in refs {
            let Some(replacement) = moves.get(node.as_str().unwrap()) else {
                continue;
            };
            let span = node.span().ok_or("missing Grok reference span")?;
            let (range, value) = if let Some(alias) = replacement {
                (span, serde_json::Value::from(*alias).to_string())
            } else {
                let range = assignment(&text, span)
                    .or_else(|| {
                        if !remove_group {
                            return None;
                        }
                        let container = doc.get("goal")?.get(path[1])?;
                        if !container.is_value() {
                            return None;
                        }
                        assignment(&text, container.span()?)
                    })
                    .ok_or("cannot remove a Grok model reference within user-owned inline TOML")?;
                (range, String::new())
            };
            edits.insert(range.start, (range.end, value));
        }
    }
    for (start, (end, value)) in edits.into_iter().rev() {
        text.replace_range(start..end, &value);
    }
    Ok(text)
}
