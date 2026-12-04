//! Select the DSH file that the Desktop profile reads and keep prior ownership bound.
use super::{Document, ProviderChange, fingerprint, optional_bytes, yaml, yaml_source};
use serde_json::{Value, json};
use std::{
    fs,
    io::ErrorKind,
    ops::Range,
    path::{Path, PathBuf},
};

pub(super) const LEGACY_PATH: &[&str] = &["llm-pi-ai", "providers", "opencodex"];
pub(super) const PROFILE_PATH: &[&str] = &["[id=llm-pi-ai]", "config", "providers", "opencodex"];

pub(super) struct Target {
    pub(super) legacy: PathBuf,
    pub(super) profile: PathBuf,
    pub(super) manifest: PathBuf,
}
impl Target {
    pub(super) fn discover() -> Result<Self, String> {
        let home = crate::client_export::dsh::home()?;
        let desktop = home.join("profiles/desktop");
        Ok(Self {
            legacy: home.join("settings.yaml"),
            profile: desktop.join("cordis.patch.yml"),
            manifest: desktop.join("package.json"),
        })
    }

    pub(super) fn bound<'a>(&self, path: &'a Path) -> Result<&'a Path, String> {
        if path == self.legacy || path == self.profile {
            Ok(path)
        } else {
            Err("DSH configuration is outside the selected home".into())
        }
    }

    pub(super) fn path(&self, path: &Path) -> Result<&'static [&'static str], String> {
        self.bound(path)?;
        Ok(if path == self.profile {
            PROFILE_PATH
        } else {
            LEGACY_PATH
        })
    }

    pub(super) fn select(&self, owner: Option<&Value>) -> Result<Selected<'_>, String> {
        let recorded = owner
            .map(|record| {
                self.bound(Path::new(
                    record["configPath"]
                        .as_str()
                        .ok_or("invalid DSH ownership path")?,
                ))
            })
            .transpose()?;
        let metadata = fs::symlink_metadata(&self.profile);
        let present = !matches!(&metadata, Err(e) if e.kind() == ErrorKind::NotFound);
        if !present {
            let missing = fs::symlink_metadata(&self.manifest).is_ok_and(|info| info.is_file());
            return Ok(Selected {
                path: if recorded == Some(&self.profile) {
                    &self.profile
                } else {
                    &self.legacy
                },
                issue: missing.then_some("missing-store"),
            });
        }

        let patch = if metadata.is_ok_and(|info| info.is_file()) {
            optional_bytes(&self.profile)
                .ok()
                .flatten()
                .and_then(|raw| yaml::parse(&raw).ok())
        } else {
            None
        };
        let established = matches!(&patch, Some(Document::Array(rows))
            if rows.iter().all(|row| matches!(row, Document::Object(_))));
        if recorded == Some(&self.legacy) && optional_bytes(&self.legacy)?.is_some() {
            return Ok(Selected {
                path: &self.legacy,
                issue: Some("owned-config-file"),
            });
        }
        if established || recorded == Some(&self.profile) {
            return Ok(Selected {
                path: &self.profile,
                issue: (!established).then_some("unestablished-schema"),
            });
        }
        Ok(Selected {
            path: &self.legacy,
            issue: Some("unestablished-schema"),
        })
    }
}

pub(super) struct Selected<'a> {
    pub(super) path: &'a Path,
    pub(super) issue: Option<&'static str>,
}

const ID: &str = "llm-pi-ai";
const UNSAFE: &str = "DSH YAML source cannot be safely preserved";

fn loader_index(doc: &Document) -> Result<Option<usize>, &'static str> {
    let Document::Array(rows) = doc else {
        return Err("blocked-container");
    };
    let mut found = None;
    for (i, row) in rows.iter().enumerate() {
        if !matches!(row, Document::Object(_)) {
            return Err("blocked-container");
        }
        if matches!(row.get("id"), Some(Document::Scalar(Value::String(id))) if id == ID)
            && found.replace(i).is_some()
        {
            return Err("ambiguous-selector");
        }
    }
    Ok(found)
}

fn get<'a>(doc: &'a Document, path: &[&str]) -> Result<Option<&'a Document>, &'static str> {
    let Some((head, tail)) = path.split_first() else {
        return Ok(Some(doc));
    };
    if *head == PROFILE_PATH[0] {
        let Document::Array(rows) = doc else {
            return Err("blocked-container");
        };
        return loader_index(doc)?.map_or(Ok(None), |index| get(&rows[index], tail));
    }
    if !matches!(doc, Document::Object(_)) {
        return Err("blocked-container");
    }
    doc.get(head).map_or(Ok(None), |child| get(child, tail))
}

fn block_hash(path: &[&str], provider: &Document, semantic: bool) -> String {
    fingerprint(format!("[[{},{}]]", json!(path), provider.stringify(semantic)).as_bytes())
}

pub(super) fn desired(
    provider: &crate::client_export::ProviderDocument,
) -> Result<Document, String> {
    let text = provider
        .yaml
        .as_deref()
        .ok_or("missing generated DSH settings")?;
    let doc = yaml::parse(text.as_bytes())?;
    get(&doc, LEGACY_PATH)?
        .cloned()
        .ok_or("missing generated DSH provider".into())
}

pub(super) fn valid_paths(record: &Value, path: &[&str]) -> bool {
    record["fragmentPaths"] == json!([path])
        && record["createdContainers"]
            .as_array()
            .is_some_and(|created| {
                created
                    .iter()
                    .all(|key| (1..path.len()).any(|n| key == &path[..n].join("\0")))
            })
}

pub(super) fn classify(
    document: &Document,
    owner: Option<&Value>,
    desired: Option<&Document>,
    path: &[&str],
) -> (&'static str, Option<&'static str>) {
    let observed = match get(document, path) {
        Ok(None) => return ("absent", None),
        Err(reason) => return ("unsafe", Some(reason)),
        Ok(Some(observed)) => observed,
    };
    let Some(owner) = owner.filter(|r| valid_paths(r, path)) else {
        return ("conflict", Some("unowned-key"));
    };
    if owner["blockFingerprint"] != block_hash(path, observed, false)
        && owner["semanticBlockFingerprint"] != block_hash(path, observed, true)
    {
        return ("conflict", Some("foreign-edit"));
    }
    if desired.is_none_or(|value| {
        if owner["semanticBlockFingerprint"].is_string() {
            owner["semanticBlockFingerprint"] == block_hash(path, value, true)
        } else {
            owner["blockFingerprint"] == block_hash(path, value, false)
        }
    }) {
        ("current", None)
    } else {
        ("stale", None)
    }
}

fn selector_row() -> Document {
    Document::Object(vec![("id".into(), Document::Scalar(ID.into()))])
}

fn put(doc: &mut Document, path: &[&str], leaf: &Document) -> Result<(), String> {
    let Some((head, tail)) = path.split_first() else {
        *doc = leaf.clone();
        return Ok(());
    };
    if *head == PROFILE_PATH[0] {
        let existing = loader_index(doc)?;
        let Document::Array(rows) = doc else {
            return Err(UNSAFE.into());
        };
        let index = existing.unwrap_or_else(|| {
            rows.push(selector_row());
            rows.len() - 1
        });
        put(&mut rows[index], tail, leaf)
    } else {
        put(doc.object_child(head)?, tail, leaf)
    }
}

fn erase(doc: &mut Document, path: &[&str]) -> Result<(), String> {
    let (head, tail) = path.split_first().ok_or(UNSAFE)?;
    if *head == PROFILE_PATH[0] {
        let index = loader_index(doc)?.ok_or(UNSAFE)?;
        let Document::Array(rows) = doc else {
            return Err(UNSAFE.into());
        };
        if tail.is_empty() {
            rows.remove(index);
            return Ok(());
        }
        return erase(&mut rows[index], tail);
    }
    let Document::Object(fields) = doc else {
        return Err(UNSAFE.into());
    };
    let index = fields
        .iter()
        .position(|(key, _)| key == head)
        .ok_or(UNSAFE)?;
    if tail.is_empty() {
        fields.remove(index);
        return Ok(());
    }
    erase(&mut fields[index].1, tail)
}

struct SequenceRanges {
    entries: Vec<Range<usize>>,
    empty: Option<Range<usize>>,
}

/// Source ranges for the top-level block sequence. A lone empty [] is DSH's template.
fn entries(original: &str, count: usize) -> Result<SequenceRanges, String> {
    let mut entries = Vec::<Range<usize>>::new();
    let mut empty = None;
    let mut offset = 0;
    let mut open = false;
    for raw in original.split_inclusive('\n') {
        let start = offset;
        offset += raw.len();
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            continue;
        }
        if line.trim_start_matches(' ').starts_with('\t') {
            return Err(UNSAFE.into());
        }
        if line.starts_with(' ') && open {
            continue;
        }
        if open {
            entries.last_mut().unwrap().end = start;
            open = false;
        }
        if line.starts_with('#') {
            continue;
        }
        if line
            .strip_prefix("- ")
            .is_some_and(|rest| rest.starts_with(|c: char| !c.is_whitespace()))
        {
            entries.push(start..original.len());
            open = true;
        } else if line.trim_end() == "[]" && count == 0 && empty.is_none() {
            empty = Some(start..offset);
        } else {
            return Err(UNSAFE.into());
        }
    }
    if entries.len() != count {
        return Err(UNSAFE.into());
    }
    Ok(SequenceRanges { entries, empty })
}

fn entry_body(source: &str) -> Result<String, String> {
    let mut lines = source.split_inclusive('\n');
    let mut body = lines
        .next()
        .and_then(|line| line.strip_prefix("- "))
        .ok_or(UNSAFE)?
        .to_owned();
    for line in lines {
        if line.trim().is_empty() {
            body.push_str(line);
        } else {
            body.push_str(line.strip_prefix("  ").ok_or(UNSAFE)?);
        }
    }
    Ok(body)
}

fn sequence_item(source: &str) -> String {
    let mut item = String::new();
    for (index, line) in source.split_inclusive('\n').enumerate() {
        if index == 0 {
            item.push_str("- ");
        } else if !line.trim().is_empty() {
            item.push_str("  ");
        }
        item.push_str(line);
    }
    item
}

fn rewrite_profile(
    original: &str,
    document: &Document,
    path: &[&str],
    leaf: Option<&Document>,
    prune: bool,
) -> Result<String, String> {
    let Document::Array(rows) = document else {
        return Err(UNSAFE.into());
    };
    let SequenceRanges { entries, empty } = entries(original, rows.len())?;
    let mut result = original.to_owned();
    if let Some(index) = loader_index(document)? {
        let range = entries[index].clone();
        let body = entry_body(&original[range.clone()])?;
        let updated = if path.len() == 1 {
            if !prune || yaml_source::contains_comments(&body) {
                return Err(UNSAFE.into());
            }
            if rows.len() == 1 {
                format!("[]{}", yaml_source::line_ending(original))
            } else {
                String::new()
            }
        } else {
            let edited = match leaf {
                Some(leaf) => yaml_source::upsert(&body, &path[1..], leaf)?,
                None => yaml_source::remove(&body, &path[1..], prune)?,
            };
            if edited.lines().next() != body.lines().next() {
                return Err(UNSAFE.into());
            }
            sequence_item(&edited)
        };
        result.replace_range(range, &updated);
    } else {
        let leaf = leaf.ok_or(UNSAFE)?;
        let mut row = selector_row();
        put(&mut row, &path[1..], leaf)?;
        let eol = yaml_source::line_ending(original);
        let entry = sequence_item(&yaml::render(&row).replace('\n', eol));
        if let Some(empty) = empty {
            result.replace_range(empty, &entry);
        } else {
            if !result.is_empty() && !result.ends_with('\n') {
                result.push_str(eol);
            }
            result.push_str(&entry);
        }
    }
    Ok(result)
}

fn rewrite(
    original: &str,
    doc: &Document,
    path: &[&str],
    leaf: Option<&Document>,
    prune: bool,
) -> Result<String, String> {
    if path[0] == PROFILE_PATH[0] {
        rewrite_profile(original, doc, path, leaf, prune)
    } else if let Some(leaf) = leaf {
        yaml_source::upsert(original, path, leaf)
    } else {
        yaml_source::remove(original, path, prune)
    }
}

fn can_prune(doc: &Document, fragment: &[&str]) -> bool {
    match get(doc, fragment) {
        Ok(Some(Document::Object(fields))) if fragment == &PROFILE_PATH[..1] => {
            fields.len() == 1 && fields[0].0 == "id"
        }
        Ok(Some(Document::Object(fields))) => fields.is_empty(),
        _ => false,
    }
}

pub(super) fn change(
    original: Option<&[u8]>,
    doc: &Document,
    path: &[&str],
    owner: Option<&Value>,
    next: Option<&Document>,
) -> Result<ProviderChange, String> {
    let raw = std::str::from_utf8(original.unwrap_or_default()).map_err(|_| UNSAFE)?;
    let mut expected = doc.clone();
    let mut record = Value::Null;
    let mut text = if let Some(leaf) = next {
        let created: Vec<_> = (1..path.len())
            .filter_map(|n| {
                let key = path[..n].join("\0");
                (matches!(get(doc, &path[..n]), Ok(None))
                    || owner
                        .and_then(|r| r["createdContainers"].as_array())
                        .is_some_and(|paths| paths.contains(&json!(key))))
                .then_some(key)
            })
            .collect();
        put(&mut expected, path, leaf)?;
        record = json!({"fragmentPaths":[path],"createdContainers":created,
            "blockFingerprint":block_hash(path,leaf,false),
            "semanticBlockFingerprint":block_hash(path,leaf,true)});
        if original.is_none() {
            yaml::render(&expected)
        } else {
            rewrite(raw, doc, path, next, false)?
        }
    } else {
        erase(&mut expected, path)?;
        let mut text = rewrite(raw, doc, path, None, false)?;
        for n in (1..path.len()).rev() {
            let ancestor = &path[..n];
            if !owner
                .and_then(|r| r["createdContainers"].as_array())
                .is_some_and(|created| created.contains(&json!(ancestor.join("\0"))))
            {
                continue;
            }
            if !can_prune(&expected, ancestor) {
                break;
            }
            let Ok(pruned) = rewrite(&text, &expected, ancestor, None, true) else {
                break;
            };
            text = pruned;
            erase(&mut expected, ancestor)?;
        }
        text
    };
    yaml_source::preserve_eof(raw, &mut text);
    if yaml::parse(text.as_bytes())?.stringify(true) != expected.stringify(true) {
        // A legacy file whose entire owned mapping was pruned has no YAML data left.
        if !(matches!(expected, Document::Object(fields) if fields.is_empty())
            && text
                .lines()
                .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#')))
        {
            return Err(UNSAFE.into());
        }
    }
    Ok(ProviderChange {
        bytes: text.into_bytes(),
        record,
    })
}
