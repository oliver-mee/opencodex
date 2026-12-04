//! Kilo merges every candidate file and keeps one ownership record for the directory.
use super::*;

pub(super) fn journal_path(entry: &Value) -> Result<PathBuf, String> {
    crate::client_export::kilo_candidates()
        .into_iter()
        .find(|path| {
            path.to_str()
                .is_some_and(|name| entry["configPath"] == name)
        })
        .ok_or_else(|| "integration target moved since this operation".into())
}

pub(super) fn bound_path(record: Option<&Value>) -> PathBuf {
    let candidates = crate::client_export::kilo_candidates();
    if let Some(path) = record.and_then(|r| r["configPath"].as_str())
        && let Some(candidate) = candidates
            .iter()
            .find(|c| c.to_str() == Some(path) && c.is_file())
    {
        return candidate.clone();
    }
    candidates
        .iter()
        .find(|path| path.exists())
        .unwrap_or(&candidates[0])
        .clone()
}

pub(super) fn parse(bytes: &[u8]) -> Result<Document, String> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Document::parse(b"{}");
    }
    let mut text = bytes.to_vec();
    let mut index = 0;
    let mut previous = None;
    let mut trailing = None;
    while index < bytes.len() {
        match bytes[index] {
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                let start = index;
                index += 2;
                while index < bytes.len() && !matches!(bytes[index], b'\r' | b'\n') {
                    index += 1;
                }
                text[start..index].fill(b' ');
                continue;
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                let start = index;
                let end = bytes[index + 2..]
                    .windows(2)
                    .position(|p| p == b"*/")
                    .ok_or("unclosed JSONC block comment")?;
                index += end + 4;
                text[start..index].fill(b' ');
                continue;
            }
            b'"' => {
                index += 1;
                while index < bytes.len() {
                    match bytes[index] {
                        b'\\' => index += 2,
                        b'"' => break,
                        _ => index += 1,
                    }
                }
                previous = Some(b'"');
                trailing = None;
            }
            b if b.is_ascii_whitespace() => {
                index += 1;
                continue;
            }
            b => {
                if matches!(b, b']' | b'}')
                    && let Some(comma) = trailing
                {
                    text[comma] = b' ';
                }
                trailing = (b == b',' && !matches!(previous, None | Some(b'[' | b'{' | b',')))
                    .then_some(index);
                previous = Some(b);
            }
        }
        index += 1;
    }
    if text.iter().all(u8::is_ascii_whitespace) {
        return Err("invalid JSONC".into());
    }
    Document::parse(&text)
}

pub(super) enum Issue {
    Conflict(Vec<PathBuf>),
    Unsafe(PathBuf, &'static str),
}
impl Issue {
    pub(super) fn state(&self) -> (&'static str, &'static str) {
        match self {
            Self::Conflict(_) => ("conflict", "candidate-conflict"),
            Self::Unsafe(_, why) => ("unsafe", why),
        }
    }
    pub(super) fn details(&self, row: &mut Value) {
        match self {
            Self::Conflict(paths) => row["conflictPaths"] = json!(paths),
            Self::Unsafe(path, _) => row["candidateFailurePath"] = json!(path),
        }
    }
}
pub(super) fn inspect(selected: &Path) -> Result<(), Issue> {
    let mut conflicts = Vec::new();
    for path in crate::client_export::kilo_candidates() {
        let bytes = optional_bytes(&path).map_err(|e| {
            Issue::Unsafe(
                path.clone(),
                if e == "not-regular-file" {
                    "not-regular-file"
                } else {
                    "unparseable"
                },
            )
        })?;
        let Some(bytes) = bytes else { continue };
        let doc = parse(&bytes).map_err(|_| Issue::Unsafe(path.clone(), "unparseable"))?;
        if path != selected
            && doc
                .get("provider")
                .and_then(|p| p.get("opencodex"))
                .is_some()
        {
            conflicts.push(path);
        }
    }
    if conflicts.is_empty() {
        Ok(())
    } else {
        Err(Issue::Conflict(conflicts))
    }
}
pub(super) fn verify(selected: &Path) -> Result<(), String> {
    inspect(selected).map_err(|issue| {
        let (state, why) = issue.state();
        format!("kilo {state}: {why}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonc_preserves_strings_and_rejects_lossy_rewrites() {
        let bytes = br#"{"slash":"http://host/*literal*/","quote":"a\"//b","list":[1,/*ok*/2,],}"#;
        assert_eq!(
            parse(bytes).unwrap().value(),
            json!({"slash":"http://host/*literal*/","quote":"a\"//b","list":[1,2]})
        );
        for bad in [
            r#"[1/*x*/2]"#,
            "[1,,]",
            "{,}",
            r#"{"a":1,"a":2}"#,
            "true /*",
            "/*comment*/",
            "[9007199254740993]",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(
            parse(b"\xef\xbb\xbf{\r\n// hi\r\n}").unwrap().value(),
            json!({})
        );
    }
}
