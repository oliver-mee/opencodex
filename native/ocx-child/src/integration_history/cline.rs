//! Match both Cline files against the same logical document used by stock history.
use super::*;
use serde::{Deserialize, Serialize};
fn cline_owner(v: &Value, path: &Path) -> bool {
    if v.is_null() {
        return true;
    }
    let fragment = |k: &str| json!([k, "providers", "opencodex"]);
    crate::opencode_integration::valid_owner("cline", v)
        && v["configPath"].as_str().map(Path::new) == Some(path)
        && v["fragmentPaths"].as_array().is_some_and(|a| {
            a.len() == 2 && a.contains(&fragment("settings")) && a.contains(&fragment("catalog"))
        })
        && v["createdContainers"].as_array().is_none_or(|a| {
            a.iter().all(|s| {
                matches!(
                    s.as_str(),
                    Some("settings" | "catalog" | "settings\0providers" | "catalog\0providers")
                )
            })
        })
        && v.get("refreshablePaths").is_none_or(|v| {
            v == &json!([
                ["settings", "providers", "opencodex", "updatedAt"],
                ["settings", "providers", "opencodex", "settings", "model"]
            ])
        })
        && (v.get("protectedBlockFingerprint").is_none() || v.get("refreshablePaths").is_some())
}
fn valid_entry(row: &Value) -> bool {
    let hash = |v: &Value| {
        v.as_str().is_some_and(|s| {
            s.len() == 16
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
    };
    row["opId"]
        .as_str()
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && row["clientId"].as_str().is_some_and(file_client)
        && row["configPath"].as_str().is_some_and(|p| !p.is_empty())
        && row["at"]
            .as_str()
            .is_some_and(|t| chrono::DateTime::parse_from_rfc3339(t).is_ok())
        && matches!(
            row["kind"].as_str(),
            Some("apply" | "refresh" | "disable" | "restore" | "overwrite")
        )
        && row["resultAbsent"].as_bool().is_some_and(|absent| {
            if absent {
                row["resultFingerprint"] == ""
            } else {
                hash(&row["resultFingerprint"])
            }
        })
        && row.get("priorRecord").is_some_and(|v| {
            v.is_null()
                || v["clientId"]
                    .as_str()
                    .is_some_and(|id| crate::opencode_integration::valid_owner(id, v))
        })
        && (matches!(row["snapshot"]["kind"].as_str(), Some("none" | "expired"))
            || (row["snapshot"]["kind"] == "stored"
                && row["snapshot"]["relPath"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())))
}
// A valid committed entry survives a later tombstone. Torn journal lines cannot prove commitment.
fn committed(dir: &Path, entry: &Value) -> Result<bool, String> {
    use std::io::{BufRead, BufReader};
    let mut found = false;
    let file = platform::open_regular_key_file(&dir.join("journal.jsonl"))?;
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let row: Value =
            serde_json::from_str(&line).map_err(|_| "incomplete integration journal")?;
        if let Some(id) = row["tombstone"].as_str() {
            if id.is_empty()
                || !row["at"]
                    .as_str()
                    .is_some_and(|s| chrono::DateTime::parse_from_rfc3339(s).is_ok())
                || !row["by"].as_str().is_some_and(|s| !s.is_empty())
            {
                return Ok(false);
            }
        } else if !valid_entry(&row) {
            return Ok(false);
        } else if row["opId"] == entry["opId"] {
            found = row["clientId"] == "cline"
                && row["configPath"] == entry["configPath"]
                && row["resultFingerprint"] == entry["resultFingerprint"];
        }
    }
    Ok(found)
}
pub(super) fn digest(dir: &Path, path: &Path) -> Result<Option<String>, String> {
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pair {
        settings: Option<String>,
        catalog: Option<String>,
    }
    fn member(path: &Path) -> Result<Option<String>, String> {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Ok(m) if m.is_file() => fs::read_to_string(path)
                .map(Some)
                .map_err(|e| e.to_string()),
            _ => Err("unsafe Cline file".into()),
        }
    }
    let catalog = path.with_file_name("models.json");
    if path.as_os_str().eq_ignore_ascii_case(catalog.as_os_str()) {
        return Err("Cline paths overlap".into());
    }
    let pair = Pair {
        settings: member(path)?,
        catalog: member(&catalog)?,
    };
    let text = if pair.settings.is_some() || pair.catalog.is_some() {
        Some(serde_json::to_string(&pair).unwrap())
    } else {
        None
    };
    let suffix = platform::sha256_hex(path.as_os_str().as_encoded_bytes());
    let marker = dir.join(format!("cline-pending-{}.json", &suffix[..16]));
    if let Some(bytes) = catalog_sync::read(&marker, 16 * 1024 * 1024)? {
        let pending: Value =
            serde_json::from_slice(&bytes).map_err(|_| "invalid Cline transaction")?;
        let entry = &pending["entry"];
        let records = crate::opencode_integration::read_records(dir)?;
        let canonical = |v: &Value| {
            v.is_null()
                || v.as_str().is_some_and(|s| {
                    serde_json::from_str::<Pair>(s).is_ok_and(|p| {
                        (p.settings.is_some() || p.catalog.is_some())
                            && serde_json::to_string(&p).is_ok_and(|t| t == s)
                    })
                })
        };
        if !valid_entry(entry)
            || entry["configPath"].as_str().map(Path::new) != Some(path)
            || entry["clientId"] != "cline"
            || !pending.get("before").is_some_and(canonical)
            || !pending
                .get("priorRecord")
                .is_some_and(|v| v == &entry["priorRecord"] && cline_owner(v, path))
            || !pending.get("record").is_some_and(|v| {
                cline_owner(v, path)
                    && (v.is_null()
                        || (v["opId"] == entry["opId"] && v["appliedAt"] == entry["at"]))
            })
            || entry["resultAbsent"] != text.is_none()
            || entry["resultFingerprint"]
                != text
                    .as_ref()
                    .map(|s| platform::sha256_hex(s.as_bytes())[..16].to_owned())
                    .unwrap_or_default()
            || pending.get("nextText") != Some(&json!(text))
            || pending["record"] != records["cline"]
            || !committed(dir, entry)?
        {
            return Err("Cline transaction pending".into());
        }
    }
    Ok(text.map(|s| platform::sha256_hex(s.as_bytes())))
}
