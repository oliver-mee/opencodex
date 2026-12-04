//! Apply and remove the Grok provider while retaining both surrounding file segments.
mod references;
mod render;
use crate::{catalog_sync, config_write_lock::ConfigWriteLock, platform};
use std::path::Path;

const BEGIN: &str = "# >>> opencodex managed block — do not edit (removed by `ocx stop`) >>>";
const END: &str = "# <<< opencodex managed block <<<";
const LIMIT: u64 = 16 * 1024 * 1024;

#[derive(PartialEq)]
pub(super) enum Fence {
    Absent,
    Complete,
    Incomplete,
}

fn line_range(text: &str, marker: &str) -> Option<(usize, usize)> {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        if body.trim_matches([' ', '\t']) == marker {
            return Some((offset, offset + body.len()));
        }
        offset += line.len();
    }
    None
}

pub(super) fn directory() -> std::path::PathBuf {
    std::env::var_os("GROK_HOME")
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| platform::resolve_user_home().join(".grok"))
}

pub(crate) fn cleanup_disconnected(guard: impl Fn() -> Result<(), String>) -> Result<(), String> {
    let path = directory().join("config.toml");
    match inspect(&path)? {
        Fence::Complete => disable(&path, guard),
        Fence::Incomplete => Err("Grok managed block is incomplete".into()),
        Fence::Absent => {
            let raw = catalog_sync::read(&path, LIMIT)?.unwrap_or_default();
            verify_surrounding(
                std::str::from_utf8(&raw).map_err(|_| "invalid Grok config encoding")?,
            )?;
            guard()
        }
    }
}

pub(super) fn inspect(path: &Path) -> Result<Fence, String> {
    let bytes = catalog_sync::read(path, LIMIT)?.unwrap_or_default();
    let text = std::str::from_utf8(&bytes).map_err(|_| "invalid Grok config encoding")?;
    Ok(match line_range(text, BEGIN) {
        None => Fence::Absent,
        Some((_, end)) if line_range(&text[end..], END).is_some() => Fence::Complete,
        Some(_) => Fence::Incomplete,
    })
}

fn verify_surrounding(text: &str) -> Result<(), String> {
    let doc = toml_edit::Document::parse(text).map_err(|_| "ambiguous TOML outside Grok fence")?;
    let tables = doc.as_table();
    let marked_provider = tables
        .get("model_providers")
        .and_then(|i| i.as_table_like())
        .and_then(|p| p.get("opencodex"))
        .and_then(|i| i.as_table_like())
        .is_some_and(|p| p.get("api_key").and_then(|v| v.as_str()) == Some("opencodex-loopback"));
    let model_candidates = tables
        .get("model")
        .and_then(|i| i.as_table_like())
        .is_some_and(|ms| {
            ms.iter().filter_map(|(_, i)| i.as_table_like()).any(|m| {
                m.get("model_provider").and_then(|v| v.as_str()) == Some("opencodex")
                    || m.get("api_key").and_then(|v| v.as_str()) == Some("opencodex-loopback")
            })
        });
    if marked_provider || model_candidates || line_range(text, BEGIN).is_some() {
        return Err(
            "Grok configuration contains additional routing outside the managed block".into(),
        );
    }
    Ok(())
}

fn strip(raw: &str) -> Result<String, String> {
    let text = raw.replace("\r\n", "\n");
    let (start, after_begin) = line_range(&text, BEGIN).ok_or("Grok fence changed")?;
    let (_, end) = line_range(&text[after_begin..], END).ok_or("incomplete Grok managed block")?;
    let tail = &text[after_begin + end..];
    let tail = tail.strip_prefix('\n').unwrap_or(tail);
    let mut prefix = &text[..start];
    verify_surrounding(prefix)?;
    verify_surrounding(tail)?;
    if prefix.ends_with("\n\n") || (tail.is_empty() && prefix.ends_with('\n')) {
        prefix = &prefix[..prefix.len() - 1];
    }
    let result = format!("{prefix}{tail}");
    toml_edit::Document::parse(result.as_str()).map_err(|_| "invalid Grok config after cleanup")?;
    Ok(original_eol(raw, result))
}

fn original_eol(raw: &str, result: String) -> String {
    let crlf = raw.matches("\r\n").count();
    if crlf > 0 && crlf >= raw.matches('\n').count() - crlf {
        result.replace('\n', "\r\n")
    } else {
        result
    }
}

pub(super) fn disable(path: &Path, guard: impl Fn() -> Result<(), String>) -> Result<(), String> {
    let lock = ConfigWriteLock::acquire(path)?;
    let before = catalog_sync::read(lock.destination(), LIMIT)?.ok_or("Grok config disappeared")?;
    let result = strip(std::str::from_utf8(&before).map_err(|_| "invalid Grok configuration")?)?;
    platform::write_checked_app_file(lock.destination(), result.as_bytes(), false, || {
        guard()?;
        lock.verify()?;
        if catalog_sync::read(lock.destination(), LIMIT)?.as_ref() != Some(&before) {
            return Err("Grok config changed during cleanup".into());
        }
        Ok(())
    })
}

fn inject(raw: &str, port: u16, models: &[serde_json::Value]) -> Result<String, String> {
    let text = raw.replace("\r\n", "\n");
    let region = line_range(&text, BEGIN)
        .map(|(start, after)| {
            line_range(&text[after..], END)
                .map(|(_, end)| (start, after + end))
                .ok_or("incomplete Grok block")
        })
        .transpose()?;
    let (prefix, tail) = region.map_or((text.as_str(), ""), |(s, e)| (&text[..s], &text[e..]));
    verify_surrounding(prefix)?;
    verify_surrounding(tail)?;
    let outside = format!("{prefix}{tail}");
    let user = toml_edit::Document::parse(outside.as_str())
        .map_err(|_| "invalid Grok user configuration")?;
    let user_models = user.get("model").and_then(|v| v.as_table_like());
    let candidate = |include_nested: bool| -> Result<String, String> {
        let reserved = user_models
            .into_iter()
            .flat_map(|t| t.iter())
            .filter(|(_, v)| {
                include_nested
                    || v.as_table()
                        .is_some_and(|t| !t.is_implicit() && !t.is_dotted())
                    || v.is_array_of_tables()
            })
            .map(|(k, _)| k.to_owned())
            .collect();
        let block = render::block(port, models, reserved)?;
        let result = if let Some((start, end)) = region {
            let candidate = format!("{prefix}{block}{tail}");
            if text[start..end] == block {
                candidate
            } else {
                references::migrate(candidate, &text[start..end], &block)?
            }
        } else if prefix.is_empty() {
            format!("{block}\n")
        } else {
            format!("{prefix}\n{block}\n")
        };
        toml_edit::Document::parse(result.as_str())
            .map_err(|_| "generated Grok config conflicts with user TOML")?;
        Ok(result)
    };
    let result = match candidate(false) {
        Err(_)
            if user_models.is_some_and(|t| {
                t.iter()
                    .any(|(_, v)| v.as_table().is_some_and(|t| t.is_implicit()))
            }) =>
        {
            candidate(true)?
        }
        result => result?,
    };
    let result = original_eol(raw, result);
    if result.len() as u64 > LIMIT {
        return Err("Grok config exceeds size limit".into());
    }
    Ok(result)
}

fn backup_once(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::{fs, io::ErrorKind};
    let backup = path.with_file_name("config.toml.bak-opencodex");
    match fs::symlink_metadata(&backup) {
        Ok(m) if m.is_file() => return Ok(()),
        Ok(_) => return Err("unsafe Grok backup".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e.to_string()),
    }
    let tmp = path.with_file_name(format!(".grok-backup-{}.tmp", platform::random_hex(12)?));
    platform::write_private_atomic(&tmp, bytes)?;
    let published = fs::hard_link(&tmp, &backup);
    fs::remove_file(&tmp).map_err(|e| e.to_string())?;
    match published {
        Ok(()) => platform::sync_parent_directory(backup.parent().unwrap()),
        Err(e)
            if e.kind() == ErrorKind::AlreadyExists
                && fs::symlink_metadata(&backup).is_ok_and(|m| m.is_file()) =>
        {
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn enable(
    path: &Path,
    port: u16,
    models: &[serde_json::Value],
    guard: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let lock = ConfigWriteLock::acquire(path)?;
    let dest = lock.destination();
    let before = catalog_sync::read(dest, LIMIT)?;
    let raw = std::str::from_utf8(before.as_deref().unwrap_or_default())
        .map_err(|_| "invalid Grok config encoding")?;
    let result = inject(raw, port, models)?;
    let verify = || {
        guard()?;
        lock.verify()?;
        if catalog_sync::read(dest, LIMIT)? != before {
            return Err("Grok config changed during apply".into());
        }
        Ok(())
    };
    verify()?;
    if raw == result {
        return Ok(());
    }
    if let Some(bytes) = &before
        && line_range(raw, BEGIN).is_none()
    {
        backup_once(dest, bytes)?;
    }
    platform::write_checked_app_file(dest, result.as_bytes(), false, verify)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn roster_changes_retarget_selectors_and_keep_personal_text() {
        let personal = "[models]\ndefault = 'ocx-a-b' # follows a/b\nweb_search = 'ocx-gone'\n[ui]\ncaption = 'ocx-gone'\n[subagents.roles]\nplanner = {model='ocx-a-b'}\n[goal]\nskeptic_models = [{model='ocx-gone'}]\n";
        let old = [
            json!({"namespaced":"a/b"}),
            json!({"namespaced":"a:b"}),
            json!({"namespaced":"gone"}),
        ];
        let initial = inject(personal, 1234, &old).unwrap();
        let next = inject(&initial, 2345, &[old[1].clone(), old[0].clone()]).unwrap();
        assert!(next.starts_with("[models]\ndefault = \"ocx-a-b-2\" # follows a/b\n[ui]\ncaption = 'ocx-gone'\n[subagents.roles]\nplanner = {model=\"ocx-a-b-2\"}\n[goal]\n"));
        assert!(!next.contains("skeptic_models"));
        assert!(next.contains("http://127.0.0.1:2345/v1"));
        let fail = initial.replace("[goal]", "[subagents.models]\nchoice = 'ocx-gone'\n[goal]");
        assert!(inject(&fail, 2345, &[]).is_err()); // Inline planner still references a removed model.
    }
}
