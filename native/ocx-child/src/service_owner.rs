//! Resolve installed ownership from the active and default home's service-state records.
use crate::platform::{open_regular_key_file, resolve_user_home};
use serde_json::Value;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;
const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;
fn text(v: &Value) -> bool {
    v.as_str().is_some_and(|s| !s.is_empty())
}
fn integer(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| n <= MAX_SAFE_INTEGER)
}
fn valid(v: &Value) -> bool {
    match v["version"].as_u64() {
        Some(1) if v.get("backend").is_none() => {}
        Some(2) if matches!(v["backend"].as_str(), Some("scheduler" | "native")) => {}
        _ => return false,
    }
    text(&v["codexHome"])
        && text(&v["opencodexHome"])
        && [
            "codexSqliteHome",
            "bunPath",
            "launcherPath",
            "winswVersion",
            "winswSha256",
        ]
        .iter()
        .all(|k| v.get(k).is_none_or(text))
        && v.get("cliPath").is_none_or(|c| c.is_null() || text(c))
        && [
            "revision",
            "consentGenerationCeiling",
            "ownershipProtocolVersion",
        ]
        .iter()
        .all(|k| v.get(k).is_none_or(integer))
        && v.get("ownership").is_none_or(|o| {
            matches!(o["owner"].as_str(), Some("cli" | "desktop"))
                && text(&o["installId"])
                && integer(&o["consentGeneration"])
        })
}
fn read(path: &Path) -> Result<Option<Value>, String> {
    if matches!(fs::symlink_metadata(path),Err(e) if e.kind()==ErrorKind::NotFound) {
        return Ok(None);
    }
    let file = open_regular_key_file(path).map_err(|_| "service state unreadable")?;
    let mut bytes = Vec::new();
    file.take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|_| "service state unreadable")?;
    if bytes.len() > 1_048_576 {
        return Err("service state too large".into());
    }
    let v = serde_json::from_slice(&bytes).map_err(|_| "invalid service state")?;
    if !valid(&v) {
        return Err("invalid service state".into());
    }
    Ok(Some(v))
}

pub(crate) fn authoritative_state(
    active: &Path,
    authority: &Path,
) -> Result<Option<Value>, String> {
    Ok(match read(authority)? {
        Some(record) => {
            if active != authority
                && let Ok(Some(mirror)) = read(active)
                && mirror["revision"].as_u64().unwrap_or(0)
                    >= record["revision"].as_u64().unwrap_or(0)
                && mirror != record
            {
                return Err("conflicting service ownership records".into());
            }
            Some(record)
        }
        None if active != authority => read(active)?,
        None => None,
    })
}

fn allow(active: &Path, authority: &Path) -> Result<Option<Value>, String> {
    let record = authoritative_state(active, authority)?;
    if record
        .as_ref()
        .is_some_and(|r| r["ownership"]["owner"] == "desktop")
    {
        return Err("desktop owns this installation".into());
    }
    Ok(record)
}
#[cfg(target_os = "macos")]
pub(crate) fn verify_install_homes(home: &Path) -> Result<(), String> {
    let user = resolve_user_home();
    let Some(state) = allow(
        &home.join("service-state.json"),
        &user.join(".opencodex/service-state.json"),
    )?
    else {
        return Ok(());
    };
    fn canonical(path: &Path) -> Result<std::path::PathBuf, String> {
        match fs::canonicalize(path) {
            Ok(p) => Ok(p),
            Err(e) if e.kind() == ErrorKind::NotFound && path.is_absolute() => {
                let name = path.file_name().ok_or("invalid recorded service home")?;
                Ok(canonical(path.parent().ok_or("missing service home parent")?)?.join(name))
            }
            Err(_) => Err("cannot resolve recorded service home".into()),
        }
    }
    let codex = crate::platform::resolve_codex_home();
    for (name, path) in [("opencodexHome", home), ("codexHome", codex.as_path())] {
        let installed = state[name]
            .as_str()
            .ok_or("missing recorded service home")?;
        if canonical(Path::new(installed))? != canonical(path)? {
            return Err(format!("installed service uses another {name}"));
        }
    }
    if let Some(installed) = state["codexSqliteHome"].as_str() {
        let bytes = crate::catalog_sync::read(&codex.join("config.toml"), 16 * 1024 * 1024)?
            .unwrap_or_default();
        let raw =
            std::str::from_utf8(&bytes).map_err(|_| "invalid Codex sqlite_home configuration")?;
        let doc = toml_edit::Document::parse(raw.trim_start_matches('\u{feff}'))
            .map_err(|_| "invalid Codex sqlite_home configuration")?;
        let selected = doc
            .get("sqlite_home")
            .map(|v| v.as_str().ok_or("invalid Codex sqlite_home setting"))
            .transpose()?;
        let fallback = std::env::var("CODEX_SQLITE_HOME").unwrap_or_default();
        let path = match selected.unwrap_or(fallback.trim()) {
            "" => codex,
            "~" => user.clone(),
            p if p.starts_with("~/") => user.join(&p[2..]),
            p => std::path::absolute(p).map_err(|e| e.to_string())?,
        };
        if canonical(Path::new(installed))? != canonical(&path)? {
            return Err("installed service uses another Codex SQLite home".into());
        }
    }
    Ok(())
}
pub(crate) fn restart_owner(home: &Path) -> Result<&'static str, String> {
    // A manual foreground launch must honor a Desktop takeover too.
    allow(
        &home.join("service-state.json"),
        &resolve_user_home().join(".opencodex/service-state.json"),
    )?;
    if std::env::var("OCX_SERVICE_MANAGED").as_deref() == Ok("1") {
        return Ok("service-manager");
    }
    Ok(if std::env::var("OCX_SERVICE").as_deref() == Ok("1") {
        "legacy-flag"
    } else {
        "none"
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_authority_rejects_desktop_and_unordered_mirrors() {
        let home = std::env::temp_dir().join(format!(
            "ocx-service-owner-{}",
            crate::platform::random_hex(16).unwrap()
        ));
        fs::create_dir(&home).unwrap();
        let authority = home.join("authority");
        let mirror = home.join("mirror");
        let mut r = serde_json::json!({"version":1,"codexHome":"c","opencodexHome":"o","revision":2,
            "ownership":{"owner":"cli","installId":"abc","consentGeneration":2}});
        fs::write(&authority, r.to_string()).unwrap();
        r["ownership"]["owner"] = "desktop".into();
        fs::write(&mirror, r.to_string()).unwrap();
        assert!(allow(&mirror, &authority).is_err());
        r["revision"] = 1.into();
        fs::write(&mirror, r.to_string()).unwrap();
        assert!(allow(&mirror, &authority).is_ok());
        fs::remove_file(&authority).unwrap();
        assert!(allow(&mirror, &authority).is_err());
        fs::remove_dir_all(home).unwrap();
    }
}
