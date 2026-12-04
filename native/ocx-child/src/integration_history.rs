//! Read the installed apps' integration journals without running the management server.
use crate::{
    catalog_sync, managed_cli::terminal_text, managed_link, opencode_integration::journal_rows,
    platform, route_intent,
};
mod aside;
mod cline;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

const USAGE: &str =
    "Usage: ocx integration client history [--client CLIENT] [--profile ID] [--json]";
fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn file_client(id: &str) -> bool {
    route_intent::CLIENTS.contains(&id)
        && !matches!(id, "codex" | "claude" | "claude-desktop" | "grok")
}
fn backup(dir: &Path, row: &Value) -> Option<PathBuf> {
    let id = row["opId"].as_str()?;
    let client = row["clientId"].as_str()?;
    if !safe_id(id) || !file_client(client) {
        return None;
    }
    let rel = format!("snapshots/{client}/{id}");
    if row["snapshot"]["kind"] != "stored" || row["snapshot"]["relPath"] != rel {
        return None;
    }
    let path = dir.join(rel);
    if [&dir.join("snapshots"), &dir.join("snapshots").join(client)]
        .iter()
        .any(|p| !fs::symlink_metadata(p).is_ok_and(|s| s.is_dir()))
    {
        return None;
    }
    fs::symlink_metadata(&path)
        .is_ok_and(|s| s.is_file())
        .then_some(path)
}
fn file_digest(path: &Path) -> Result<Option<String>, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Ok(f) if f.metadata().is_ok_and(|s| s.is_file()) => f,
        _ => return Err("unreadable integration file".into()),
    };
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash).map_err(|e| e.to_string())?;
    Ok(Some(format!("{:x}", hash.finalize())))
}
fn matches_current(dir: &Path, row: &Value) -> bool {
    let Some(path) = row["configPath"]
        .as_str()
        .map(Path::new)
        .filter(|p| p.is_absolute())
    else {
        return false;
    };
    let result = if row["clientId"] == "cline" {
        cline::digest(dir, path)
    } else {
        file_digest(path)
    };
    match result {
        Ok(None) => row["resultAbsent"] == true,
        Ok(Some(h)) => row["resultAbsent"] != true && row["resultFingerprint"] == h[..16],
        Err(_) => false,
    }
}
fn project(dir: &Path, row: &Value, latest: bool, can_undo: bool) -> Value {
    let snapshot = if row["snapshot"]["kind"] == "none" {
        "none"
    } else if backup(dir, row).is_some() {
        "stored"
    } else {
        "expired"
    };
    json!({"opId":row["opId"],"clientId":row["clientId"],"kind":row["kind"],"at":row["at"],"configPath":row["configPath"],"snapshot":snapshot,"undoable":can_undo&&latest&&snapshot!="expired"&&matches_current(dir,row),"deletable":!latest})
}

fn history(home: &Path, client: Option<&str>, profile: Option<u64>) -> Result<Value, String> {
    let dir = home.join("integrations");
    platform::reject_symlink(&dir)?;
    if client == Some("aside") {
        return Ok(json!({"operations":aside::rows(home,&dir,profile)?}));
    }
    let mut newest = BTreeSet::new();
    let mut rows = Vec::new();
    for row in journal_rows(&dir, client, 50)? {
        let id = row["clientId"]
            .as_str()
            .ok_or("invalid integration operation")?;
        rows.push(project(&dir, &row, newest.insert(id.to_string()), true));
    }
    if client.is_none()
        && let Ok(profiles) = aside::rows(home, &dir, None)
    {
        rows.retain(|r| r["clientId"] != "aside");
        rows.extend(profiles);
        rows.sort_by(|a, b| b["at"].as_str().cmp(&a["at"].as_str()));
    }
    Ok(json!({"operations":rows}))
}
pub(crate) fn command(home: &Path, args: &[&str]) -> u8 {
    if args == ["--help"] || args == ["-h"] {
        println!("{USAGE}");
        return 0;
    }
    let (mut client, mut profile, mut json) = (None, None, false);
    let mut args = args.iter().copied();
    while let Some(flag) = args.next() {
        match flag {
            "--json" if !json => json = true,
            "--client" if client.is_none() => {
                client = args.next().filter(|s| file_client(s));
                if client.is_none() {
                    eprintln!("{USAGE}");
                    return 2;
                }
            }
            "--profile" if profile.is_none() => {
                profile = args.next().and_then(|s| {
                    s.parse::<u64>()
                        .ok()
                        .filter(|n| *n < 1 << 53 && n.to_string() == s)
                });
                if profile.is_none() {
                    eprintln!("{USAGE}");
                    return 2;
                }
            }
            _ => {
                eprintln!("{USAGE}");
                return 2;
            }
        }
    }
    if profile.is_some() && client != Some("aside") {
        eprintln!("{USAGE}");
        return 2;
    }
    match history(home, client, profile) {
        Err(e) => {
            eprintln!("Error: {}", terminal_text(&e));
            1
        }
        Ok(v) if json => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
            0
        }
        Ok(v) => {
            let rows = v["operations"].as_array().unwrap();
            if rows.is_empty() {
                println!("No integration operations recorded yet.");
            }
            for r in rows {
                let field = |key: &str| terminal_text(r[key].as_str().unwrap_or(""));
                let profile = r["profileId"]
                    .as_u64()
                    .map(|n| format!(":{n}"))
                    .unwrap_or_default();
                let backup = if r["snapshot"] == "expired" {
                    "backup expired".into()
                } else {
                    format!("op {}", field("opId"))
                };
                println!(
                    "{}  {}{}  {}  ({backup})",
                    field("at"),
                    field("clientId"),
                    profile,
                    field("kind")
                );
            }
            0
        }
    }
}
