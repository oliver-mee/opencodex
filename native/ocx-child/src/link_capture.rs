//! Local time-limited SSH diagnostic capture controls shared with stock OpenCodex.
mod redact;
mod writer;
use crate::platform::{self, format_iso8601_utc as iso};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
pub(crate) use writer::Writer;

const HOUR: u64 = 3_600_000;
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Control {
    version: u8,
    started_at: u64,
    expires_at: u64,
}

fn owned(m: &fs::Metadata) -> bool {
    // SAFETY: getuid has no preconditions.
    m.uid() == unsafe { libc::getuid() }
}

fn control(path: &Path, now: u64) -> Option<Control> {
    let file = platform::open_regular_key_file(path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.nlink() != 1 || !owned(&meta) || meta.mode() & 0o077 != 0 {
        return None;
    }
    let mut buf = Vec::new();
    file.take(513).read_to_end(&mut buf).ok()?;
    if buf.len() > 512 {
        return None;
    }
    let c: Control = serde_json::from_slice(&buf).ok()?;
    let epoch = 1_000_000_000_000..10_000_000_000_000;
    (c.version == 1
        && epoch.contains(&c.started_at)
        && epoch.contains(&c.expires_at)
        && c.expires_at > c.started_at
        && c.expires_at > now
        && c.expires_at - now <= HOUR)
        .then_some(c)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CaptureFile {
    name: String,
    bytes: u64,
    last_write_at: String,
    delete_after: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    enabled: bool,
    log_level: &'static str,
    started_at: Option<String>,
    expires_at: Option<String>,
    directory: PathBuf,
    retention_hours: u8,
    max_minutes: u8,
    max_file_bytes: u32,
    files: Vec<CaptureFile>,
    removed: usize,
}

fn remove(path: &Path) -> Result<bool, String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

fn run(home: &Path, verb: &str, minutes: u64, now: u64) -> Result<Status, String> {
    let link = home.join("link");
    let dir = link.join("ssh-capture");
    platform::reject_symlink(&link)?;
    let mut s = Status {
        enabled: false,
        log_level: "ERROR",
        started_at: None,
        expires_at: None,
        directory: dir.clone(),
        retention_hours: 72,
        max_minutes: 60,
        max_file_bytes: 1_048_576,
        files: vec![],
        removed: 0,
    };
    match fs::symlink_metadata(&dir) {
        Ok(m) if !m.is_dir() || !owned(&m) => {
            return Err("SSH capture directory must be a directory owned by this user".into());
        }
        Err(e) if e.kind() == ErrorKind::NotFound && verb != "start" => return Ok(s),
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.to_string()),
        _ => {}
    }
    if verb == "start" {
        platform::ensure_private_dir(&dir)?;
    }
    let control_path = dir.join("control.json");
    // Serialize native start, stop and pruning so a concurrent status cannot delete a renewed window.
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let lock = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir)
        .map_err(|e| e.to_string())?;
    // A capture CLI command can wait for retention, but SSH startup must keep moving.
    let flags = if verb == "retain" {
        libc::LOCK_EX | libc::LOCK_NB
    } else {
        libc::LOCK_EX
    };
    // SAFETY: lock retains the directory descriptor for the entire operation.
    if unsafe { libc::flock(lock.as_raw_fd(), flags) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if verb == "stop" {
        remove(&control_path)?;
    }
    let mut c = if lock.metadata().map_err(|e| e.to_string())?.mode() & 0o077 == 0 {
        control(&control_path, now)
    } else {
        None
    };
    if c.is_none() && fs::symlink_metadata(&control_path).is_ok_and(|m| m.is_file()) {
        remove(&control_path)?;
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let Some(name) = entry.file_name().into_string().ok() else {
            continue;
        };
        let Some(id) = name
            .strip_prefix("ssh-")
            .and_then(|n| n.strip_suffix(".jsonl"))
            .filter(|n| n.len() == 13 && n.bytes().all(|c| c.is_ascii_digit()))
        else {
            continue;
        };
        let stamp = id.parse::<u64>().unwrap();
        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.to_string()),
        };
        if !meta.is_file() || meta.nlink() != 1 {
            continue;
        }
        let modified =
            (meta.mtime() as i128 * 1000 + meta.mtime_nsec() as i128 / 1_000_000).max(0) as u64;
        if now.saturating_sub(modified) >= 72 * HOUR {
            s.removed += usize::from(remove(&entry.path())?);
            continue;
        }
        files.push((
            stamp,
            CaptureFile {
                name,
                bytes: meta.len(),
                last_write_at: iso(modified),
                delete_after: iso(modified + 72 * HOUR),
            },
        ));
    }
    files.sort_by_key(|(id, _)| *id);
    if verb == "start" {
        let start = c.map_or(now, |window| window.started_at);
        let mut excess = files
            .iter()
            .filter(|(id, _)| *id != start)
            .count()
            .saturating_sub(3);
        for (id, file) in files {
            if id != start && excess > 0 {
                s.removed += usize::from(remove(&dir.join(file.name))?);
                excess -= 1;
            } else {
                s.files.push(file);
            }
        }
        let next = Control {
            version: 1,
            started_at: start,
            expires_at: now + minutes * 60_000,
        };
        platform::write_private_atomic(
            &control_path,
            format!("{}\n", serde_json::to_string(&next).unwrap()).as_bytes(),
        )?;
        c = Some(next);
    } else {
        s.files = files.into_iter().map(|(_, file)| file).collect();
    }
    if let Some(c) = c {
        s.enabled = true;
        s.log_level = "DEBUG1";
        s.started_at = Some(iso(c.started_at));
        s.expires_at = Some(iso(c.expires_at));
    }
    Ok(s)
}

pub(crate) fn help(args: &[&str]) -> u8 {
    let msg = match args {
        [] => {
            "ocx link capture start [--minutes <1-60>] [--json]\nocx link capture stop [--json]\nocx link capture status [--json]"
        }
        ["start"] => {
            "ocx link capture start [--minutes <1-60>] [--json]\n\nOpen a local SSH diagnostic window for 15 minutes by default. Starting again extends the window. The next child-managed tunnel attempt uses DEBUG1. Captures contain redacted events and are limited to 1 MiB per file."
        }
        ["stop"] => {
            "ocx link capture stop [--json]\n\nClose the diagnostic window. Existing capture files expire 72 hours after their last write."
        }
        ["status"] => {
            "ocx link capture status [--json]\n\nShow the local capture window, its expiry, and retained files."
        }
        _ => {
            eprintln!("unknown capture command");
            return 2;
        }
    };
    println!("{msg}");
    0
}

pub(crate) fn command(home: &Path, args: &[&str]) -> u8 {
    if let [command @ .., "--help" | "-h"] = args {
        return help(command);
    }
    let [verb @ ("start" | "stop" | "status"), tail @ ..] = args else {
        eprintln!("link capture requires one of: start, stop, status");
        return 2;
    };
    let mut flags = tail.to_vec();
    let json = flags
        .iter()
        .position(|arg| {
            let body = arg.trim_start_matches(['-', '‐', '‑', '‒', '–', '—', '―', '−']);
            body == "json" || body.starts_with("json=")
        })
        .map(|index| flags.remove(index))
        .is_some();
    let mut minutes = None;
    let mut it = flags.into_iter();
    while let Some(arg) = it.next() {
        if *verb != "start" || minutes.is_some() || arg != "--minutes" {
            eprintln!("unexpected capture argument");
            return 2;
        }
        let raw = it.next().unwrap_or("").trim();
        let digits = raw.strip_prefix('+').unwrap_or(raw);
        if digits
            .split(['_', ','])
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            minutes = digits
                .replace(['_', ','], "")
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=60).contains(n));
        }
        if minutes.is_none() {
            eprintln!("--minutes must be an integer between 1 and 60");
            return 2;
        }
    }
    let s = match run(home, verb, minutes.unwrap_or(15), platform::now_epoch_ms()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&s).unwrap());
        return 0;
    }
    if let Some(end) = s.expires_at {
        println!(
            "SSH capture: on until {end} (the next tunnel attempt runs ssh with LogLevel=DEBUG1)"
        );
    } else {
        println!("SSH capture: off (the next tunnel attempt runs ssh with LogLevel=ERROR)");
    }
    if *verb == "start" {
        println!(
            "A tunnel that is already connected keeps its log level until it reconnects. On the Home,\nocx link reconnect --link-id <id> starts a new attempt now."
        );
    }
    println!("Directory: {}", s.directory.display());
    if s.removed > 0 {
        println!(
            "Deleted {} capture file(s) past retention or beyond the file limit.",
            s.removed
        );
    }
    if s.files.is_empty() {
        println!("No capture files.");
    } else {
        println!("Capture files (deleted 72 h after their last write):");
        for f in s.files {
            println!(
                "  {}  {} bytes  last write {}  deleted after {}",
                f.name, f.bytes, f.last_write_at, f.delete_after
            );
        }
    }
    0
}
