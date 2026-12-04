//! Bounded offline view of the two stock Remote Link diagnostics files.
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::{self, OpenOptions},
    io::{ErrorKind, Read, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const FILE_CAP: u64 = 256 * 1024;
const MAX_SAFE: u64 = (1 << 53) - 1;
const EVENTS: &str = "owner_lookup relay_retry relay_failure relay_recovered tunnel_transition link_ws_open link_ws_close link_ws_fallback";
const OUTCOMES: &str = "match mismatch lookup_error deadline stale unavailable identity_unknown identity_mismatch auth_timeout auth_failed transport_error client_abort header_timeout recovered connected spawned stopped auth hostkey forward remote_forward_conflict timeout network unknown spawn_failed listener_unavailable local_optout origin credential cap memory tunnel_failed tunnel_connecting_timeout preflight not_advertised home_refused handshake aborted draining client home home_dropped binary protocol overload";
const STATES: &str = "idle connecting connected reconnecting failed";

fn allowed(list: &str, value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| list.split_ascii_whitespace().any(|item| item == s))
}
fn uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && matches!(b[14], b'1'..=b'8')
        && matches!(b[19].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b')
        && b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}
fn sanitize(line: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(line).ok()?;
    if !allowed(EVENTS, &v["event"]) || !allowed(OUTCOMES, &v["outcome"]) {
        return None;
    }
    let mut out = json!({"event":v["event"],"outcome":v["outcome"]});
    for key in ["requestId", "checkId"] {
        if v[key].as_str().is_some_and(uuid) {
            out[key] = v[key].clone();
        }
    }
    for key in ["state", "previousState"] {
        if allowed(STATES, &v[key]) {
            out[key] = v[key].clone();
        }
    }
    for (key, min, max) in [
        ("timestamp", 0, 8_640_000_000_000_000),
        ("suppressed", 1, MAX_SAFE),
        ("attempt", 0, MAX_SAFE),
        ("generation", 0, MAX_SAFE),
        ("tunnelPort", 1, 65535),
        ("elapsedMs", 0, MAX_SAFE),
        ("retryAfterMs", 0, MAX_SAFE),
    ] {
        if let Some(n) = v[key]
            .as_f64()
            .filter(|n| *n >= min as f64 && *n <= max as f64)
        {
            if n.fract() == 0.0 {
                out[key] = json!(n as u64);
            } else if matches!(key, "elapsedMs" | "retryAfterMs") {
                out[key] = json!(n);
            }
        }
    }
    Some(out)
}
fn state(e: std::io::Error) -> &'static str {
    if e.kind() == ErrorKind::NotFound {
        "absent"
    } else if e.raw_os_error() == Some(libc::ELOOP) {
        "refused"
    } else {
        "unreadable"
    }
}
fn bounded(path: &Path) -> Result<(Vec<u8>, bool), &'static str> {
    let info = fs::symlink_metadata(path).map_err(state)?;
    if !info.is_file() {
        return Err("refused");
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(state)?;
    let opened = f.metadata().map_err(state)?;
    if !opened.is_file() || (opened.dev(), opened.ino()) != (info.dev(), info.ino()) {
        return Err("refused");
    }
    let start = opened.len().saturating_sub(FILE_CAP);
    f.seek(SeekFrom::Start(start)).map_err(state)?;
    let mut bytes = Vec::new();
    f.take(opened.len() - start)
        .read_to_end(&mut bytes)
        .map_err(state)?;
    Ok((bytes, start > 0))
}
fn document(home: &Path, limit: usize, since: Option<u64>) -> Value {
    let dir = home.join("link");
    let directory = fs::symlink_metadata(&dir)
        .map_err(state)
        .and_then(|m| if m.is_dir() { Ok(()) } else { Err("refused") });
    let mut records = VecDeque::new();
    let mut files = Vec::new();
    let (mut matched, mut skipped) = (0usize, 0usize);
    for name in ["diagnostics.jsonl.1", "diagnostics.jsonl"] {
        match directory.and_then(|()| bounded(&dir.join(name))) {
            Err(reason) => files.push(json!({"name":name,"state":reason,"truncated":false})),
            Ok((b, truncated)) => {
                files.push(json!({"name":name,"state":"read","truncated":truncated}));
                let text = String::from_utf8_lossy(&b);
                let mut lines = text.split('\n');
                if truncated {
                    lines.next();
                    skipped += 1;
                }
                for line in lines.filter(|s| !s.trim().is_empty()) {
                    let Some(entry) = (line.len() <= 4096).then(|| sanitize(line)).flatten() else {
                        skipped += 1;
                        continue;
                    };
                    if since.is_some_and(|t| entry["timestamp"].as_u64().is_none_or(|n| n < t)) {
                        continue;
                    }
                    matched += 1;
                    if records.len() == limit {
                        records.pop_front();
                    }
                    records.push_back(entry);
                }
            }
        }
    }
    json!({"schema":"ocx.link.diagnostics/1","path":dir.join("diagnostics.jsonl"),"records":records,"matched":matched,"skipped":skipped,"files":files})
}
fn since_ms(s: &str) -> Option<u64> {
    if s.bytes().all(|c| c.is_ascii_digit()) {
        return s.parse::<u64>().ok().filter(|n| *n <= MAX_SAFE);
    }
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.timestamp_millis())
        .or_else(|| {
            chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
                .ok()?
                .and_hms_opt(0, 0, 0)
                .map(|t| t.and_utc().timestamp_millis())
        })
        .and_then(|n| n.try_into().ok())
}
fn timestamp(ms: u64) -> String {
    let iso = crate::platform::format_iso8601_utc(ms);
    let (year, rest) = iso.split_once('-').expect("ISO date has a year");
    if year.len() > 4 {
        format!("+{year:0>6}-{rest}")
    } else {
        iso
    }
}
fn display(v: &Value) {
    let files = v["files"].as_array().unwrap();
    let path = v["path"].as_str().unwrap();
    if files.iter().all(|f| f["state"] == "absent") {
        println!("No Remote Link diagnostics recorded yet: {path}");
        return;
    }
    let records = v["records"].as_array().unwrap();
    if records.is_empty() {
        println!("No matching Remote Link diagnostics in {path}");
    } else {
        let mut rows =
            vec![["TIME", "EVENT", "OUTCOME", "STATE", "ATTEMPT", "PORT"].map(str::to_owned)];
        for r in records {
            let mut outcome = r["outcome"].as_str().unwrap().to_owned();
            if let Some(n) = r["suppressed"].as_u64() {
                outcome.push_str(&format!(" (+{n} suppressed)"));
            }
            let state = match (r["previousState"].as_str(), r["state"].as_str()) {
                (Some(old), Some(new)) => format!("{old} -> {new}"),
                (_, new) => new.unwrap_or("-").to_owned(),
            };
            rows.push([
                r["timestamp"]
                    .as_u64()
                    .map(timestamp)
                    .unwrap_or_else(|| "-".into()),
                r["event"].as_str().unwrap().into(),
                outcome,
                state,
                r["attempt"]
                    .as_u64()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into()),
                r["tunnelPort"]
                    .as_u64()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into()),
            ]);
        }
        let widths: [usize; 6] =
            std::array::from_fn(|i| rows.iter().map(|r| r[i].len()).max().unwrap());
        for row in rows {
            let line = row
                .iter()
                .zip(widths)
                .map(|(cell, w)| format!("{cell:<w$}"))
                .collect::<Vec<_>>()
                .join("  ");
            println!("{}", line.trim_end());
        }
        println!(
            "\nShowing {} of {} records from {path}",
            records.len(),
            v["matched"]
        );
    }
    for f in files {
        let name = f["name"].as_str().unwrap();
        match f["state"].as_str() {
            Some("refused") => println!(
                "{name} was not read: it is not a regular file in a regular link directory."
            ),
            Some("unreadable") => println!("{name} could not be read."),
            _ if f["truncated"] == true => {
                println!("{name} is larger than 256 KiB; only its newest 256 KiB were read.")
            }
            _ => (),
        }
    }
    let skipped = v["skipped"].as_u64().unwrap();
    if skipped > 0 {
        println!(
            "{skipped} unreadable or unrecognized {} skipped.",
            if skipped == 1 {
                "line was"
            } else {
                "lines were"
            }
        );
    }
}
pub(crate) fn command(home: &Path, args: &[&str]) -> u8 {
    let mut args = args.iter().copied();
    let (mut limit, mut since, mut json_output) = (None, None, false);
    let valid = (|| {
        while let Some(arg) = args.next() {
            let (name, value) = arg
                .split_once('=')
                .map_or((arg, None), |(n, v)| (n, Some(v)));
            let mut value = || value.or_else(|| args.next());
            match name {
                "--limit" if limit.is_none() => {
                    limit = Some(
                        value()?
                            .parse::<usize>()
                            .ok()
                            .filter(|n| (1..=1000).contains(n))?,
                    )
                }
                "--since" if since.is_none() => since = Some(since_ms(value()?)?),
                "--json" if arg == "--json" && !json_output => json_output = true,
                _ => return None,
            }
        }
        Some(())
    })();
    if valid.is_none() {
        eprintln!(
            "Usage: ocx link diagnostics [--limit 1..1000] [--since ISO-TIME|EPOCH-MS] [--json]"
        );
        return 2;
    }
    let v = document(home, limit.unwrap_or(200), since);
    if json_output {
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        display(&v);
    }
    0
}
