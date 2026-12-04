//! Passive service-manager inventory. A registered job can have no serving process.
use super::*;
use serde_json::{Value, json};
use std::process::Command;

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_slice(&catalog_sync::read(path, 1024 * 1024).ok()??).ok()
}

fn arguments(plist: &Path) -> Option<Vec<String>> {
    let out = Command::new("/usr/bin/plutil")
        .args(["-extract", "ProgramArguments", "json", "-o", "-", "--"])
        .arg(plist)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| serde_json::from_slice(&out.stdout).ok())
        .flatten()
}

fn port(args: &[String]) -> Option<u16> {
    let last = args.last()?.trim_end();
    let raw = if args.iter().rev().nth(1).is_some_and(|s| s == "--port") {
        last
    } else {
        last.rsplit_once("start --port ")?.1
    };
    raw.parse::<u16>().ok().filter(|p| *p > 0)
}

fn stale_reason(
    home: &Path,
    label: &str,
    plist: &Path,
    args: &[String],
    state: &Value,
) -> Option<String> {
    let dir = home.join("service-native");
    let installed = dir.join("installation.json");
    let exe = dir.join("ocx");
    if args.first().map(Path::new) == Some(exe.as_path()) || installed.exists() {
        return (|| {
            let receipt: Receipt = serde_json::from_value(read_json(&installed)?).ok()?;
            if receipt.version != 1 || receipt.label != label || port(args) != Some(receipt.port) {
                return None;
            }
            receipt.verify(&installed, &exe, plist).ok()
        })()
        .is_none()
        .then(|| "STALE native service files".into());
    }
    if state["launcherPath"].is_string() {
        return Some("STALE mutable launchd launcher — run 'ocx service repair' to re-bake trusted package paths".into());
    }
    let missing: Vec<_> = [state["bunPath"].as_str()?, state["cliPath"].as_str()?]
        .into_iter()
        .filter(|p| !Path::new(p).exists())
        .collect();
    (!missing.is_empty()).then(|| {
        format!(
            "STALE baked paths (missing: {}) — run 'ocx service repair' to re-bake",
            missing.join(", ")
        )
    })
}

fn lease_line(authority: &Path) -> Option<String> {
    let authority = authority
        .canonicalize()
        .or_else(|_| {
            authority
                .parent()
                .unwrap()
                .canonicalize()
                .map(|p| p.join("service-state.json"))
        })
        .unwrap_or_else(|_| authority.into());
    let mut path = authority.into_os_string();
    path.push(".mutation.lock");
    let path = PathBuf::from(path);
    let meta = fs::symlink_metadata(&path).ok()?;
    let names = meta
        .is_dir()
        .then(|| {
            fs::read_dir(&path)
                .ok()?
                .collect::<Result<Vec<_>, _>>()
                .ok()
        })
        .flatten();
    let age = |meta: &fs::Metadata, created: Option<f64>| {
        let modified = meta
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs_f64();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs_f64();
        let since = created.map_or(modified, |ms| modified.max(ms / 1000.0));
        Some(format!(
            ", lease age {:.0}s",
            (now - since).max(0.0).round()
        ))
    };
    let mut delegate = false;
    let detail = match names.as_deref() {
        Some([]) => format!(
            "no owner file written yet{}",
            age(&meta, None).unwrap_or_default()
        ),
        Some([item]) => {
            let filename = item.file_name();
            let name = filename.to_str().unwrap_or("");
            let pid = name
                .strip_prefix("v1-")
                .and_then(|x| x.split_once('-'))
                .and_then(|(n, rest)| {
                    rest.strip_suffix(".json")
                        .filter(|s| s.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit()))
                        .and_then(|_| n.parse::<i32>().ok())
                })
                .filter(|n| *n > 0);
            if let Some(pid) = pid {
                let record = read_json(&item.path()).unwrap_or_default();
                let complete = record["version"] == 1
                    && record["pid"].as_i64() == Some(i64::from(pid))
                    && record["createdAt"].as_f64().is_some()
                    && matches!((record["token"].as_str(),record["processInstance"].as_str()),(Some(token),Some(instance)) if !token.is_empty() && !instance.is_empty() && name==format!("v1-{pid}-{instance}-{token}.json"));
                let exists = unsafe { libc::kill(pid, 0) } == 0
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
                let image = exists
                    .then(|| {
                        Command::new("/bin/ps")
                            .args(["-o", "comm=", "-p", &pid.to_string()])
                            .output()
                            .ok()
                    })
                    .flatten()
                    .filter(|r| r.status.success())
                    .and_then(|r| {
                        Path::new(std::str::from_utf8(&r.stdout).ok()?.trim())
                            .file_name()?
                            .to_str()
                            .map(|s| format!(", {s}"))
                    })
                    .unwrap_or_default();
                let extra = complete
                    .then(|| record["delegatePid"].as_u64())
                    .flatten()
                    .filter(|n| *n > 0)
                    .map(|n| format!(", delegate PID {n} (identity unverified)"));
                delegate = extra.is_some() || (complete && record.get("delegatePid").is_some());
                format!(
                    "recorded PID {pid} [{}{image}, identity unverified{}]{}{}",
                    if exists { "alive" } else { "not alive" },
                    if complete {
                        ""
                    } else {
                        ", owner record incomplete"
                    },
                    extra.unwrap_or_default(),
                    item.metadata()
                        .ok()
                        .as_ref()
                        .and_then(|m| age(
                            m,
                            complete.then(|| record["createdAt"].as_f64()).flatten()
                        ))
                        .unwrap_or_default()
                )
            } else {
                "holder unknown: the lock directory does not hold exactly one owner file".into()
            }
        }
        _ => "holder unknown: the lock directory does not hold exactly one owner file".into(),
    };
    Some(format!(
        "Runtime mutation lease busy at {} ({detail}); opencodex waits for it to start or change service state, and stale leases are reclaimed after 30s once the recorded PID is no longer alive{}.",
        path.display(),
        if delegate {
            " and any delegate is known absent or no longer alive"
        } else {
            ""
        }
    ))
}

pub(super) fn report(home: &Path, user: &Path, label: &str) -> Value {
    let plist = user.join(format!("Library/LaunchAgents/{label}.plist"));
    let installed = plist.exists();
    let args = if installed {
        arguments(&plist).unwrap_or_default()
    } else {
        Vec::new()
    };
    let authority = user.join(".opencodex/service-state.json");
    let state = service_owner::authoritative_state(&home.join("service-state.json"), &authority)
        .ok()
        .flatten()
        .unwrap_or_default();
    let reason = installed
        .then(|| stale_reason(home, label, &plist, &args, &state))
        .flatten();
    let log = home.join("service.log");
    let diagnostic = format!(
        "{}logs: {}",
        reason
            .as_ref()
            .map(|r| format!("{r}; "))
            .unwrap_or_default(),
        log.display()
    );
    let mut load = "not loaded";
    let mut loaded = false;
    let mut unknown = None;
    if installed {
        let uid = unsafe { libc::geteuid() };
        for domain in ["gui", "user"] {
            let t = format!("{domain}/{uid}/{label}");
            match run(&["print", &t]) {
                Ok(r) if r.status.success() => {
                    loaded = true;
                    let text = String::from_utf8_lossy(&r.stdout);
                    load = if crate::launchd::printed_arguments_match(&text, &args) {
                        "loaded"
                    } else {
                        "loaded from an OLDER plist"
                    };
                    break;
                }
                Ok(r) if matches!(r.status.code(), Some(112 | 113)) => (),
                Ok(r) => {
                    unknown = Some(format!("launchctl print {t} exited {}", r.status));
                    break;
                }
                Err(e) => {
                    unknown = Some(e);
                    break;
                }
            }
        }
    }
    let stale = reason.is_some();
    let summary = if !installed {
        format!("not installed ({diagnostic})")
    } else if stale {
        format!("installed, but stale (launchd; {diagnostic})")
    } else if let Some(e) = &unknown {
        format!("installed; launchd state could not be verified — {e} (launchd; {diagnostic})")
    } else if loaded {
        format!("installed and {load} (launchd; {diagnostic})")
    } else {
        format!("installed, not loaded (launchd; {diagnostic})")
    };
    let port = installed.then(|| {
        port(&args)
            .or_else(|| {
                std::env::var("OCX_BAKE_PORT")
                    .ok()?
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0)
            })
            .or_else(|| {
                read_json(&home.join("config.json"))?["port"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n > 0)
            })
            .unwrap_or(10100)
    });
    let ok = port.is_some_and(|p| {
        let until = Instant::now() + Duration::from_millis(1500);
        loop {
            if runtime_health::observe_until(home, until).is_ok_and(|h| h.port == p) {
                break true;
            }
            if Instant::now() >= until {
                break false;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let desktop = (state["ownership"]["owner"] == "desktop")
        .then_some("Desktop Start at Login: not registered, disabled, or could not be verified.");
    json!({"schemaVersion":1,"platform":"darwin","supported":true,"backend":if installed {"launchd"} else {"none"},"label":installed.then_some(label),"installed":installed,"enabled":loaded,"running":loaded,"viable":installed && !stale && (loaded || unknown.is_some()),"stale":stale,"conflict":false,"serving":{"probed":installed,"ok":ok,"port":port},"summary":summary,"logPath":log,"ownershipLease":lease_line(&authority),"desktopLogin":desktop})
}

pub(crate) fn command(flags: &[&str]) -> u8 {
    if !flags.is_empty() && flags != ["--json"] {
        eprintln!("Usage: ocx service status [--json]");
        return 2;
    }
    let result = report(
        &platform::resolve_opencodex_home(),
        &platform::resolve_user_home(),
        LABEL,
    );
    if flags == ["--json"] {
        println!("{result}");
    } else {
        println!("{}", result["summary"].as_str().unwrap());
        if result["installed"] == true {
            println!(
                "Service {} on port {}",
                if result["serving"]["ok"] == true {
                    "serving"
                } else {
                    "unavailable"
                },
                result["serving"]["port"]
            );
        }
        for key in ["ownershipLease", "desktopLogin"] {
            if let Some(line) = result[key].as_str() {
                println!("{line}");
            }
        }
    }
    0
}
