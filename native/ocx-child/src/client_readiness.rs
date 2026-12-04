//! Public CLI probes for the standalone client.
use crate::{
    platform::resolve_opencodex_home,
    runtime_health::{observe_until, readiness},
};
use serde_json::json;
use std::{
    thread,
    time::{Duration, Instant},
};

const PROBE: Duration = Duration::from_millis(750);
pub(crate) fn health(flags: &[&str]) -> u8 {
    if !flags.is_empty() && flags != ["--json"] {
        eprintln!("Usage: ocx health [--json]");
        return 2;
    }
    let home = resolve_opencodex_home();
    let mut live = None;
    for attempt in 0..3 {
        live = observe_until(&home, Instant::now() + PROBE).ok();
        if live.is_some() {
            break;
        }
        if attempt < 2 {
            thread::sleep(Duration::from_millis(100));
        }
    }
    if flags == ["--json"] {
        println!(
            "{}",
            json!({"ok":live.is_some(),"pid":live.as_ref().map(|h|h.pid),"port":live.as_ref().map(|h|h.port)})
        );
    } else if let Some(h) = &live {
        println!("Proxy healthy (PID {}, port {})", h.pid, h.port);
    } else {
        println!("Proxy not healthy");
    }
    u8::from(live.is_none())
}

struct Args {
    json: bool,
    wait: bool,
    timeout: u64,
}
impl Args {
    fn parse(flags: &[&str]) -> Option<Self> {
        let mut json = false;
        let mut wait = false;
        let mut timeout = None;
        let mut it = flags.iter();
        while let Some(&arg) = it.next() {
            match arg {
                "--json" => json = true,
                "--wait" => wait = true,
                "--timeout" => {
                    let s = it.next()?;
                    if !s.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    timeout = Some(s.parse::<u64>().ok().filter(|n| (1..=300).contains(n))?);
                }
                _ => return None,
            }
        }
        (wait || timeout.is_none()).then_some(Self {
            json,
            wait,
            timeout: timeout.unwrap_or(45),
        })
    }
}
pub(crate) fn ready(flags: &[&str]) -> u8 {
    let Some(args) = Args::parse(flags) else {
        eprintln!("Usage: ocx ready [--json] [--wait [--timeout 1..300]]");
        return 64;
    };
    let home = resolve_opencodex_home();
    let until = Instant::now() + Duration::from_secs(args.timeout);
    let mut status = "unreachable";
    let mut identity = None;
    while Instant::now() < until {
        let live = observe_until(&home, until.min(Instant::now() + PROBE)).ok();
        if Instant::now() >= until {
            break;
        }
        identity = live.as_ref().map(|h| (h.pid, h.port));
        status = live
            .as_ref()
            .and_then(|h| readiness(&home, h, until.min(Instant::now() + PROBE)))
            .unwrap_or("unreachable");
        if Instant::now() >= until && status == "ready" {
            status = "unreachable";
        }
        if !args.wait || matches!(status, "ready" | "failed") {
            break;
        }
        thread::sleep(
            until
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(500)),
        );
    }
    let ready = status == "ready";
    let (pid, port) = identity.unzip();
    if args.json {
        println!(
            "{}",
            json!({"ready":ready,"status":status,"pid":pid,"port":port})
        );
    } else {
        match (status, identity) {
            ("ready", Some((p, n))) => println!("Proxy ready (PID {p}, port {n})"),
            ("pending", _) => println!("Proxy running but not ready yet (pending)."),
            ("failed", _) => println!("Proxy startup sync failed."),
            _ => println!("Proxy not reachable or readiness unavailable."),
        }
    }
    u8::from(!ready)
}
