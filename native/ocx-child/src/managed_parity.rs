//! Report only the persistent client's connection-bound local evidence.
use super::*;
use crate::codex_settings::codex_settings_digest;
use serde_json::{Value, json};
use std::{fs, os::unix::fs::MetadataExt, path::Path};

const RECORDS: [&str; 4] = [
    "link/home-codex-settings.json",
    "link/home-route-intent.json",
    "route-intent/receipt.json",
    "route-intent/local-off.json",
];
fn revisions(home: &Path) -> [Option<(u64, i64, i64, u64)>; 4] {
    RECORDS.map(|p| {
        fs::symlink_metadata(home.join(p))
            .ok()
            .map(|m| (m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
    })
}

fn settings(home: &Path, link: &str) -> Option<(u64, String)> {
    let record = crate::managed_settings::record(home, link)?;
    let time = u64::try_from(record.applied_ms).ok()?;
    (1_000_000_000_000..=9_999_999_999_999)
        .contains(&time)
        .then(|| (time, codex_settings_digest(&record.document.settings)))
}

fn send(shared: &SharedServerState, home: &Path, sequence: u64) -> Result<u16, String> {
    let RelayBacking::Managed { handoff, .. } = &shared.backing else {
        return Err("expected a persistent client".into());
    };
    let snapshot = revisions(home);
    let (last_apply_at, applied_codex_settings_digest) = settings(home, &handoff.link_id).unzip();
    let base = LinkChildParityReport {
        link_id: handoff.link_id.clone(),
        runtime_started_at: shared.started_at_ms,
        sequence,
        last_apply_at,
        applied_codex_settings_digest,
    };
    let (digest, rows) = crate::route_intent::report_fields(home, &handoff.link_id)
        .unwrap_or((Value::Null, json!([])));
    let mut doc = serde_json::to_value(&base).map_err(|e| e.to_string())?;
    doc["appliedRouteIntentDigest"] = digest;
    doc["routeClientOutcomes"] = rows;
    let mut bytes = serde_json::to_vec(&doc).unwrap();
    if bytes.len() > 8192 {
        doc["appliedRouteIntentDigest"] = Value::Null;
        doc["routeClientOutcomes"] = json!([]);
        bytes = serde_json::to_vec(&doc).unwrap();
    }
    let post = |bytes: &[u8]| {
        if snapshot != revisions(home) || shared.stop_flag.load(Ordering::SeqCst) {
            return Err("local parity evidence changed".into());
        }
        let target = shared.load_live_target()?;
        post_parity_bytes(
            target.tunnel_port,
            &target.creds,
            bytes,
            Some(&shared.parity_cancel),
        )
    };
    match post(&bytes)? {
        400 | 413 | 422 => post(&base.to_bounded_json()?),
        status => Ok(status),
    }
}
pub(super) fn run(shared: Arc<SharedServerState>, home: &Path) {
    let mut seq = 0;
    let mut failures = 0usize;
    let mut next = Instant::now() + Duration::from_secs(2);
    let mut last = revisions(home);
    loop {
        let (lock, cv) = &shared.stop_cv;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let wait = next
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(1));
        let (guard, _) = cv
            .wait_timeout_while(guard, wait, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
        if *guard {
            return;
        }
        drop(guard);
        let current = revisions(home);
        if current == last && Instant::now() < next {
            continue;
        }
        last = current;
        seq += 1;
        let delay = match send(&shared, home, seq) {
            Ok(204) => {
                failures = 0;
                60
            }
            Ok(404) => return,
            _ => {
                failures = (failures + 1).min(4);
                [2, 5, 15, 30, 60][failures]
            }
        };
        next = Instant::now() + Duration::from_secs(delay);
    }
}
