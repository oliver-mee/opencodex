//! The Home health endpoint returns a public projection with bounded ledger counters.
use super::{Failure, read};
use crate::{managed_cli::terminal_text, managed_link::HomeRead};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Health {
    status: String,
    service: String,
    version: String,
    uptime: f64,
    pid: f64,
    spend_ledger: Ledger,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ledger {
    ownership: String,
    initialized: bool,
    configured: bool,
    degraded: bool,
    persist_failures: f64,
    corrupt_records: f64,
}
impl Health {
    fn valid(&self) -> bool {
        let ledger = &self.spend_ledger;
        let count = |n: f64| (0.0..=1_000_000.0).contains(&n) && n.fract() == 0.0;
        self.status == "ok"
            && self.service == "opencodex"
            && !self.version.trim().is_empty()
            && self.uptime >= 0.0
            && self.pid.fract() == 0.0
            && (1.0..=9_007_199_254_740_991.0).contains(&self.pid)
            && matches!(ledger.ownership.as_str(), "held" | "unheld")
            && count(ledger.persist_failures)
            && count(ledger.corrupt_records)
    }
}
pub(super) fn show(home: &HomeRead<'_>, json: bool) -> Result<(), Failure> {
    let doc = read(home, "/v1/link-management/api/system/health")?;
    let health = serde_json::from_value::<Health>(doc.value())
        .ok()
        .filter(Health::valid)
        .ok_or_else(|| (1, "Invalid Home system health response".to_owned()))?;
    home.verify().map_err(|e| (1, e))?;
    if json {
        // Render whole numbers in the same form as other Home management responses.
        let doc = crate::integration_json::Document::parse(&serde_json::to_vec(&health).unwrap())
            .map_err(|e| (1, e))?;
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        let ledger = &health.spend_ledger;
        println!(
            "Management endpoint: ok (opencodex {}, PID {})",
            terminal_text(&health.version),
            health.pid
        );
        println!(
            "Uptime: {} seconds",
            ryu_js::Buffer::new().format(health.uptime)
        );
        println!(
            "Spend ledger: {}; ownership {}",
            if ledger.degraded {
                "degraded"
            } else {
                "no degradation reported"
            },
            ledger.ownership
        );
        println!(
            "Ledger initialized: {}; configured: {}",
            ledger.initialized, ledger.configured
        );
        println!(
            "Ledger persistence failures: {}; corrupt records: {}",
            ledger.persist_failures, ledger.corrupt_records
        );
        println!("This observation does not certify every subsystem healthy.");
        if ledger.degraded {
            println!(
                "Next: inspect the proxy diagnostics and spend-ledger configuration before relying on spend limits."
            );
        }
    }
    Ok(())
}
