//! Read-only compatibility check for the installed client catalog.
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    io::{ErrorKind, Read},
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const MAX_BYTES: u64 = 64 * 1024 * 1024;

fn efforts(row: &Value) -> impl Iterator<Item = &str> {
    row["supported_reasoning_levels"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|level| level["effort"].as_str())
        .chain(row["default_reasoning_level"].as_str())
}

fn probe() -> Option<BTreeSet<String>> {
    let (bin, _) = crate::codex_launcher::probe_executable().ok()?;
    let (mut reader, writer) = UnixStream::pair().ok()?;
    let mut child = Command::new(bin)
        .args(["debug", "models", "--bundled"])
        .env("OCX_SHIM_BYPASS", "1")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(OwnedFd::from(writer))
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut bytes = Vec::new();
    let complete = (|| {
        let mut buf = [0; 32768];
        loop {
            reader
                .set_read_timeout(Some(deadline.checked_duration_since(Instant::now())?))
                .ok()?;
            let n = reader.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            if (bytes.len() + n) as u64 > MAX_BYTES {
                return None;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().ok()? {
                return status.success().then_some(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    })();
    if complete.is_none() {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let bundled: Value = serde_json::from_slice(&bytes).ok()?;
    let levels: BTreeSet<_> = bundled["models"]
        .as_array()?
        .iter()
        .filter(|row| row["slug"].as_str().is_some_and(|slug| !slug.contains('/')))
        .flat_map(efforts)
        .map(str::to_owned)
        .collect();
    (!levels.is_empty()).then_some(levels)
}

fn rejected_levels<'a>(
    doc: &'a Value,
    levels: &BTreeSet<String>,
) -> (BTreeSet<&'a str>, Vec<&'a str>) {
    let mut unsupported = BTreeSet::new();
    let mut affected = Vec::new();
    for row in doc["models"].as_array().into_iter().flatten() {
        let mut rejected = false;
        for effort in
            efforts(row).filter(|v| !matches!(*v, "none" | "minimal") && !levels.contains(*v))
        {
            unsupported.insert(effort);
            rejected = true;
        }
        if rejected && let Some(slug) = row["slug"].as_str() {
            affected.push(slug);
        }
    }
    (unsupported, affected)
}

pub(crate) fn validate_download(bytes: &[u8]) -> Result<(), String> {
    // Bundled instructions and model metadata can dwarf the fields we validate.
    // Parse rows directly from the wire bytes and discard unrelated fields.
    #[derive(serde::Deserialize)]
    struct Download {
        #[serde(deserialize_with = "bounded_models")]
        models: Vec<Row>,
    }
    #[derive(serde::Deserialize)]
    struct Row {
        slug: String,
        #[serde(default)]
        default_reasoning_level: Value,
        #[serde(default)]
        supported_reasoning_levels: Value,
    }
    fn bounded_models<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Row>, D::Error> {
        struct Rows;
        impl<'de> serde::de::Visitor<'de> for Rows {
            type Value = Vec<Row>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("up to 2000 catalog model rows")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Vec<Row>, A::Error> {
                let mut rows = Vec::new();
                while let Some(row) = seq.next_element()? {
                    if rows.len() == 2000 {
                        return Err(serde::de::Error::custom("Home catalog exceeds 2000 models"));
                    }
                    rows.push(row);
                }
                Ok(rows)
            }
        }
        d.deserialize_seq(Rows)
    }
    let doc: Download =
        serde_json::from_slice(bytes).map_err(|_| "invalid Home catalog JSON or model row")?;
    let mut slugs = BTreeSet::new();
    let mut required = BTreeSet::new();
    for row in &doc.models {
        if row.slug.trim().is_empty() || row.slug.bytes().any(|b| b < 32 || b == 127) {
            return Err("invalid Home catalog model slug".into());
        }
        if !slugs.insert(&row.slug) {
            return Err("duplicate Home catalog model slug".into());
        }
        required.extend(
            row.supported_reasoning_levels
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["effort"].as_str())
                .chain(row.default_reasoning_level.as_str())
                .filter(|v| !matches!(*v, "none" | "minimal")),
        );
    }
    if !required.is_empty()
        && let Some(levels) = probe()
        && !required.iter().all(|v| levels.contains(*v))
    {
        return Err("the Home catalog requires reasoning levels this Codex CLI rejects".into());
    }
    Ok(())
}

pub(crate) fn file_state(path: &std::path::Path) -> &'static str {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => "missing",
        Ok(m) if m.is_file() => "present",
        _ => "unsafe",
    }
}

pub(crate) fn inspect(status: &mut Value) {
    let path = crate::platform::resolve_codex_home().join("opencodex-catalog.json");
    let file = file_state(&path);
    status["catalog"] = file.into();
    let mut bytes = Vec::new();
    let reason = match file {
        "missing" => "no catalog is installed for the local Codex CLI to read",
        "unsafe" => "the catalog path is not a regular file, so its bytes were not read",
        _ if !crate::platform::open_regular_key_file(&path).is_ok_and(|f| {
            f.take(MAX_BYTES + 1).read_to_end(&mut bytes).is_ok() && bytes.len() as u64 <= MAX_BYTES
        }) =>
        {
            "the installed catalog could not be read"
        }
        _ => {
            if let Ok(doc) = serde_json::from_slice::<Value>(&bytes)
                && doc.is_object()
            {
                if let Some(levels) = probe() {
                    let (unsupported, affected) = rejected_levels(&doc, &levels);
                    if unsupported.is_empty() {
                        status["readiness"] = "ready".into();
                    } else {
                        let noun = if unsupported.len() == 1 {
                            "level"
                        } else {
                            "levels"
                        };
                        let list = unsupported.into_iter().collect::<Vec<_>>().join(", ");
                        let mut models = affected
                            .iter()
                            .take(3)
                            .copied()
                            .collect::<Vec<_>>()
                            .join(", ");
                        if affected.len() > 3 {
                            models.push_str(&format!(" and {} more", affected.len() - 3));
                        }
                        if !models.is_empty() {
                            models = format!(" ({models})");
                        }
                        status["readiness"] = "incompatible".into();
                        status["readinessReason"] = format!("the installed catalog uses reasoning {noun} {list}, which the selected local Codex CLI rejects{models}. Codex exits before its first request until the CLI is upgraded to a version that supports those levels, or CODEX_CLI_PATH points at one that does and `ocx sync` is run. `ocx doctor` reports which runtime is selected.").into();
                    }
                    return;
                }
                "the selected local Codex runtime did not report the reasoning levels it supports"
            } else {
                "the installed catalog is not readable JSON, so the local Codex CLI cannot parse it either"
            }
        }
    };
    status["readiness"] = "unverified".into();
    status["readinessReason"] = reason.into();
}
