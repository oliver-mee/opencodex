//! Restore app routing after the owned relay and listener have stopped.
use crate::{managed_journal, native_intent, platform};
use std::{collections::BTreeMap, path::Path, process::Command};

pub(super) fn verify_restore_paths(plist: &Path, home: &Path, user: &Path) -> Result<(), String> {
    let out = Command::new("/usr/bin/plutil")
        .args(["-extract", "EnvironmentVariables", "json", "-o", "-", "--"])
        .arg(plist)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("could not read installed service environment".into());
    }
    let env: BTreeMap<String, String> =
        serde_json::from_slice(&out.stdout).map_err(|_| "invalid installed service environment")?;
    for (name, path) in [
        ("HOME", user),
        ("OPENCODEX_HOME", home),
        ("CODEX_HOME", &platform::resolve_codex_home()),
    ] {
        if env.get(name).map(Path::new) != Some(path) {
            return Err(format!("installed {name} differs from the current home"));
        }
    }
    for name in ["GROK_HOME", "CODEX_SQLITE_HOME"] {
        if env.get(name).map(std::ffi::OsStr::new)
            != std::env::var_os(name).filter(|s| !s.is_empty()).as_deref()
        {
            return Err(format!(
                "installed {name} differs from the current environment"
            ));
        }
    }
    Ok(())
}

pub(super) fn restore(
    home: &Path,
    key: &str,
    stopped: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    stopped()?;
    let codex = managed_journal::disable_route(home, key, &stopped);
    let grok = native_intent::cleanup_grok(&stopped);
    match (codex, grok) {
        (Ok(()), Ok(())) => stopped(),
        (Err(c), Err(g)) => Err(format!(
            "service stopped; Codex restore: {c}; Grok restore: {g}"
        )),
        (Err(c), _) => Err(format!("service stopped; Codex restore: {c}")),
        (_, Err(g)) => Err(format!("service stopped; Grok restore: {g}")),
    }
}
