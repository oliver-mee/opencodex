//! Locate the install directory separately from the configuration file a client would read.
use crate::{client_export, platform};
use std::{
    env, fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

pub(crate) fn absolute(value: &str, home: &Path) -> Option<PathBuf> {
    if value == "~" {
        Some(home.to_owned())
    } else if let Some(tail) = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"))
    {
        Some(home.join(tail.trim_start_matches('/')))
    } else if Path::new(value).is_absolute() {
        Some(value.into())
    } else {
        None
    }
}

fn paths(id: &str) -> Option<(PathBuf, Option<PathBuf>)> {
    let home = platform::resolve_user_home();
    let configured = |name: &str| {
        env::var(name)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let (dir, file) = match id {
        "omp" | "pi" | "prime" | "omo" | "gentle-shell" | "hermes" | "mcode" | "commandcode"
        | "cline" | "kilo" => {
            let target = client_export::destination(id).ok()?;
            let dir = if id == "pi" && configured("PI_CODING_AGENT_DIR").is_none() {
                home.join(".pi")
            } else {
                target.parent()?.to_owned()
            };
            return Some((dir, Some(target)));
        }
        "zcode" => {
            let target = client_export::zcode::Target::resolve(&home).ok()?;
            let path = target.active().to_owned();
            return Some((target.directory, Some(path)));
        }
        "aside" => return Some((home.join(".aside"), None)),
        "gajae" => (home.join(".gjc"), "agent/models.yml"),
        "droid" => (home.join(".factory"), "settings.json"),
        "kimi" => (
            configured("KIMI_CODE_HOME").map_or_else(|| home.join(".kimi-code"), PathBuf::from),
            "config.toml",
        ),
        "raycast" => (home.join(".config/raycast/ai"), "providers.yaml"),
        "dsh" => {
            let raw = env::var("DSH_HOME").unwrap_or_default();
            let dir = if raw.trim().is_empty() {
                home.join(".dsh")
            } else {
                absolute(&raw, &home)?
            };
            (dir, "settings.yaml")
        }
        "openclaw" => {
            let target = client_export::openclaw::Target::resolve(&home).ok()?;
            return Some((target.directory, Some(target.config)));
        }
        "t3code" => {
            let target = client_export::destination(id).ok()?;
            return Some((target.parent()?.to_owned(), Some(target)));
        }
        "qoder" | "qoder-cn" | "workbuddy" | "workbuddy-ai" => {
            let name = match id {
                "qoder" => "QODER_CONFIG_DIR",
                "qoder-cn" => "QODERCN_CONFIG_DIR",
                _ => "WORKBUDDY_CONFIG_DIR",
            };
            let value = configured(name).or_else(|| {
                if name == "WORKBUDDY_CONFIG_DIR" {
                    configured("CODEBUDDY_CONFIG_DIR")
                } else {
                    None
                }
            });
            let dir = match value {
                Some(value) => client_export::normalize_directory(&absolute(&value, &home)?),
                None => home.join(format!(".{id}")),
            };
            match id {
                "workbuddy" | "workbuddy-ai" => (dir, "models.json"),
                _ => (dir, "settings.json"),
            }
        }
        _ => return None,
    };
    let target = dir.join(file);
    Some((dir, Some(target)))
}

pub(super) fn installed(id: &str) -> bool {
    paths(id).is_some_and(|(dir, _)| dir.is_dir())
}

pub(super) fn target(id: &str) -> Option<PathBuf> {
    paths(id)?.1
}

/// A missing install can be settled without creating app directories. An unverified path
/// or an installed client still requires its materializer.
pub(super) fn missing(id: &str) -> Option<Option<PathBuf>> {
    let (dir, target) = paths(id)?;
    match fs::metadata(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => Some(target),
        _ => None,
    }
}
