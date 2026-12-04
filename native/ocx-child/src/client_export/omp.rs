//! Oh My Pi's profile-dependent destination.
use std::{
    env,
    path::{Path, PathBuf},
};

pub(super) fn destination(home: &Path) -> Result<PathBuf, String> {
    let raw = env::var("OMP_PROFILE")
        .or_else(|_| env::var("PI_PROFILE"))
        .unwrap_or_default();
    let profile = raw.trim();
    let default = matches!(profile, "" | "default");
    let stem = profile.split('.').next().unwrap_or("");
    let reserved = matches!(stem, "con" | "prn" | "aux" | "nul")
        || stem
            .strip_prefix("com")
            .or_else(|| stem.strip_prefix("lpt"))
            .is_some_and(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_digit());
    if !default
        && (reserved
            || profile.len() > 64
            || profile.ends_with('.')
            || !profile.as_bytes()[0].is_ascii_alphanumeric()
            || !profile
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)))
    {
        return Err(format!("Invalid OMP profile \"{raw}\""));
    }
    let override_dir = env::var("PI_CODING_AGENT_DIR").unwrap_or_default();
    let dir = if default && !override_dir.trim().is_empty() {
        let value = override_dir.trim();
        if value == "~" {
            home.to_owned()
        } else if let Some(rest) = value
            .strip_prefix("~/")
            .or_else(|| value.strip_prefix("~\\"))
        {
            home.join(rest.trim_start_matches('/'))
        } else if Path::new(value).is_absolute() {
            value.into()
        } else {
            return Err(format!(
                "PI_CODING_AGENT_DIR must be an absolute path or start with ~; \"{value}\" depends on the working directory, so opencodex and the client would disagree about which file it names."
            ));
        }
    } else {
        let relative = env::var("PI_CONFIG_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| ".omp".into());
        let root = home.join(relative.trim_start_matches('/'));
        if default {
            root.join("agent")
        } else {
            root.join("profiles").join(profile).join("agent")
        }
    };
    let dir = super::normalize_directory(&dir);
    let canonical = dir.join("models.yml");
    let fallback = dir.join("models.yaml");
    Ok(if !canonical.exists() && fallback.exists() {
        fallback
    } else {
        canonical
    })
}
