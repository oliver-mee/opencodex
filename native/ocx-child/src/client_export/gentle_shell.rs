//! Resolve the same persistent launcher selection as Gentle Shell.
use super::*;
use std::os::unix::fs::MetadataExt;

fn absolute(value: &str, label: &str) -> Result<PathBuf, String> {
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    Ok(normalize_directory(path))
}

fn variable(name: &str) -> Result<Option<PathBuf>, String> {
    env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .map(|v| absolute(&v, name))
        .transpose()
}

fn canonical(path: &Path) -> Result<PathBuf, String> {
    let mut ancestor = path;
    loop {
        match ancestor.canonicalize() {
            Ok(dir) => return Ok(dir.join(path.strip_prefix(ancestor).map_err(|e| e.to_string())?)),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                ancestor = ancestor.parent().ok_or("cannot resolve application path")?
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn identity(path: &Path) -> Result<Option<(u64, u64)>, String> {
    match fs::metadata(path) {
        Ok(m) => Ok(Some((m.dev(), m.ino()))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn destination(home: &Path) -> Result<PathBuf, String> {
    let root = home.join(".gentle-shell");
    let bootstrap = variable("GENTLE_SHELL_CONFIG")?.unwrap_or_else(|| root.join("config.json"));
    let settings = crate::catalog_sync::read(&bootstrap, 64 * 1024)?
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let shared =
        "Gentle Shell uses a Pi destination; use the Pi integration for link/shared homes.";
    let dir = match settings.as_ref().and_then(|v| v["home"].as_str()) {
        Some("link") => return Err(shared.into()),
        None | Some("" | "isolated") => {
            variable("GENTLE_SHELL_HOME")?.unwrap_or_else(|| root.join("agent"))
        }
        Some(value) => absolute(value, "Gentle Shell saved home")?,
    };
    let file = dir.join("models.json");
    let resolved = canonical(&file)?;
    let inode = identity(&file)?;
    for pi in [
        Some(home.join(".pi/agent/models.json")),
        Some(super::destination("pi")?),
        variable("GENTLE_SHELL_USER_PI_HOME")?.map(|p| p.join("models.json")),
    ]
    .into_iter()
    .flatten()
    {
        if resolved == canonical(&pi)? || (inode.is_some() && inode == identity(&pi)?) {
            return Err(shared.into());
        }
    }
    Ok(file)
}
