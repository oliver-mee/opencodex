//! Launch the installed Codex command with the user's existing configuration.
use crate::{managed_link, platform, toml_surgeon};
use std::{
    env, fs,
    io::{ErrorKind, Read},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};

fn fast(args: &[String]) -> bool {
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "--" => return false,
            "--help" | "-h" | "--version" | "-V" => return true,
            "-c"
            | "--config"
            | "--enable"
            | "--disable"
            | "--remote"
            | "--remote-auth-token-env"
            | "-i"
            | "--image"
            | "-m"
            | "--model"
            | "--local-provider"
            | "-p"
            | "--profile"
            | "-s"
            | "--sandbox"
            | "-C"
            | "--cd"
            | "--add-dir"
            | "-a"
            | "--ask-for-approval" => {
                args.next();
            }
            v if v.starts_with('-') => {}
            _ => {
                return matches!(
                    arg,
                    "app-server"
                        | "archive"
                        | "apply"
                        | "cloud"
                        | "completion"
                        | "debug"
                        | "delete"
                        | "doctor"
                        | "exec-server"
                        | "features"
                        | "fork"
                        | "help"
                        | "login"
                        | "logout"
                        | "mcp"
                        | "plugin"
                        | "sandbox"
                        | "unarchive"
                        | "update"
                );
            }
        }
    }
    false
}

fn managed_url(content: &str) -> Result<Option<String>, String> {
    let doc = toml_edit::Document::parse(content)
        .map_err(|_| "unreadable Codex routing configuration")?;
    if let Some(url) = doc.get("openai_base_url").and_then(|v| v.as_str()) {
        let lines: Vec<_> = content.lines().collect();
        let (structural, _) = toml_surgeon::mark_structural_lines(&lines);
        for i in 1..lines.len() {
            if !structural[i] {
                continue;
            }
            if lines[i].trim_start().starts_with('[') {
                break;
            }
            if structural[i - 1]
                && toml_surgeon::is_ocx_routing_marker_line(lines[i - 1])
                && toml_surgeon::parse_single_line_string_assignment(lines[i], "openai_base_url")?
                    .is_some()
            {
                return Ok(Some(url.to_owned()));
            }
        }
        return Ok(None);
    }
    if doc.get("model_provider").and_then(|v| v.as_str()) == Some("opencodex") {
        return doc
            .get("model_providers")
            .and_then(|v| v.get("opencodex"))
            .and_then(|v| v.get("base_url"))
            .and_then(|v| v.as_str())
            .map(|s| Some(s.into()))
            .ok_or_else(|| "missing Codex provider URL".into());
    }
    Ok(None)
}

fn ensure(home: &Path, url: &str) -> Result<(), String> {
    let h = managed_link::handoff(home)?;
    if url.trim_end_matches('/') != format!("http://127.0.0.1:{}/v1", h.listen_port) {
        return Err("configured Codex endpoint differs from the Remote Link listener".into());
    }
    crate::managed_start::ensure(home, h.listen_port).map(|_| ())
}

fn executable() -> Result<(PathBuf, bool), String> {
    let path = env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
    let selected = env::split_paths(&path)
        .map(|p| p.join("codex"))
        .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
        .ok_or("Codex executable not found on PATH")?;
    checked_executable(&selected)
}

pub(crate) fn probe_executable() -> Result<(PathBuf, bool), String> {
    match env::var_os("CODEX_CLI_PATH").filter(|s| !s.is_empty()) {
        Some(path) => checked_executable(Path::new(&path)),
        None => executable(),
    }
}

fn checked_executable(selected: &Path) -> Result<(PathBuf, bool), String> {
    let real = fs::canonicalize(selected).map_err(|e| e.to_string())?;
    #[cfg(target_os = "macos")]
    verify_bundle(selected, &real)?;
    let mut prefix = Vec::new();
    fs::File::open(&real)
        .map_err(|e| e.to_string())?
        .take(512)
        .read_to_end(&mut prefix)
        .map_err(|e| e.to_string())?;
    let header = String::from_utf8_lossy(&prefix);
    if header.contains("# opencodex codex autostart shim")
        && !header.contains("# opencodex unix codex shim revision 4")
    {
        return Err("obsolete Codex shim cannot bypass the local TypeScript runtime".into());
    }
    Ok((real, header.contains("# opencodex codex autostart shim")))
}

#[cfg(target_os = "macos")]
fn verify_bundle(selected: &Path, real: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    fn outer_app(path: &Path) -> Option<&Path> {
        path.ancestors()
            .filter(|p| {
                p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
            })
            .last()
    }
    let lexical = std::path::absolute(selected).map_err(|e| e.to_string())?;
    let Some(root) = outer_app(real).or_else(|| outer_app(&lexical)) else {
        return Ok(());
    };
    let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
    for candidate in [Some(root.as_path()), outer_app(&lexical)]
        .into_iter()
        .flatten()
    {
        if !real.starts_with(
            fs::canonicalize(candidate)
                .map_err(|e| e.to_string())?
                .join("Contents"),
        ) {
            return Err("Codex executable escapes the selected app bundle".into());
        }
    }
    let admin = Command::new("/usr/bin/dscl")
        .args([".", "-read", "/Groups/admin", "PrimaryGroupID"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split_whitespace().last()?.parse::<u32>().ok());
    // SAFETY: geteuid takes no arguments.
    let uid = unsafe { libc::geteuid() };
    for path in real.ancestors() {
        let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        let ancestor = !path.starts_with(&root);
        let privileged = ancestor
            && (m.mode() & 0o1000 != 0
                || (m.uid() == 0 && m.mode() & 2 == 0 && Some(m.gid()) == admin));
        if (!m.is_dir() && path != real)
            || (m.uid() != uid && m.uid() != 0)
            || (m.mode() & 0o022 != 0 && !privileged)
        {
            return Err("unsafe Codex app-bundle path".into());
        }
    }
    for target in [root.as_path(), real] {
        let status = Command::new("/usr/bin/codesign")
            .args([
                "--verify",
                "--strict",
                "-R",
                "anchor apple generic and certificate leaf[subject.OU] = \"2DC432GLL2\"",
            ])
            .arg(target)
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("Codex app signature verification failed".into());
        }
    }
    Ok(())
}

pub(crate) fn launch(home: &Path, args: &[String]) -> Result<(), String> {
    let (exe, shim) = executable()?;
    let mut cmd = Command::new(exe);
    cmd.args(args);
    if shim {
        cmd.env("OCX_SHIM_BYPASS", "1");
    }
    for (key, _) in env::vars_os() {
        if key
            .to_string_lossy()
            .eq_ignore_ascii_case("OPENCODEX_ADMIN_AUTH_TOKEN")
        {
            cmd.env_remove(key);
        }
    }
    if !fast(args) {
        match fs::read_to_string(platform::resolve_codex_home().join("config.toml")) {
            Ok(content) => match managed_url(&content) {
                Ok(Some(url)) => match ensure(home, &url) {
                    Ok(()) => {
                        if env::var_os("OPENCODEX_API_AUTH_TOKEN").is_none() {
                            cmd.env("OPENCODEX_API_AUTH_TOKEN", "opencodex-local");
                        }
                    }
                    Err(e) => eprintln!("Codex proxy could not be verified: {e}"),
                },
                Err(e) => eprintln!("{e}"),
                Ok(None) => {}
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => eprintln!("Codex routing could not be read: {e}"),
        }
    }
    Err(format!("could not launch Codex: {}", cmd.exec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn injected_route_requires_root_and_adjacent_marker() {
        let marker = toml_surgeon::OCX_ROUTING_MARKER_LINE;
        let url = "http://127.0.0.1:10100/v1";
        let line = format!("openai_base_url = '{url}'");
        assert_eq!(
            managed_url(&format!("{marker}\n{line}"))
                .unwrap()
                .as_deref(),
            Some(url)
        );
        assert_eq!(managed_url(&line).unwrap(), None);
        assert_eq!(
            managed_url(&format!("s='''\n{marker}\n{line}\n'''\n{line}")).unwrap(),
            None
        );
    }
    #[test]
    fn fast_path_skips_option_values() {
        let f = |v: &[&str]| fast(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(f(&["-m", "other", "app-server"]));
        assert!(!f(&["-m", "app-server", "exec"]));
        assert!(!f(&["--", "--help"]));
    }
}
