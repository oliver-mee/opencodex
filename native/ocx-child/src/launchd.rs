//! Restart the logged-in user's existing LaunchAgent after its authenticated relay has drained.
mod install;
use crate::runtime_health::{self, Health};
pub(crate) use install::{Action, command, status_command};
use std::{
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

fn run(args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("/bin/launchctl")
        .args(args)
        .output()
        .map_err(|_| "could not run launchctl".into())
}

fn printed_arguments_match(text: &str, args: &[String]) -> bool {
    let actual = text
        .split_once("\n\targuments = {\n")
        .and_then(|(_, s)| s.split_once("\n\t}"))
        .map(|(a, _)| a);
    !args.is_empty()
        && actual.is_some_and(|a| {
            a.lines()
                .map(str::trim)
                .eq(args.iter().flat_map(|s| s.lines()).map(str::trim))
        })
}

#[derive(PartialEq)]
struct Definition {
    path: PathBuf,
    digest: String,
    program: String,
    arguments: String,
}

pub(crate) struct Job {
    target: String,
    definition: Definition,
    pid: u32,
}

fn inspect(target: &str) -> Result<(Definition, Option<u32>), String> {
    let out = run(&["print", target])?;
    if !out.status.success() {
        return Err("LaunchAgent registration unavailable".into());
    }
    let text = std::str::from_utf8(&out.stdout).map_err(|_| "invalid launchctl response")?;
    if text.lines().next() != Some(&format!("{target} = {{")) {
        return Err("launchctl returned another job".into());
    }
    let field = |key| {
        let prefix = format!("\t{key} = ");
        let mut values = text.lines().filter_map(|line| line.strip_prefix(&prefix));
        let first = values.next();
        if values.next().is_some() {
            return Err("ambiguous launchctl response");
        }
        Ok(first)
    };
    if field("type")? != Some("LaunchAgent") {
        return Err("expected a user LaunchAgent".into());
    }
    let path = PathBuf::from(field("path")?.ok_or("LaunchAgent plist unavailable")?);
    if !path.is_absolute() {
        return Err("invalid LaunchAgent plist path".into());
    }
    let bytes =
        crate::catalog_sync::read(&path, 1024 * 1024)?.ok_or("LaunchAgent plist missing")?;
    let program = field("program")?
        .ok_or("LaunchAgent program unavailable")?
        .to_owned();
    let arguments = text
        .split_once("\n\targuments = {\n")
        .and_then(|(_, rest)| rest.split_once("\n\t}"))
        .map(|(args, _)| args)
        .unwrap_or("")
        .to_owned();
    let pid = field("pid")?
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| "invalid LaunchAgent PID")?;
    Ok((
        Definition {
            path,
            digest: crate::platform::sha256_hex(&bytes),
            program,
            arguments,
        },
        pid,
    ))
}

impl Job {
    pub(crate) fn find(pid: u32, recorded_label: Option<&str>) -> Result<Self, String> {
        let label = recorded_label.unwrap_or("com.opencodex.proxy");
        if label.is_empty()
            || label.len() > 255
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("invalid LaunchAgent label".into());
        }
        // SAFETY: geteuid reads the process identity without pointers.
        let uid = unsafe { libc::geteuid() };
        for kind in ["gui", "user"] {
            let target = format!("{kind}/{uid}/{label}");
            if let Ok((definition, Some(actual))) = inspect(&target)
                && actual == pid
            {
                return Ok(Self {
                    target,
                    definition,
                    pid,
                });
            }
        }
        Err("could not verify the relay's LaunchAgent registration".into())
    }

    fn current_pid(&self) -> Result<Option<u32>, String> {
        let (definition, pid) = inspect(&self.target)?;
        if definition != self.definition {
            return Err("LaunchAgent definition changed during restart".into());
        }
        Ok(pid)
    }

    pub(crate) fn verify_owner(&self) -> Result<(), String> {
        if self.current_pid()? != Some(self.pid) {
            return Err("LaunchAgent owner changed before restart".into());
        }
        Ok(())
    }

    pub(crate) fn start_replacement(
        &self,
        home: &Path,
        guard: impl Fn() -> Result<(), String>,
    ) -> Result<Health, String> {
        let deadline = Instant::now() + Duration::from_secs(70);
        let mut requested = false;
        loop {
            guard()?;
            match self.current_pid()? {
                None if !requested => {
                    // Without -k a concurrent launchd replacement is left running.
                    if !run(&["kickstart", &self.target])?.status.success()
                        && self.current_pid()?.is_none()
                    {
                        return Err("launchd could not start the registered relay".into());
                    }
                    requested = true;
                }
                Some(pid) if pid != self.pid => {
                    if let Ok(health) = runtime_health::observe_until(
                        home,
                        deadline.min(Instant::now() + Duration::from_secs(1)),
                    ) && health.pid == pid
                        && self.current_pid()? == Some(pid)
                    {
                        guard()?;
                        return Ok(health);
                    }
                }
                _ => (),
            }
            if Instant::now() >= deadline {
                return Err("timed out waiting for launchd to replace the relay".into());
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}
