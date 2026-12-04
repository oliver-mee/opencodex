//! Inspect the SSH host key offered to a joining Child before trusting the Home.
mod enrollment;
use crate::{managed_link, platform};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::{fs::DirBuilderExt, process::CommandExt},
    },
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct ProbeDir(PathBuf);
impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("known_hosts"));
        let _ = fs::remove_file(self.0.join("previous-known-hosts"));
        let _ = fs::remove_dir(&self.0);
    }
}

struct OfferedKey {
    key_type: String,
    fingerprint: String,
    directory: ProbeDir,
}

fn probe(alias: &str, mut ssh: Command) -> Result<OfferedKey, String> {
    if !managed_link::valid_alias(alias) {
        return Err("invalid SSH host alias".into());
    }
    let path = std::env::temp_dir().join(format!("ocx-join-{}", platform::random_hex(16)?));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|e| e.to_string())?;
    let directory = ProbeDir(path);
    let known = directory.0.join("known_hosts");
    let marker = run_ssh(alias, &known, true, &mut ssh, "echo ocx-link-probe")?.success()?;
    if marker.trim() != "ocx-link-probe" {
        return Err("SSH host did not echo the probe marker".into());
    }
    let file = platform::open_regular_key_file(&known)?;
    let mut line = String::new();
    file.take(16385)
        .read_to_string(&mut line)
        .map_err(|e| e.to_string())?;
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    if line.len() > 16384 || fields.len() != 3 || !fields[0].eq_ignore_ascii_case(alias) {
        return Err("SSH probe did not return one key for the requested alias".into());
    }
    let blob = STANDARD
        .decode(fields[2])
        .map_err(|_| "invalid SSH public key")?;
    let key_type = fields[1];
    if key_type.is_empty()
        || key_type.len() > 128
        || !key_type.bytes().all(|b| b.is_ascii_graphic())
        || blob.get(..4) != Some(&(key_type.len() as u32).to_be_bytes())
        || blob.get(4..4 + key_type.len()) != Some(key_type.as_bytes())
        || blob.len() == 4 + key_type.len()
    {
        return Err("invalid SSH public key type".into());
    }
    Ok(OfferedKey {
        key_type: key_type.to_owned(),
        directory,
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob))),
    })
}

struct Reply {
    status: std::process::ExitStatus,
    stdout: platform::SecretString,
    stderr: platform::SecretString,
}
impl Reply {
    fn success(self) -> Result<platform::SecretString, String> {
        if self.status.success() {
            Ok(self.stdout)
        } else {
            Err("remote SSH command failed".into())
        }
    }
    fn unsupported_clients(&self) -> bool {
        self.status.code() == Some(2)
            && self.stdout.trim().is_empty()
            && self.stderr.lines().any(|line| {
                let line = line.strip_prefix("Error: ").unwrap_or(line);
                line.strip_prefix("Unexpected argument(s): --clients")
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
            })
    }
}
fn run_ssh(
    alias: &str,
    known: &std::path::Path,
    first_contact: bool,
    ssh: &mut Command,
    remote_command: &str,
) -> Result<Reply, String> {
    let options = super::common_options(alias, known, first_contact).map_err(|e| e.to_string())?;
    let mut child = ssh
        .arg("-T")
        .args(options)
        .args(["-o", "ClearAllForwardings=yes", "--", alias, remote_command])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("starting SSH probe: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            result => {
                // The dedicated process group also covers an SSH proxy command.
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.wait();
                return Err(result
                    .err()
                    .unwrap_or(io::ErrorKind::TimedOut.into())
                    .to_string());
            }
        }
    };
    Ok(Reply {
        status,
        stdout: pipe_output(child.stdout.take().unwrap())?,
        stderr: pipe_output(child.stderr.take().unwrap())?,
    })
}
fn pipe_output(output: impl AsRawFd + Read) -> Result<platform::SecretString, String> {
    // A proxy helper could inherit the pipe. Only consume bytes already available after ssh exits.
    let fd = output.as_raw_fd();
    // SAFETY: fd is an open read-only pipe held by output.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut stdout = String::new();
    output
        .take(4097)
        .read_to_string(&mut stdout)
        .map_err(|_| "invalid SSH probe response")?;
    if stdout.len() > 4096 {
        return Err("SSH command output exceeds its limit".into());
    }
    Ok(stdout.into())
}

// Use the same executable discovery as Stock Home. The resolver runs only on the remote host.
fn confirmed_version(
    alias: &str,
    key: &OfferedKey,
    expected: &str,
    mut ssh: Command,
) -> Result<String, String> {
    if key.fingerprint != expected {
        return Err("SSH host fingerprint differs from the expected fingerprint".into());
    }
    let output = home_command(alias, key, &mut ssh, &["--version"])?.success()?;
    parse_version(&output)
}

fn home_command(
    alias: &str,
    key: &OfferedKey,
    ssh: &mut Command,
    args: &[&str],
) -> Result<Reply, String> {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let mut remote = format!("sh -c {} ocx", quote(include_str!("home-ocx.sh")));
    for arg in args {
        remote.push(' ');
        remote.push_str(&quote(arg));
    }
    run_ssh(
        alias,
        &key.directory.0.join("known_hosts"),
        false,
        ssh,
        &remote,
    )
}

fn parse_version(output: &str) -> Result<String, String> {
    let pattern = regex_lite::Regex::new(r"^opencodex ([0-9]{1,9})\.([0-9]{1,9})\.([0-9]{1,9})(-[0-9A-Za-z.-]{1,64})?(\+[0-9A-Za-z.-]{1,64})?(?:\s|$)").unwrap();
    let line = output.trim().lines().next().unwrap_or("");
    let m = pattern
        .captures(line)
        .ok_or("Home did not report an OpenCodex version")?;
    let parts = [1, 2, 3].map(|i| m[i].parse::<u32>().unwrap());
    if parts < [2, 66, 0] {
        return Err("Home OpenCodex must support Remote Link (2.66.0 or later)".into());
    }
    Ok(m.get(0)
        .unwrap()
        .as_str()
        .trim()
        .trim_start_matches("opencodex ")
        .into())
}

pub(crate) fn command(args: &[&str]) -> u8 {
    let Some((alias, flags)) = args.split_first() else {
        return usage();
    };
    let (mut first_contact, mut json, mut expected) = (false, false, None);
    let mut clients = None;
    let mut it = flags.iter().copied();
    while let Some(flag) = it.next() {
        match flag {
            "--probe" if !first_contact => first_contact = true,
            "--json" if !json => json = true,
            "--expect-fingerprint" if expected.is_none() => {
                let Some(fp) = it
                    .next()
                    .filter(|fp| fp.starts_with("SHA256:") && fp.len() == 50)
                else {
                    return usage();
                };
                expected = Some(fp);
            }
            "--clients" if clients.is_none() => {
                let Some(raw) = it.next() else {
                    return usage();
                };
                let mut list = Vec::new();
                for id in raw.split(',') {
                    if !crate::route_intent::CLIENTS.contains(&id) || list.iter().any(|s| s == id) {
                        return usage();
                    }
                    list.push(id.to_owned());
                }
                clients = Some(list);
            }
            _ => return usage(),
        }
    }
    if (!first_contact && expected.is_none()) || (first_contact && clients.is_some()) {
        return usage();
    }
    match probe(alias, super::ssh_command()) {
        Ok(key) => {
            let mut row = serde_json::json!({"alias":alias,"keyType":key.key_type,"fingerprint":key.fingerprint});
            if let Some(expected) = expected {
                match confirmed_version(alias, &key, expected, super::ssh_command()) {
                    Ok(version) => row["ocxVersion"] = version.into(),
                    Err(e) => {
                        eprintln!("{e}");
                        return 1;
                    }
                }
            }
            if !first_contact {
                match enrollment::join(
                    &platform::resolve_opencodex_home(),
                    alias,
                    &key,
                    clients.as_deref(),
                ) {
                    Ok(link) => {
                        if json {
                            println!("{}", serde_json::json!({"alias":alias,"linkId":link}));
                        } else {
                            println!("Connected to {alias} via Remote Link {link}");
                        }
                        return 0;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return 1;
                    }
                }
            }
            if json {
                println!("{row}");
            } else {
                print!("{alias} {} {}", key.key_type, key.fingerprint);
                if let Some(v) = row["ocxVersion"].as_str() {
                    print!(" opencodex {v}");
                }
                println!();
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn usage() -> u8 {
    eprintln!(
        "Usage: ocx link join ALIAS --probe [--expect-fingerprint SHA256:…] [--json]\n       ocx link join ALIAS --expect-fingerprint SHA256:… [--clients LIST] [--json]"
    );
    2
}

#[cfg(test)]
pub(super) fn verify_probe(home: &std::path::Path) {
    let known = home.join("link/known_hosts");
    let before = fs::read(&known).unwrap();
    let expected = Command::new("/usr/bin/ssh-keygen")
        .args(["-E", "sha256", "-lf"])
        .arg(home.join("host.pub"))
        .output()
        .unwrap();
    assert!(expected.status.success());
    for alias in ["fixture", "untrusted"] {
        let mut ssh = Command::new("/usr/bin/ssh");
        ssh.arg("-F").arg(home.join("config"));
        let key = probe(alias, ssh).unwrap();
        assert_eq!(
            confirmed_version(alias, &key, "wrong", Command::new("/nonexistent")).unwrap_err(),
            "SSH host fingerprint differs from the expected fingerprint"
        );
        assert_eq!(key.key_type, "ssh-ed25519");
        assert_eq!(
            Some(key.fingerprint.as_str()),
            std::str::from_utf8(&expected.stdout)
                .unwrap()
                .split_whitespace()
                .nth(1)
        );
    }
    let mut restricted = Command::new("/usr/bin/ssh");
    restricted.arg("-F").arg(home.join("config"));
    assert_eq!(
        probe("restricted", restricted).err().as_deref(),
        Some("SSH host did not echo the probe marker")
    );
    assert_eq!(fs::read(known).unwrap(), before);
}

#[cfg(test)]
mod tests {
    use super::parse_version;
    #[test]
    fn matches_home_version_admission() {
        for (line, version) in [
            ("opencodex 2.66.0", "2.66.0"),
            (
                "opencodex 3.0.0-pre.1+feature.2 (full)",
                "3.0.0-pre.1+feature.2",
            ),
        ] {
            assert_eq!(parse_version(line).unwrap(), version);
        }
        for invalid in [
            "opencodex 2.65.99",
            "ocx 3.0.0",
            "warning\nopencodex 3.0.0",
            "opencodex 3.0.0/invalid",
        ] {
            assert!(parse_version(invalid).is_err(), "{invalid}");
        }
    }
}
