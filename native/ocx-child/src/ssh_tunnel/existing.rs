//! A CLI reader may use the foreground client's SSH process without owning its lifecycle.
use super::{arguments, orphan, supervisor::Supervisor};
use crate::{listener_owner, platform::open_regular_key_file, runtime_health};
use serde::Deserialize;
use std::{
    io::{self, Read},
    net::TcpStream,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Instant,
};

pub trait Connector: Send + Sync {
    fn connect(&self, deadline: Instant) -> io::Result<TcpStream>;
}
impl Connector for Supervisor {
    fn connect(&self, deadline: Instant) -> io::Result<TcpStream> {
        Supervisor::connect(self, deadline)
    }
}

pub(crate) struct Existing {
    home: PathBuf,
    identity: String,
    listen_port: u16,
    link: String,
    argv: Vec<String>,
    port: u16,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Record {
    version: u8,
    link_id: String,
    pid: i32,
    owner_pid: u32,
    argv: Vec<String>,
    start_time: String,
}

impl Record {
    fn read(home: &Path) -> io::Result<Self> {
        let file = open_regular_key_file(&home.join("link/client-tunnel.pid"))
            .map_err(io::Error::other)?;
        let meta = file.metadata()?;
        // SAFETY: geteuid takes no arguments.
        if meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
            || meta.len() > 65536
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        if bytes.len() > 65536 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
    fn matches_args(&self, expected: &[String]) -> bool {
        // OpenSSH may be launched with an explicit client config. The process must
        // also be the live, attested runtime's child and match the entire saved argv.
        let args = match self.argv.as_slice() {
            [ssh, flag, path, args @ ..]
                if ssh == "ssh" && flag == "-F" && Path::new(path).is_absolute() =>
            {
                args
            }
            [ssh, args @ ..] if ssh == "ssh" => args,
            _ => return false,
        };
        args.len() == expected.len()
            && args
                .iter()
                .zip(expected)
                .all(|(a, b)| a == b || (a == "LogLevel=DEBUG1" && b == "LogLevel=ERROR"))
    }
}
impl Existing {
    pub(crate) fn new(
        home: &Path,
        identity: &str,
        listen: u16,
        link: &str,
        alias: &str,
        port: u16,
        peer: u16,
    ) -> io::Result<Self> {
        Ok(Self {
            home: home.into(),
            identity: identity.into(),
            listen_port: listen,
            link: link.into(),
            argv: arguments(alias, &home.join("link/known_hosts"), port, peer)?,
            port,
        })
    }
}
impl Connector for Existing {
    fn connect(&self, deadline: Instant) -> io::Result<TcpStream> {
        let Self {
            home,
            identity,
            listen_port,
            link,
            argv,
            port,
        } = self;
        let owner = runtime_health::tunnel_owner(home, identity, *listen_port, deadline)
            .map_err(io::Error::other)?;
        let r = Record::read(home)?;
        if r.version != 1
            || r.link_id != *link
            || r.pid <= 1
            || r.owner_pid != owner
            || r.start_time.is_empty()
            || !r.matches_args(argv)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let stream = listener_owner::connect_checked(r.pid as u32, *port, deadline, || {
            if orphan::belongs_to(r.pid, &r.argv, &r.start_time, owner) {
                Ok(())
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        })?;
        if Record::read(home)? != r
            || runtime_health::tunnel_owner(home, identity, *listen_port, deadline)
                .map_err(io::Error::other)?
                != owner
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (cfg, current, _) =
            crate::managed_link::foreground_projection(home).map_err(io::Error::other)?;
        if &current != identity || cfg.listen_port != *listen_port || cfg.tunnel_port != *port {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(stream)
    }
}
