//! Each spawn belongs to a single capture window. Only sanitized records enter the batch.
use super::{control, owned, redact};
use crate::platform::now_epoch_ms;
use serde::Serialize;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

#[derive(Serialize)]
struct Event {
    at: u64,
    tunnel: &'static str,
    #[serde(rename = "linkId")]
    link_id: String,
    level: &'static str,
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
}
pub(crate) struct Writer {
    dir: PathBuf,
    start: u64,
    link: String,
    queue: Vec<Event>,
    dropped: u64,
    full: bool,
}
impl Writer {
    pub(crate) fn open(home: &Path, link: &str) -> Option<Self> {
        let dir = home.join("link/ssh-capture");
        let now = now_epoch_ms();
        if !crate::relay_auth::is_valid_link_id(link)
            || !dir.exists()
            || !super::run(home, "retain", 0, now).ok()?.enabled
        {
            return None;
        }
        let c = control(&dir.join("control.json"), now)?;
        Some(Self {
            dir,
            start: c.started_at,
            link: link.into(),
            queue: vec![],
            dropped: 0,
            full: false,
        })
    }
    pub(crate) fn push(&mut self, line: &str) -> bool {
        let safe = redact::sanitize(line);
        let classify = safe.level == "error";
        if self.full {
            return classify;
        }
        if safe.event == "unrecognized"
            && let Some(last) = self.queue.last_mut()
            && last.event == safe.event
        {
            last.count = Some(last.count.unwrap_or(1) + 1);
            return classify;
        }
        if self.queue.len() >= 512 {
            self.dropped += 1;
            if classify && let Some(i) = self.queue.iter().position(|r| r.level != "error") {
                self.queue.remove(i);
            } else {
                return classify;
            }
        }
        self.queue.push(Event {
            at: now_epoch_ms(),
            tunnel: "child",
            link_id: self.link.clone(),
            level: safe.level,
            event: safe.event,
            text: safe.text,
            count: None,
        });
        classify
    }
    pub(crate) fn flush(&mut self) {
        if !self.queue.is_empty() {
            let _ = self.append();
            self.queue.clear();
            self.dropped = 0;
        }
    }
    fn append(&mut self) -> io::Result<()> {
        let lock = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.dir)?;
        let meta = lock.metadata()?;
        // SAFETY: the directory descriptor remains live while the batch is appended.
        if !owned(&meta)
            || meta.mode() & 0o077 != 0
            || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Ok(());
        }
        let now = now_epoch_ms();
        if control(&self.dir.join("control.json"), now).is_none_or(|c| c.started_at != self.start) {
            return Ok(());
        }
        let path = self.dir.join(format!("ssh-{}.jsonl", self.start));
        let mut file = fs::OpenOptions::new()
            .append(true)
            .read(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || !owned(&meta) || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
            return Ok(());
        }
        const LIMIT: u64 = 1_048_576;
        let size = meta.len();
        let mut tail = [0; 128];
        let n = file.read_at(&mut tail, size.saturating_sub(128))?;
        if tail[..n]
            .windows(b"\"event\":\"capture_truncated\"".len())
            .any(|w| w == b"\"event\":\"capture_truncated\"")
        {
            self.full = true;
            return Ok(());
        }
        let mut batch = Vec::new();
        let mut add = |line: Vec<u8>| {
            if size + batch.len() as u64 + line.len() as u64 + 1 > LIMIT - 128 {
                return false;
            }
            batch.extend(line);
            batch.push(b'\n');
            true
        };
        self.full = false;
        for event in &self.queue {
            if !add(serde_json::to_vec(event)?) {
                self.full = true;
                break;
            }
        }
        if !self.full && self.dropped > 0 {
            self.full = !add(serde_json::to_vec(
                &serde_json::json!({"at":now,"tunnel":"child","event":"queue_overflow","dropped":self.dropped}),
            )?);
        }
        if self.full {
            let end = format!("{{\"at\":{now},\"event\":\"capture_truncated\"}}\n");
            if size + batch.len() as u64 + end.len() as u64 <= LIMIT {
                batch.extend(end.as_bytes());
            }
        }
        file.write_all(&batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caps_files_and_refuses_redirected_or_replaced_windows() {
        let home = std::env::temp_dir().join(format!(
            "ocx-capture-output-{}",
            crate::platform::random_hex(12).unwrap()
        ));
        let now = now_epoch_ms();
        super::super::run(&home, "start", 1, now).unwrap();
        let dir = home.join("link/ssh-capture");
        let path = dir.join(format!("ssh-{now}.jsonl"));
        let mut w = Writer::open(&home, "lnk_0123456789abcdef").unwrap();
        let append = |w: &mut Writer| {
            w.push("debug1: Remote: private server message");
            w.flush();
        };
        let other = home.join("personal");
        fs::write(&other, b"untouched").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        append(&mut w);
        fs::remove_file(&path).unwrap();
        fs::hard_link(&other, &path).unwrap();
        append(&mut w);
        assert_eq!(fs::read(&other).unwrap(), b"untouched");
        fs::remove_file(&path).unwrap();
        append(&mut w);
        let bytes = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("private server message"));
        assert!(!bytes.is_empty());
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(1_048_576 - 128).unwrap();
        append(&mut w);
        let capped = fs::read(&path).unwrap();
        assert!(capped.ends_with(b"\"event\":\"capture_truncated\"}\n"));
        assert!(capped.len() <= 1_048_576);
        let mut w = Writer::open(&home, "lnk_0123456789abcdef").unwrap();
        append(&mut w);
        assert_eq!(fs::metadata(&path).unwrap().len(), capped.len() as u64);
        fs::remove_file(&path).unwrap();
        let mut w = Writer::open(&home, "lnk_0123456789abcdef").unwrap();
        super::super::run(&home, "stop", 1, now).unwrap();
        super::super::run(&home, "start", 1, now + 1).unwrap();
        append(&mut w);
        assert!(!path.exists());
        fs::remove_dir_all(home).unwrap();
    }
}
