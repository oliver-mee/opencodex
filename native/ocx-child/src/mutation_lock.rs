//! Enter the SQLite transactions used by the existing OCX client writers.
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) struct MutationLock {
    _connection: Connection,
}
impl MutationLock {
    /// Outermost lock across a Home read, local materialization, and receipt commit.
    pub(crate) fn link_apply(home: &Path) -> Result<Self, String> {
        let dir = home.join("link");
        crate::platform::ensure_private_dir(&dir)?;
        let dir = fs::canonicalize(dir).map_err(|_| "cannot resolve link directory")?;
        Self::acquire(&dir.join("apply-lock.sqlite"), true, Duration::ZERO)
    }
    pub(crate) fn config(home: &Path) -> Result<Self, String> {
        // SQLite NOFOLLOW checks ancestor components too. macOS exposes /tmp
        // through /private/tmp, and the configured home can also be an alias.
        let directory = fs::canonicalize(home).map_err(|_| "cannot resolve config directory")?;
        Self::acquire(
            &directory.join("config-mutation.sqlite"),
            false,
            Duration::ZERO,
        )
    }
    pub(crate) fn disconnect_attempt() -> Result<Self, String> {
        Self::acquire(
            &Self::runtime_root()?.join("client-disconnect-attempt.sqlite"),
            true,
            Duration::ZERO,
        )
    }
    pub(crate) fn lifecycle() -> Result<Self, String> {
        Self::lifecycle_with_timeout(Duration::ZERO)
    }
    pub(crate) fn lifecycle_with_timeout(timeout: Duration) -> Result<Self, String> {
        Self::acquire(
            &Self::runtime_root()?.join("client-desktop-lifecycle.sqlite"),
            true,
            timeout,
        )
    }
    pub(crate) fn catalog(canonical_home: &Path) -> Result<Self, String> {
        let dir = Self::runtime_root()?.join("catalog-write-locks");
        Self::private_dir(&dir)?;
        let text = canonical_home.to_str().ok_or("invalid Codex home path")?;
        let db = dir.join(format!(
            "{}.sqlite",
            crate::platform::sha256_hex(text.as_bytes())
        ));
        if fs::symlink_metadata(&db).is_ok_and(|m| m.mode() & 0o777 != 0o600) {
            return Err("unsafe catalog lock mode".into());
        }
        Self::acquire(&db, false, Duration::ZERO)
    }
    fn runtime_root() -> Result<PathBuf, String> {
        let tmp = fs::canonicalize("/tmp").map_err(|_| "system temporary directory unavailable")?;
        let meta = fs::metadata(&tmp).map_err(|_| "cannot inspect system temporary directory")?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o1003 != 0o1003 {
            return Err("unsafe system temporary directory".into());
        }
        // SAFETY: geteuid takes no arguments.
        let uid = unsafe { libc::geteuid() };
        let root = tmp.join(format!("opencodex-runtime-v1-{uid}"));
        Self::private_dir(&root)?;
        Ok(root)
    }
    fn private_dir(root: &Path) -> Result<(), String> {
        // SAFETY: geteuid takes no arguments.
        let uid = unsafe { libc::geteuid() };
        match fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return Err("cannot prepare lifecycle directory".into()),
        }
        let meta = fs::symlink_metadata(root).map_err(|_| "cannot inspect lifecycle directory")?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o777 != 0o700 {
            return Err("unsafe lifecycle directory".into());
        }
        Ok(())
    }

    fn acquire(path: &Path, memory_journal: bool, timeout: Duration) -> Result<Self, String> {
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return Err("could not prepare mutation lock".into()),
        }
        let m = fs::symlink_metadata(path).map_err(|_| "mutation lock unavailable")?;
        if !m.is_file() || m.uid() != uid || m.nlink() != 1 {
            return Err("unsafe mutation lock".into());
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let db =
            Connection::open_with_flags(path, flags).map_err(|_| "could not open mutation lock")?;
        db.busy_timeout(timeout)
            .map_err(|_| "could not set mutation lock timeout")?;
        let lock_error = |err: rusqlite::Error, fallback| match err.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                "another writer holds the mutation lock"
            }
            _ => fallback,
        };
        if memory_journal {
            let journal: String = db
                .query_row("PRAGMA journal_mode=MEMORY", [], |r| r.get(0))
                .map_err(|err| lock_error(err, "lifecycle lock journal unavailable"))?;
            if journal != "memory" {
                return Err("lifecycle lock journal unavailable".into());
            }
        }
        db.execute_batch("BEGIN IMMEDIATE")
            .map_err(|err| lock_error(err, "could not begin mutation transaction"))?;
        // No database rows change. Closing rolls back this empty transaction and releases the lock.
        Ok(Self { _connection: db })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_lock_excludes_other_sqlite_writers() {
        let root = std::env::temp_dir().join(crate::platform::random_hex(12).unwrap());
        fs::create_dir(&root).unwrap();
        let first = MutationLock::config(&root).unwrap();
        let other = Connection::open(root.join("config-mutation.sqlite")).unwrap();
        other.busy_timeout(Duration::ZERO).unwrap();
        assert!(other.execute_batch("BEGIN IMMEDIATE").is_err());
        drop(first);
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(MutationLock::config(&root).is_err());
        other.execute_batch("ROLLBACK; BEGIN EXCLUSIVE").unwrap();
        assert_eq!(
            MutationLock::acquire(
                &fs::canonicalize(&root)
                    .unwrap()
                    .join("config-mutation.sqlite"),
                true,
                Duration::ZERO
            )
            .err()
            .as_deref(),
            Some("another writer holds the mutation lock")
        );
        drop(other);
        drop(MutationLock::config(&root).unwrap());
        fs::remove_dir_all(root).unwrap();
    }
}
