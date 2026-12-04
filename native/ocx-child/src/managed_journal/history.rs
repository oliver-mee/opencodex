//! Resolve the same POSIX thread store and backup name stock uses before removing a route.
use crate::{catalog_sync, platform};
use rusqlite::{Connection, Error, ErrorCode, OpenFlags};
use serde_json::Value;
use std::{
    env,
    path::{Component, Path, PathBuf},
};

fn absolute(path: &Path) -> Result<PathBuf, String> {
    let mut result = PathBuf::new();
    for part in std::path::absolute(path)
        .map_err(|e| e.to_string())?
        .components()
    {
        match part {
            Component::ParentDir => {
                result.pop();
            }
            _ => result.push(part.as_os_str()),
        }
    }
    Ok(result)
}

pub(super) struct History {
    db: PathBuf,
    manifest: PathBuf,
}
impl History {
    pub(super) fn resolve(
        home: &Path,
        codex: &Path,
        setting: Option<&str>,
    ) -> Result<Self, String> {
        let value = env::var("CODEX_SQLITE_HOME").unwrap_or_default();
        let raw = setting.unwrap_or(value.trim());
        let root = if raw.is_empty() {
            codex.into()
        } else if raw == "~" {
            platform::resolve_user_home()
        } else if let Some(s) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
            platform::resolve_user_home().join(s)
        } else {
            PathBuf::from(raw)
        };
        let db = absolute(&root.join("state_5.sqlite"))?;
        let hash = platform::sha256_hex(db.as_os_str().as_encoded_bytes());
        Ok(Self {
            db,
            manifest: home.join(format!("codex-history-backup-{}.json", &hash[..16])),
        })
    }

    pub(super) fn needs_provider(&self) -> Result<bool, String> {
        if let Some(bytes) = catalog_sync::read(&self.manifest, 64 * 1024 * 1024)? {
            let v: Value =
                serde_json::from_slice(&bytes).map_err(|_| "invalid Codex history manifest")?;
            if !matches!(v["version"].as_u64(), Some(1 | 2))
                || !v["stateDbPath"]
                    .as_str()
                    .is_some_and(|s| absolute(Path::new(s)).ok().as_ref() == Some(&self.db))
                || !v["entries"].as_object().is_some_and(|m| m.is_empty())
            {
                return Err("Codex conversation history manifest requires reconciliation".into());
            }
        }
        if super::proven_absent(&self.db) {
            return Ok(false);
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY;
        let any = |db: Connection| {
            let rows = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM threads WHERE model_provider='opencodex')",
                [],
                |r| r.get::<_, bool>(0),
            )?;
            let native_writer = db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('threads') WHERE name='history_mode')",[],|r|r.get::<_,bool>(0))?;
            Ok((rows, native_writer))
        };
        let rows = match Connection::open_with_flags(&self.db, flags).and_then(any) {
            Err(Error::SqliteFailure(err, _))
                if err.code == ErrorCode::CannotOpen
                    && ["-wal", "-shm"].iter().all(|suffix| {
                        super::proven_absent(Path::new(&format!("{}{suffix}", self.db.display())))
                    }) =>
            {
                let mut url = url::Url::from_file_path(&self.db)
                    .map_err(|_| "invalid Codex state database path")?;
                url.set_query(Some("immutable=1"));
                Connection::open_with_flags(url.as_str(), flags | OpenFlags::SQLITE_OPEN_URI)
                    .and_then(any)
            }
            result => result,
        }
        .map_err(|_| "Codex conversation history preflight unavailable")?;
        if rows == (true, false) {
            return Err(
                "Codex route restore requires preserving routed conversation history".into(),
            );
        }
        Ok(rows.0)
    }

    pub(super) fn verify(&self, retain: bool) -> Result<(), String> {
        if self.needs_provider()? && !retain {
            return Err("Codex history changed during route restore".into());
        }
        Ok(())
    }
}
