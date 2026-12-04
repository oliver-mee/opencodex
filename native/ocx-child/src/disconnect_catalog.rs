//! Catalog ownership during a stock-format disconnect, including retry after a lost receipt write.
use crate::managed_link::CatalogAfter;
use crate::{catalog_sync, platform};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::Path;

const CHANGED: &str = "client_catalog_ownership_changed";
const AFTER_CHANGED: &str = "client_catalog_changed_during_disconnect";

fn read(path: &Path) -> Result<Option<String>, String> {
    Ok(
        catalog_sync::read(path, catalog_sync::MAX_BYTES)?.map(|s| match String::from_utf8(s) {
            Ok(text) => text,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        }),
    )
}

fn after(body: Option<&str>) -> CatalogAfter {
    match body {
        Some(text) => CatalogAfter::File {
            fingerprint: platform::sha256_hex(text.as_bytes()),
        },
        None => CatalogAfter::Absent {},
    }
}

pub(crate) fn verify(path: &Path, recorded: &CatalogAfter) -> Result<(), String> {
    if &after(read(path)?.as_deref()) == recorded {
        Ok(())
    } else {
        Err(AFTER_CHANGED.into())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CatalogOwnership {
    catalog_fingerprint: Option<String>,
    prior_catalog: Option<String>,
}

enum Change {
    Preserve,
    Replace(String),
    Remove,
}

impl CatalogOwnership {
    fn change(&self, body: Option<&str>, keep: bool) -> Result<Change, String> {
        let Some(body) = body.filter(|_| !keep) else {
            return Ok(Change::Preserve);
        };
        let prior = self
            .prior_catalog
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|encoded| {
                STANDARD
                    .decode(encoded)
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            })
            .transpose()
            .map_err(|_| "invalid recorded prior catalog")?;
        if prior.as_deref() == Some(body) {
            return Ok(Change::Preserve);
        }
        let fingerprint = URL_SAFE_NO_PAD.encode(Sha256::digest(body.as_bytes()));
        if self.catalog_fingerprint.as_deref() != Some(&fingerprint) {
            return Err(CHANGED.into());
        }
        Ok(match prior {
            Some(text) => Change::Replace(text),
            None => Change::Remove,
        })
    }

    pub(crate) fn preflight(&self, path: &Path, keep: bool) -> Result<(), String> {
        self.change(read(path)?.as_deref(), keep).map(|_| ())
    }

    /// Caller holds both lifecycle and config locks and has revalidated its disconnect receipt.
    pub(crate) fn settle(&self, path: &Path, keep: bool) -> Result<CatalogAfter, String> {
        let current = read(path)?;
        let change = self.change(current.as_deref(), keep)?;
        if matches!(change, Change::Preserve) {
            return Ok(after(current.as_deref()));
        }
        // Stock only replaces a managed catalog when its contents also parse as a JSON object.
        let text = current.as_deref().ok_or(CHANGED)?;
        if !text
            .trim_start_matches([' ', '\n', '\r', '\t'])
            .starts_with('{')
            || serde_json::from_str::<serde::de::IgnoredAny>(text).is_err()
        {
            return Err(CHANGED.into());
        }
        let before = after(Some(text));
        drop(current);
        let expected = match change {
            Change::Replace(ref original) => {
                platform::write_checked_app_file(path, original.as_bytes(), false, || {
                    verify(path, &before)
                })?;
                after(Some(original))
            }
            Change::Remove => {
                verify(path, &before)?;
                crate::journal::remove_optional_file(path)?;
                CatalogAfter::Absent {}
            }
            Change::Preserve => unreachable!(),
        };
        verify(path, &expected)?;
        Ok(expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn catalog_disconnect_and_retry() {
        let root = std::env::temp_dir().join(platform::random_hex(16).unwrap());
        fs::create_dir(&root).unwrap();
        let target = root.join("opencodex-catalog.json");
        let remote = "{\"models\":[]}\n";
        let original = "{ \"mine\" : \"★\" }\r\n";
        let foreign = "user edit";
        let mut owner = CatalogOwnership {
            catalog_fingerprint: Some(URL_SAFE_NO_PAD.encode(Sha256::digest(remote))),
            prior_catalog: Some(STANDARD.encode(original)),
        };
        assert_eq!(
            owner.settle(&target, false).unwrap(),
            CatalogAfter::Absent {}
        );
        fs::write(&target, remote).unwrap();
        owner.preflight(&target, false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), remote);
        let restored = owner.settle(&target, false).unwrap();
        assert_eq!(restored, after(Some(original)));
        assert_eq!(fs::read_to_string(&target).unwrap(), original);
        // Crash between restoring the file and persisting catalogAfter.
        assert_eq!(owner.settle(&target, false).unwrap(), restored);
        fs::write(&target, foreign).unwrap();
        assert_eq!(verify(&target, &restored).unwrap_err(), AFTER_CHANGED);
        assert_eq!(owner.preflight(&target, false).unwrap_err(), CHANGED);
        assert_eq!(owner.settle(&target, false).unwrap_err(), CHANGED);
        assert_eq!(owner.settle(&target, true).unwrap(), after(Some(foreign)));
        assert_eq!(fs::read_to_string(&target).unwrap(), foreign);
        for prior in [None, Some(String::new())] {
            owner.prior_catalog = prior;
            fs::write(&target, remote).unwrap();
            assert_eq!(
                owner.settle(&target, false).unwrap(),
                CatalogAfter::Absent {}
            );
            assert!(!target.exists());
            assert_eq!(
                owner.settle(&target, false).unwrap(),
                CatalogAfter::Absent {}
            );
        }
        for bad in ["garbage", "[1,2]", "{1}", "{\"valid\":truX}"] {
            fs::write(&target, bad).unwrap();
            owner.catalog_fingerprint = Some(URL_SAFE_NO_PAD.encode(Sha256::digest(bad)));
            assert_eq!(owner.settle(&target, false).unwrap_err(), CHANGED);
            assert_eq!(fs::read_to_string(&target).unwrap(), bad);
        }
        fs::remove_dir_all(root).unwrap();
    }
}
