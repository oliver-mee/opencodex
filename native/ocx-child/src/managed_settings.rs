//! Resolve a managed Child's settings without advertising a fetch as an apply.
use crate::codex_settings::{HomeCodexSettingsDocument, parse_home_codex_settings_document};
use crate::{catalog_sync, journal, relay::UpstreamError};
use chrono::{DateTime, SecondsFormat};
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use std::path::Path;

const RECORD: &str = "link/home-codex-settings.json";
pub(super) const LIMIT: u64 = 64 * 1024;

pub(super) struct Record {
    pub applied_ms: i64,
    fetched_at: String,
    pub document: HomeCodexSettingsDocument,
}

pub(super) fn record(home: &Path, link: &str) -> Option<Record> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Stored<'a> {
        link_id: String,
        fetched_at: String,
        applied_at: Option<Value>,
        #[serde(borrow)]
        document: &'a RawValue,
    }
    let bytes = catalog_sync::read(&home.join(RECORD), LIMIT).ok()??;
    let r: Stored = serde_json::from_slice(&bytes).ok()?;
    if r.link_id != link {
        return None;
    }
    let fetched = DateTime::parse_from_rfc3339(&r.fetched_at).ok()?;
    let applied = r
        .applied_at
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|s| {
            let d = DateTime::parse_from_rfc3339(s).ok()?;
            (d.to_utc().to_rfc3339_opts(SecondsFormat::Millis, true) == s).then_some(d)
        })
        .unwrap_or(fetched);
    Some(Record {
        applied_ms: applied.timestamp_millis(),
        fetched_at: r.fetched_at,
        document: parse_home_codex_settings_document(r.document.get().as_bytes())?,
    })
}

#[derive(Serialize)]
#[serde(
    tag = "source",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub(super) enum Source {
    Home {
        document: HomeCodexSettingsDocument,
        fetched_at: String,
    },
    Cached {
        document: HomeCodexSettingsDocument,
        fetched_at: String,
        reason: String,
    },
    Local {
        reason: String,
    },
}

pub(super) enum Fetch {
    Fresh(HomeCodexSettingsDocument, String),
    Unsupported,
    Failed(String),
}

impl Fetch {
    pub fn from_response(response: Result<(u16, Vec<u8>), UpstreamError>) -> Self {
        match response {
            Ok((404, _)) => Self::Unsupported,
            Ok((status, bytes)) if (200..300).contains(&status) => {
                parse_home_codex_settings_document(&bytes)
                    .map(|doc| {
                        Self::Fresh(
                            doc,
                            DateTime::<chrono::Utc>::from(std::time::SystemTime::now())
                                .to_rfc3339_opts(SecondsFormat::Millis, true),
                        )
                    })
                    .unwrap_or_else(|| {
                        Self::Failed("the Home returned an unreadable settings document".into())
                    })
            }
            Ok((status, _)) => Self::Failed(format!("the Home answered HTTP {status}")),
            Err(UpstreamError::ResponseBodyTooLarge) => {
                Self::Failed("the Home's settings exceeded the allowed size".into())
            }
            Err(UpstreamError::RelayAuthFailed(reason)) => {
                Self::Failed(if reason == "preflight returned status 404" {
                    "link relay authentication unavailable; upgrade the Home and Child or re-link"
                        .into()
                } else {
                    "link relay authentication failed".into()
                })
            }
            Err(UpstreamError::BadUpstreamResponse(_)) => {
                Self::Failed("the Home returned an unreadable settings document".into())
            }
            Err(_) => Self::Failed("the Home is unreachable".into()),
        }
    }

    // Caller holds the Link apply, lifecycle and config locks and has rechecked
    // runtime/connection identity since the fetch. Only a 404 withdraws a receipt.
    pub fn resolve(self, home: &Path, link: &str) -> Result<Source, String> {
        match self {
            Self::Fresh(document, fetched_at) => Ok(Source::Home {
                document,
                fetched_at,
            }),
            Self::Unsupported => {
                journal::remove_optional_file(&home.join(RECORD))?;
                Ok(Source::Local {
                    reason: "the Home does not publish Codex settings; upgrade the Home".into(),
                })
            }
            Self::Failed(reason) => Ok(match record(home, link) {
                Some(r) => Source::Cached {
                    document: r.document,
                    fetched_at: r.fetched_at,
                    reason,
                },
                None => Source::Local { reason },
            }),
        }
    }
}

/// The same local knobs the stock injector reads when Home has no settings document.
pub(super) fn local_settings(
    home: &Path,
) -> Result<crate::codex_settings::HomeCodexSettings, String> {
    decode_settings(crate::managed_link::read_config(home)?)
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Local {
    fast_mode: Value,
    multi_agent_mode: Value,
    web_search_sidecar: Value,
    sync_codex_subagent_defaults: Value,
    injection_model: Value,
    injection_effort: Value,
}

pub(super) fn decode_settings(
    local: Local,
) -> Result<crate::codex_settings::HomeCodexSettings, String> {
    use crate::codex_settings::{HomeCodexSettings, SubagentDefaults};
    let subagent_defaults = local
        .injection_model
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && local.sync_codex_subagent_defaults == true)
        .map(|model| SubagentDefaults {
            model: model.into(),
            reasoning_effort: local
                .injection_effort
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        });
    let settings = HomeCodexSettings {
        fast_mode: local.fast_mode.as_bool(),
        multi_agent_mode: local
            .multi_agent_mode
            .as_str()
            .filter(|s| matches!(*s, "v1" | "default" | "v2" | "v2-plaintext"))
            .map(str::to_owned),
        web_search_sidecar_enabled: local.web_search_sidecar["enabled"] != false,
        subagent_defaults,
    };
    if !settings.validate() {
        return Err("invalid local Codex settings".into());
    }
    Ok(settings)
}
