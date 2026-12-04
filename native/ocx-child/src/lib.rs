#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(unix)]
mod aside_profiles;
#[cfg(unix)]
mod claude;
#[cfg(unix)]
mod claude_agents;
#[cfg(unix)]
mod claude_context;
#[cfg(unix)]
mod claude_native;
pub mod cli;
#[cfg(unix)]
mod client_export;
mod client_readiness;
pub mod codex_home;
#[cfg(unix)]
mod codex_launcher;
pub mod codex_settings;
pub mod daemon;
#[cfg(unix)]
mod foreground_owner;
pub mod http_wire;
#[cfg(unix)]
mod integration_history;
mod integration_json;
pub mod journal;
#[cfg(target_os = "macos")]
mod launchd;
#[cfg(unix)]
mod link_capture;
#[cfg(unix)]
mod link_diagnostics;
pub mod link_ws;
pub mod link_ws_advert;
pub mod link_ws_frame;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod listener_owner;
pub mod managed_cli;
#[cfg(unix)]
mod managed_enroll;
mod managed_link;
#[cfg(unix)]
mod managed_start;
#[cfg(unix)]
mod managed_sync;
mod management_read;
mod model_output_limits;
mod model_roster;
#[cfg(unix)]
mod mutation_lock;
mod opencode;
mod opencode_integration;
pub mod parity;
pub mod platform;
pub mod relay;
pub mod relay_auth;
mod request_compression;
mod route_cli;
#[cfg(unix)]
mod route_installation;
mod route_intent;
pub mod routes;
mod runtime_health;
#[cfg(unix)]
mod service_owner;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub mod ssh_tunnel;
pub mod state;
pub mod test_hooks;
pub mod toml_surgeon;

/// OpenCodex wire/CLI protocol version reported by `ocx-child --version` and peer headers.
/// Kept >= 2.93.0 so Home enrollment (`>= 2.66.0`) and `ocx sync` fan-out (`>= 2.93.0`) accept it,
/// while decoupled from the crate's own `0.1.0` Cargo version.
pub const OCX_PROTOCOL_COMPAT_VERSION: &str = "2.98.0";
pub const DEFAULT_LISTEN_PORT: u16 = 10100;

#[cfg(unix)]
mod catalog_status;

#[cfg(unix)]
mod catalog_sync;
#[cfg(unix)]
mod disconnect_catalog;
#[cfg(unix)]
mod managed_disconnect;
#[cfg(unix)]
mod native_intent;

#[cfg(unix)]
mod catalog_cache;

#[cfg(unix)]
mod managed_settings;

#[cfg(unix)]
mod managed_journal;

#[cfg(unix)]
mod config_write_lock;

#[cfg(unix)]
mod journal_fields;
