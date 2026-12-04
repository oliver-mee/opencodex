# Persistent Rust Remote Link client

This branch extends `ocx-child` with a headless client for long-lived machines. It uses the existing Remote Link protocol and connects to stock OpenCodex Home. The qualification focused on Apple Silicon and covered enrollment, routing, application settings, and macOS LaunchAgent install, restart, and rollback. The existing [Remote Link guide](../../structure/remote-link.md) describes the protocol and managed client behavior.

Build and test from the repository root:

```sh
cargo build --manifest-path native/ocx-child/Cargo.toml --locked --release --bin ocx
cargo test --manifest-path native/ocx-child/Cargo.toml --locked
```

The release executable is `native/ocx-child/target/release/ocx`. Run it with `--help` for the supported commands. Use a disposable profile for initial testing.

## Relay measurements

On Apple Silicon, three paired runs sent 64 synthetic Responses streams per client, with eight concurrent requests and the same loopback Home. The table reports the median across runs. Memory is physical footprint from `vmmap`. The test measured the relay without provider or wide-area latency.

| Metric | Rust client | Stock Bun client |
|---|---:|---:|
| Idle physical memory | 1.64 MiB | 99.9 MiB |
| Peak physical memory | 2.42 MiB | 123.4 MiB |
| p95 time to first SSE event | 2.24 ms | 6.01 ms |
| p95 time to complete | 2.29 ms | 6.01 ms |
