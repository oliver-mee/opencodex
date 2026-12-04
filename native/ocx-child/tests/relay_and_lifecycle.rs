#![deny(unsafe_op_in_unsafe_fn)]

mod common;
use common::*;

use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ocx_child::daemon::pick_ephemeral_link_port;
#[cfg(unix)]
use ocx_child::daemon::stop_owned_daemon;
use ocx_child::http_wire::read_response_head;
use ocx_child::platform::{FileLock, process_is_alive};
use ocx_child::relay_auth::compute_child_shutdown_proof;
use ocx_child::state::ChildPaths;
#[cfg(unix)]
use ocx_child::state::{CHILD_STATE_SCHEMA, ChildStateV1};

// These full-client fixtures acquire the same OS-user lifecycle database, even with distinct HOME directories.
// Each fixture controls when its own conflicting writers run.
static FULL_CLIENT_LIFECYCLE: Mutex<()> = Mutex::new(());

#[cfg(unix)]
fn check_persistent_opencode(home: &Path, server: &MockHomeServer) {
    let xdg = home.join("xdg");
    let file = xdg.join("opencode/opencode.json");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let original = br#"{"provider":{"mine":{"z":1,"a":2}},"model":"mine/keep"}"#;
    fs::write(&file, original).unwrap();
    let invoke = |args: &[&str]| {
        run_without_contention(
            Command::new(env!("CARGO_BIN_EXE_ocx"))
                .args(args)
                .env_clear()
                .env("HOME", home)
                .env("OPENCODEX_HOME", home)
                .env("XDG_CONFIG_HOME", &xdg),
        )
    };
    let run = |args: &[&str]| {
        let cmd = invoke(args);
        assert!(
            cmd.status.success(),
            "{}",
            String::from_utf8_lossy(&cmd.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&cmd.stdout).unwrap()
    };
    let health = run(&["system", "health", "--json"]);
    assert_eq!(health["uptime"], 1.75);
    assert_eq!(health["spendLedger"]["persistFailures"], 2);
    assert!(!health.to_string().contains("privateField"));
    let human = invoke(&["system", "health"]);
    assert!(
        human.status.success()
            && String::from_utf8_lossy(&human.stdout)
                .contains("Next: inspect the proxy diagnostics")
    );
    server
        .state
        .corrupt_health_counter
        .store(true, Ordering::SeqCst);
    let corrupt = invoke(&["system", "health", "--json"]);
    assert_eq!(corrupt.status.code(), Some(1));
    assert!(corrupt.stdout.is_empty());
    server
        .state
        .corrupt_health_counter
        .store(false, Ordering::SeqCst);
    let memory = run(&["memory", "--limit", "+1_0", "--json"]);
    assert_eq!(
        memory["request"],
        "/v1/link-management/api/system/memory?limit=10"
    );
    assert_eq!(
        run(&["observe", "memory", "--limit", "10", "--json"]),
        memory
    );
    let status = run(&["system", "--json"]);
    assert_eq!(status["settings"], run(&["system", "settings", "--json"]));
    assert_eq!(
        status["startup"],
        run(&["system", "startup", "health", "--json"])
    );
    assert_eq!(status["memory"], run(&["memory", "--json"]));
    let human = invoke(&["system", "startup", "status"]);
    assert!(human.status.success());
    assert!(
        String::from_utf8(human.stdout)
            .unwrap()
            .contains("home: true")
    );
    for n in ["1__0", "0", "1e3", "9007199254740992"] {
        assert_eq!(invoke(&["memory", "--limit", n]).status.code(), Some(2));
    }
    for (cmd, path) in [
        ("effort", "effort-caps"),
        ("guidance", "injection-model"),
        ("injection", "injection-model"),
        ("sidecar", "sidecar-settings"),
    ] {
        assert_eq!(
            run(&["agent", cmd, "status", "--json"])["path"],
            format!("/v1/link-management/api/{path}")
        );
    }
    let mut documents = serde_json::Map::new();
    let out = home.join("export.json");
    fs::write(&out, b"personal config").unwrap();
    for (client, flag) in [
        ("hermes", "--model-names=alias"),
        ("commandcode", "--model-names=routed"),
    ] {
        let result = invoke(&[
            "export",
            "--client",
            client,
            flag,
            "--json",
            "--force",
            "--out",
            out.to_str().unwrap(),
        ]);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("No request was sent."));
        assert_eq!(fs::read(&out).unwrap(), b"personal config");
    }
    fs::remove_file(&out).unwrap();
    for client in [
        "opencode",
        "pi",
        "prime",
        "aside",
        "omo",
        "cline",
        "commandcode",
        "kilo",
        "zcode",
        "qoder",
        "qoder-cn",
        "workbuddy",
        "workbuddy-ai",
        "t3code",
        "openclaw",
        "droid",
    ] {
        let args = [
            "export",
            "--client",
            client,
            "--json",
            "--out",
            out.to_str().unwrap(),
        ];
        let exported = run(&args);
        let before = fs::read(&out).unwrap();
        if client == "openclaw" {
            assert_eq!(
                json5::from_str::<serde_json::Value>(std::str::from_utf8(&before).unwrap())
                    .unwrap(),
                exported
            );
            assert!(before.starts_with(b"{\n  models:"));
        } else {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&before).unwrap(),
                exported
            );
        }
        let refusal = invoke(&args);
        assert_eq!(refusal.status.code(), Some(2));
        assert!(refusal.stdout.is_empty());
        assert_eq!(fs::read(&out).unwrap(), before);
        fs::write(&out, b"old bytes").unwrap();
        let mut overwrite = args.to_vec();
        overwrite.push("--force");
        assert_eq!(run(&overwrite), exported);
        assert_eq!(fs::read(&out).unwrap(), before);
        fs::remove_file(&out).unwrap();
        let provider = &exported["providers"]["opencodex"];
        if client == "opencode" {
            assert_eq!(
                provider["models"]["ocx-codex-fixture"]["limit"]["output"],
                2048
            );
        } else if matches!(client, "qoder" | "qoder-cn") {
            assert_eq!(provider["defaultModel"], "ocx-codex-fixture");
            assert_eq!(
                provider["models"][0],
                serde_json::json!({
                    "model":"ocx-codex-fixture", "displayName":"ocx-codex-fixture", "contextWindow":32768
                })
            );
        } else if matches!(client, "workbuddy" | "workbuddy-ai") {
            assert_eq!(exported["models"][0]["id"], "ocx-codex-fixture");
            assert_eq!(
                exported["models"][0]["name"],
                "OpenCodex: ocx-codex-fixture"
            );
            assert_eq!(exported["models"][0]["maxOutputTokens"], 2048);
        } else if client == "droid" {
            let row = &exported["customModels"][0];
            assert_eq!(row["model"], "ocx-codex-fixture");
            assert_eq!(row["displayName"], "OpenCodex: Ocx Codex Fixture");
            assert_eq!(row["provider"], "generic-chat-completion-api");
        } else if client == "openclaw" {
            let provider = &exported["models"]["providers"]["opencodex"];
            assert_eq!(provider["models"][0]["id"], "ocx-codex-fixture");
            assert_eq!(provider["apiKey"], "${OPENCODEX_OPENCLAW_API_KEY}");
        } else if client == "t3code" {
            let instance = &exported["providerInstances"]["opencodex"];
            assert_eq!(instance["driver"], "claudeAgent");
            assert_eq!(
                instance["config"]["customModels"][0]["slug"],
                "ocx-codex-fixture"
            );
        } else if client == "zcode" {
            let block = &exported["provider"]["opencodex"];
            assert_eq!(block["kind"], "openai");
            assert_eq!(
                block["models"]["ocx-codex-fixture"]["limit"],
                serde_json::json!({"context":32768})
            );
            assert_eq!(block["options"]["apiKey"], "opencodex-loopback");
        } else if client == "kilo" {
            let block = &exported["provider"]["opencodex"];
            assert_eq!(block["npm"], "@ai-sdk/openai-compatible");
            assert_eq!(
                block["models"]["ocx-codex-fixture"]["limit"]["context"],
                32768
            );
        } else if client == "commandcode" {
            let block = &exported["provider"]["opencodex"];
            assert_eq!(block["apiKey"], false);
            assert_eq!(block["models"]["ocx-codex-fixture"]["contextWindow"], 32768);
        } else if client == "cline" {
            assert_eq!(
                exported["catalog"]["providers"]["opencodex"]["models"]["ocx-codex-fixture"]["contextWindow"],
                32768
            );
        } else {
            assert_eq!(
                provider["models"][0],
                serde_json::json!({"id":"ocx-codex-fixture","name":"ocx-codex-fixture (native)","input":["text"],"contextWindow":32768,"maxTokens":2048})
            );
            assert_eq!(provider["compat"]["supportsDeveloperRole"], false);
            assert_eq!(
                provider["compat"]
                    .get("sendSessionAffinityHeaders")
                    .is_some(),
                matches!(client, "pi" | "omo")
            );
        }
        documents.insert(client.to_owned(), exported);
    }
    for client in ["hermes", "mcode", "omp", "gajae", "raycast", "dsh"] {
        let yaml_path = home.join(format!("generated-{client}.yaml"));
        let args = [
            "export",
            "--client",
            client,
            "--out",
            yaml_path.to_str().unwrap(),
            "--json",
        ];
        let doc = run(&args);
        let yaml = fs::read_to_string(&yaml_path).unwrap();
        if client == "dsh" {
            assert!(yaml.starts_with("llm-pi-ai:\n  providers:\n    opencodex:\n"));
            let provider = &doc["llm-pi-ai"]["providers"]["opencodex"];
            assert_eq!(provider["api"], "openai-responses");
            assert_eq!(provider["headers"]["Authorization"], "Bearer ocx_data_dsh");
            assert_eq!(provider["models"][0]["maxTokens"], 2048);
        } else if client == "raycast" {
            assert!(yaml.starts_with("providers:\n  - id: opencodex\n"));
            let model = &doc["providers"][0]["models"][0];
            assert_eq!(model["name"], "Ocx Codex Fixture");
            assert_eq!(model["context"], 32768);
        } else if client == "gajae" {
            assert!(doc["providers"]["opencodex"]["models"][0]["api"].is_null());
            assert_eq!(
                doc["providers"]["opencodex"]["models"][0]["contextWindow"],
                32768
            );
        } else if client == "omp" {
            let model = &doc["providers"]["opencodex"]["models"][0];
            assert_eq!(model["api"], "openai-responses");
            assert_eq!(model["maxTokens"], 2048);
        } else if client == "hermes" {
            assert!(yaml.starts_with("providers:\n  opencodex:\n"));
            assert!(yaml.contains("session_affinity_header: session-id"));
            assert_eq!(
                doc["providers"]["opencodex"]["api_key"],
                "${OPENCODEX_HERMES_API_KEY}"
            );
        } else {
            assert!(yaml.starts_with("custom_provider:\n  opencodex:\n"));
            assert_eq!(
                doc["custom_provider"]["opencodex"]["api"],
                "anthropic-messages"
            );
        }
        assert_eq!(invoke(&args).status.code(), Some(2));
        let human = invoke(&["export", "--client", client]);
        assert!(human.status.success());
        assert!(String::from_utf8_lossy(&human.stdout).starts_with(&yaml));
        documents.insert(client.into(), doc);
    }
    let kimi_path = home.join("generated-kimi.toml");
    let kimi = run(&[
        "export",
        "--client",
        "kimi",
        "--json",
        "--out",
        kimi_path.to_str().unwrap(),
    ]);
    let kimi_text = fs::read_to_string(&kimi_path).unwrap();
    assert!(kimi_text.starts_with("[providers]\n[providers.opencodex]\n"));
    assert!(kimi_text.contains("[models.\"opencodex/ocx-codex-fixture\"]"));
    assert!(kimi_text.parse::<toml_edit::Document<_>>().is_ok());
    assert_eq!(
        kimi["models"]["opencodex/ocx-codex-fixture"]["max_context_size"],
        32768
    );
    documents.insert("kimi".into(), kimi);
    let store = home.join("integrations");
    fs::create_dir_all(&store).unwrap();
    let standalone = serde_json::json!({"pi":{"clientId":"pi","configPath":home.join("pi/models.json"),"opId":"existing","appliedAt":"2026-12-01T00:00:00Z","blockFingerprint":"1234567890abcdef","fileFingerprint":"1234567890abcdef","modelNames":"alias","fragmentPaths":[["providers","opencodex"]]}});
    fs::write(store.join("records.json"), standalone.to_string()).unwrap();
    let reconcile = ["internal", "reconcile-opencode", "--json"];
    let change = |action| {
        run(&[
            "route", "to", "opencode", action, "--device", "this", "--local", "--json",
        ])
    };
    server.state.route_unavailable.store(true, Ordering::SeqCst);
    let reads = server.state.model_reads.load(Ordering::SeqCst);
    let proof_count = server.state.used_nonces.lock().unwrap().len();
    for flags in [
        vec!["route", "to", "opencode", "on", "--json"],
        vec![
            "integration",
            "client",
            "enable",
            "--client=opencode",
            "--json",
        ],
    ] {
        let refused = invoke(&flags);
        assert_eq!(refused.status.code(), Some(5));
        assert!(refused.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .contains("Run on the Home: ocx route to opencode on --device lnk_")
        );
    }
    assert_eq!(
        invoke(&["route", "to", "sync", "--device=wrong"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(server.state.used_nonces.lock().unwrap().len(), proof_count);
    let foreign = b"{unparseable personal OpenCode draft";
    fs::write(&file, foreign).unwrap();
    let first = run(&[
        "integration",
        "client",
        "disable",
        "--client",
        "opencode",
        "--local",
        "--json",
    ]);
    assert_eq!(first["deferred"]["reason"], "intent_or_catalog_pending");
    assert!(!home.join("link/home-route-intent.json").exists());
    assert_eq!(fs::read(&file).unwrap(), foreign);
    fs::write(&file, original).unwrap();
    assert_eq!(server.state.model_reads.load(Ordering::SeqCst), reads);
    server
        .state
        .route_unavailable
        .store(false, Ordering::SeqCst);
    change("inherit");
    let originals = home.join("link/file-intent-originals.json");
    let captured = fs::read(&originals).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&captured).unwrap()["clients"],
        serde_json::json!({"pi":{"modelNames":"alias"}})
    );
    let after = fs::read_to_string(&file).unwrap();
    assert!(after.find("\"z\"").unwrap() < after.find("\"a\"").unwrap());
    assert_eq!(run(&reconcile)["changed"], false);
    let ops = run(&[
        "integration",
        "client",
        "history",
        "--client",
        "opencode",
        "--json",
    ]);
    assert_eq!(ops["operations"][0]["undoable"], true);
    let state = run(&[
        "integration",
        "client",
        "status",
        "--client",
        "opencode",
        "--json",
    ]);
    assert_eq!(state["state"], "current");
    let op = ops["operations"][0]["opId"].as_str().unwrap();
    assert_eq!(state["lastOpId"], op);
    if let Some(bun) =
        std::env::var_os("OCX_TEST_EXPORT_BUN").or_else(|| std::env::var_os("OCX_TEST_STOCK_BUN"))
    {
        let oracle =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/opencode_ownership_oracle.ts");
        let exports = home.join("export-test-documents.json");
        fs::write(&exports, serde_json::to_vec(&documents).unwrap()).unwrap();
        let result = Command::new(bun)
            .arg(oracle)
            .arg(home)
            .arg(&file)
            .arg(op)
            .arg(exports)
            .arg(env!("CARGO_BIN_EXE_ocx"))
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    run(&["integration", "client", "restore", "--op", op, "--json"]);
    assert_eq!(fs::read(&file).unwrap(), original);
    let status = run(&["route", "to", "status", "--json"]);
    assert_eq!(
        status["devices"][0]["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["client"] == "opencode")
            .unwrap()["applied"],
        "stale"
    );
    assert!(!home.join("link/home-route-intent.json").exists());
    assert_eq!(run(&reconcile)["state"], "current");
    let off = home.join("route-intent/local-off.json");
    let reads = server.state.model_reads.load(Ordering::SeqCst);
    server.state.route_unavailable.store(true, Ordering::SeqCst);
    let status = change("off");
    assert!(!home.join("link/home-route-intent.json").exists());
    let client = |s: &serde_json::Value| {
        s["devices"][0]["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["client"] == "opencode")
            .unwrap()
            .clone()
    };
    assert_eq!(client(&status)["source"], "local");
    assert_eq!(client(&status)["applied"], "current");
    assert_eq!(client(&status)["intent"], "off");
    assert!(status["devices"][0]["appliedRouteIntentDigest"].is_null());
    assert_eq!(server.state.model_reads.load(Ordering::SeqCst), reads);
    let restored: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        restored,
        serde_json::from_slice::<serde_json::Value>(original).unwrap()
    );
    server
        .state
        .route_unavailable
        .store(false, Ordering::SeqCst);
    let inherited = change("inherit");
    assert_eq!(fs::read(originals).unwrap(), captured);
    assert_ne!(client(&inherited)["source"], "local");
    assert_eq!(client(&inherited)["intent"], "on");
    assert_eq!(client(&inherited)["applied"], "current");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&fs::read(&off).unwrap()).unwrap()["clients"],
        serde_json::json!([])
    );
    let receipt = home.join("route-intent/receipt.json");
    let before = fs::read(&receipt).unwrap();
    let opt_out = fs::read(&off).unwrap();
    let deny = |device| {
        invoke(&[
            "route", "to", "opencode", "off", "--local", "--device", device, "--json",
        ])
    };
    let competing = rusqlite::Connection::open(home.join("link/apply-lock.sqlite")).unwrap();
    competing.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(!deny("this").status.success());
    assert_eq!(fs::read(&off).unwrap(), opt_out);
    assert_eq!(fs::read(&receipt).unwrap(), before);
    drop(competing);
    assert!(!deny("other-device").status.success());
    assert_eq!(fs::read(&receipt).unwrap(), before);
    let mut damaged: serde_json::Value = serde_json::from_slice(&before).unwrap();
    damaged["selectedClients"] = serde_json::json!(["opencode", "opencode"]);
    fs::write(&receipt, damaged.to_string()).unwrap();
    assert!(!deny("this").status.success());
    assert_eq!(fs::read(&off).unwrap(), opt_out);
    assert_eq!(fs::read_to_string(&receipt).unwrap(), damaged.to_string());
    fs::write(receipt, before).unwrap();
    for recover in [false, true] {
        check_applied_disconnect(home, &file, recover);
    }
    let read = |p: &str| -> serde_json::Value {
        serde_json::from_slice(&fs::read(home.join(p)).unwrap()).unwrap()
    };
    let baseline = read("config.json");
    let mut expected = Vec::new();
    let agents = home.join(".claude/agents");
    fs::write(agents.join("ocx-user.md"), "personal agent").unwrap();
    assert!(agents.join("ocx-fixture.md").is_file());
    for (action, home_enabled, enabled) in [
        ("off", true, false),
        ("inherit", false, false),
        ("inherit", true, true),
    ] {
        server
            .state
            .claude_route
            .store(home_enabled, Ordering::SeqCst);
        let state = run(&["route", "to", "claude", action, "--local", "--json"]);
        let row = state["devices"][0]["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["client"] == "claude")
            .unwrap();
        assert_eq!(row["intent"], if enabled { "on" } else { "off" });
        let current = read("config.json");
        assert_eq!(
            current["client"]["selectedClients"]
                .as_array()
                .unwrap()
                .iter()
                .any(|id| id == "claude"),
            enabled
        );
        assert_eq!(
            current["client"]["priorCatalog"],
            baseline["client"]["priorCatalog"]
        );
        assert_eq!(current["claudeCode"]["enabled"], enabled);
        assert_eq!(current["apiSurfaces"]["messages"]["enabled"], true);
        let record = read("link/native-intent-originals.json");
        assert_eq!(
            record["fields"]["claude"]["original"],
            baseline["claudeCode"]["enabled"]
        );
        assert_eq!(record["fields"]["claude"]["published"], enabled);
        assert!(record["fields"]["claude"].get("pending").is_none());
        assert!(!agents.join("ocx-fixture.md").exists());
        assert_eq!(
            fs::read_to_string(agents.join("ocx-user.md")).unwrap(),
            "personal agent"
        );
        if !enabled {
            let refused = invoke(&["claude", "--print"]);
            assert!(!refused.status.success());
            assert!(String::from_utf8_lossy(&refused.stderr).contains("Claude is not selected"));
        }
        expected.push(serde_json::json!({"enabled":enabled,"config":current,"record":record}));
    }
    if let Some(bun) = std::env::var_os("OCX_TEST_STOCK_BUN") {
        let oracle = home.join("stock-claude");
        fs::create_dir(&oracle).unwrap();
        fs::write(oracle.join("config.json"), baseline.to_string()).unwrap();
        fs::write(
            oracle.join("expected.json"),
            serde_json::to_vec(&expected).unwrap(),
        )
        .unwrap();
        let stock = Command::new(bun)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/claude_route_oracle.ts"))
            .env_clear()
            .env("HOME", &oracle)
            .env("OPENCODEX_HOME", &oracle)
            .output()
            .unwrap();
        assert!(
            stock.status.success(),
            "{}",
            String::from_utf8_lossy(&stock.stderr)
        );
    }
}

fn fixture_link_config(
    port: u16,
    tunnel: u16,
    link_id: &str,
    key_id: &str,
    fingerprint: &str,
) -> serde_json::Value {
    let origin = format!("http://127.0.0.1:{tunnel}");
    serde_json::json!({
        "runtimeRole": "client", "port": port,
        "client": {"transport":"link","managementUrl":origin,"serverUrl":origin,
            "tokenEnv":"OPENCODEX_API_AUTH_TOKEN","protocolVersion":1,"managementTransport":"direct",
            "link":{"linkId":link_id,"tunnelPort":tunnel}, "apiKeyId":key_id,
            "connectedAt":"2026-12-02T00:00:00Z","tokenFingerprint":fingerprint,
            "priorCatalog":"eyJtb2RlbHMiOltdfQ==","selectedClients":["claude","codex","opencode"]}
    })
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires a logged-in launchd domain; registers a unique temporary LaunchAgent"]
fn supervised_restart_drains_and_reuses_its_registered_job() {
    let scratch = Scratch::new("launchd-restart");
    let home = &scratch.0;
    let label = format!(
        "com.opencodex.test.{}",
        ocx_child::platform::random_hex(8).unwrap()
    );
    let domain = format!("gui/{}", unsafe { libc::geteuid() });
    let target = format!("{domain}/{label}");
    let link = "lnk_0123456789abcdef";
    let key = "link:launchd-test";
    let token = format!("ocx_data_{}", "d".repeat(40));
    let server = MockHomeServer::start(&token, key, link);
    let cfg = fixture_link_config(
        pick_ephemeral_link_port().unwrap(),
        server.port,
        link,
        key,
        &ocx_child::relay_auth::token_fingerprint_hex(&token),
    );
    fs::write(home.join("config.json"), cfg.to_string()).unwrap();
    ocx_child::platform::write_private_atomic(&home.join("service-api-token"), token.as_bytes())
        .unwrap();
    let esc = |v: &str| {
        v.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let plist = home.join(format!("{label}.plist"));
    let dir = esc(home.to_str().unwrap());
    let exe = esc(env!("CARGO_BIN_EXE_ocx"));
    fs::write(&plist, format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>{exe}</string><string>start</string><string>--foreground</string></array>
<key>EnvironmentVariables</key><dict><key>HOME</key><string>{dir}</string><key>OPENCODEX_HOME</key><string>{dir}</string><key>OCX_SERVICE_MANAGED</key><string>1</string></dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict></dict></plist>"#)).unwrap();
    let loaded = Command::new("/bin/launchctl")
        .args(["bootstrap", &domain])
        .arg(&plist)
        .output()
        .unwrap();
    assert!(
        loaded.status.success(),
        "bootstrap failed: {}",
        String::from_utf8_lossy(&loaded.stderr)
    );
    struct Unregister(String);
    impl Drop for Unregister {
        fn drop(&mut self) {
            let _ = Command::new("/bin/launchctl")
                .args(["bootout", &self.0])
                .output();
        }
    }
    let _registration = Unregister(target.clone());
    let cmd = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ocx"))
            .args(args)
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .output()
            .unwrap()
    };
    assert!(wait_until(Duration::from_secs(12), || cmd(&[
        "health", "--json"
    ])
    .status
    .success()));
    let path = home.join("runtime-port.json");
    let bytes = fs::read(&path).unwrap();
    let first: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(first["restartOwner"], "service-manager");
    assert_eq!(first["launchdLabel"], label);
    let mut wrong = first.clone();
    wrong["launchdLabel"] = format!("{label}.absent").into();
    ocx_child::platform::write_private_atomic(&path, wrong.to_string().as_bytes()).unwrap();
    assert!(!cmd(&["restart"]).status.success());
    assert!(cmd(&["health", "--json"]).status.success());
    ocx_child::platform::write_private_atomic(&path, &bytes).unwrap();
    let result = cmd(&["service", "restart"]);
    assert!(
        result.status.success(),
        "restart failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let next: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_ne!(first["pid"], next["pid"]);
    assert_ne!(first["servingGeneration"], next["servingGeneration"]);
    assert_eq!(first["clientLinkOwner"], next["clientLinkOwner"]);
    assert_eq!(next["launchdLabel"], label);
    assert_eq!(next["restartOwner"], "service-manager");
    let printed = Command::new("/bin/launchctl")
        .args(["print", &target])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&printed.stdout)
            .lines()
            .any(|l| l == format!("\tpid = {}", next["pid"]))
    );
    fs::create_dir(home.join(".codex")).unwrap();
    fs::write(
        home.join(".codex/config.toml"),
        "# personal setting\nmodel = 'fixture'\n",
    )
    .unwrap();
    server.state.codex_route.store(true, Ordering::SeqCst);
    server.state.claude_route.store(true, Ordering::SeqCst);
    let sync = cmd(&["sync", "--expect-link", link, "--json"]);
    assert!(
        sync.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_ne!(next["pid"], applied["pid"]);
    assert_ne!(next["servingGeneration"], applied["servingGeneration"]);
    assert_eq!(applied["launchdLabel"], label);
    assert_eq!(applied["clientLinkOwner"], first["clientLinkOwner"]);
    assert!(cmd(&["health", "--json"]).status.success());
    assert!(cmd(&["stop"]).status.success());
    assert!(!cmd(&["service", "restart"]).status.success());
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn managed_sync_applies_routes_and_drains_the_runtime() {
    let _lifecycle = FULL_CLIENT_LIFECYCLE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let scratch = Scratch::new("connected-sync");
    let home = &scratch.0;
    let link = "lnk_0123456789abcdef";
    let key = "link:managed-fixture";
    let token = format!("ocx_data_{}", "a".repeat(40));
    let server = MockHomeServer::start(&token, key, link);
    let fingerprint = ocx_child::relay_auth::token_fingerprint_hex(&token);
    let cfg = fixture_link_config(
        pick_ephemeral_link_port().unwrap(),
        server.port,
        link,
        key,
        &fingerprint,
    );
    fs::write(home.join("config.json"), cfg.to_string()).unwrap();
    ocx_child::platform::write_private_atomic(&home.join("service-api-token"), token.as_bytes())
        .unwrap();
    #[cfg(target_os = "macos")]
    if let Some(real) = std::env::var_os("OCX_TEST_CODEX_BIN") {
        let bundled = Command::new(real)
            .args(["debug", "models", "--bundled"])
            .env_clear()
            .env("HOME", home)
            .output()
            .unwrap();
        assert!(
            bundled.status.success(),
            "installed Codex bundled model probe failed"
        );
        let mut catalog: serde_json::Value = serde_json::from_slice(&bundled.stdout).unwrap();
        let rows = catalog["models"].as_array_mut().unwrap();
        rows.truncate(1);
        rows[0]["slug"] = "ocx-codex-fixture".into();
        rows[0]["display_name"] = "Fixture".into();
        *server.state.catalog_body.lock().unwrap() = Some(catalog.to_string());
    }
    fs::create_dir_all(home.join(".codex")).unwrap();
    let invoke = |flags: &[&str]| {
        run_without_contention(
            Command::new(env!("CARGO_BIN_EXE_ocx"))
                .env_clear()
                .env("HOME", home)
                .env("OPENCODEX_HOME", home)
                .arg("sync")
                .args(flags),
        )
    };
    let config = home.join("config.json");
    let before = fs::read(&config).unwrap();
    for (flags, code) in [
        (vec!["--expect-link"], 2),
        (vec!["--expect-link=lnk_ffffffffffffffff"], 5),
        (vec!["--expect-hub-key", "fixture"], 5),
    ] {
        assert_eq!(invoke(&flags).status.code(), Some(code));
        assert_eq!(fs::read(&config).unwrap(), before);
        assert!(!home.join(".codex/opencodex-catalog.json").exists());
    }
    let was_codex = server.state.codex_route.swap(false, Ordering::SeqCst);
    let was_claude = server.state.claude_route.swap(true, Ordering::SeqCst);
    let grok = home.join(".grok");
    fs::create_dir(&grok).unwrap();
    let marker =
        "# personal\n# >>> opencodex managed block — do not edit (removed by `ocx stop`) >>>\n";
    fs::write(grok.join("config.toml"), marker).unwrap();
    let partial = invoke(&["--expect-link", link, "--json"]);
    assert_eq!(partial.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&partial.stderr).contains("Grok managed block is incomplete"));
    assert_eq!(
        fs::read_to_string(grok.join("config.toml")).unwrap(),
        marker
    );
    let conflict_receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("route-intent/receipt.json")).unwrap()).unwrap();
    assert!(
        conflict_receipt["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["client"] == "grok" && r["outcome"] == "conflict")
    );
    let fenced = format!(
        "# personal\r\n\r\n{}\r\n[model_providers.opencodex]\r\napi_key = 'opencodex-loopback'\r\n# <<< opencodex managed block <<<\r\n[preferences]\r\nkeep = true\r\n",
        marker.lines().nth(1).unwrap()
    );
    let additional =
        format!("{fenced}[model.ocx-extra]\nmodel = 'extra'\nmodel_provider = 'opencodex'\n");
    fs::write(grok.join("config.toml"), &additional).unwrap();
    // Hold a real second writer after preflight succeeds, before the route receipt is updated.
    let (sender, holder) = std::sync::mpsc::channel();
    let lock_path = home.join("config-mutation.sqlite");
    *server.state.on_next_model_read.lock().unwrap() = Some(Box::new(move || {
        let lock = rusqlite::Connection::open(lock_path).unwrap();
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();
        sender.send(lock).unwrap();
    }));
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let attempt = loop {
        let out = Command::new(env!("CARGO_BIN_EXE_ocx"))
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .args(["sync", "--expect-link", link, "--json"])
            .output()
            .unwrap();
        if server.state.on_next_model_read.lock().unwrap().is_none()
            || std::time::Instant::now() >= deadline
            || ![
                "pending_operation",
                "another writer holds the mutation lock",
            ]
            .iter()
            .any(|tag| String::from_utf8_lossy(&out.stderr).contains(tag))
        {
            break out;
        }
        std::thread::sleep(Duration::from_millis(40));
    };
    assert_eq!(
        attempt.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&attempt.stderr)
    );
    assert!(
        String::from_utf8_lossy(&attempt.stderr).contains("another writer holds the mutation lock")
    );
    assert_eq!(
        fs::read_to_string(grok.join("config.toml")).unwrap(),
        additional
    );
    let interrupted: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("route-intent/receipt.json")).unwrap()).unwrap();
    assert_eq!(interrupted["document"], conflict_receipt["document"]);
    assert!(interrupted["appliedRouteIntentDigest"].is_null());
    assert!(
        interrupted["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["outcome"] == "stale")
    );
    drop(holder.recv_timeout(Duration::from_secs(1)).unwrap());
    let pending = invoke(&["--expect-link", link, "--json"]);
    assert!(!pending.status.success());
    assert_eq!(
        fs::read_to_string(grok.join("config.toml")).unwrap(),
        additional
    );
    let failed: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("route-intent/receipt.json")).unwrap()).unwrap();
    assert!(
        failed["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["client"] == "grok" && r["outcome"] == "failed"),
        "{}",
        String::from_utf8_lossy(&pending.stderr)
    );
    fs::write(grok.join("config.toml"), fenced).unwrap();
    let output = invoke(&["--expect-link", link, "--json"]);
    server.state.codex_route.store(was_codex, Ordering::SeqCst);
    server
        .state
        .claude_route
        .store(was_claude, Ordering::SeqCst);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(grok.join("config.toml")).unwrap(),
        "# personal\r\n[preferences]\r\nkeep = true\r\n"
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["home"]["state"], "synced");
    let read = |p| serde_json::from_slice::<serde_json::Value>(&fs::read(p).unwrap()).unwrap();
    assert_eq!(
        read(config)["client"]["selectedClients"],
        serde_json::json!(["claude", "opencode"])
    );
    assert!(home.join(".codex/opencodex-catalog.json").is_file());
    let receipt = read(home.join("route-intent/receipt.json"));
    for (id, outcome) in [
        ("codex", "current"),
        ("grok", "current"),
        ("aside", "current"),
        ("pi", "current"),
        ("claude-desktop", "current"),
        ("claude", "not_installed"),
        ("opencode", "not_installed"),
    ] {
        assert_eq!(
            receipt["outcomes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["client"] == id)
                .unwrap()["outcome"],
            outcome
        );
    }
    assert!(receipt["appliedRouteIntentDigest"].is_null());
    let file_clients = [
        "zcode",
        "omp",
        "aside",
        "pi",
        "prime",
        "omo",
        "gentle-shell",
        "hermes",
        "mcode",
        "commandcode",
        "cline",
        "gajae",
        "droid",
        "kimi",
        "raycast",
        "kilo",
        "dsh",
        "qoder",
        "qoder-cn",
        "workbuddy",
        "workbuddy-ai",
        "t3code",
        "openclaw",
    ];
    let compare_stock = || {
        if let Some(bun) = std::env::var_os("OCX_TEST_ROUTE_BUN")
            .or_else(|| std::env::var_os("OCX_TEST_STOCK_BUN"))
        {
            let oracle = Command::new(bun)
                .env_clear()
                .env("HOME", home)
                .env("OPENCODEX_HOME", home)
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/route_installation_oracle.ts"
                ))
                .arg(env!("CARGO_BIN_EXE_ocx"))
                .args(file_clients)
                .output()
                .unwrap();
            assert!(
                oracle.status.success(),
                "{}",
                String::from_utf8_lossy(&oracle.stderr)
            );
        }
    };
    compare_stock();
    server
        .state
        .enabled_file_routes
        .lock()
        .unwrap()
        .extend(file_clients.map(str::to_owned));
    let resync = || invoke(&["--expect-link", link, "--json"]);
    let receipt_path = home.join("route-intent/receipt.json");
    let outcome = |receipt: &serde_json::Value, id: &str| {
        receipt["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["client"] == id)
            .unwrap()
            .clone()
    };
    let absent = resync();
    assert!(
        absent.status.success(),
        "{}",
        String::from_utf8_lossy(&absent.stderr)
    );
    let missing_apps = read(receipt_path.clone());
    for id in file_clients {
        let row = outcome(&missing_apps, id);
        assert_eq!(row["outcome"], "not_installed", "{id}: {row}");
        if id == "aside" {
            assert!(row.get("target").is_none());
        } else {
            let target = std::path::Path::new(row["target"].as_str().unwrap());
            assert!(
                target.starts_with(home) && !target.exists(),
                "{id}: {target:?}"
            );
        }
    }
    compare_stock();
    assert!(missing_apps["appliedRouteIntentDigest"].is_null());
    let aside_root = home.join(".aside");
    let aside_first = aside_root.join("u/0/models.json");
    let aside_second = aside_root.join("u/3/models.json");
    for path in [&aside_first, &aside_second] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, r#"{"providers":{"personal":{"keep":true}}}"#).unwrap();
    }
    fs::write(aside_root.join("accounts.json"),
        r#"{"currentAccountId":0,"accounts":[{"id":0,"userId":"fixture-a"},{"id":3,"userId":"fixture-b"}]}"#
    ).unwrap();
    *server.state.aside_accounts.lock().unwrap() = Some(serde_json::json!(["fixture-b"]));
    let selected = resync();
    assert!(
        selected.status.success(),
        "{}",
        String::from_utf8_lossy(&selected.stderr)
    );
    assert_eq!(
        outcome(&read(receipt_path.clone()), "aside")["target"],
        "u3"
    );
    assert!(read(aside_first.clone())["providers"]["opencodex"].is_null());
    assert!(read(aside_second.clone())["providers"]["opencodex"].is_object());
    *server.state.aside_accounts.lock().unwrap() = Some("none".into());
    assert!(resync().status.success());
    assert!(
        outcome(&read(receipt_path.clone()), "aside")
            .get("target")
            .is_none()
    );
    for path in [&aside_first, &aside_second] {
        assert_eq!(
            read(path.clone()),
            serde_json::json!({"providers":{"personal":{"keep":true}}})
        );
    }
    *server.state.aside_accounts.lock().unwrap() = Some(serde_json::json!(["fixture-unknown"]));
    assert!(resync().status.success());
    let unknown = outcome(&read(receipt_path.clone()), "aside");
    assert_eq!(unknown["outcome"], "not_installed");
    assert!(unknown.get("target").is_none());
    fs::remove_dir_all(aside_root).unwrap();
    *server.state.aside_accounts.lock().unwrap() = None;
    fs::create_dir(home.join(".pi")).unwrap();
    fs::create_dir_all(home.join(".t3/bin")).unwrap();
    let installed = resync();
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let changed = read(receipt_path.clone());
    assert_eq!(outcome(&changed, "pi")["outcome"], "current");
    assert_eq!(outcome(&changed, "t3code")["outcome"], "not_installed");
    let pi_models = home.join(".pi/agent/models.json");
    assert!(read(pi_models.clone())["providers"]["opencodex"]["models"].is_array());
    server
        .state
        .enabled_file_routes
        .lock()
        .unwrap()
        .remove("pi");
    assert!(resync().status.success());
    assert!(read(pi_models.clone()).get("providers").is_none());
    fs::remove_file(pi_models).unwrap();
    fs::remove_dir(home.join(".pi/agent")).unwrap();
    fs::remove_dir(home.join(".pi")).unwrap();
    server
        .state
        .enabled_file_routes
        .lock()
        .unwrap()
        .insert("pi".into());
    fs::remove_dir(home.join(".t3/bin")).unwrap();
    fs::remove_dir(home.join(".t3")).unwrap();
    assert!(resync().status.success());
    assert_eq!(
        outcome(&read(receipt_path), "pi")["outcome"],
        "not_installed"
    );
    server.state.enabled_file_routes.lock().unwrap().clear();
    let grok_path = grok.join("config.toml");
    let personal_grok = fs::read(&grok_path).unwrap();
    server.state.grok_route.store(true, Ordering::SeqCst);
    let enabled = invoke(&["--expect-link", link, "--json"]);
    assert!(
        enabled.status.success(),
        "Grok enable failed: {}",
        String::from_utf8_lossy(&enabled.stderr)
    );
    let generated = fs::read(&grok_path).unwrap();
    assert!(
        std::str::from_utf8(&generated)
            .unwrap()
            .contains("[model.ocx-ocx-codex-fixture]")
    );
    assert_eq!(
        fs::read(grok.join("config.toml.bak-opencodex")).unwrap(),
        personal_grok
    );
    assert!(invoke(&["--expect-link", link, "--json"]).status.success());
    assert_eq!(fs::read(&grok_path).unwrap(), generated);
    for id in ["grok", "claude-desktop"] {
        for action in ["off", "inherit"] {
            let local = Command::new(env!("CARGO_BIN_EXE_ocx"))
                .env_clear()
                .env("HOME", home)
                .env("OPENCODEX_HOME", home)
                .args([
                    "route", "to", id, action, "--local", "--device", link, "--json",
                ])
                .output()
                .unwrap();
            assert!(
                local.status.success(),
                "local route failed: {}",
                String::from_utf8_lossy(&local.stderr)
            );
            if id == "grok" {
                assert_eq!(
                    &fs::read(&grok_path).unwrap(),
                    if action == "off" {
                        &personal_grok
                    } else {
                        &generated
                    }
                );
            }
            let stored = read(home.join("route-intent/local-off.json"));
            assert_eq!(
                stored["clients"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == id),
                action == "off"
            );
        }
    }

    server.state.grok_route.store(false, Ordering::SeqCst);
    assert!(invoke(&["--expect-link", link, "--json"]).status.success());
    assert_eq!(fs::read(&grok_path).unwrap(), personal_grok);
    assert!(!receipt["models"].as_array().unwrap().is_empty());
    assert!(home.join(".codex/models_cache.json").is_file());
    // Exercise the three installed client directories against an attested Rust
    // runtime. The Home report must be generated from these actual applies.
    let mut cfg = read(home.join("config.json"));
    cfg["port"] = pick_ephemeral_link_port().unwrap().into();
    fs::write(home.join("config.json"), cfg.to_string()).unwrap();
    fs::create_dir(home.join(".claude")).unwrap();
    fs::write(
        home.join(".claude/settings.json"),
        r#"{"env":{"PERSONAL":"keep"}}"#,
    )
    .unwrap();
    let auxiliary = [".claude/settings.json", ".grok/config.toml"];
    let snapshot = std::env::var_os("OCX_TEST_AUXILIARY_HOME").map(std::path::PathBuf::from);
    let preserved = auxiliary.map(|name| {
        let target = home.join(name);
        if let Some(source) = &snapshot {
            fs::copy(source.join(name), &target).unwrap();
        }
        ocx_child::platform::sha256_hex(&fs::read(target).unwrap())
    });
    let opencode = home.join(".config/opencode/opencode.json");
    fs::create_dir_all(opencode.parent().unwrap()).unwrap();
    let unowned=br#"{"model":"personal/model","provider":{"opencodex":{"personal":true},"mine":{"keep":true}}}"#;
    fs::write(&opencode, unowned).unwrap();
    let codex = home.join(".codex/config.toml");
    fs::write(&codex, "# personal setting\nmodel = 'fixture'\n").unwrap();
    let cmd = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ocx"));
        c.env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .args(args);
        c
    };
    let _runtime = ManagedTestProcess(cmd(&["start", "--foreground"]).spawn().unwrap());
    assert!(wait_until(Duration::from_secs(5), || cmd(&[
        "health", "--json"
    ])
    .output()
    .unwrap()
    .status
    .success()));
    let old_pid = _runtime.0.id();
    struct StopOnDrop<'a>(&'a Path);
    impl Drop for StopOnDrop<'_> {
        fn drop(&mut self) {
            let _ = Command::new(env!("CARGO_BIN_EXE_ocx"))
                .env_clear()
                .env("HOME", self.0)
                .env("OPENCODEX_HOME", self.0)
                .arg("stop")
                .output();
        }
    }
    let _stop = StopOnDrop(home);
    server.state.codex_route.store(true, Ordering::SeqCst);
    server.state.claude_route.store(true, Ordering::SeqCst);
    let old_status = server.state.settings_status.swap(200, Ordering::SeqCst);
    let old_body = server.state.settings_body.lock().unwrap().take();
    let guarded = cmd(&[
        "sync",
        "--expect-link",
        link,
        "--overwrite-conflict",
        "--overwrite-client",
        "hermes",
        "--json",
    ])
    .output()
    .unwrap();
    assert!(!guarded.status.success());
    assert_eq!(fs::read(&opencode).unwrap(), unowned);
    server.state.hold_completion.store(true, Ordering::SeqCst);
    let port = u16::try_from(cfg["port"].as_u64().unwrap()).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    write!(stream,"POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nx-fixture-drain: yes\r\nContent-Length: 2\r\n\r\n{{}}").unwrap();
    let mut reader = BufReader::new(stream);
    assert_eq!(read_response_head(&mut reader).unwrap().status, 200);
    let output = thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let draining = wait_until(Duration::from_secs(8), || {
                fs::read(home.join("runtime-port.json"))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                    .is_some_and(|r| r["clientStopping"] == true && r["pid"] == old_pid)
            });
            server.state.hold_completion.store(false, Ordering::SeqCst);
            assert!(draining);
            let mut body = String::new();
            reader.read_to_string(&mut body).unwrap();
            assert!(body.contains("response.completed"));
        });
        let result = cmd(&[
            "route",
            "to",
            "sync",
            "--device",
            link,
            "--overwrite-conflict",
            "--json",
        ])
        .output()
        .unwrap();
        handle.join().unwrap();
        result
    });
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let route: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(route["schema"], "ocx.route-to/1");
    assert_eq!(route["devices"][0]["clients"].as_array().unwrap().len(), 28);
    let ownership = read(home.join("integrations/records.json"));
    let opid = ownership["opencode"]["opId"].as_str().unwrap();
    assert_eq!(
        fs::read(home.join("integrations/snapshots/opencode").join(opid)).unwrap(),
        unowned
    );
    let restarted = read(home.join("runtime-port.json"))["pid"]
        .as_u64()
        .unwrap();
    assert_ne!(restarted, u64::from(old_pid));
    let receipt = read(home.join("route-intent/receipt.json"));
    assert_eq!(
        receipt["selectedClients"],
        serde_json::json!(["codex", "claude", "opencode"])
    );
    let rows = receipt["outcomes"].as_array().unwrap();
    assert_eq!(rows.len(), 28);
    assert!(rows.iter().all(|r| r["outcome"] == "current"));
    let digest = receipt["appliedRouteIntentDigest"].as_str().unwrap();
    let op = read(opencode);
    assert_eq!(op["model"], "personal/model");
    assert_eq!(op["provider"]["mine"]["keep"], true);
    assert!(
        op["provider"]["opencodex"]["models"]
            .as_object()
            .is_some_and(|m| !m.is_empty())
    );
    assert!(
        fs::read_to_string(codex)
            .unwrap()
            .contains("# personal setting")
    );
    let report = || {
        server
            .state
            .managed_reports
            .lock()
            .unwrap()
            .iter()
            .find(|r| {
                r["appliedRouteIntentDigest"] == digest
                    && r["runtimeStartedAt"]
                        .as_i64()
                        .zip(r["lastApplyAt"].as_i64())
                        .is_some_and(|(start, apply)| start >= apply)
            })
            .cloned()
    };
    assert!(wait_until(Duration::from_secs(7), || report().is_some()));
    if let Some(bun) = std::env::var_os("OCX_TEST_STOCK_BUN") {
        let out = Command::new(bun)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/managed_report_oracle.ts"))
            .arg(home)
            .arg(report().unwrap().to_string())
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    #[cfg(target_os = "macos")]
    if snapshot.is_none() {
        if let Some(real) = std::env::var_os("OCX_TEST_CLAUDE_BIN") {
            check_installed_claude(home, port, server.port, Path::new(&real));
        }
        if let Some(real) = std::env::var_os("OCX_TEST_CODEX_BIN") {
            check_installed_codex(home, port, Path::new(&real));
        }
        if let Some(real) = std::env::var_os("OCX_TEST_OPENCODE_BIN") {
            check_installed_opencode(home, Path::new(&real));
        }
    }
    let proof_path = home.join("link/home-route-intent.json");
    let proof = read(proof_path.clone());
    server.state.route_unavailable.store(true, Ordering::SeqCst);
    let cached = invoke(&["--expect-link", link, "--json"]);
    assert!(
        cached.status.success(),
        "{}",
        String::from_utf8_lossy(&cached.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&cached.stdout).unwrap()["home"]["state"],
        "stale"
    );
    let deferred = cmd(&["route", "to", "sync", "--json"]).output().unwrap();
    assert_eq!(deferred.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&deferred.stdout).unwrap();
    assert_eq!(report["deferred"]["reason"], "intent_or_catalog_pending");
    assert_eq!(read(home.join("runtime-port.json"))["pid"], restarted);
    let after = read(proof_path.clone());
    for key in ["fetchedAt", "appliedAt", "appliedRouteIntentDigest"] {
        assert_eq!(after[key], proof[key]);
    }
    server
        .state
        .roster_unavailable
        .store(true, Ordering::SeqCst);
    let partial = invoke(&["--expect-link", link, "--json"]);
    assert_eq!(partial.status.code(), Some(1));
    let pending = read(home.join("route-intent/receipt.json"));
    assert_eq!(pending["catalogPending"], true);
    assert_eq!(pending["models"], receipt["models"]);
    assert!(pending["appliedRouteIntentDigest"].is_null());
    for row in pending["outcomes"].as_array().unwrap() {
        let selected = receipt["selectedClients"]
            .as_array()
            .unwrap()
            .contains(&row["client"]);
        assert_eq!(row["outcome"], if selected { "stale" } else { "current" });
    }
    server
        .state
        .roster_unavailable
        .store(false, Ordering::SeqCst);
    server
        .state
        .route_unavailable
        .store(false, Ordering::SeqCst);
    let restored = invoke(&["--expect-link", link, "--json"]);
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert_eq!(read(proof_path.clone())["appliedRouteIntentDigest"], digest);
    server.state.route_unsupported.store(true, Ordering::SeqCst);
    let reads = server.state.model_reads.load(Ordering::SeqCst);
    let legacy = invoke(&["--expect-link", link, "--json"]);
    assert!(
        legacy.status.success(),
        "{}",
        String::from_utf8_lossy(&legacy.stderr)
    );
    assert_eq!(server.state.model_reads.load(Ordering::SeqCst), reads);
    assert_eq!(
        read(home.join("config.json"))["client"]["selectedClients"],
        receipt["selectedClients"]
    );
    fs::write(
        home.join("route-intent/local-off.json"),
        r#"{"version":1,"clients":["opencode"]}"#,
    )
    .unwrap();
    let opted_out = invoke(&["--expect-link", link, "--json"]);
    assert_eq!(opted_out.status.code(), Some(1));
    assert_eq!(server.state.model_reads.load(Ordering::SeqCst), reads);
    let offline = read(home.join("route-intent/receipt.json"));
    assert!(offline["catalogPending"] == true && !proof_path.exists());
    assert_eq!(
        read(home.join("config.json"))["client"]["selectedClients"],
        serde_json::json!(["codex", "claude"])
    );
    let cleaned = read(home.join(".config/opencode/opencode.json"));
    assert_eq!(cleaned["model"], "personal/model");
    assert!(cleaned.pointer("/provider/opencodex").is_none());
    server
        .state
        .route_unsupported
        .store(false, Ordering::SeqCst);
    server
        .state
        .settings_status
        .store(old_status, Ordering::SeqCst);
    *server.state.settings_body.lock().unwrap() = old_body;
    server.state.codex_route.store(was_codex, Ordering::SeqCst);
    server
        .state
        .claude_route
        .store(was_claude, Ordering::SeqCst);
    let manual = cmd(&["restart"]).output().unwrap();
    assert!(
        manual.status.success(),
        "{}",
        String::from_utf8_lossy(&manual.stderr)
    );
    assert_ne!(read(home.join("runtime-port.json"))["pid"], restarted);
    for (name, hash) in auxiliary.iter().zip(preserved) {
        assert_eq!(
            ocx_child::platform::sha256_hex(&fs::read(home.join(name)).unwrap()),
            hash
        );
    }
    assert!(cmd(&["stop"]).output().unwrap().status.success());
}

#[cfg(unix)]
fn check_codex_route_off(source: &Path, server: &MockHomeServer) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    let scratch = Scratch::new("route-codex-off");
    let home = &scratch.0;
    let codex = home.join(".codex");
    fs::create_dir(&codex).unwrap();
    for f in ["config.json", "service-api-token"] {
        fs::copy(source.join(f), home.join(f)).unwrap();
    }
    let read = |path: &Path| -> Value { serde_json::from_slice(&fs::read(path).unwrap()).unwrap() };
    let path = codex.join("config.toml");
    let profile = codex.join("opencodex.config.toml");
    let journal = codex.join("opencodex-journal.json");
    let baseline = read(&home.join("config.json"));
    let original = "# user settings\nmodel = 'native'\n";
    let injected = format!(
        "{original}# Auto-injected by opencodex\nopenai_base_url = 'http://127.0.0.1:{}/v1'\n",
        baseline["port"]
    );
    let run_route = |mode| {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let out = Command::new(env!("CARGO_BIN_EXE_ocx"))
                .env_clear()
                .env("PATH", "")
                .env("HOME", home)
                .env("OPENCODEX_HOME", home)
                .args(["route", "to", "codex", mode, "--local", "--json"])
                .output()
                .unwrap();
            if out.stderr != b"another writer holds the mutation lock\n"
                || std::time::Instant::now() >= deadline
            {
                break out;
            }
            thread::sleep(Duration::from_millis(40));
        }
    };
    let off = || run_route("off");
    fs::write(&path, &injected).unwrap();
    fs::write(&profile, "managed profile").unwrap();
    let mut data = json!({"version":1,"originalConfig":STANDARD.encode(original),"originalProfile":STANDARD.encode("my profile"),
        "injectedConfigHash":ocx_child::platform::sha256_hex(injected.as_bytes()),"injectedProfileHash":ocx_child::platform::sha256_hex(b"managed profile"),
        "opencodexHome":home,"owner":{"kind":"client","apiKeyId":"foreign"}});
    fs::write(&journal, data.to_string()).unwrap();
    server.state.route_unavailable.store(true, Ordering::SeqCst);
    let refused = off();
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("different owner"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), injected);
    assert_eq!(read(&journal), data);
    data["owner"]["apiKeyId"] = baseline["client"]["apiKeyId"].clone();
    fs::write(&journal, data.to_string()).unwrap();
    let restored = off();
    server
        .state
        .route_unavailable
        .store(false, Ordering::SeqCst);
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    assert_eq!(fs::read_to_string(&profile).unwrap(), "my profile");
    assert!(!journal.exists());
    let config = read(&home.join("config.json"));
    assert_eq!(config["clientIntegrations"]["codex"], false);
    assert_eq!(
        config["client"]["selectedClients"],
        json!(["claude", "opencode"])
    );
    assert_eq!(config["claudeCode"], baseline["claudeCode"]);
    assert_eq!(
        config["client"]["priorCatalog"],
        baseline["client"]["priorCatalog"]
    );
    let record = read(&home.join("link/native-intent-originals.json"));
    assert_eq!(
        record["fields"]["codex"],
        json!({"original":null,"published":false})
    );
    let result: Value = serde_json::from_slice(&restored.stdout).unwrap();
    let row = result["devices"][0]["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["client"] == "codex")
        .unwrap();
    assert_eq!(row["applied"], "current");
    assert_eq!(row["source"], "local");
    assert!(result["devices"][0]["appliedRouteIntentDigest"].is_null());
    let personal =
        "model_provider = 'mine'\n[model_providers.mine]\nbase_url = 'https://example.invalid'\n";
    fs::write(&path, personal).unwrap();
    assert!(off().status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), personal);
    let inherit = || run_route("inherit");
    // Inheritance must also work when the Home has disabled Codex.
    assert!(inherit().status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), personal);
    server.state.codex_route.store(true, Ordering::SeqCst);
    fs::write(&path, original).unwrap();
    fs::remove_file(&profile).unwrap();
    let settings = json!({"version":1,"home":{"name":"fixture","version":"1"},"settings":{"fastMode":true,"multiAgentMode":"v2-plaintext","webSearchSidecarEnabled":false,"subagentDefaults":{"model":"fixture","reasoningEffort":"high"}}});
    let prior = server
        .state
        .settings_body
        .lock()
        .unwrap()
        .replace(serde_json::to_vec(&settings).unwrap());
    let status = server.state.settings_status.swap(200, Ordering::SeqCst);
    let apply = || {
        let out = inherit();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    apply();
    let state = read(&journal);
    assert_eq!(state["originalConfig"], STANDARD.encode(original));
    assert_eq!(
        state["injectedConfigFields"]["web_search"],
        "web_search = \"disabled\""
    );
    assert!(state.get("nativeInitialPending").is_none());
    let routed = fs::read_to_string(&path).unwrap();
    assert!(
        routed.contains("fast_mode = true")
            && routed.contains("default_subagent_model = \"fixture\"")
    );
    assert!(!routed.contains("multi_agent_v2"));
    if let Some(bun) = std::env::var_os("OCX_TEST_STOCK_BUN") {
        let oracle = Scratch::new("stock-reads-native-codex");
        let dir = oracle.0.join(".codex");
        fs::create_dir(&dir).unwrap();
        for file in ["config.toml", "opencodex.config.toml"] {
            fs::copy(codex.join(file), dir.join(file)).unwrap();
        }
        let mut stock = state.clone();
        stock["opencodexHome"] = json!(oracle.0);
        fs::write(dir.join("opencodex-journal.json"), stock.to_string()).unwrap();
        let out = Command::new(bun)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/codex_route_oracle.ts"))
            .env_clear()
            .env("HOME", &oracle.0)
            .env("OPENCODEX_HOME", &oracle.0)
            .env("CODEX_HOME", &dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let jbytes = fs::read(&journal).unwrap();
    let receipt = home.join("link/home-codex-settings.json");
    let applied_at = read(&receipt)["appliedAt"].clone();
    assert_eq!(read(&receipt)["document"], settings);
    fs::write(&path, format!("{routed}\n# personal edit\n")).unwrap();
    apply();
    assert_eq!(read(&receipt)["appliedAt"], applied_at);
    assert_eq!(fs::read(&journal).unwrap(), jbytes);
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .contains("# personal edit")
    );
    // Replay an interruption after the journal and profile have landed.
    let mut pending = state.clone();
    pending["nativeInitialPending"] = true.into();
    fs::write(&journal, pending.to_string()).unwrap();
    fs::write(&path, original).unwrap();
    apply();
    assert_eq!(fs::read_to_string(&path).unwrap(), routed);
    assert_eq!(read(&journal), state);
    let mut revised = settings.clone();
    revised["settings"]["fastMode"] = false.into();
    revised["settings"]["webSearchSidecarEnabled"] = true.into();
    *server.state.settings_body.lock().unwrap() = Some(serde_json::to_vec(&revised).unwrap());
    apply();
    assert_eq!(read(&receipt)["document"], revised);
    assert_eq!(
        read(&journal)["injectedConfigHash"],
        state["injectedConfigHash"]
    );
    let updated = fs::read_to_string(&path).unwrap();
    assert!(
        updated.contains("fast_mode = false") && !updated.contains("web_search = \"disabled\"")
    );
    assert!(
        fs::read_to_string(&profile)
            .unwrap()
            .contains("fast_mode = false")
    );
    fs::write(&path, format!("{updated}# later edit\n")).unwrap();
    *server.state.settings_body.lock().unwrap() = Some(serde_json::to_vec(&settings).unwrap());
    apply();
    assert_eq!(read(&receipt)["document"], settings);
    let edited = fs::read_to_string(&path).unwrap();
    assert!(edited.contains("# later edit") && edited.contains("fast_mode = true"));
    assert!(read(&journal).get("nativeConfigHash").is_none());
    let disabled = off();
    assert!(
        disabled.status.success(),
        "{}",
        String::from_utf8_lossy(&disabled.stderr)
    );
    let kept = fs::read_to_string(&path).unwrap();
    assert!(kept.contains("# later edit") && !kept.contains("openai_base_url"));
    fs::write(&path, original).unwrap();
    assert!(!profile.exists() && !journal.exists());
    // Opt-out during the initial write must clean up the generated profile and journal
    // even if the process had not reached config.toml yet.
    fs::write(&journal, pending.to_string()).unwrap();
    let out = off();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!journal.exists());
    if let Some(corpus) = std::env::var_os("OCX_TEST_EXISTING_ROUTE") {
        // Only the dedicated test home is writable. The capture contains no connection credentials.
        let corpus = Path::new(&corpus);
        let mut local = read(&home.join("config.json"));
        let toml = fs::read_to_string(corpus.join("config.toml")).unwrap();
        let parsed = toml_edit::Document::parse(toml.as_str()).unwrap();
        let url =
            url::Url::parse(parsed.get("openai_base_url").unwrap().as_str().unwrap()).unwrap();
        local["port"] = json!(url.port().unwrap());
        fs::write(home.join("config.json"), local.to_string()).unwrap();
        let captured = read(&corpus.join("home-codex-settings.json"))["document"].clone();
        *server.state.settings_body.lock().unwrap() = Some(serde_json::to_vec(&captured).unwrap());
        fs::write(&path, &toml).unwrap();
        let original_profile = fs::read(corpus.join("opencodex.config.toml")).unwrap();
        fs::write(&profile, &original_profile).unwrap();
        let mut captured_journal = read(&corpus.join("opencodex-journal.json"));
        captured_journal["opencodexHome"] = json!(home);
        captured_journal["owner"] = json!({"kind":"client","apiKeyId":local["client"]["apiKeyId"]});
        let saved = serde_json::to_vec(&captured_journal).unwrap();
        fs::write(&journal, &saved).unwrap();
        apply();
        assert_eq!(read(&receipt)["document"], captured);
        assert_eq!(fs::read(&journal).unwrap(), saved);
        assert_eq!(fs::read_to_string(&path).unwrap(), toml);
        assert_eq!(fs::read(&profile).unwrap(), original_profile);
        let mut change = captured.clone();
        change["settings"]["fastMode"] = json!(captured["settings"]["fastMode"] != true);
        change["settings"]["webSearchSidecarEnabled"] =
            json!(captured["settings"]["webSearchSidecarEnabled"] != true);
        change["settings"]["subagentDefaults"] =
            json!({"model":"fixture","reasoningEffort":"high"});
        *server.state.settings_body.lock().unwrap() = Some(serde_json::to_vec(&change).unwrap());
        apply();
        assert_eq!(read(&receipt)["document"], change);
        let post = fs::read_to_string(&path).unwrap();
        let applied = toml_edit::Document::parse(post.as_str()).unwrap();
        // Compare every untouched top-level value on the captured laptop file.
        for (k, v) in parsed
            .iter()
            .filter(|(k, _)| !matches!(*k, "features" | "agents" | "web_search"))
        {
            fn same(old: &toml_edit::Item, new: &toml_edit::Item, a: &str, b: &str) {
                if let Some(table) = old.as_table() {
                    assert_eq!(table.len(), new.as_table().unwrap().len());
                    for (k, v) in table.iter() {
                        same(v, new.get(k).unwrap(), a, b);
                    }
                } else {
                    assert_eq!(&a[old.span().unwrap()], &b[new.span().unwrap()]);
                }
            }
            same(v, applied.get(k).unwrap(), &toml, &post);
        }
        let final_j = read(&journal);
        for k in [
            "originalConfig",
            "originalProfile",
            "injectedConfigHash",
            "injectedCatalogBinding",
            "injectedRootHistory",
        ] {
            assert_eq!(final_j[k], captured_journal[k]);
        }
    }
    server.state.codex_route.store(false, Ordering::SeqCst);
    server.state.settings_status.store(status, Ordering::SeqCst);
    *server.state.settings_body.lock().unwrap() = prior;
}

#[cfg(unix)]
fn check_applied_disconnect(source: &Path, app: &Path, recover: bool) {
    use serde_json::{Value, json};
    let scratch = Scratch::new("applied-disconnect");
    let h = &scratch.0;
    let read = |p: &Path| serde_json::from_slice::<Value>(&fs::read(p).unwrap()).unwrap();
    let dest = h.join("xdg/opencode/opencode.json");
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    let mut config = read(&source.join("config.json"));
    config["port"] = pick_ephemeral_link_port().unwrap().into();
    for field in ["priorCatalog", "catalogFingerprint"] {
        config["client"].as_object_mut().unwrap().remove(field);
    }
    fs::write(h.join("config.json"), config.to_string()).unwrap();
    for rel in [
        "service-api-token",
        "route-intent/receipt.json",
        "route-intent/local-off.json",
        "link/file-intent-originals.json",
    ] {
        fs::create_dir_all(h.join(rel).parent().unwrap()).unwrap();
        fs::copy(source.join(rel), h.join(rel)).unwrap();
    }
    let grok = h.join(".grok/config.toml");
    fs::create_dir(grok.parent().unwrap()).unwrap();
    let personal = "# OpenCodex was here before this Link";
    let block = format!(
        "{personal}\n# >>> opencodex managed block — do not edit (removed by `ocx stop`) >>>\n[model_providers.opencodex]\napi_key = 'opencodex-loopback'\n# <<< opencodex managed block <<<\n"
    );
    fs::write(&grok, &block).unwrap();
    let records = h.join("integrations/records.json");
    fs::create_dir(records.parent().unwrap()).unwrap();
    let mut owners = read(&source.join("integrations/records.json"));
    owners["opencode"]["configPath"] = json!(dest);
    let providers = r#"{"providers":{"mine":{},"opencodex":{"apiKey":"owned"}},"extra":"keep"}"#;
    let hash = |s: &str| ocx_child::platform::sha256_hex(s.as_bytes())[..16].to_owned();
    let block_hash = hash(r#"[[["providers","opencodex"],{"apiKey":"owned"}]]"#);
    for client in ["prime", "omo"] {
        let path = h.join(format!(".{client}/agent/models.json"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, providers).unwrap();
        owners[client] = json!({
            "clientId":client,"configPath":path,"opId":"stock-provider",
            "appliedAt":"2026-11-01T00:00:00Z","fragmentPaths":[["providers","opencodex"]],
            "fileFingerprint":hash(providers),"blockFingerprint":block_hash,"semanticBlockFingerprint":block_hash,
            "createdContainers":[]
        });
    }
    let pi = h.join(".pi/agent/models.json");
    let commandcode = h.join(".commandcode/providers.json");
    fs::create_dir_all(commandcode.parent().unwrap()).unwrap();
    fs::write(&commandcode, providers).unwrap();
    owners["commandcode"] = owners["prime"].clone();
    owners["commandcode"]["clientId"] = json!("commandcode");
    owners["commandcode"]["configPath"] = json!(commandcode);
    let kilo = h.join("xdg/kilo/config.json");
    fs::create_dir_all(kilo.parent().unwrap()).unwrap();
    let kilo_before = providers.replace("providers", "provider");
    fs::write(&kilo, &kilo_before).unwrap();
    let kilo_hash = hash(r#"[[["provider","opencodex"],{"apiKey":"owned"}]]"#);
    owners["kilo"] = json!({"clientId":"kilo","configPath":kilo,"opId":"stock-kilo",
        "appliedAt":"2026-11-01T00:00:00Z","fragmentPaths":[["provider","opencodex"]],
        "fileFingerprint":hash(&kilo_before),"blockFingerprint":kilo_hash,"semanticBlockFingerprint":kilo_hash});
    let edited_omo = providers.replace("owned", "user edited");
    if recover {
        fs::write(h.join(".omo/agent/models.json"), &edited_omo).unwrap();
        owners.as_object_mut().unwrap().remove("pi");
        let originals = h.join("link/file-intent-originals.json");
        let mut original = read(&originals);
        original["clients"]["kilo"] = json!({});
        owners.as_object_mut().unwrap().remove("kilo");
        fs::write(
            &kilo,
            r#"{"provider":{"mine":{}},/*personal*/"extra":"keep",}"#,
        )
        .unwrap();
        original["clients"]["commandcode"] = json!({"modelNames":"alias"});
        owners.as_object_mut().unwrap().remove("commandcode");
        fs::write(&commandcode, r#"{"providers":{"mine":{}},"extra":"keep"}"#).unwrap();
        original["clients"]["pi"] = json!({});
        fs::write(originals, original.to_string()).unwrap();
        fs::create_dir_all(pi.parent().unwrap()).unwrap();
        fs::write(&pi, r#"{"providers":{"mine":{}},"prior":"keep"}"#).unwrap();
    }
    fs::write(&records, owners.to_string()).unwrap();
    let bytes = fs::read(app).unwrap();
    let mut edited = read(app);
    edited["provider"]["opencodex"]["userEdit"] = true.into();
    fs::write(&dest, edited.to_string()).unwrap();
    let run = |args: &[&str]| {
        run_without_contention(
            Command::new(env!("CARGO_BIN_EXE_ocx"))
                .args(["disconnect", "--json"])
                .args(args)
                .env_clear()
                .env("HOME", h)
                .env("CODEX_HOME", h)
                .env("OPENCODEX_HOME", h)
                .env("XDG_CONFIG_HOME", h.join("xdg")),
        )
    };
    assert!(!run(&[]).status.success());
    assert_eq!(fs::read_to_string(&grok).unwrap(), block);
    assert!(h.join("service-api-token").is_file());
    assert_eq!(read(&dest), edited);
    assert_eq!(
        read(&h.join("desktop-remote/disconnect.json"))["phase"],
        "prepared"
    );
    let receipt = read(&h.join("route-intent/receipt.json"));
    let models = receipt["models"].as_array().unwrap();
    assert!(
        !models.is_empty()
            && models.iter().all(|r| r["namespaced"].is_string()
                && r["provider"].is_string()
                && r["id"].is_string())
    );
    let result = if recover {
        run(&["--recover-config", "--yes"])
    } else {
        fs::write(&dest, &bytes).unwrap();
        run(&[])
    };
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for client in ["prime", "omo"] {
        assert_eq!(
            read(&h.join(format!(".{client}/agent/models.json"))),
            json!({"providers":{"mine":{}},"extra":"keep"})
        );
        assert!(read(&records).get(client).is_none());
    }
    assert_eq!(
        read(&dest),
        json!({"provider":{"mine":{"z":1,"a":2}},"model":"mine/keep"})
    );
    if recover {
        let pi_config = read(&pi);
        assert_eq!(pi_config["prior"], "keep");
        assert_eq!(pi_config["providers"]["mine"], json!({}));
        assert!(
            pi_config["providers"]["opencodex"]["models"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );
        assert_eq!(read(&records)["pi"]["configPath"], json!(pi));
        let restored = read(&commandcode);
        assert_eq!(restored["providers"]["mine"], json!({}));
        assert_eq!(restored["extra"], "keep");
        assert!(
            restored["providers"]["opencodex"]["models"]
                .as_object()
                .is_some_and(|models| !models.is_empty())
        );
        assert_eq!(read(&records)["commandcode"]["modelNames"], "alias");
        let config = read(&kilo);
        assert_eq!(config["provider"]["mine"], json!({}));
        assert_eq!(config["extra"], "keep");
        assert!(
            config["provider"]["opencodex"]["models"]
                .as_object()
                .is_some_and(|m| !m.is_empty())
        );
        assert_eq!(read(&records)["kilo"]["configPath"], json!(kilo));
        assert_eq!(read(&records).as_object().unwrap().len(), 3);
    } else {
        assert_eq!(
            read(&commandcode),
            json!({"providers":{"mine":{}},"extra":"keep"})
        );
        assert_eq!(read(&kilo), json!({"provider":{"mine":{}},"extra":"keep"}));
        assert_eq!(read(&records), json!({"pi": owners["pi"]}));
    }
    assert_eq!(fs::read_to_string(&grok).unwrap(), personal);
    assert!(!h.join("service-api-token").exists());
    let expected = if recover {
        edited.to_string().into_bytes()
    } else {
        bytes
    };
    let operations = fs::read_to_string(h.join("integrations/journal.jsonl")).unwrap();
    let entries: Vec<_> = operations
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect();
    for client in ["prime", "omo"] {
        let rows: Vec<_> = entries
            .iter()
            .filter(|row| row["clientId"] == client)
            .collect();
        let overwritten = recover && client == "omo";
        assert_eq!(rows.len(), if overwritten { 2 } else { 1 });
        assert_eq!(rows.last().unwrap()["kind"], "disable");
        if overwritten {
            assert_eq!(rows[0]["kind"], "overwrite");
        }
        let snapshot = rows[0]["snapshot"]["relPath"].as_str().unwrap();
        assert_eq!(
            fs::read_to_string(h.join("integrations").join(snapshot)).unwrap(),
            if overwritten {
                edited_omo.as_str()
            } else {
                providers
            }
        );
    }
    let kinds: Vec<_> = entries
        .iter()
        .filter(|row| row["clientId"] == "opencode")
        .map(|row| row["kind"].clone())
        .collect();
    assert_eq!(
        kinds,
        if recover {
            vec![json!("overwrite"), json!("disable")]
        } else {
            vec![json!("disable")]
        }
    );
    let snapshots = h.join("integrations/snapshots/opencode");
    assert!(
        fs::read_dir(snapshots)
            .unwrap()
            .any(|p| fs::read(p.unwrap().path()).unwrap() == expected)
    );
}
#[cfg(unix)]
fn check_journal_handover(home: &Path, port: u16, key_id: &str) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let codex = home.join("handover-test");
    fs::create_dir(&codex).unwrap();
    let cli = env!("CARGO_BIN_EXE_ocx");
    let run = || {
        Command::new(cli)
            .args(["internal", "handover-codex-journal", "--json"])
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .env("CODEX_HOME", &codex)
            .output()
            .unwrap()
    };
    let outcome = || {
        let result = run();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()["outcome"].clone()
    };
    assert_eq!(outcome(), "missing");
    let content = format!("openai_base_url = 'http://127.0.0.1:{port}/v1'\n");
    let path = codex.join("config.toml");
    fs::write(&path, &content).unwrap();
    let journal = codex.join("opencodex-journal.json");
    let original = serde_json::json!({"version":1,"opencodexHome":home,"originalConfig":STANDARD.encode(b"# native\nmodel = 'original'\n"),
        "originalProfile":null,"injectedProfileHash":null,"injectedConfigHash":ocx_child::platform::sha256_hex(content.as_bytes()),
        "owner":{"kind":"process","pid":123},"pid":123,"timestamp":"2026-12-01T00:00:00Z","futureField":"untouched"});
    let bytes = serde_json::to_string_pretty(&original).unwrap();
    fs::write(&journal, &bytes).unwrap();
    fs::write(&path, "# user edit").unwrap();
    assert!(!run().status.success());
    assert_eq!(fs::read_to_string(&journal).unwrap(), bytes);
    fs::write(&path, &content).unwrap();
    assert_eq!(outcome(), "adopted");
    let adopted = fs::read_to_string(&journal).unwrap();
    assert_eq!(outcome(), "owned");
    assert_eq!(fs::read_to_string(&journal).unwrap(), adopted);
    let mut doc: serde_json::Value = serde_json::from_str(&adopted).unwrap();
    assert_eq!(doc["owner"]["apiKeyId"], key_id);
    doc["owner"] = original["owner"].clone();
    assert_eq!(doc, original);
    doc["owner"] = serde_json::json!({"kind":"client","apiKeyId":"another"});
    fs::write(&journal, doc.to_string()).unwrap();
    assert_eq!(outcome(), "foreign");
    assert_eq!(fs::read_to_string(&journal).unwrap(), doc.to_string());
    fs::write(&journal, &adopted).unwrap();
    if let Some(bun) =
        std::env::var_os("OCX_TEST_JOURNAL_BUN").or_else(|| std::env::var_os("OCX_TEST_STOCK_BUN"))
    {
        let oracle = std::env::var_os("OCX_TEST_JOURNAL_ORACLE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/managed_journal_oracle.ts")
            });
        let result = Command::new(bun)
            .arg(oracle)
            .args([cli, key_id])
            .env("HOME", home)
            .env("CODEX_HOME", &codex)
            .env("OPENCODEX_HOME", home)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
#[cfg(unix)]
fn check_managed_reports(home: &Path, server: &MockHomeServer, link: &str) {
    use serde_json::{Value, json};
    let path = home.join("route-intent/receipt.json");
    let mut current: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    current.as_object_mut().unwrap().remove("catalogPending");
    let doc = json!({"version":1,"home":{"name":"fixture","version":"1"},"settings":{"fastMode":false,"multiAgentMode":"v1","webSearchSidecarEnabled":true,"subagentDefaults":null}});
    let digest = ocx_child::codex_settings::codex_settings_digest(
        &ocx_child::codex_settings::parse_home_codex_settings_document(
            &serde_json::to_vec(&doc).unwrap(),
        )
        .unwrap()
        .settings,
    );
    let settings_path = home.join("link/home-codex-settings.json");
    let settings = json!({"document":doc,"fetchedAt":"2025-01-01T00:00:00.000Z","linkId":link});
    fs::write(&settings_path, settings.to_string()).unwrap();
    fs::write(&path, current.to_string()).unwrap();
    let matching = || {
        server
            .state
            .managed_reports
            .lock()
            .unwrap()
            .iter()
            .find(|r| {
                r["appliedCodexSettingsDigest"] == digest
                    && r["routeClientOutcomes"].as_array().unwrap().len() == 28
            })
            .cloned()
    };
    assert!(wait_until(Duration::from_secs(7), || matching().is_some()));
    let report = matching().unwrap();
    assert_eq!(report["lastApplyAt"], 1735689600000u64);
    assert!(
        report["routeClientOutcomes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r.get("target").is_none() && r.get("message").is_none())
    );
    if let Some(bun) = std::env::var_os("OCX_TEST_STOCK_BUN") {
        let check = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/managed_report_oracle.ts");
        let out = Command::new(bun)
            .arg(check)
            .arg(home)
            .arg(report.to_string())
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    if std::env::var_os("OCX_TEST_PARITY_PERIOD").is_some() {
        let start = std::time::Instant::now();
        let count = server.state.managed_reports.lock().unwrap().len();
        assert!(wait_until(Duration::from_secs(65), || server
            .state
            .managed_reports
            .lock()
            .unwrap()
            .len()
            > count));
        let reports = server.state.managed_reports.lock().unwrap();
        let periodic = reports.last().unwrap();
        assert_eq!(periodic["runtimeStartedAt"], report["runtimeStartedAt"]);
        assert_eq!(
            periodic["routeClientOutcomes"],
            report["routeClientOutcomes"]
        );
        assert!(periodic["sequence"].as_u64() > report["sequence"].as_u64());
        assert!(start.elapsed() >= Duration::from_secs(55));
        println!(
            "Unchanged route and settings evidence re-reported after {:.1}s",
            start.elapsed().as_secs_f64()
        );
    }
    server.state.reject_extended.store(true, Ordering::SeqCst);
    current["catalogPending"] = true.into();
    fs::write(&path, current.to_string()).unwrap();
    assert!(wait_until(Duration::from_secs(7), || server
        .state
        .managed_reports
        .lock()
        .unwrap()
        .iter()
        .any(|r| r["sequence"].as_u64() > report["sequence"].as_u64()
            && r["routeClientOutcomes"] == json!([])
            && r["appliedCodexSettingsDigest"] == digest)));
    assert!(wait_until(Duration::from_secs(3), || server
        .state
        .parity_reports
        .lock()
        .unwrap()
        .iter()
        .any(
            |r| r.applied_codex_settings_digest.as_deref() == Some(&digest)
        )));
    server.state.reject_extended.store(false, Ordering::SeqCst);
}

#[cfg(unix)]
fn check_codex_autostart(home: &Path, port: u16) {
    use std::os::unix::fs::PermissionsExt;
    let app = home.join("codex-autostart");
    fs::create_dir(&app).unwrap();
    fs::write(app.join("config.toml"),format!("# Auto-injected by opencodex (undo: ocx restore)\nopenai_base_url='http://127.0.0.1:{port}/v1'\n")).unwrap();
    let codex = app.join("codex");
    fs::write(&codex,r#"#!/bin/sh
if [ "$1" = "--version" ]; then exit 0; fi
test "$OPENCODEX_API_AUTH_TOKEN" = "opencodex-local" && test -z "$OPENCODEX_ADMIN_AUTH_TOKEN" && test "$2" = "original argument"
"#).unwrap();
    fs::set_permissions(codex, fs::Permissions::from_mode(0o700)).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ocx"))
            .args(args)
            .env_clear()
            .env("HOME", home)
            .env("CODEX_HOME", &app)
            .env("OPENCODEX_HOME", home)
            .env("OPENCODEX_ADMIN_AUTH_TOKEN", "fixture-admin")
            .env("PATH", &app)
            .output()
            .unwrap()
    };
    assert!(run(&["codex", "--version"]).status.success());
    assert!(!home.join("runtime-port.json").exists());
    let start = run(&["codex", "exec", "original argument"]);
    assert!(
        start.status.success(),
        "{}",
        String::from_utf8_lossy(&start.stderr)
    );
    let health = run(&["health", "--json"]);
    let stopped = run(&["stop"]);
    assert!(health.status.success() && stopped.status.success());
    assert!(!home.join("runtime-port.json").exists());
}

#[cfg(unix)]
fn check_claude_launch(home: &Path, port: u16) {
    use std::os::unix::fs::PermissionsExt;
    let executable = home.join("claude");
    fs::write(
        &executable,
        r#"#!/bin/sh
test "$1" = "--settings" && test "$2" = "a path" || exit 7
test -z "$OPENCODEX_ADMIN_AUTH_TOKEN$OPENCODEX_API_AUTH_TOKEN" || exit 8
test "$ANTHROPIC_AUTH_TOKEN" = "$EXPECTED_AUTH" || exit 9
"#,
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let dir = home.join(".claude");
    let run = |base: &str, auth: &str, expected: &str| {
        Command::new(env!("CARGO_BIN_EXE_ocx"))
            .env_clear()
            .env("HOME", home)
            .env("PATH", home)
            .env("OPENCODEX_HOME", home)
            .env("CLAUDE_CONFIG_DIR", &dir)
            .env("ANTHROPIC_BASE_URL", base)
            .env("ANTHROPIC_AUTH_TOKEN", auth)
            .env("EXPECTED_AUTH", expected)
            .env("OPENCODEX_ADMIN_AUTH_TOKEN", "private-admin")
            .env("OPENCODEX_API_AUTH_TOKEN", "private-data")
            .args(["claude", "--settings", "a path"])
            .output()
            .unwrap()
    };
    assert!(run("", "private-data", "opencodex-local").status.success());
    let agent = fs::read_to_string(dir.join("agents/ocx-fixture.md")).unwrap();
    assert!(agent.contains("<!-- ocx-route: ocx-claude-provider--fixture -->"));
    let path = dir.join("cache/gateway-models.json");
    let initial = fs::read(&path).unwrap();
    let cache: serde_json::Value = serde_json::from_slice(&initial).unwrap();
    assert_eq!(cache["baseUrl"], format!("http://127.0.0.1:{port}"));
    assert_eq!(
        cache["models"],
        serde_json::json!([{"id":"ocx-claude-fixture","description":"fixture"}])
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        run("https://example.invalid", "private-admin", "")
            .status
            .success()
    );
    assert!(
        run("https://example.invalid", "user-key", "user-key")
            .status
            .success()
    );
    assert_eq!(fs::read(path).unwrap(), initial);
}

#[cfg(unix)]
fn check_native_claude(home: &Path, config: &serde_json::Value) {
    use std::os::unix::fs::PermissionsExt;
    let dir = home.join("native-claude");
    fs::create_dir(&dir).unwrap();
    let settings = br#"{"model":"ocx-claude-remote--x","theme":"dark"}"#;
    fs::write(dir.join("settings.json"), settings).unwrap();
    let bin = dir.join("claude");
    fs::write(
        &bin,
        r#"#!/bin/sh
test "$1" = "--model" && test "$2" = "$EXPECTED" && test "$3" = "--print" || exit 1
test -z "$ANTHROPIC_DEFAULT_OPUS_MODEL$ANTHROPIC_DEFAULT_OPUS_MODEL_NAME" || exit 2
test "$ANTHROPIC_DEFAULT_SONNET_MODEL" = "claude-sonnet-native" || exit 3
test "$ANTHROPIC_MODEL" = "my/own" && test "$ENABLE_TOOL_SEARCH" = force || exit 4
test "$ANTHROPIC_API_KEY" = user-auth && test -z "$CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY"
"#,
    )
    .unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    let mut disabled = config.clone();
    disabled["claudeCode"] = serde_json::json!({"enabled":false,"model":"sonnet"});
    disabled["providers"] = serde_json::json!({"remote":{}});
    let path = home.join("config.json");
    fs::write(&path, disabled.to_string()).unwrap();
    for (args, expected) in [
        (vec!["--print"], "sonnet"),
        (vec!["--model", "opus", "--print"], "opus"),
    ] {
        let status = Command::new(env!("CARGO_BIN_EXE_ocx"))
            .arg("claude")
            .args(args)
            .env_clear()
            .env("OPENCODEX_HOME", home)
            .env("HOME", home)
            .env("CLAUDE_CONFIG_DIR", &dir)
            .env("PATH", &dir)
            .env("EXPECTED", expected)
            .env("ANTHROPIC_DEFAULT_OPUS_MODEL", "ocx-claude-remote--x")
            .env("ANTHROPIC_DEFAULT_OPUS_MODEL_NAME", "x (remote)")
            .env("ANTHROPIC_DEFAULT_SONNET_MODEL", "claude-sonnet-native")
            .env("ANTHROPIC_MODEL", "my/own")
            .env("ANTHROPIC_API_KEY", "user-auth")
            .env("ENABLE_TOOL_SEARCH", "force")
            .env("CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY", "1")
            .status()
            .unwrap();
        assert!(status.success());
    }
    assert_eq!(fs::read(dir.join("settings.json")).unwrap(), settings);
    assert!(!home.join("runtime-port.json").exists());
    fs::write(path, config.to_string()).unwrap();
}

/// Use an installed Claude binary and restrict its network to the fixture ports.
#[cfg(target_os = "macos")]
fn check_installed_claude(home: &Path, port: u16, tunnel: u16, real: &Path) {
    let bin = home.join("claude-install-bin");
    fs::create_dir(&bin).unwrap();
    std::os::unix::fs::symlink(real, bin.join("claude")).unwrap();
    let policy = format!(
        "(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote tcp \"localhost:{port}\"))(allow network-outbound (remote tcp \"localhost:{tunnel}\"))"
    );
    let result = Command::new("/usr/bin/sandbox-exec")
        .args([
            "-p",
            &policy,
            env!("CARGO_BIN_EXE_ocx"),
            "claude",
            "--print",
            "--model",
            "ocx-claude-fixture",
            "--tools",
            "",
            "--no-session-persistence",
            "say hello",
        ])
        .env_clear()
        .env("HOME", home)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("OPENCODEX_HOME", home)
        .env("CLAUDE_CONFIG_DIR", home.join(".claude"))
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .env("DISABLE_TELEMETRY", "1")
        .env("TMPDIR", home)
        .current_dir(home)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "Claude Code failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&result.stdout).trim(),
        "OCX_RUST_FIXTURE_REPLY"
    );
}

#[cfg(target_os = "macos")]
fn check_installed_codex(home: &Path, port: u16, real: &Path) {
    let bin = home.join("codex-install-bin");
    fs::create_dir(&bin).unwrap();
    std::os::unix::fs::symlink(real, bin.join("codex")).unwrap();
    let codex_home = home.join(".codex");
    let policy = format!(
        "(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote tcp \"localhost:{port}\"))"
    );
    let result = Command::new("/usr/bin/sandbox-exec")
        .args([
            "-p",
            &policy,
            env!("CARGO_BIN_EXE_ocx"),
            "codex",
            "exec",
            "--skip-git-repo-check",
            "--ephemeral",
            "-m",
            "ocx-codex-fixture",
            "say hello",
        ])
        .env_clear()
        .env("HOME", home)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("OPENCODEX_HOME", home)
        .env("CODEX_HOME", &codex_home)
        .env("CODEX_API_KEY", "sk-fixture-test")
        .env("TMPDIR", home)
        .current_dir(home)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "Codex failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&result.stdout).trim(),
        "OCX_CODEX_FIXTURE_REPLY"
    );
}

#[cfg(target_os = "macos")]
fn check_installed_opencode(home: &Path, real: &Path) {
    let app_home = home.join("installed-opencode");
    let bin = app_home.join("bin");
    fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(real, bin.join("opencode")).unwrap();
    // OpenCode starts a private loopback server on an ephemeral port.
    let policy = r#"(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote tcp "localhost:*"))(allow network-outbound (remote unix-socket))"#;
    let result = Command::new("/usr/bin/sandbox-exec")
        .args([
            "-p",
            policy,
            env!("CARGO_BIN_EXE_ocx"),
            "opencode",
            "run",
            "--standalone",
            "--format",
            "json",
            "--model",
            "opencodex/ocx-codex-fixture",
            "say hello",
        ])
        .env_clear()
        .env("HOME", &app_home)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("OPENCODEX_HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", app_home.join("data"))
        .env("XDG_STATE_HOME", app_home.join("state"))
        .env("XDG_CACHE_HOME", app_home.join("cache"))
        .env("TMPDIR", &app_home)
        .current_dir(&app_home)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success() && stdout.contains("OCX_CODEX_FIXTURE_REPLY"),
        "OpenCode fixture failed: {} {}",
        String::from_utf8_lossy(&result.stderr),
        stdout
    );
}

#[test]
fn managed_relay_uses_the_full_link_key_without_claiming_codex_files() {
    let _lifecycle = FULL_CLIENT_LIFECYCLE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let scratch = Scratch::new("managed-handoff");
    let token_path = scratch.0.join("service-api-token");
    let token = format!("ocx_data_{}", "a".repeat(40));
    let key_id = "link:managed-fixture";
    let link_id = "lnk_0123456789abcdef";
    let home = MockHomeServer::start(&token, key_id, link_id);
    let port = pick_ephemeral_link_port().unwrap();
    let fingerprint = ocx_child::relay_auth::token_fingerprint_hex(&token);
    let origin = format!("http://127.0.0.1:{}", home.port);
    let config = fixture_link_config(port, home.port, link_id, key_id, &fingerprint);
    fs::write(scratch.0.join("config.json"), config.to_string()).unwrap();
    ocx_child::platform::write_private_atomic(&token_path, token.as_bytes()).unwrap();
    let project = || {
        Command::new(env!("CARGO_BIN_EXE_ocx-child"))
            .args(["internal", "managed-link-handoff"])
            .env("OPENCODEX_HOME", &scratch.0)
            .output()
            .unwrap()
    };
    let receipt_path = scratch.0.join("desktop-remote/disconnect.json");
    fs::create_dir(receipt_path.parent().unwrap()).unwrap();
    let mut receipt = serde_json::json!({"phase":"prepared", "version":1,
        "owner":{"serverUrl":origin,"apiKeyId":key_id,"connectedAt":"2026-11-01T00:00:00Z"},
        "tokenFingerprint":fingerprint, "keepCatalog":true,"catalogAfter":{"kind":"absent"}});
    fs::write(&receipt_path, receipt.to_string()).unwrap();
    assert!(!project().status.success());
    receipt["phase"] = "complete".into();
    fs::write(&receipt_path, receipt.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!project().status.success());
        fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let result = project();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let input = String::from_utf8(result.stdout).unwrap();
    let input = input.trim();
    assert!(!input.contains(&token));
    let parsed: serde_json::Value = serde_json::from_str(input).unwrap();
    let generation = parsed["generation"].as_str().unwrap();
    #[cfg(unix)]
    {
        let run = |args: &[&str]| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_ocx"));
            cmd.args(args)
                .env_remove("OCX_SERVICE")
                .env("HOME", &scratch.0)
                .env("OPENCODEX_HOME", &scratch.0);
            cmd
        };
        let check_link = || {
            let result = run(&["link", "status"]).output().unwrap();
            assert!(result.status.success());
            let link: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(link["links"].as_array().unwrap().len(), 1);
            assert_eq!(link["links"][0]["direction"], "hub-initiated");
            assert_eq!(link["links"][0]["id"], link_id);
            assert_eq!(
                link["child"],
                serde_json::json!({
                    "state":"idle", "alias":origin, "since":config["client"]["connectedAt"], "reason":null
                })
            );
        };
        check_link();
        let tunnel = || {
            let result = run(&["connect", "status", "--json"]).output().unwrap();
            assert!(result.status.success());
            serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()["linkTunnel"]
                .clone()
        };
        assert_eq!(
            tunnel(),
            serde_json::json!({"state":"unknown","reason":"runtime_not_running"})
        );
        let catalog_home = scratch.0.join("catalog-diagnostics");
        fs::create_dir(&catalog_home).unwrap();
        let catalog = catalog_home.join("opencodex-catalog.json");
        let probe = catalog_home.join("codex-probe");
        fs::write(
            &probe,
            r#"#!/bin/sh
test "$*" = "debug models --bundled" && test "$OCX_SHIM_BYPASS" = "1" || exit 2
echo '{"models":[{"slug":"native","base_instructions":"ok","default_reasoning_level":"high"}]}'
"#,
        )
        .unwrap();
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o700)).unwrap();
        let diagnosis = || {
            let result = run(&["connect", "status", "--json"])
                .env("CODEX_HOME", &catalog_home)
                .env("CODEX_CLI_PATH", &probe)
                .output()
                .unwrap();
            assert!(result.status.success());
            serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()
        };
        assert_eq!(diagnosis()["catalog"], "missing");
        for (bytes, verdict) in [("", "unsafe"), ("another-key", "changed")] {
            ocx_child::platform::write_private_atomic(&token_path, bytes.as_bytes()).unwrap();
            assert_eq!(diagnosis()["token"], verdict);
            check_link();
            assert!(!project().status.success());
        }
        fs::remove_file(&token_path).unwrap();
        assert_eq!(diagnosis()["token"], "missing");
        assert!(!project().status.success());
        ocx_child::platform::write_private_atomic(&token_path, token.as_bytes()).unwrap();
        fs::write(
            &catalog,
            r#"{"models":[{"slug":"fixture","default_reasoning_level":"ultra"}]}"#,
        )
        .unwrap();
        let incompatible = diagnosis();
        assert_eq!(incompatible["readiness"], "incompatible");
        assert!(
            incompatible["readinessReason"]
                .as_str()
                .unwrap()
                .contains("ultra")
        );
        fs::write(
            &catalog,
            r#"{"models":[{"slug":"fixture","default_reasoning_level":"minimal"}]}"#,
        )
        .unwrap();
        assert_eq!(diagnosis()["readiness"], "ready");
        fs::write(&catalog, "{").unwrap();
        assert_eq!(diagnosis()["readiness"], "unverified");
        let refresh = || {
            // Stock lifecycle locks are shared with other OCX processes on this uid.
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                let output = run(&["internal", "sync-catalog", "--json"])
                    .env("CODEX_HOME", &catalog_home)
                    .env("CODEX_CLI_PATH", &probe)
                    .output()
                    .unwrap();
                if output.stderr != b"another writer holds the mutation lock\n"
                    || std::time::Instant::now() >= deadline
                {
                    break output;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        };
        let refreshed = refresh();
        assert!(
            refreshed.status.success(),
            "{}",
            String::from_utf8_lossy(&refreshed.stderr)
        );
        let cache = catalog_home.join("models_cache.json");
        let alt = catalog_home.join("user-models.json");
        let codex_toml = catalog_home.join("config.toml");
        fs::write(&codex_toml, "model_catalog_json = 'user-models.json'\n").unwrap();
        fs::write(&alt, r#"{"models":[{"slug":"routed/fixture","context_window":1e6,"meta":{"20":"b","2":"a","first":true}}]}"#).unwrap();
        let mut original_cache = serde_json::json!({"models":[{"slug":"gpt-account-preview","supported_in_api":true,
            "visibility":"list","base_instructions":"native","comp_hash":null,"shell_type":"unified_exec",
            "supported_reasoning_levels":[{"effort":"high"}],"model_messages":{}},
            {"slug":"discard/me","visibility":"list"}]});
        let mut discovered = original_cache["models"][0].clone();
        discovered["slug"] = "gpt-discovered-fixture".into();
        discovered["display_name"] = "Fixture".into();
        discovered["supported_reasoning_levels"][0]["description"] = "High".into();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        fs::write(scratch.0.join("discovered-native-models.json"),
            serde_json::to_vec(&serde_json::json!({"version":1,"models":[{
                "slug":"gpt-discovered-fixture","row":discovered,"clientVersion":"fixture","firstSeenAt":now,"lastSeenAt":now
            }]})).unwrap()).unwrap();
        original_cache["models"]
            .as_array_mut()
            .unwrap()
            .push(discovered);
        let original_cache = original_cache.to_string();
        fs::write(&cache, &original_cache).unwrap();
        fs::write(catalog_home.join("fixture-original.json"), &original_cache).unwrap();
        let cache_sync = || {
            run(&["sync-cache", "--json"])
                .env("CODEX_HOME", &catalog_home)
                .output()
                .unwrap()
        };
        let result = cache_sync();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let written = fs::read(&cache).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(parsed["models"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["models"][0]["slug"], "routed/fixture");
        assert_eq!(parsed["models"][1]["visibility"], "hide");
        assert_eq!(
            parsed["models"][1]["opencodex_account_observed_native"],
            true
        );
        let modified = fs::metadata(&cache).unwrap().modified().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&cache_sync().stdout).unwrap()["wrote"],
            false
        );
        assert_eq!(fs::metadata(&cache).unwrap().modified().unwrap(), modified);
        if let Some(bun) = std::env::var_os("OCX_TEST_STOCK_BUN") {
            let check = Command::new(bun)
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/catalog_cache_oracle.ts"))
                .arg(env!("CARGO_BIN_EXE_ocx"))
                .env("HOME", &scratch.0)
                .env("CODEX_HOME", &catalog_home)
                .env("OPENCODEX_HOME", &scratch.0)
                .output()
                .unwrap();
            assert!(
                check.status.success(),
                "{}",
                String::from_utf8_lossy(&check.stderr)
            );
        }
        let journal = catalog_home.join("opencodex-journal.json");
        fs::write(&journal,serde_json::json!({"version":1,"originalConfig":"","originalProfile":null,"opencodexHome":catalog_home}).to_string()).unwrap();
        assert!(!cache_sync().status.success());
        let before = fs::read(scratch.0.join("config.json")).unwrap();
        assert!(!refresh().status.success());
        assert_eq!(fs::read(scratch.0.join("config.json")).unwrap(), before);
        assert_eq!(fs::read(&cache).unwrap(), written);
        fs::remove_file(&journal).unwrap();
        fs::remove_file(&codex_toml).unwrap();
        check_journal_handover(&scratch.0, port, key_id);
        let saved = fs::read(&catalog).unwrap();
        assert_eq!(saved, b"{\"models\":[{\"slug\":\"home-initial\"}]}\n");
        let mut saved_config: serde_json::Value =
            serde_json::from_slice(&fs::read(scratch.0.join("config.json")).unwrap()).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&refreshed.stdout).unwrap();
        if let Some(stock) = std::env::var_os("OCX_TEST_STOCK_OCX_BIN") {
            let output = Command::new(stock)
                .args(["connect", "status", "--json"])
                .env("HOME", &scratch.0)
                .env("OPENCODEX_HOME", &scratch.0)
                .env("CODEX_HOME", &catalog_home)
                .env("CODEX_CLI_PATH", &probe)
                .output()
                .unwrap();
            assert!(output.status.success());
            let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(view["state"], "connected");
            assert_eq!(view["token"], "owned");
            assert_eq!(view["catalog"], "present");
            assert_eq!(view["catalogSyncedAt"], report["catalogSyncedAt"]);
        }
        let digest = report["catalogFingerprint"].clone();
        assert_eq!(
            saved_config["client"]
                .as_object_mut()
                .unwrap()
                .remove("catalogFingerprint"),
            Some(digest)
        );
        saved_config["client"]
            .as_object_mut()
            .unwrap()
            .remove("catalogSyncedAt");
        assert_eq!(saved_config, config);
        assert!(
            !serde_json::from_slice::<serde_json::Value>(&refresh().stdout).unwrap()["changed"]
                .as_bool()
                .unwrap()
        );
        let settings_path = scratch.0.join("link/home-codex-settings.json");
        assert_eq!(report["homeSettings"]["source"], "home");
        assert_eq!(
            report["homeSettings"]["document"]["home"]["name"],
            "mock-home"
        );
        assert!(!settings_path.exists(), "a fetch cannot claim an apply");
        let lookup = || {
            serde_json::from_slice::<serde_json::Value>(&refresh().stdout).unwrap()["homeSettings"]
                .clone()
        };
        let mut receipt = serde_json::json!({
            "linkId":link_id,"fetchedAt":"2025-04-02T01:01:02.000Z","document":report["homeSettings"]["document"]
        });
        fs::write(&settings_path, receipt.to_string()).unwrap();
        home.state.settings_status.store(503, Ordering::SeqCst);
        let cached = lookup();
        assert_eq!(cached["source"], "cached");
        assert_eq!(cached["fetchedAt"], receipt["fetchedAt"]);
        assert_eq!(cached["reason"], "the Home answered HTTP 503");
        home.state.settings_status.store(200, Ordering::SeqCst);
        for (body, reason) in [
            (
                b"{".to_vec(),
                "the Home returned an unreadable settings document",
            ),
            (
                b"{}".to_vec(),
                "the Home returned an unreadable settings document",
            ),
            (
                vec![b'x'; 65537],
                "the Home's settings exceeded the allowed size",
            ),
        ] {
            *home.state.settings_body.lock().unwrap() = Some(body);
            let fallback = lookup();
            assert_eq!(fallback["source"], "cached");
            assert_eq!(fallback["reason"], reason);
        }
        *home.state.settings_body.lock().unwrap() = None;
        home.state.settings_status.store(503, Ordering::SeqCst);
        receipt["linkId"] = "lnk_ffffffffffffffff".into();
        fs::write(&settings_path, receipt.to_string()).unwrap();
        let foreign = lookup();
        assert_eq!(foreign["source"], "local");
        assert!(settings_path.exists());
        home.state.settings_status.store(404, Ordering::SeqCst);
        let unsupported = lookup();
        assert_eq!(unsupported["source"], "local");
        assert!(!settings_path.exists());
        if let Some(bun) = std::env::var_os("OCX_TEST_STOCK_BUN") {
            use std::io::Write;
            let oracle_home = scratch.0.join("stock-settings");
            let mut oracle = Command::new(bun)
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/managed_settings_oracle.ts"))
                .env("HOME", &scratch.0)
                .env("OPENCODEX_HOME", oracle_home)
                .env("CODEX_HOME", &catalog_home)
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let cases = serde_json::json!({"link":link_id,"fresh":report["homeSettings"],"cached":cached,
                "foreign":foreign,"unsupported":unsupported});
            oracle
                .stdin
                .take()
                .unwrap()
                .write_all(cases.to_string().as_bytes())
                .unwrap();
            let result = oracle.wait_with_output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        home.state.settings_status.store(200, Ordering::SeqCst);
        let config_before = fs::read(scratch.0.join("config.json")).unwrap();
        home.state.catalog_status.store(503, Ordering::SeqCst);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&refresh().stdout).unwrap()["stale"],
            true
        );
        home.state.catalog_status.store(401, Ordering::SeqCst);
        assert!(!refresh().status.success());
        home.state.catalog_status.store(200, Ordering::SeqCst);
        *home.state.catalog_slug.lock().unwrap() = "bad\nslug".into();
        assert!(!refresh().status.success());
        *home.state.catalog_slug.lock().unwrap() = "home-initial".into();
        for invalid in [
            r#"{"models":[{"slug":"x"},{"slug":"x"}]}"#,
            r#"{"models":[{"slug":"fixture","default_reasoning_level":"ultra"}]}"#,
        ] {
            *home.state.catalog_body.lock().unwrap() = Some(invalid.into());
            assert!(!refresh().status.success());
        }
        *home.state.catalog_body.lock().unwrap() = None;
        assert_eq!(fs::read(&catalog).unwrap(), saved);
        assert_eq!(
            fs::read(scratch.0.join("config.json")).unwrap(),
            config_before
        );
        // A crash after catalog publication but before config commit must be
        // repairable even while Home is down. Other config members retain their bytes.
        let pending = scratch.0.join("link/native-catalog-pending.json");
        let client: serde_json::Value = serde_json::from_slice(&config_before).unwrap();
        let raw = serde_json::from_slice::<
            std::collections::BTreeMap<String, &serde_json::value::RawValue>,
        >(&config_before)
        .unwrap();
        let old_digest = ocx_child::platform::sha256_hex(raw["client"].get().as_bytes());
        use base64::Engine;
        let after = b"{\"models\":[{\"slug\":\"recovered\"}]}";
        let after_digest = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(ocx_child::platform::sha256_bytes(after));
        let transaction = serde_json::json!({"target":catalog,"linkId":link_id,"clientBefore":old_digest,
            "catalogBefore":client["client"]["catalogFingerprint"],"fingerprint":after_digest,
            "syncedAt":"2026-12-02T08:01:02.345Z"});
        fs::write(&pending, transaction.to_string()).unwrap();
        fs::write(&catalog, after).unwrap();
        home.state.catalog_status.store(503, Ordering::SeqCst);
        let recovered = refresh();
        assert!(
            recovered.status.success(),
            "{}",
            String::from_utf8_lossy(&recovered.stderr)
        );
        assert!(!pending.exists());
        let current: serde_json::Value =
            serde_json::from_slice(&fs::read(scratch.0.join("config.json")).unwrap()).unwrap();
        assert_eq!(current["client"]["catalogFingerprint"], after_digest);
        assert_eq!(
            current["client"]["catalogSyncedAt"],
            transaction["syncedAt"]
        );
        fs::write(&pending, transaction.to_string()).unwrap();
        assert!(refresh().status.success());
        assert!(!pending.exists());
        home.state.catalog_status.store(200, Ordering::SeqCst);
        let ensured = run(&["ensure"]).output().unwrap();
        assert!(ensured.status.success());
        assert!(String::from_utf8_lossy(&ensured.stderr).contains("Client mode"));
        assert!(!scratch.0.join("runtime-port.json").exists());
        let opencode = scratch.0.join("opencode");
        fs::write(
            &opencode,
            "#!/bin/sh\ntest -n \"$OPENCODE_CONFIG_CONTENT\"\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&opencode, fs::Permissions::from_mode(0o700)).unwrap();
        let starts: Vec<_> = (0..3)
            .map(|_| {
                run(&["opencode", "models"])
                    .env("PATH", &scratch.0)
                    .env("OCX_SERVICE_MANAGED", "1")
                    .spawn()
                    .unwrap()
            })
            .collect();
        for mut child in starts {
            assert!(child.wait().unwrap().success());
        }
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(scratch.0.join("runtime-port.json")).unwrap())
                .unwrap();
        assert_eq!(record["restartOwner"], "none");
        assert!(run(&["stop"]).status().unwrap().success());
        check_native_claude(&scratch.0, &config);
        check_codex_autostart(&scratch.0, port);
        check_claude_launch(&scratch.0, port);
        assert!(run(&["stop"]).status().unwrap().success());
        let down = run(&["health", "--json"]).output().unwrap();
        assert_eq!(down.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&down.stdout).unwrap(),
            serde_json::json!({"ok":false,"pid":null,"port":null})
        );
        let invalid = run(&["ready", "--timeout", "2"]).output().unwrap();
        assert_eq!(invalid.status.code(), Some(64));
        let none = run(&["ready", "--json"]).output().unwrap();
        assert_eq!(none.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&none.stdout).unwrap(),
            serde_json::json!({"ready":false,"status":"unreachable","pid":null,"port":null})
        );
        let waiting = run(&["ready", "--wait", "--timeout", "5", "--json"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let wrong_port = if port == 65535 { port - 1 } else { port + 1 };
        let refused = run(&["start", "--port", &wrong_port.to_string()])
            .output()
            .unwrap();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("service port differs"));
        assert!(!scratch.0.join("runtime-port.json").exists());
        let mut foreground = ManagedTestProcess(
            run(&["start", "--port", &port.to_string()])
                .spawn()
                .unwrap(),
        );
        let health = || run(&["health", "--json"]).output().unwrap();
        assert!(wait_until(Duration::from_secs(4), || health()
            .status
            .success()));
        let large_catalog=serde_json::json!({"models":[{"slug":"組合 model","base_instructions":"x".repeat(5*1024*1024)}]}).to_string();
        *home.state.catalog_body.lock().unwrap() = Some(large_catalog.clone());
        let served = refresh();
        assert!(
            served.status.success(),
            "{}",
            String::from_utf8_lossy(&served.stderr)
        );
        assert_eq!(fs::read(&catalog).unwrap(), large_catalog.as_bytes());
        *home.state.catalog_body.lock().unwrap() = None;
        check_link();
        assert_eq!(tunnel(), serde_json::json!({"state":"up"}));
        let ready = waiting.wait_with_output().unwrap();
        assert!(ready.status.success());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&ready.stdout).unwrap(),
            serde_json::json!({"ready":true,"status":"ready","pid":foreground.0.id(),"port":port})
        );
        home.state
            .spoof_listener_proof
            .store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        let pending = run(&["ready", "--wait", "--timeout", "1", "--json"])
            .output()
            .unwrap();
        assert_eq!(pending.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&pending.stdout).unwrap(),
            serde_json::json!({"ready":false,"status":"pending","pid":foreground.0.id(),"port":port})
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        home.state
            .spoof_listener_proof
            .store(false, Ordering::SeqCst);
        check_claude_launch(&scratch.0, port);
        check_persistent_opencode(&scratch.0, &home);
        check_codex_route_off(&scratch.0, &home);
        check_managed_reports(&scratch.0, &home, link_id);
        let runtime = scratch.0.join("runtime-port.json");
        let original = fs::read(&runtime).unwrap();
        let mut record: serde_json::Value = serde_json::from_slice(&original).unwrap();
        assert_eq!(record["pid"], foreground.0.id());
        assert!(
            !run(&["start", "--foreground"])
                .output()
                .unwrap()
                .status
                .success()
        );
        record["attestationSecret"] = "A".repeat(43).into();
        fs::write(&runtime, record.to_string()).unwrap();
        assert!(!health().status.success());
        fs::write(&runtime, &original).unwrap();
        assert!(
            raw_http_exchange(
                port,
                &format!("GET /v1/catalog HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
            )
            .contains("home-initial")
        );
        let send = |expected| {
            raw_http_exchange(
                port,
                &format!(
                    "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nx-fixture-compression: {expected}\r\nContent-Length: 8192\r\n\r\n{}",
                    "a".repeat(8192)
                ),
            )
        };
        home.state.advertise_zstd.store(true, Ordering::SeqCst);
        assert!(send("identity").contains("200 OK"));
        assert!(send("zstd").contains("200 OK"));
        home.state.advertise_zstd.store(false, Ordering::SeqCst);
        assert!(send("identity").contains("200 OK"));
        let saved = scratch.0.join("config.json");
        let mut replaced = config.clone();
        replaced["client"]["connectedAt"] = "2026-12-02T01:00:00Z".into();
        fs::write(&saved, replaced.to_string()).unwrap();
        let check_catalog = || {
            raw_http_exchange(
                port,
                &format!("GET /v1/catalog HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            )
        };
        assert!(check_catalog().contains("503 Service Unavailable"));
        fs::write(&saved, config.to_string()).unwrap();
        assert!(check_catalog().contains("home-initial"));
        let marker = scratch.0.join("client-connect-pending");
        fs::write(&marker, "pending").unwrap();
        assert!(check_catalog().contains("503 Service Unavailable"));
        fs::remove_file(marker).unwrap();
        foreground.0.kill().unwrap();
        foreground.0.wait().unwrap();
        assert!(runtime.exists());
        foreground = ManagedTestProcess(run(&["start", "--foreground"]).spawn().unwrap());
        assert!(wait_until(Duration::from_secs(4), || health()
            .status
            .success()));
        let recovered: serde_json::Value =
            serde_json::from_slice(&fs::read(&runtime).unwrap()).unwrap();
        assert_eq!(recovered["pid"], foreground.0.id());
        assert_ne!(recovered["servingGeneration"], record["servingGeneration"]);
        assert!(!ocx_child::daemon::send_attested_shutdown(
            port,
            &"a".repeat(48)
        ));
        let stopped = run(&["stop"]).output().unwrap();
        assert!(
            stopped.status.success(),
            "{}",
            String::from_utf8_lossy(&stopped.stderr)
        );
        assert!(wait_until(Duration::from_secs(4), || foreground
            .0
            .try_wait()
            .unwrap()
            .is_some_and(|s| s.success())));
        assert!(!runtime.exists());
        assert!(!scratch.0.join("ocx.pid").exists());
    }
    let launch = || {
        let mut daemon = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
            .arg("serve-managed")
            .env("OPENCODEX_HOME", &scratch.0)
            .env("CODEX_HOME", scratch.0.join("codex"))
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut control = daemon.stdin.take().unwrap();
        writeln!(control, "{input}").unwrap();
        (ManagedTestProcess(daemon), control)
    };

    let (mut failed, mut wrong_owner) = launch();
    writeln!(wrong_owner, "commit {}", "e".repeat(64)).unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        failed
            .0
            .try_wait()
            .unwrap()
            .is_some_and(|status| status.code() == Some(3))
    }));
    let (mut cleanup, mut control) = launch();
    let get = |path| {
        raw_http_exchange(
            port,
            &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        )
    };
    assert!(wait_until(Duration::from_secs(3), || {
        TcpStream::connect(("127.0.0.1", port)).is_ok()
    }));
    assert!(get("/healthz").contains("\"ephemeralChild\":false"));
    assert!(get("/healthz").contains("\"generationCommitted\":false"));
    assert!(get("/readyz").contains("503 Service Unavailable"));
    writeln!(control, "commit {generation}").unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        get("/healthz").contains("\"generationCommitted\":true")
    }));
    assert!(get("/readyz").contains("200 OK"));
    assert!(get("/v1/catalog").contains("home-initial"));
    fs::remove_file(&token_path).unwrap();
    assert!(get("/v1/catalog").contains("503 Service Unavailable"));
    cleanup.0.kill().unwrap();
    cleanup.0.wait().unwrap();
    assert!(!scratch.0.join("child").exists());
    assert!(!scratch.0.join("codex").exists());
}

struct ManagedTestProcess(std::process::Child);
impl Drop for ManagedTestProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn detached_foreground_serve_refuses_to_start() {
    let scratch = std::env::temp_dir().join(format!(
        "ocx-child-detached-{}-{}",
        std::process::id(),
        ocx_child::platform::random_hex(6).unwrap()
    ));
    fs::create_dir_all(&scratch).unwrap();
    let listen_port = pick_ephemeral_link_port().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
        .args([
            "serve",
            "--foreground",
            "--listen-port",
            &listen_port.to_string(),
        ])
        .env("OPENCODEX_HOME", scratch.join("opencodex"))
        .env("CODEX_HOME", scratch.join("codex"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut exited = false;
    for _ in 0..100 {
        if child.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !exited {
        child.kill().unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let _ = fs::remove_dir_all(&scratch);
    assert!(exited, "detached foreground server did not refuse startup");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("detached"));
    assert!(TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], listen_port))).is_ok());
}

#[test]
fn direct_foreground_server_revalidates_attachment_after_binding() {
    const MARKER: &str = "OCX_TEST_DIRECT_FOREGROUND_CHILD";
    if let Some(root) = std::env::var_os(MARKER) {
        let port: u16 = std::env::var("OCX_TEST_DIRECT_FOREGROUND_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let root = std::path::PathBuf::from(root);
        let paths = ChildPaths::new(root.join("opencodex"), root.join("codex"));
        assert!(ocx_child::relay::serve_foreground(paths, port).is_err());
        return;
    }
    let scratch = std::env::temp_dir().join(format!(
        "ocx-child-direct-{}-{}",
        std::process::id(),
        ocx_child::platform::random_hex(6).unwrap()
    ));
    fs::create_dir_all(&scratch).unwrap();
    let port = pick_ephemeral_link_port().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "direct_foreground_server_revalidates_attachment_after_binding",
        ])
        .env(MARKER, &scratch)
        .env("OCX_TEST_DIRECT_FOREGROUND_PORT", port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut exited = false;
    for _ in 0..100 {
        if child.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !exited {
        child.kill().unwrap();
    }
    let status = child.wait().unwrap();
    let _ = fs::remove_dir_all(&scratch);
    assert!(
        exited && status.success(),
        "detached direct server did not refuse startup"
    );
    assert!(TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).is_ok());
}

#[test]
fn foreground_startup_waits_for_teardown_gate_before_binding() {
    let scratch = std::env::temp_dir().join(format!(
        "ocx-child-start-gate-{}-{}",
        std::process::id(),
        ocx_child::platform::random_hex(6).unwrap()
    ));
    let ocx_home = scratch.join("opencodex");
    let codex_home = scratch.join("codex");
    fs::create_dir_all(&ocx_home).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    let port = pick_ephemeral_link_port().unwrap();
    let raw_token = format!("ocx_data_{}", "a".repeat(40));
    let key_id = "link:rust-test";
    let link_id = "lnk_0123456789abcdef";
    let _home = MockHomeServer::start(&raw_token, key_id, link_id);
    let creds = format!(r#"{{"apiKeyId":"{key_id}","key":"{raw_token}"}}"#);
    let (connect, _, error) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &[
            "connect",
            "--link",
            "--key-stdin",
            "--tunnel-port",
            &_home.port.to_string(),
            "--link-id",
            link_id,
        ],
        Some(creds.as_bytes()),
    );
    assert_eq!(connect, 0, "{error}");
    let gate = ocx_child::platform::FileLock::acquire_blocking(
        &ocx_home.join("child").join("daemon-start.lock"),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
        .args(["serve", "--foreground", "--listen-port", &port.to_string()])
        .env("OPENCODEX_HOME", &ocx_home)
        .env("CODEX_HOME", &codex_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(300));
    let bound_before_release = TcpStream::connect(("127.0.0.1", port)).is_ok();
    fs::remove_file(ocx_home.join("child").join("state.json")).unwrap();
    drop(gate);
    let mut exited = false;
    for _ in 0..100 {
        if child.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !exited {
        let _ = child.kill();
    }
    let _ = child.wait();
    let _ = run_bin(&ocx_home, &codex_home, port, &["detach"], None);
    let _ = fs::remove_dir_all(&scratch);
    assert!(
        !bound_before_release,
        "server bound before teardown gate was released"
    );
    assert!(
        exited,
        "server remained running after attachment state was removed"
    );
}

#[test]
fn detach_stops_authenticated_foreground_without_recorded_pid() {
    let scratch = std::env::temp_dir().join(format!(
        "ocx-child-foreground-{}-{}",
        std::process::id(),
        ocx_child::platform::random_hex(6).unwrap()
    ));
    let ocx_home = scratch.join("opencodex");
    let codex_home = scratch.join("codex");
    fs::create_dir_all(&ocx_home).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    let port = pick_ephemeral_link_port().unwrap();
    let raw_token = format!("ocx_data_{}", "a".repeat(40));
    let key_id = "link:rust-test";
    let link_id = "lnk_0123456789abcdef";
    let mut home = MockHomeServer::start(&raw_token, key_id, link_id);
    let creds = format!(r#"{{"apiKeyId":"{key_id}","key":"{raw_token}"}}"#);
    let (connect, _, _) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &[
            "connect",
            "--link",
            "--key-stdin",
            "--tunnel-port",
            &home.port.to_string(),
            "--link-id",
            link_id,
        ],
        Some(creds.as_bytes()),
    );
    assert_eq!(connect, 0);
    let child = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
        .args(["serve", "--foreground", "--listen-port", &port.to_string()])
        .env("OPENCODEX_HOME", &ocx_home)
        .env("CODEX_HOME", &codex_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut ready = false;
    for _ in 0..100 {
        if TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let child = Arc::new(Mutex::new(child));
    let waiter_child = Arc::clone(&child);
    let waiter = thread::spawn(move || {
        loop {
            if let Some(status) = waiter_child.lock().unwrap().try_wait().unwrap() {
                break status;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });
    let (detach, _, _) = run_bin(&ocx_home, &codex_home, port, &["detach"], None);
    if detach != 0 {
        let _ = child.lock().unwrap().kill();
    }
    let stopped = waiter.join().unwrap().success();
    if detach != 0 {
        let _ = run_bin(&ocx_home, &codex_home, port, &["detach"], None);
    }
    home.shutdown();
    let _ = fs::remove_dir_all(&scratch);
    assert!(ready, "foreground server never became ready");
    assert_eq!(
        detach, 0,
        "authenticated foreground server must be detachable"
    );
    assert!(stopped, "foreground daemon remained running after detach");
}

#[cfg(unix)]
#[test]
fn untrusted_health_pid_never_authorizes_signalling_an_unrelated_process() {
    use std::io::Read;

    let mut unrelated = Command::new("/bin/sleep")
        .arg("60")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let leaked = Arc::new(AtomicBool::new(false));
    let thread_leaked = Arc::clone(&leaked);
    let sent_after_bad_proof = Arc::new(AtomicBool::new(false));
    let thread_sent_after_bad_proof = Arc::clone(&sent_after_bad_proof);
    let claimed_pid = unrelated.id();
    let server = thread::spawn(move || {
        while !thread_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    let _ = socket.set_read_timeout(Some(Duration::from_millis(50)));
                    let mut bytes = [0u8; 2048];
                    let count = socket.read(&mut bytes).unwrap_or(0);
                    let request = String::from_utf8_lossy(&bytes[..count]);
                    if request.contains(&"a".repeat(48)) {
                        thread_leaked.store(true, Ordering::SeqCst);
                    }
                    if request.starts_with("GET /healthz ") {
                        let body = format!(
                            r#"{{"service":"opencodex","role":"client","ephemeralChild":true,"pid":{claimed_pid},"port":{port}}}"#
                        );
                        let _ = write!(
                            socket,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                    } else if request.starts_with("POST ") {
                        let response = format!(
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nx-ocx-child-shutdown-proof: {}\r\nConnection: keep-alive\r\n\r\n",
                            "0".repeat(64),
                        );
                        let _ = socket.write_all(response.as_bytes());
                        let count = socket.read(&mut bytes).unwrap_or(0);
                        if count > 0 {
                            thread_sent_after_bad_proof.store(true, Ordering::SeqCst);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("fixture listener failed: {e}"),
            }
        }
    });
    let state = ChildStateV1 {
        schema: CHILD_STATE_SCHEMA.to_owned(),
        link_id: "lnk_0123456789abcdef".to_owned(),
        api_key_id: "link:t".to_owned(),
        token_fingerprint: "fingerprint".to_owned(),
        tunnel_port: 12345,
        listen_port: port,
        connected_at: String::new(),
        catalog_fingerprint: String::new(),
        catalog_synced_at: String::new(),
        daemon_pid: Some(unrelated.id()),
        daemon_started_at_ms: None,
        shutdown_secret: "a".repeat(48).into(),
        parity_sequence: 0,
        pending_operation: None,
        applied_settings: None,
        daemon_generation: None,
    };

    let result = stop_owned_daemon(&state);
    let survived = unrelated.try_wait().unwrap().is_none();
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();
    if survived {
        unrelated.kill().unwrap();
    }
    let _ = unrelated.wait();
    assert!(
        result.is_err(),
        "unattested listener must not be treated as stopped"
    );
    assert!(
        survived,
        "an unauthenticated health response authorized a signal"
    );
    assert!(
        !leaked.load(Ordering::SeqCst),
        "untrusted listener received the shutdown secret"
    );
    assert!(
        !sent_after_bad_proof.load(Ordering::SeqCst),
        "caller sent authorization after an invalid listener proof"
    );
}

#[test]
fn native_attach_starts_authorized_daemon_and_clears_rollback_snapshot() {
    struct Cleanup {
        root: std::path::PathBuf,
        ocx: std::path::PathBuf,
        codex: std::path::PathBuf,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let result = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
                .arg("detach")
                .env("OPENCODEX_HOME", &self.ocx)
                .env("CODEX_HOME", &self.codex)
                .output();
            if result.is_ok_and(|output| output.status.success()) {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }
    let scratch = std::env::temp_dir().join(format!(
        "ocx-child-attach-{}-{}",
        std::process::id(),
        ocx_child::platform::random_hex(6).unwrap()
    ));
    let ocx_home = scratch.join("opencodex");
    let codex_home = scratch.join("codex");
    fs::create_dir_all(&ocx_home).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    let _cleanup = Cleanup {
        root: scratch.clone(),
        ocx: ocx_home.clone(),
        codex: codex_home.clone(),
    };
    let port = pick_ephemeral_link_port().unwrap();
    let raw_token = format!("ocx_data_{}", "a".repeat(40));
    let key_id = "link:rust-test";
    let link_id = "lnk_0123456789abcdef";
    let mut home = MockHomeServer::start(&raw_token, key_id, link_id);
    let creds = format!(r#"{{"apiKeyId":"{key_id}","key":"{raw_token}"}}"#);
    let (code, _, stderr) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &[
            "attach",
            "--key-stdin",
            "--tunnel-port",
            &home.port.to_string(),
            "--link-id",
            link_id,
            "--listen-port",
            &port.to_string(),
        ],
        Some(creds.as_bytes()),
    );
    assert_eq!(code, 0, "native attach failed: {stderr}");
    assert!(!ocx_home.join("child").join("attach-rollback.json").exists());
    let (sync_code, _, sync_error) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &["sync", "--restart-app-server-only"],
        None,
    );
    assert_eq!(sync_code, 0, "documented sync flag rejected: {sync_error}");
    assert!(
        raw_http_exchange(
            port,
            &format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        )
        .contains("200 OK")
    );
    let (detach_code, _, detach_error) = run_bin(&ocx_home, &codex_home, port, &["detach"], None);
    assert_eq!(detach_code, 0, "detach failed: {detach_error}");
    home.shutdown();
}

#[test]
fn captured_shutdown_proof_cannot_be_replayed_on_another_connection() {
    struct Cleanup {
        root: std::path::PathBuf,
        ocx: std::path::PathBuf,
        codex: std::path::PathBuf,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let result = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
                .arg("detach")
                .env("OPENCODEX_HOME", &self.ocx)
                .env("CODEX_HOME", &self.codex)
                .output();
            if result.is_ok_and(|output| output.status.success()) {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }
    let scratch = std::env::temp_dir().join(format!(
        "ocx-child-replay-{}-{}",
        std::process::id(),
        ocx_child::platform::random_hex(6).unwrap()
    ));
    let ocx_home = scratch.join("opencodex");
    let codex_home = scratch.join("codex");
    fs::create_dir_all(&ocx_home).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    let _cleanup = Cleanup {
        root: scratch,
        ocx: ocx_home.clone(),
        codex: codex_home.clone(),
    };
    let port = pick_ephemeral_link_port().unwrap();
    let raw_token = format!("ocx_data_{}", "a".repeat(40));
    let key_id = "link:rust-test";
    let link_id = "lnk_0123456789abcdef";
    let _home = MockHomeServer::start(&raw_token, key_id, link_id);
    let creds = format!(r#"{{"apiKeyId":"{key_id}","key":"{raw_token}"}}"#);
    let (code, _, stderr) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &[
            "attach",
            "--key-stdin",
            "--tunnel-port",
            &_home.port.to_string(),
            "--link-id",
            link_id,
            "--listen-port",
            &port.to_string(),
        ],
        Some(creds.as_bytes()),
    );
    assert_eq!(code, 0, "fixture attach failed: {stderr}");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(ocx_home.join("child").join("state.json")).unwrap())
            .unwrap();
    let secret = state["shutdownSecret"].as_str().unwrap();
    let nonce = "b".repeat(64);
    let challenge = format!(
        "POST /__ocx_child/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nx-ocx-child-shutdown-challenge: {nonce}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
    );
    let mut first = TcpStream::connect(("127.0.0.1", port)).unwrap();
    first.write_all(challenge.as_bytes()).unwrap();
    let mut first_reader = BufReader::new(first);
    let first_head = read_response_head(&mut first_reader).unwrap();
    assert_eq!(first_head.status, 204);
    let binding = first_head
        .header("x-ocx-child-shutdown-nonce")
        .map(|server_nonce| format!("{nonce}{server_nonce}"))
        .unwrap_or_else(|| nonce.clone());
    let captured = compute_child_shutdown_proof(secret, "caller", &binding).unwrap();
    drop(first_reader);

    let mut second = TcpStream::connect(("127.0.0.1", port)).unwrap();
    second.write_all(challenge.as_bytes()).unwrap();
    let mut reader = BufReader::new(second.try_clone().unwrap());
    assert_eq!(read_response_head(&mut reader).unwrap().status, 204);
    let replay = format!(
        "POST /__ocx_child/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nx-ocx-child-shutdown-proof: {captured}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    second.write_all(replay.as_bytes()).unwrap();
    let response = read_response_head(&mut reader).unwrap();
    assert_eq!(
        response.status, 404,
        "captured shutdown authorization was replayed"
    );
}

#[test]
fn rejected_home_authentication_never_becomes_a_stale_sync_success() {
    struct Cleanup {
        root: std::path::PathBuf,
        ocx: std::path::PathBuf,
        codex: std::path::PathBuf,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let result = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
                .arg("detach")
                .env("OPENCODEX_HOME", &self.ocx)
                .env("CODEX_HOME", &self.codex)
                .output();
            if result.is_ok_and(|output| output.status.success()) {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }
    let scratch = std::env::temp_dir().join(format!(
        "ocx-child-auth-{}-{}",
        std::process::id(),
        ocx_child::platform::random_hex(6).unwrap()
    ));
    let ocx_home = scratch.join("opencodex");
    let codex_home = scratch.join("codex");
    fs::create_dir_all(&ocx_home).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    let _cleanup = Cleanup {
        root: scratch,
        ocx: ocx_home.clone(),
        codex: codex_home.clone(),
    };
    let port = pick_ephemeral_link_port().unwrap();
    let raw_token = format!("ocx_data_{}", "a".repeat(40));
    let key_id = "link:rust-test";
    let link_id = "lnk_0123456789abcdef";
    let home = MockHomeServer::start(&raw_token, key_id, link_id);
    let creds = format!(r#"{{"apiKeyId":"{key_id}","key":"{raw_token}"}}"#);
    let (code, _, stderr) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &[
            "attach",
            "--key-stdin",
            "--tunnel-port",
            &home.port.to_string(),
            "--link-id",
            link_id,
            "--listen-port",
            &port.to_string(),
        ],
        Some(creds.as_bytes()),
    );
    assert_eq!(code, 0, "fixture attach failed: {stderr}");
    let paths = ChildPaths::new(ocx_home.clone(), codex_home.clone());
    let config_before = fs::read(paths.codex_config_path()).unwrap();
    let journal_before = fs::read(&paths.journal_file).unwrap();
    let state_before = fs::read(&paths.state_file).unwrap();

    for status in [401, 403] {
        home.state.catalog_status.store(status, Ordering::SeqCst);
        let (code, output, _) = run_bin(
            &ocx_home,
            &codex_home,
            port,
            &["sync", "--expect-link", link_id, "--json"],
            None,
        );
        assert_ne!(
            code, 0,
            "HTTP {status} must not be reported as stale success"
        );
        assert!(!output.contains("\"state\":\"stale\""));
        assert!(fs::read(paths.codex_config_path()).unwrap() == config_before);
        assert!(fs::read(&paths.journal_file).unwrap() == journal_before);
        assert!(fs::read(&paths.state_file).unwrap() == state_before);
    }
    home.state.catalog_status.store(503, Ordering::SeqCst);
    home.state.settings_status.store(401, Ordering::SeqCst);
    let (code, _, _) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &["sync", "--expect-link", link_id, "--json"],
        None,
    );
    assert_ne!(
        code, 0,
        "settings authentication refusal must not be hidden by stale catalog"
    );
    home.state.catalog_status.store(200, Ordering::SeqCst);
    home.state.settings_status.store(200, Ordering::SeqCst);
    home.state
        .spoof_listener_proof
        .store(true, Ordering::SeqCst);
    let (code, _, _) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &["sync", "--expect-link", link_id, "--json"],
        None,
    );
    assert_ne!(
        code, 0,
        "listener proof failure must not become stale success"
    );
    home.state
        .spoof_listener_proof
        .store(false, Ordering::SeqCst);
    home.state.catalog_status.store(503, Ordering::SeqCst);
    home.state.settings_status.store(503, Ordering::SeqCst);
    let (code, output, stderr) = run_bin(
        &ocx_home,
        &codex_home,
        port,
        &["sync", "--expect-link", link_id, "--json"],
        None,
    );
    assert_eq!(
        code, 0,
        "temporary Home failure should retain offline sync: {stderr}"
    );
    assert!(output.contains("\"state\":\"stale\""));
}

#[test]
fn full_lifecycle_sse_relay_spoof_rejection_sync_rollover_and_offline_1798_detach() {
    let scratch = std::env::temp_dir().join(format!("ocx-child-e2e-rust-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    let ocx_home = scratch.join("opencodex");
    let codex_home = scratch.join("codex");
    fs::create_dir_all(&ocx_home).unwrap();
    fs::create_dir_all(&codex_home).unwrap();
    // Both homes pre-exist with a shared mode; no lifecycle command may change it.
    set_dir_mode_755(&ocx_home);
    set_dir_mode_755(&codex_home);
    fs::write(
        codex_home.join("config.toml"),
        b"# keep my comment\napproval_policy = \"on-request\"\n",
    )
    .unwrap();

    let listen_port = pick_ephemeral_link_port().unwrap();
    let raw_token = format!("ocx_data_{}", "a".repeat(40));
    let key_id = "link:rust-test";
    let link_id = "lnk_0123456789abcdef";
    let mut home = MockHomeServer::start(&raw_token, key_id, link_id);

    // 1. Detached `restart` fails closed without spawning any daemon
    let (rc_det_restart, _, _) = run_bin(&ocx_home, &codex_home, listen_port, &["restart"], None);
    assert_eq!(rc_det_restart, 1);

    // 2. Fail-closed attach when full-ocx runtime-port.json is present
    fs::write(ocx_home.join("runtime-port.json"), b"{\"pid\":99999}").unwrap();
    let cred_json = format!("{{\"apiKeyId\":\"{key_id}\",\"key\":\"{raw_token}\"}}");
    let (rc_conflict, _, err_conflict) = run_bin(
        &ocx_home,
        &codex_home,
        listen_port,
        &[
            "connect",
            "--link",
            "--key-stdin",
            "--tunnel-port",
            &home.port.to_string(),
            "--link-id",
            link_id,
        ],
        Some(cred_json.as_bytes()),
    );
    assert_ne!(rc_conflict, 0);
    assert!(
        err_conflict.contains("full OpenCodex runtime state"),
        "{err_conflict}"
    );
    fs::remove_file(ocx_home.join("runtime-port.json")).unwrap();

    // 3. Clean enrollment: connect + restart
    let (rc_conn, _, err_conn) = run_bin(
        &ocx_home,
        &codex_home,
        listen_port,
        &[
            "connect",
            "--link",
            "--key-stdin",
            "--tunnel-port",
            &home.port.to_string(),
            "--link-id",
            link_id,
        ],
        Some(cred_json.as_bytes()),
    );
    assert_eq!(rc_conn, 0, "connect stderr: {err_conn}");
    assert_home_modes_kept(&ocx_home, &codex_home, "attach");
    assert!(codex_home.join("models_cache.json").exists());

    let rollback_path = ocx_home.join("child").join("attach-rollback.json");
    fs::write(&rollback_path, b"{}").unwrap();
    let mut untrusted = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
        .args([
            "serve",
            "--foreground",
            "--listen-port",
            &listen_port.to_string(),
        ])
        .env("OPENCODEX_HOME", &ocx_home)
        .env("CODEX_HOME", &codex_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut exited = false;
    for _ in 0..100 {
        if untrusted.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !exited {
        untrusted.kill().unwrap();
    }
    let status = untrusted.wait().unwrap();
    fs::remove_file(&rollback_path).unwrap();
    assert!(
        exited && !status.success(),
        "incomplete attach must refuse untrusted startup"
    );

    let state_path = ocx_home.join("child").join("state.json");
    let state_bytes = fs::read(&state_path).unwrap();
    let mut damaged: serde_json::Value = serde_json::from_slice(&state_bytes).unwrap();
    damaged["shutdownSecret"] = serde_json::Value::String(String::new());
    fs::write(&state_path, serde_json::to_vec(&damaged).unwrap()).unwrap();
    fs::write(&rollback_path, b"{}").unwrap();
    let mut malformed = Command::new(env!("CARGO_BIN_EXE_ocx-child"))
        .args([
            "serve",
            "--foreground",
            "--listen-port",
            &listen_port.to_string(),
        ])
        .env("OPENCODEX_HOME", &ocx_home)
        .env("CODEX_HOME", &codex_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut exited = false;
    for _ in 0..100 {
        if malformed.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !exited {
        malformed.kill().unwrap();
    }
    let status = malformed.wait().unwrap();
    fs::remove_file(&rollback_path).unwrap();
    fs::write(&state_path, state_bytes).unwrap();
    assert!(
        exited && !status.success(),
        "empty lifecycle secret must refuse startup"
    );

    let (rc_rest, _, err_rest) = run_bin(&ocx_home, &codex_home, listen_port, &["restart"], None);
    assert_eq!(rc_rest, 0, "restart stderr: {err_rest}");

    // Verify /healthz & /readyz & parity report
    let health_resp = raw_http_exchange(
        listen_port,
        &format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\n\r\n"),
    );
    assert!(health_resp.contains("200 OK"));
    assert!(health_resp.contains("\"ephemeralChild\":true"));
    assert!(!health_resp.contains("restartCapability"));
    let state_json: serde_json::Value =
        serde_json::from_slice(&fs::read(ocx_home.join("child").join("state.json")).unwrap())
            .unwrap();
    let secret = state_json["shutdownSecret"].as_str().unwrap();
    let direct_shutdown = raw_http_exchange(
        listen_port,
        &format!(
            "POST /__ocx_child/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nx-ocx-child-shutdown: {secret}\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert!(direct_shutdown.contains("404 Not Found"));
    let origin_shutdown = raw_http_exchange(
        listen_port,
        &format!(
            "POST /__ocx_child/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nOrigin: https://example.invalid\r\nx-ocx-child-shutdown-challenge: {}\r\nContent-Length: 0\r\n\r\n",
            "a".repeat(64)
        ),
    );
    assert!(origin_shutdown.contains("404 Not Found"));
    assert!(!origin_shutdown.contains("x-ocx-child-shutdown-proof"));
    let first_pid: u32 =
        serde_json::from_str::<serde_json::Value>(health_resp.split("\r\n\r\n").nth(1).unwrap())
            .unwrap()["pid"]
            .as_u64()
            .unwrap() as u32;

    let wrong_codex_home = scratch.join("different-codex");
    fs::create_dir_all(&wrong_codex_home).unwrap();
    let paths = ChildPaths::new(ocx_home.clone(), codex_home.clone());
    let state_before = fs::read(&paths.state_file).unwrap();
    let journal_before = fs::read(&paths.journal_file).unwrap();
    let (wrong_rc, _, _) = run_bin(&ocx_home, &wrong_codex_home, listen_port, &["detach"], None);
    assert_ne!(
        wrong_rc, 0,
        "detach with a different Codex home must refuse"
    );
    assert!(
        fs::read(&paths.state_file).unwrap() == state_before,
        "child state changed"
    );
    assert!(
        fs::read(&paths.journal_file).unwrap() == journal_before,
        "journal changed"
    );
    assert!(
        raw_http_exchange(
            listen_port,
            &format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\n\r\n"),
        )
        .contains("200 OK")
    );

    let ready_resp = raw_http_exchange(
        listen_port,
        &format!("GET /readyz HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\n\r\n"),
    );
    assert!(ready_resp.contains("200 OK"));
    assert!(ready_resp.contains("mock-home-inst:1"));
    assert!(!home.state.parity_reports.lock().unwrap().is_empty());

    // 4. Relay SSE POST /v1/responses + strip caller credentials + reject Upgrade/smuggling
    let sse_resp = raw_http_exchange(
        listen_port,
        &format!(
            "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nAuthorization: Bearer caller-local-tok\r\nx-api-key: caller-ant\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    );
    assert!(sse_resp.contains("200 OK"));
    assert!(sse_resp.contains("event: response.created"));
    assert!(sse_resp.contains("event: response.completed"));
    let last_hdrs = home
        .state
        .observed_data_headers
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert!(
        !last_hdrs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-api-key"))
    );
    let auth_hdr = last_hdrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .unwrap();
    assert_eq!(auth_hdr.1, format!("Bearer {raw_token}"));

    let mut unfinished = TcpStream::connect(("127.0.0.1", listen_port)).unwrap();
    unfinished
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        unfinished,
        "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nContent-Length: 2\r\nExpect: 100-continue\r\nx-fixture-upload: unfinished\r\n\r\n",
    )
    .unwrap();
    let mut interim_and_response = BufReader::new(unfinished.try_clone().unwrap());
    assert_eq!(
        read_response_head(&mut interim_and_response)
            .unwrap()
            .status,
        100
    );
    unfinished.write_all(b"{").unwrap();
    assert!(
        wait_until(Duration::from_secs(3), || {
            home.state
                .observed_data_headers
                .lock()
                .unwrap()
                .iter()
                .any(|headers| {
                    headers
                        .iter()
                        .any(|(name, value)| name == "x-fixture-upload" && value == "unfinished")
                        && !headers.iter().any(|(name, _)| name == "expect")
                })
        }),
        "Home must receive the request before the upload is complete"
    );
    unfinished.write_all(b"}").unwrap();
    let mut streamed = String::new();
    interim_and_response.read_to_string(&mut streamed).unwrap();
    assert!(streamed.contains("event: response.completed"));

    let chunked_resp = raw_http_exchange(
        listen_port,
        &format!(
            "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{{\r\n1\r\n}}\r\n0\r\n\r\n",
        ),
    );
    assert!(chunked_resp.contains("event: response.completed"));

    home.state
        .stall_next_preflight
        .store(true, Ordering::SeqCst);
    let mut retry = TcpStream::connect(("127.0.0.1", listen_port)).unwrap();
    retry
        .set_read_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    write!(retry, "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nContent-Length: 2\r\nx-fixture-upload: retried\r\n\r\n{{}}").unwrap();
    let mut response = String::new();
    retry.read_to_string(&mut response).unwrap();
    assert!(response.contains("event: response.completed"));
    assert_eq!(
        home.state
            .observed_data_headers
            .lock()
            .unwrap()
            .iter()
            .filter(|headers| {
                headers
                    .iter()
                    .any(|(name, value)| name == "x-fixture-upload" && value == "retried")
            })
            .count(),
        1,
        "only the second authenticated socket may carry the request",
    );

    let oversized_resp = raw_http_exchange(
        listen_port,
        &format!(
            "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nContent-Length: 268435457\r\n\r\n"
        ),
    );
    assert!(oversized_resp.contains("413 Payload Too Large"));

    let ws_resp = raw_http_exchange(
        listen_port,
        &format!(
            "GET /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nUpgrade: websocket\r\n\r\n"
        ),
    );
    assert!(ws_resp.contains("426 Upgrade Required"));

    let smug_resp = raw_http_exchange(
        listen_port,
        &format!(
            "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{{}}"
        ),
    );
    assert!(smug_resp.contains("400 Bad Request"));

    // 5. Spoofed listener proof rejected with 503 link_relay_auth_failed
    home.state
        .spoof_listener_proof
        .store(true, Ordering::SeqCst);
    let spoof_resp = raw_http_exchange(
        listen_port,
        &format!("GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\n\r\n"),
    );
    assert!(spoof_resp.contains("503 Service Unavailable"));
    assert!(spoof_resp.contains("link_relay_auth_failed"));
    home.state
        .spoof_listener_proof
        .store(false, Ordering::SeqCst);

    // 6. Busy-lock & mismatch --expect-link exit 5
    let paths = ChildPaths::new(ocx_home.clone(), codex_home.clone());
    {
        let _held = FileLock::acquire_blocking(&paths.lock_file).unwrap();
        let (rc_busy, _, err_busy) = run_bin(
            &ocx_home,
            &codex_home,
            listen_port,
            &["sync", "--expect-link", link_id, "--json"],
            None,
        );
        assert_eq!(rc_busy, 5);
        assert_eq!(
            err_busy.trim().lines().last().unwrap(),
            r#"{"phase":"child_link_mismatch","reason":"pending_operation"}"#
        );
    }
    let (rc_wrong, _, err_wrong) = run_bin(
        &ocx_home,
        &codex_home,
        listen_port,
        &["sync", "--expect-link", "lnk_ffffffffffffffff", "--json"],
        None,
    );
    assert_eq!(rc_wrong, 5);
    assert_eq!(
        err_wrong.trim().lines().last().unwrap(),
        r#"{"phase":"child_link_mismatch","reason":"other_link"}"#
    );

    // 7. Home settings change -> sync --expect-link --json rolls over daemon & reports parity
    *home.state.fast_mode.lock().unwrap() = Some(true);
    *home.state.catalog_slug.lock().unwrap() = "home-synced-v2".to_owned();
    thread::sleep(Duration::from_millis(15));
    let (rc_sync, out_sync, err_sync) = run_bin(
        &ocx_home,
        &codex_home,
        listen_port,
        &["sync", "--expect-link", link_id, "--json"],
        None,
    );
    assert_eq!(rc_sync, 0, "sync stderr: {err_sync}");
    assert_home_modes_kept(&ocx_home, &codex_home, "sync");
    assert_eq!(
        out_sync.trim(),
        r#"{"schema":"ocx.sync.fanout/1","home":{"state":"synced","exit":0},"fanout":{"state":"not-applicable","reason":null},"children":[]}"#
    );
    let cache_text = fs::read_to_string(codex_home.join("models_cache.json")).unwrap();
    assert!(cache_text.contains("home-synced-v2"));
    let latest_parity = home
        .state
        .parity_reports
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert!(latest_parity.runtime_started_at >= latest_parity.last_apply_at.unwrap());

    // 8. Shut down Home completely (OFFLINE), simulate #1798 comment strip, then detach!
    home.shutdown();
    // Failed reattach on a different port (occupied OR unreachable Home) must keep the previous relay alive!
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let (rc_occ, _, err_occ) = run_bin(
        &ocx_home,
        &codex_home,
        occupied_port,
        &[
            "attach",
            "--link-id",
            "lnk_0123456789abcdef",
            "--tunnel-port",
            &home.port.to_string(),
            "--listen-port",
            &occupied_port.to_string(),
        ],
        Some(cred_json.as_bytes()),
    );
    assert_ne!(rc_occ, 0);
    assert!(
        err_occ.contains(&occupied_port.to_string()),
        "stderr was: {err_occ}"
    );
    drop(occupied);
    let (rc_unreach, _, err_unreach) = run_bin(
        &ocx_home,
        &codex_home,
        occupied_port,
        &[
            "attach",
            "--link-id",
            "lnk_0123456789abcdef",
            "--tunnel-port",
            &home.port.to_string(),
            "--listen-port",
            &occupied_port.to_string(),
        ],
        Some(cred_json.as_bytes()),
    );
    assert_ne!(rc_unreach, 0);
    assert!(
        err_unreach.contains("unreachable"),
        "stderr was: {err_unreach}"
    );
    let cfg_now = fs::read_to_string(codex_home.join("config.toml")).unwrap();
    let stripped_1798: String = cfg_now
        .lines()
        .filter(|l| !l.trim().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
        + "\nuser_extra = \"kept\"\n";
    fs::write(codex_home.join("config.toml"), stripped_1798.as_bytes()).unwrap();

    let health_before_detach = raw_http_exchange(
        listen_port,
        &format!("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\n\r\n"),
    );
    let active_pid: u32 = serde_json::from_str::<serde_json::Value>(
        health_before_detach.split("\r\n\r\n").nth(1).unwrap(),
    )
    .unwrap()["pid"]
        .as_u64()
        .unwrap() as u32;
    assert_ne!(
        active_pid, first_pid,
        "sync must have rolled over the daemon"
    );

    let (rc_det, _, err_det) = run_bin(&ocx_home, &codex_home, listen_port, &["disconnect"], None);
    assert_eq!(rc_det, 0, "disconnect stderr: {err_det}");
    assert_home_modes_kept(&ocx_home, &codex_home, "detach");
    assert!(
        !process_is_alive(active_pid),
        "zero leftover daemon after disconnect"
    );
    assert!(TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], listen_port))).is_err());
    let restored_cfg = fs::read_to_string(codex_home.join("config.toml")).unwrap();
    assert!(!restored_cfg.contains("openai_base_url"));
    assert!(!restored_cfg.contains("opencodex-catalog.json"));
    assert!(restored_cfg.contains("approval_policy = \"on-request\""));
    assert!(restored_cfg.contains("user_extra = \"kept\""));
    assert!(!codex_home.join("opencodex-catalog.json").exists());
    assert!(!codex_home.join("models_cache.json").exists());
    assert!(
        !ocx_home.join("child").exists(),
        "detach removes the emptied child directory, including the released start gate"
    );
    assert!(
        ocx_home.join("child.lock").exists(),
        "the lifecycle lock lives outside child/ and survives detach"
    );
    let _ = fs::remove_dir_all(&scratch);
}

#[cfg(unix)]
fn set_dir_mode_755(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(not(unix))]
fn set_dir_mode_755(_dir: &Path) {}

#[cfg(unix)]
fn assert_home_modes_kept(ocx_home: &Path, codex_home: &Path, step: &str) {
    use std::os::unix::fs::PermissionsExt;
    for (name, dir) in [("OPENCODEX_HOME", ocx_home), ("CODEX_HOME", codex_home)] {
        let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "{step} changed the mode of the pre-existing {name}"
        );
    }
}

#[cfg(not(unix))]
fn assert_home_modes_kept(_ocx_home: &Path, _codex_home: &Path, _step: &str) {}

#[test]
fn detach_purge_removes_only_managed_binary_refuses_symlinks_and_emits_conflict_codes() {
    let bin = Path::new(env!("CARGO_BIN_EXE_ocx-child"));
    let scratch = std::env::temp_dir().join(format!(
        "ocx-child-purge-test-{}-{}",
        std::process::id(),
        ocx_child::platform::now_epoch_ms()
    ));
    let fake_home = scratch.join("home");
    let ocx_home = fake_home.join(".opencodex");
    let codex_home = fake_home.join(".codex");
    fs::create_dir_all(&codex_home).unwrap();

    // 1. Conflict code: child_port_busy before Home contact
    let held = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let held_port = held.local_addr().unwrap().port();
    let cred = r#"{"apiKeyId":"key_1","key":"ocx_data_0123456789abcdef0123456789abcdef01234567"}"#;
    let (rc_busy, _, err_busy) = run_bin(
        &ocx_home,
        &codex_home,
        held_port,
        &[
            "connect",
            "--link",
            "--key-stdin",
            "--link-id",
            "lnk_0123456789abcdef",
            "--tunnel-port",
            "24500",
        ],
        Some(cred.as_bytes()),
    );
    assert_eq!(rc_busy, 1);
    assert!(
        err_busy.contains("ocx-child-conflict:child_port_busy:"),
        "got: {err_busy}"
    );
    drop(held);

    // 2. Conflict code for non-catalog routing (catalog conflicts are covered at apply in conformance.rs).
    for sample in [
        "model_provider = \"custom\"\n[model_providers.custom]\nbase_url = \"https://api.example.com/v1\"\n",
        "openai_base_url = \"https://custom.example.com/v1\"\n",
    ] {
        let err =
            ocx_child::toml_surgeon::detect_unowned_root_routing_conflict(sample).unwrap_err();
        assert!(
            err.contains("ocx-child-conflict:child_external_provider_conflict:"),
            "got: {err}"
        );
    }

    // 3. Foreign executable path: --purge keeps foreign binary intact
    let foreign_dir = scratch.join("foreign");
    fs::create_dir_all(&foreign_dir).unwrap();
    let exe_name = if cfg!(windows) {
        "ocx-child.exe"
    } else {
        "ocx-child"
    };
    let foreign_exe = foreign_dir.join(exe_name);
    fs::copy(bin, &foreign_exe).unwrap();
    let out_foreign = Command::new(&foreign_exe)
        .args(["detach", "--purge", "--json"])
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("OPENCODEX_HOME", &ocx_home)
        .env("CODEX_HOME", &codex_home)
        .output()
        .unwrap();
    assert_eq!(out_foreign.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_foreign.stdout).contains("\"purged\":false"));
    assert!(
        foreign_exe.exists(),
        "foreign binary must never be deleted by --purge"
    );

    // 4. Managed plant path: --purge deletes planted binary and empty child directory
    let managed_bin_dir = fake_home.join(".cache").join("opencodex").join("bin");
    fs::create_dir_all(&managed_bin_dir).unwrap();
    let planted_exe = managed_bin_dir.join(exe_name);
    fs::copy(bin, &planted_exe).unwrap();
    let out_managed = Command::new(&planted_exe)
        .args(["disconnect", "--purge", "--json"])
        .env("HOME", &fake_home)
        .env("USERPROFILE", &fake_home)
        .env("OPENCODEX_HOME", &ocx_home)
        .env("CODEX_HOME", &codex_home)
        .output()
        .unwrap();
    assert_eq!(out_managed.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out_managed.stdout).contains("\"purged\":true"));
    #[cfg(unix)]
    assert!(
        !planted_exe.exists(),
        "managed planted binary must be removed"
    );
    assert!(
        !ocx_home.join("child").exists(),
        "empty child state dir must be removed"
    );

    // 5. Ancestor symlink guard on Unix: refuses when .cache/opencodex is a symlink to foreign_dir
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_home = scratch.join("sym-home");
        fs::create_dir_all(sym_home.join(".cache")).unwrap();
        let target_root = scratch.join("real-target");
        fs::create_dir_all(target_root.join("bin")).unwrap();
        let target_exe = target_root.join("bin").join("ocx-child");
        fs::copy(bin, &target_exe).unwrap();
        symlink(&target_root, sym_home.join(".cache").join("opencodex")).unwrap();
        let via_sym = sym_home
            .join(".cache")
            .join("opencodex")
            .join("bin")
            .join("ocx-child");
        let sym_err =
            ocx_child::platform::purge_managed_executable(&via_sym, &sym_home, None).unwrap_err();
        assert!(
            sym_err.contains("symlink"),
            "expected symlink refusal, got: {sym_err}"
        );
        assert!(
            target_exe.exists(),
            "target behind ancestor symlink must remain intact"
        );
    }

    let _ = fs::remove_dir_all(&scratch);
}

#[cfg(unix)]
#[test]
fn child_state_debug_redacts_the_shutdown_secret_and_keeps_the_wire_format() {
    let secret = "0123456789abcdef".repeat(3);
    let state = ChildStateV1 {
        schema: CHILD_STATE_SCHEMA.to_owned(),
        link_id: "lnk_0123456789abcdef".to_owned(),
        api_key_id: "link:t".to_owned(),
        token_fingerprint: "fingerprint".to_owned(),
        tunnel_port: 12345,
        listen_port: 10100,
        connected_at: String::new(),
        catalog_fingerprint: String::new(),
        catalog_synced_at: String::new(),
        daemon_pid: None,
        daemon_started_at_ms: None,
        shutdown_secret: secret.clone().into(),
        parity_sequence: 0,
        pending_operation: None,
        applied_settings: None,
        daemon_generation: None,
    };
    let debug = format!("{state:?}");
    assert!(
        !debug.contains(&secret),
        "Debug printed the secret: {debug}"
    );
    let json: serde_json::Value = serde_json::to_value(&state).unwrap();
    assert_eq!(
        json["shutdownSecret"],
        serde_json::Value::String(secret.clone())
    );
    let back: ChildStateV1 = serde_json::from_value(json).unwrap();
    assert_eq!(back, state);
}

#[cfg(unix)]
#[test]
fn connect_status_diagnoses_offline_homes_without_creating_state() {
    let scratch = Scratch::new("offline-status");
    let path = scratch.0.join("config.json");
    for (config, state) in [
        (None, "disconnected"),
        (Some("{}"), "disconnected"),
        (Some(r#"{"runtimeRole":"hub"}"#), "disconnected"),
        (Some(r#"{"runtimeRole":"client"}"#), "mismatched"),
        (Some(r#"{"client":null}"#), "mismatched"),
        (Some(r#"{"runtimeRole":"invalid-role"}"#), "invalid"),
        (Some("{"), "invalid"),
        (Some(r#"{"runtimeRole":"client","client":{}}"#), "invalid"),
    ] {
        if let Some(config) = config {
            fs::write(&path, config).unwrap();
        }
        let output = Command::new(env!("CARGO_BIN_EXE_ocx"))
            .args(["connect", "status", "--json"])
            .env("HOME", &scratch.0)
            .env("CODEX_HOME", &scratch.0)
            .env("OPENCODEX_HOME", &scratch.0)
            .output()
            .unwrap();
        assert!(output.status.success());
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["state"], state);
        assert_eq!(result["rotation"], "clean");
        assert_eq!(result["token"], "missing");
        assert_eq!(result["catalog"], "missing");
        assert!(result.get("linkTunnel").is_none());
        assert_eq!(
            fs::read_dir(&scratch.0).unwrap().count(),
            usize::from(config.is_some())
        );
    }
}

#[cfg(unix)]
// Stock lifecycle SQLite locks are per OS user, including when both homes are isolated.
fn run_without_contention(cmd: &mut Command) -> std::process::Output {
    for _ in 0..20 {
        let out = cmd.output().unwrap();
        let msg = String::from_utf8_lossy(&out.stderr);
        if !(out.status.code() == Some(5) && msg.contains("pending_operation"))
            && ![
                "another writer holds the mutation lock",
                "client_lifecycle_busy",
                "client_disconnect_busy",
            ]
            .iter()
            .any(|text| msg.contains(text))
        {
            return out;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    cmd.output().unwrap()
}

#[cfg(unix)]
#[test]
fn disconnect_cleans_scoped_aside_owners_before_retiring_the_link() {
    use serde_json::{Value, json};
    let _lifecycle = FULL_CLIENT_LIFECYCLE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let scratch = Scratch::new("disconnect-aside");
    let home = &scratch.0;
    let token = format!("ocx_data_{}", "a".repeat(40));
    let key = "link:aside-disconnect";
    let link = "lnk_0123456789abcdef";
    let server = MockHomeServer::start(&token, key, link);
    server
        .state
        .enabled_file_routes
        .lock()
        .unwrap()
        .insert("aside".into());
    let mut config = fixture_link_config(
        pick_ephemeral_link_port().unwrap(),
        server.port,
        link,
        key,
        &ocx_child::relay_auth::token_fingerprint_hex(&token),
    );
    config["customField"] = "personal".into();
    config["asideProfileSync"] = json!({"legacyProfileId":0,"allProfiles":true});
    fs::write(home.join("config.json"), config.to_string()).unwrap();
    let credential = home.join("service-api-token");
    ocx_child::platform::write_private_atomic(&credential, token.as_bytes()).unwrap();
    let aside = home.join(".aside");
    fs::create_dir_all(aside.join("u/0")).unwrap();
    fs::create_dir_all(aside.join("u/3")).unwrap();
    let accounts = aside.join("accounts.json");
    let manifest = r#"{"currentAccountId":0,"accounts":[{"id":0,"userId":"fixture-a"},{"id":3,"userId":"fixture-b"}]}"#;
    fs::write(&accounts, manifest).unwrap();
    let paths = [aside.join("u/0/models.json"), aside.join("u/3/models.json")];
    let personal = json!({"providers":{"personal":{"keep":true}}});
    let read = |path: &Path| -> Value { serde_json::from_slice(&fs::read(path).unwrap()).unwrap() };
    for path in &paths {
        fs::write(path, personal.to_string()).unwrap();
    }
    let run = |args: &[&str]| {
        run_without_contention(
            Command::new(env!("CARGO_BIN_EXE_ocx"))
                .args(args)
                .env_clear()
                .env("HOME", home)
                .env("OPENCODEX_HOME", home)
                .env("CODEX_HOME", home.join(".codex")),
        )
    };
    let synced = run(&["sync", "--expect-link", link, "--json"]);
    assert!(
        synced.status.success(),
        "{}",
        String::from_utf8_lossy(&synced.stderr)
    );
    let legacy = home.join("integrations/records.json");
    let scoped = home.join("integrations/aside-profiles/3/records.json");
    assert_eq!(read(&legacy)["aside"]["configPath"], json!(paths[0]));
    assert_eq!(read(&scoped)["aside"]["configPath"], json!(paths[1]));
    let applied = read(&paths[1]);
    let mut edited = applied.clone();
    edited["providers"]["opencodex"]["extra"] = "foreign".into();
    fs::write(&paths[1], edited.to_string()).unwrap();
    let args = [
        "disconnect",
        "--keep-catalog",
        "--expect-link",
        link,
        "--json",
    ];
    let refused = run(&args);
    assert!(!refused.status.success());
    assert_eq!(read(&paths[1]), edited);
    assert_eq!(fs::read_to_string(&credential).unwrap(), token);
    assert_eq!(read(&scoped)["aside"]["configPath"], json!(paths[1]));
    fs::write(&paths[1], serde_json::to_vec(&applied).unwrap()).unwrap();
    let done = run(&args);
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert!(!credential.exists());
    for path in &paths {
        assert_eq!(read(path), personal);
    }
    assert!(read(&legacy).get("aside").is_none());
    assert!(read(&scoped).get("aside").is_none());
    assert_eq!(fs::read_to_string(&accounts).unwrap(), manifest);
    assert_eq!(read(&home.join("config.json"))["customField"], "personal");
}

#[cfg(unix)]
#[test]
fn disconnect_without_route_receipt_checks_selected_droid_settings() {
    let _lifecycle = FULL_CLIENT_LIFECYCLE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let scratch = Scratch::new("disconnect-droid");
    let home = &scratch.0;
    let token = format!("ocx_data_{}", "b".repeat(40));
    let mut config = fixture_link_config(
        19930,
        19931,
        "lnk_0123456789abcdef",
        "test-key",
        &ocx_child::relay_auth::token_fingerprint_hex(&token),
    );
    config["client"]["selectedClients"] = serde_json::json!(["droid"]);
    let config_path = home.join("config.json");
    fs::write(&config_path, config.to_string()).unwrap();
    let key = home.join("service-api-token");
    ocx_child::platform::write_private_atomic(&key, token.as_bytes()).unwrap();
    let settings = home.join(".factory/settings.json");
    fs::create_dir(settings.parent().unwrap()).unwrap();
    let run = || {
        run_without_contention(
            Command::new(env!("CARGO_BIN_EXE_ocx"))
                .args(["disconnect", "--keep-catalog", "--json"])
                .env_clear()
                .env("HOME", home)
                .env("OPENCODEX_HOME", home)
                .env("CODEX_HOME", home),
        )
    };
    for route in [
        r#"{"customModels":[{"displayName":"Personal","baseUrl":"http://localhost:19930/v1"}]}"#,
        r#"{"customModels":[{"displayName":"OpenCodex: Test","baseUrl":"http://example.test/v1"}]}"#,
        r#"{"customModels":[{"displayName":"Personal"}]}"#,
    ] {
        fs::write(&settings, route).unwrap();
        let refused = run();
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("Factory Droid routing"));
        assert_eq!(fs::read_to_string(&settings).unwrap(), route);
        assert_eq!(fs::read_to_string(&key).unwrap(), token);
        assert_eq!(
            fs::read_to_string(&config_path).unwrap(),
            config.to_string()
        );
    }
    let personal =
        r#"{"customModels":[{"displayName":"Personal","baseUrl":"http://localhost:19932/v1"}]}"#;
    fs::write(&settings, personal).unwrap();
    let disconnected = run();
    assert!(
        disconnected.status.success(),
        "{}",
        String::from_utf8_lossy(&disconnected.stderr)
    );
    assert_eq!(fs::read_to_string(&settings).unwrap(), personal);
    assert!(!key.exists());
}

#[cfg(unix)]
#[test]
fn public_disconnect_resumes_stock_receipts_preserving_local_settings() {
    let _lifecycle = FULL_CLIENT_LIFECYCLE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    let token = format!("ocx_data_{}", "b".repeat(40));
    let fingerprint = ocx_child::relay_auth::token_fingerprint_hex(&token);
    let link = "lnk_0123456789abcdef";
    let origin = "http://127.0.0.1:17633";
    let stamp = "2026-11-01T00:00:00Z";
    let owner = json!({"serverUrl":origin,"apiKeyId":"test-key","connectedAt":stamp});
    let remote = "{\"models\":[]}\n";
    let prior = "{ \"user\" : true }\r\n";
    for phase in [
        "fresh",
        "prepared",
        "desktop_restored",
        "catalog_settled",
        "removing_token",
        "token_removed",
        "clearing_connection",
        "connection_cleared",
        "complete",
    ] {
        let scratch = Scratch::new("resume-disconnect");
        let h = &scratch.0;
        let file = |name: &str| h.join(name);
        let cfg = file("config.json");
        let key = file("service-api-token");
        let path = file("desktop-remote/disconnect.json");
        let catalog = file("opencodex-catalog.json");
        let mut config = json!({"port":22647,"claudeCode":{"enabled":false}});
        let connected = !matches!(phase, "connection_cleared" | "complete");
        if connected {
            config["runtimeRole"] = "client".into();
            config["client"] = json!({"transport":"link","link":{"linkId":link,"tunnelPort":17633},"connectedAt":stamp,"managementUrl":origin,
                "apiKeyId":"test-key","tokenFingerprint":fingerprint,"managementTransport":"direct","tokenEnv":"OPENCODEX_API_AUTH_TOKEN","serverUrl":origin,
                "selectedClients":["codex","claude","opencode"],"protocolVersion":1,"priorCatalog": STANDARD.encode(prior),
                "catalogFingerprint": URL_SAFE_NO_PAD.encode(Sha256::digest(remote))});
        }
        let restore_switches = matches!(
            phase,
            "fresh" | "prepared" | "desktop_restored" | "catalog_settled"
        );
        if restore_switches {
            config["clientIntegrations"] =
                json!({"codex":false,"grok":true,"claude-desktop":false});
            fs::create_dir(file("link")).unwrap();
            let originals = json!({"version":1,"fields":{
                "codex":{"original":true,"pending":false},
                "grok":{"original":null,"published":false},
                "claude-desktop":{"original":null,"published":false},
                "claude":{"original":true,"published":false}
            }});
            fs::write(
                file("link/native-intent-originals.json"),
                originals.to_string(),
            )
            .unwrap();
        }
        fs::write(&cfg, config.to_string()).unwrap();
        let had_key = matches!(
            phase,
            "fresh" | "prepared" | "desktop_restored" | "catalog_settled" | "removing_token"
        );
        if had_key {
            ocx_child::platform::write_private_atomic(&key, token.as_bytes()).unwrap();
        }
        if phase != "fresh" {
            fs::create_dir(file("desktop-remote")).unwrap();
        }
        let mut receipt = json!({"version":1,"owner":owner,"tokenFingerprint":fingerprint,"phase":phase,"keepCatalog":false});
        if !matches!(phase, "fresh" | "prepared" | "desktop_restored") {
            receipt["catalogAfter"] = json!({"kind":"file","fingerprint":ocx_child::platform::sha256_hex(prior.as_bytes())});
        }
        // Stock writes this tagged object in insertion order and compares its string on resume.
        let receipt_bytes = receipt.to_string().replace(
            &format!(
                r#"{{"fingerprint":"{}","kind":"file"}}"#,
                ocx_child::platform::sha256_hex(prior.as_bytes())
            ),
            &format!(
                r#"{{"kind":"file","fingerprint":"{}"}}"#,
                ocx_child::platform::sha256_hex(prior.as_bytes())
            ),
        );
        if phase != "fresh" {
            ocx_child::platform::write_private_atomic(&path, receipt_bytes.as_bytes()).unwrap();
        }
        fs::write(
            &catalog,
            if matches!(phase, "fresh" | "prepared" | "desktop_restored") {
                remote
            } else {
                prior
            },
        )
        .unwrap();
        fs::write(file("hub-state.json"), "{}").unwrap();
        let run = |args: &[&str]| {
            run_without_contention(
                Command::new(env!("CARGO_BIN_EXE_ocx"))
                    .args(["disconnect", "--json"])
                    .args(args)
                    .env("OPENCODEX_HOME", h)
                    .env("HOME", h)
                    .env("CODEX_HOME", h),
            )
        };
        if connected {
            assert_eq!(
                run(&["--expect-link=lnk_aaaaaaaaaaaaaaaa"]).status.code(),
                Some(5)
            );
            if phase != "fresh" {
                assert!(!run(&["--keep-catalog"]).status.success());
            }
            assert_eq!(fs::read_to_string(&cfg).unwrap(), config.to_string());
        }
        if phase == "fresh" {
            fs::write(
                file("config.toml"),
                "# Auto-injected by opencodex\nopenai_base_url = \"http://127.0.0.1:22647/v1\"\n",
            )
            .unwrap();
            assert!(!run(&[]).status.success());
            assert!(key.exists());
            assert!(!path.exists());
            fs::remove_file(file("config.toml")).unwrap();
        }
        if phase == "desktop_restored" {
            fs::write(&catalog, "edited").unwrap();
            assert!(!run(&[]).status.success());
            assert!(key.exists());
            assert_eq!(fs::read_to_string(&path).unwrap(), receipt.to_string());
            fs::write(&catalog, remote).unwrap();
            // Fail after the catalog has been restored. Both binaries below must finish from
            // the receipt that Rust actually persisted, including catalogAfter's field order.
            let route = file("route-intent/receipt.json");
            fs::create_dir(file("route-intent")).unwrap();
            fs::write(&route, r#"{"version":1}"#).unwrap();
            assert!(!run(&[]).status.success());
            assert_eq!(fs::read_to_string(&catalog).unwrap(), prior);
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap()["phase"],
                "catalog_settled"
            );
            assert!(key.exists());
            fs::remove_file(route).unwrap();
        }
        let original_toml = "# personal setting\nmodel = 'mine'\n";
        if matches!(phase, "fresh" | "prepared") {
            let active =
                "# Auto-injected by opencodex\nopenai_base_url = 'http://127.0.0.1:22647/v1'\n";
            fs::write(file("config.toml"), active).unwrap();
            fs::write(file("opencodex.config.toml"), "# generated\n").unwrap();
            let journal = json!({"version":1,"owner":{"kind":"client","apiKeyId":"test-key"},"pid":4321,"timestamp":stamp,
                "originalConfig":STANDARD.encode(original_toml),"originalProfile":null,
                "injectedConfigHash":ocx_child::platform::sha256_hex(active.as_bytes()),
                "injectedProfileHash":ocx_child::platform::sha256_hex(b"# generated\n")});
            fs::write(file("opencodex-journal.json"), journal.to_string()).unwrap();
        }
        let args: &[&str] = if phase == "complete" {
            &[]
        } else {
            &["--expect-link", link]
        };
        let reference = std::env::var_os("OCX_TEST_STOCK_OCX_BIN").map(|executable| {
            let reference = Scratch::new("stock-disconnect");
            let other = &reference.0;
            if phase != "fresh" {
                fs::create_dir(other.join("desktop-remote")).unwrap();
            }
            fs::create_dir(other.join("link")).unwrap();
            for name in [
                "config.json",
                "config.toml",
                "opencodex.config.toml",
                "opencodex-journal.json",
                "desktop-remote/disconnect.json",
                "link/native-intent-originals.json",
                "service-api-token",
                "hub-state.json",
                "opencodex-catalog.json",
            ] {
                if file(name).exists() {
                    fs::copy(file(name), other.join(name)).unwrap();
                }
            }
            let stock = run_without_contention(
                Command::new(executable)
                    .args(["disconnect", "--json"])
                    .args(args)
                    .env("HOME", other)
                    .env("OPENCODEX_HOME", other)
                    .env("CODEX_HOME", other)
                    .env(
                        "OPENCODEX_CLAUDE_DESKTOP_CONFIG_DIR",
                        other.join("configLibrary"),
                    ),
            );
            assert!(
                stock.status.success(),
                "stock {phase}: {}",
                String::from_utf8_lossy(&stock.stderr)
            );
            (
                reference,
                serde_json::from_slice::<Value>(&stock.stdout).unwrap(),
            )
        });
        let result = run(args);
        assert!(
            result.status.success(),
            "{phase}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let out: Value = serde_json::from_slice(&result.stdout).unwrap();
        if let Some((ref reference, ref payload)) = reference {
            assert_eq!(&out, payload, "{phase}");
            let parse = |p| serde_json::from_slice::<Value>(&fs::read(p).unwrap()).unwrap();
            assert_eq!(
                parse(path.clone()),
                parse(reference.0.join("desktop-remote/disconnect.json")),
                "{phase}"
            );
            // Stock fills implicit defaults on any persisted config mutation. Compare the settings
            // this fixture actually supplies, the removed keys and their rebase provenance.
            let theirs = parse(reference.0.join("config.json"));
            let ours = parse(cfg.clone());
            for key in [
                "port",
                "claudeCode",
                "clientIntegrations",
                "client",
                "runtimeRole",
                "configRebaseProvenance",
            ] {
                assert_eq!(ours.get(key), theirs.get(key), "{phase}: {key}");
            }
            assert_eq!(
                fs::read(&catalog).unwrap(),
                fs::read(reference.0.join("opencodex-catalog.json")).unwrap()
            );
        }
        if matches!(phase, "prepared" | "fresh") {
            assert_eq!(
                fs::read_to_string(file("config.toml")).unwrap(),
                original_toml
            );
            for name in ["opencodex.config.toml", "opencodex-journal.json"] {
                assert!(!file(name).exists());
            }
            if let Some((ref reference, _)) = reference {
                assert_eq!(
                    fs::read(reference.0.join("config.toml")).unwrap(),
                    original_toml.as_bytes()
                );
                for name in ["opencodex.config.toml", "opencodex-journal.json"] {
                    assert!(!reference.0.join(name).exists());
                }
            }
        }
        assert_eq!(out["catalogRestored"], true);
        assert_eq!(out["tokenRemoved"], had_key);
        assert_eq!(fs::read_to_string(&catalog).unwrap(), prior);
        let mut expected = json!({"port":22647,"claudeCode":{"enabled":false}});
        if restore_switches {
            expected["clientIntegrations"] = json!({"codex":true,"grok":true});
            expected["claudeCode"]["enabled"] = true.into();
            assert!(!file("link/native-intent-originals.json").exists());
        }
        if connected {
            expected["configRebaseProvenance"] =
                json!({"version":1,"deletedTopLevelKeys":["client","runtimeRole"]});
        }
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&cfg).unwrap()).unwrap(),
            expected
        );
        assert!(!key.exists());
        assert!(!file("hub-state.json").exists());
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap()["phase"],
            "complete"
        );
        assert!(run(&[]).status.success());
        assert_eq!(run(&["--expect-link", link]).status.code(), Some(5));
    }
}

#[cfg(unix)]
#[test]
fn disconnected_enrollment_restores_switches_and_only_its_token() {
    let _lifecycle = FULL_CLIENT_LIFECYCLE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use serde_json::{Value, json};
    let token = format!("ocx_data_{}", "a".repeat(40));
    let hash = ocx_child::relay_auth::token_fingerprint_hex(&token);
    let mut bins = vec![std::ffi::OsString::from(env!("CARGO_BIN_EXE_ocx"))];
    bins.extend(std::env::var_os("OCX_TEST_STOCK_OCX_BIN"));
    for bin in bins {
        for marker in [None, Some("b".repeat(64)), Some(hash.clone())] {
            let h = Scratch::new("disconnected-enrollment");
            let path = |name: &str| h.0.join(name);
            fs::create_dir(path("link")).unwrap();
            fs::write(path("config.json"),r#"{"port":29144,"clientIntegrations":{"codex":false,"grok":true,"claude-desktop":false}}"#).unwrap();
            let record = path("link/native-intent-originals.json");
            fs::write(&record,r#"{"version":1,"fields":{"codex":{"original":true,"pending":false},"claude-desktop":{"original":null,"published":false},"grok":{"original":null,"published":false}}}"#).unwrap();
            let key = path("service-api-token");
            fs::write(&key, &token).unwrap();
            let pending = path("client-connect-pending");
            if let Some(ref m) = marker {
                fs::write(&pending, format!("{m}\n")).unwrap();
            }
            let run = |args: &[&str]| {
                run_without_contention(
                    Command::new(&bin)
                        .arg("disconnect")
                        .arg("--json")
                        .args(args)
                        .env("HOME", &h.0)
                        .env("CODEX_HOME", &h.0)
                        .env("OPENCODEX_HOME", &h.0),
                )
            };
            assert_eq!(
                run(&["--expect-link", "lnk_0123456789abcdef"])
                    .status
                    .code(),
                Some(5)
            );
            assert!(record.exists() && key.exists());
            let result = run(&[]);
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let removed = marker.as_ref() == Some(&hash);
            assert_eq!(
                serde_json::from_slice::<Value>(&result.stdout).unwrap(),
                json!({"restored":true,"catalogRemoved":false,"catalogRestored":false,"apiKeyId":"","restartRequired":false,"nativeIntentOnly":true,"tokenRemoved":removed})
            );
            assert_eq!(key.exists(), !removed);
            assert_eq!(pending.exists(), marker.is_some() && !removed);
            assert!(!record.exists());
            let saved: Value =
                serde_json::from_slice(&fs::read(path("config.json")).unwrap()).unwrap();
            assert_eq!(
                saved["clientIntegrations"],
                json!({"codex":true,"grok":true})
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn public_integration_history_tracks_snapshots_tombstones_and_aside_profiles() {
    use serde_json::{Value, json};
    let scratch = Scratch::new("integration-history");
    let home = &scratch.0;
    let store = home.join("integrations");
    fs::create_dir(&store).unwrap();
    fs::write(
        home.join("config.json"),
        r#"{"runtimeRole":"client","port":21001,"asideProfileSync":{"legacyProfileId":0}}"#,
    )
    .unwrap();
    let root = home.join(".aside");
    for id in ["0", "1"] {
        fs::create_dir_all(root.join("u").join(id)).unwrap();
    }
    fs::write(
        root.join("accounts.json"),
        r#"{"currentAccountId":0,"accounts":[{"id":0},{"id":1}]}"#,
    )
    .unwrap();
    let append = |dir: &Path, row: Value| {
        fs::create_dir_all(dir).unwrap();
        let mut f = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join("journal.jsonl"))
            .unwrap();
        writeln!(f, "{row}").unwrap();
    };
    let row = |client: &str, op: &str, path: &Path, minute: u8, after: Option<&str>| {
        json!({"clientId":client,"opId":op,"at":format!("2026-12-03T00:{minute:02}:00.000Z"),"kind":"apply","configPath":path,
        "resultAbsent":after.is_none(),"resultFingerprint":after.map(|s|ocx_child::platform::sha256_hex(s.as_bytes())[..16].to_owned()).unwrap_or_default(),"priorRecord":null,"snapshot":{"kind":"stored","relPath":format!("snapshots/{client}/{op}")}})
    };
    let target = home.join("pi.json");
    fs::write(&target, "applied").unwrap();
    let mut old = row("pi", "old", &target, 1, Some("old"));
    append(&store, old.clone());
    old["opId"] = "removed".into();
    append(&store, old);
    let recent = row("pi", "new", &target, 3, Some("applied"));
    fs::create_dir_all(store.join("snapshots/pi")).unwrap();
    fs::write(store.join("snapshots/pi/new"), "before").unwrap();
    append(&store, recent);
    append(
        &store,
        json!({"tombstone":"removed","at":"2026-12-03T00:06:00.000Z","by":"test"}),
    );
    let cline = home.join("providers.json");
    fs::write(&cline, "{}").unwrap();
    let mut pair = row(
        "cline",
        "pair",
        &cline,
        4,
        Some(r#"{"settings":"{}","catalog":null}"#),
    );
    pair["snapshot"] = json!({"kind":"none"});
    append(&store, pair.clone());
    let scoped = store.join("aside-profiles/1");
    for (id, dir) in [(0, &store), (1, &scoped)] {
        let p = root.join(format!("u/{id}/models.json"));
        fs::write(&p, "{}").unwrap();
        let mut item = row("aside", &format!("aside-{id}"), &p, 5 + id, Some("{}"));
        item["snapshot"] = json!({"kind":"none"});
        append(dir, item);
    }
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ocx"))
            .args(["integration", "client", "history"])
            .args(args)
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .output()
            .unwrap()
    };
    let mut checked = serde_json::Map::new();
    for (client, profile, count) in [
        (None, None, 5),
        (Some("pi"), None, 2),
        (Some("cline"), None, 1),
        (Some("aside"), None, 2),
        (Some("aside"), Some("1"), 1),
    ] {
        let mut args = vec!["--json"];
        let mut path = "/api/client-integrations/journal".to_owned();
        if let Some(c) = client {
            args.extend(["--client", c]);
            path.push_str(&format!("?client={c}"));
        }
        if let Some(p) = profile {
            args.extend(["--profile", p]);
            path.push_str(&format!("&profile={p}"));
        }
        let result = invoke(&args);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let value: Value = serde_json::from_slice(&result.stdout).unwrap();
        let rows = value["operations"].as_array().unwrap();
        assert_eq!(rows.len(), count);
        for r in rows {
            let old = r["opId"] == "old";
            assert_eq!(r["undoable"], !old);
            assert_eq!(r["deletable"], old);
            if old {
                assert_eq!(r["snapshot"], "expired");
            }
            if let Some(p) = profile {
                assert_eq!(r["profileId"], p.parse::<i64>().unwrap());
            }
        }
        checked.insert(path, value);
    }
    if let Some(bun) = std::env::var_os("OCX_TEST_STOCK_BUN") {
        fs::write(
            home.join("checked-history.json"),
            serde_json::to_vec(&checked).unwrap(),
        )
        .unwrap();
        let result = Command::new(bun)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/history_oracle.ts"))
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let human = invoke(&["--client", "pi"]);
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("pi  apply  (backup expired)"));
    assert_eq!(
        invoke(&["--client", "pi", "--profile", "0"]).status.code(),
        Some(2)
    );
    let marker = store.join(format!(
        "cline-pending-{}.json",
        &ocx_child::platform::sha256_hex(cline.as_os_str().as_encoded_bytes())[..16]
    ));
    let mut pending = json!({"entry":pair,"priorRecord":null,"record":null,"before":null,"nextText":r#"{"settings":"{}","catalog":null}"#});
    fs::write(&marker, pending.to_string()).unwrap();
    let cline_undoable = || {
        serde_json::from_slice::<Value>(&invoke(&["--client","cline","--json"]).stdout).unwrap()["operations"][0]["undoable"].clone()
    };
    assert_eq!(cline_undoable(), true);
    pending["before"] = "invalid".into();
    fs::write(&marker, pending.to_string()).unwrap();
    assert_eq!(cline_undoable(), false);
    fs::remove_file(marker).unwrap();
    fs::write(home.join("models.json"), "{ \"extra\": true }").unwrap();
    let changed = invoke(&["--client", "cline", "--json"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&changed.stdout).unwrap()["operations"][0]["undoable"],
        false
    );
}

#[cfg(unix)]
#[test]
fn full_client_enrolls_from_stdin_and_preserves_prior_catalog() {
    let _lifecycle = FULL_CLIENT_LIFECYCLE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    use serde_json::{Value, json};
    let scratch = Scratch::new("full-link-enrollment");
    let home = &scratch.0;
    let codex = home.join(".codex");
    fs::create_dir(&codex).unwrap();
    let original = b"{\"models\":[]}\n";
    let catalog = codex.join("opencodex-catalog.json");
    fs::write(&catalog, original).unwrap();
    let link = "lnk_1234567890abcdef";
    let key = "link:enroll-fixture";
    let token = format!("ocx_data_{}", "1".repeat(40));
    let server = MockHomeServer::start(&token, key, link);
    let cli = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ocx"));
        c.env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .env("PATH", "")
            .args(args);
        c
    };
    let start_connect = |flags: &[&str], pause: bool| {
        let args = [
            "connect",
            "--link",
            "--key-stdin",
            "--link-id",
            link,
            "--tunnel-port",
            &server.port.to_string(),
        ];
        let mut cmd = cli(&args);
        if pause {
            cmd.env("OCX_CHILD_TEST_BARRIER_DIR", home)
                .env("OCX_CHILD_TEST_BARRIERS", "enrollment-before-config");
        }
        let mut child = cmd
            .args(flags)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(json!({"apiKeyId":key,"key":token}).to_string().as_bytes())
            .unwrap();
        child
    };
    let connect = |flags: &[&str]| {
        let out = start_connect(flags, false).wait_with_output().unwrap();
        assert!(!String::from_utf8_lossy(&out.stderr).contains(&token));
        out
    };
    server
        .state
        .spoof_listener_proof
        .store(true, Ordering::SeqCst);
    assert!(!connect(&["--no-sync"]).status.success());
    assert!(!home.join("service-api-token").exists());
    assert!(
        server
            .state
            .observed_data_headers
            .lock()
            .unwrap()
            .is_empty()
    );
    server
        .state
        .spoof_listener_proof
        .store(false, Ordering::SeqCst);
    server.state.catalog_status.store(503, Ordering::SeqCst);
    assert!(!connect(&[]).status.success());
    assert_eq!(fs::read(&catalog).unwrap(), original);
    server.state.catalog_status.store(200, Ordering::SeqCst);
    #[cfg(debug_assertions)]
    {
        server.state.codex_route.store(true, Ordering::SeqCst);
        let mut interrupted = start_connect(&[], true);
        let reached = home.join("enrollment-before-config.reached");
        let start = std::time::Instant::now();
        while !reached.exists() {
            if interrupted.try_wait().unwrap().is_some() {
                let out = interrupted.wait_with_output().unwrap();
                panic!(
                    "enrollment exited before the recovery barrier: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            if start.elapsed() >= Duration::from_secs(10) {
                interrupted.kill().unwrap();
                interrupted.wait().unwrap();
                panic!("enrollment did not reach the recovery barrier");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        interrupted.kill().unwrap();
        interrupted.wait().unwrap();
        assert!(home.join("link/native-enroll.json").exists());
        assert!(!home.join("config.json").exists());
        assert!(codex.join("opencodex-journal.json").is_file());
        assert!(
            fs::read_to_string(codex.join("config.toml"))
                .unwrap()
                .contains("openai_base_url")
        );
        server.state.catalog_status.store(503, Ordering::SeqCst);
        // Stock's Codex file lock has a ten-second grace period, even for a dead writer.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let retry = connect(&["--no-sync"]);
            assert!(!retry.status.success());
            if !home.join("link/native-enroll.json").exists() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{}",
                String::from_utf8_lossy(&retry.stderr)
            );
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        assert_eq!(fs::read(&catalog).unwrap(), original);
        assert!(!home.join("service-api-token").exists());
        assert!(!home.join("link/native-enroll.json").exists());
        for restored in [
            "config.toml",
            "opencodex.config.toml",
            "opencodex-journal.json",
        ] {
            assert!(!codex.join(restored).exists(), "{restored}");
        }
        server.state.catalog_status.store(200, Ordering::SeqCst);
    }
    server.state.codex_route.store(true, Ordering::SeqCst);
    fs::write(codex.join("opencodex.config.toml"), "[invalid profile").unwrap();
    for flags in [&[][..], &["--no-sync"][..]] {
        assert!(!connect(flags).status.success());
        assert!(!home.join("service-api-token").exists());
        assert!(!home.join("config.json").exists());
        assert_eq!(fs::read(&catalog).unwrap(), original);
        assert_eq!(
            fs::read(codex.join("opencodex.config.toml")).unwrap(),
            b"[invalid profile"
        );
    }
    fs::remove_file(codex.join("opencodex.config.toml")).unwrap();
    let mut routed = Vec::new();
    let personal = b"# personal setting\nmodel = 'my-model'\n";
    let main = codex.join("config.toml");
    let profile = codex.join("opencodex.config.toml");
    let journal = codex.join("opencodex-journal.json");
    let personal_profile = b"# local\r\nstream_max_retries = 9223372036854775807 # exact\r\nmodel = [\r\n  'personal',\r\n]\r\n";
    for flags in [
        &["--clients", "opencode", "--no-sync"][..],
        &["--clients", "opencode"][..],
        &[][..],
    ] {
        server
            .state
            .codex_route
            .store(flags.is_empty(), Ordering::SeqCst);
        if flags.is_empty() {
            *server.state.fast_mode.lock().unwrap() = Some(true);
            let config_path = home.join("config.json");
            let mut standalone: Value =
                serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
            let port = std::net::TcpListener::bind(("127.0.0.1", 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            standalone["port"] = json!(port);
            fs::write(config_path, standalone.to_string()).unwrap();
            fs::write(&main, personal).unwrap();
            fs::write(&profile, personal_profile).unwrap();
            fs::remove_file(&catalog).unwrap();
        }
        let out = connect(flags);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let cfg: Value =
            serde_json::from_slice(&fs::read(home.join("config.json")).unwrap()).unwrap();
        assert_eq!(cfg["runtimeRole"], "client");
        if flags.is_empty() {
            assert_eq!(
                cfg["client"]["selectedClients"],
                json!(["codex", "opencode"])
            );
            assert!(
                fs::read_to_string(codex.join("config.toml"))
                    .unwrap()
                    .contains("opencodex")
            );
            let merged = fs::read_to_string(&profile).unwrap();
            assert!(merged.contains("stream_max_retries = 9223372036854775807 # exact"));
            assert!(merged.contains("model = [\r\n  'personal',\r\n]"));
            if let Some(bun) = std::env::var_os("OCX_TEST_PROFILE_BUN") {
                let oracle = Command::new(bun)
                    .env_clear().env("HOME", home).env("OPENCODEX_HOME", home)
                    .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
                    .args(["-e", r#"const {buildProfileFile,preserveUnmanagedProfileKeys} = await import(process.argv[2]);
                      process.stdout.write(preserveUnmanagedProfileKeys(process.argv[1],buildProfileFile(Number(process.argv[3]),"opencodex-catalog.json",false,false,"127.0.0.1",true)))"#,
                      std::str::from_utf8(personal_profile).unwrap()]).arg(std::env::var_os("OCX_TEST_PROFILE_MODULE").unwrap_or_else(|| "./src/codex/inject/config-toml.ts".into())).arg(cfg["port"].to_string())
                    .output().unwrap();
                assert!(
                    oracle.status.success(),
                    "{}",
                    String::from_utf8_lossy(&oracle.stderr)
                );
                assert_eq!(oracle.stdout, merged.as_bytes());
            }
            routed = [&main, &profile, &journal]
                .map(|p| fs::read(p).unwrap())
                .to_vec();
        } else {
            assert_eq!(cfg["client"]["selectedClients"], json!(["opencode"]));
        }
        assert_eq!(cfg["providers"]["openai"]["adapter"], "openai-responses");
        assert!(!cfg.to_string().contains(&token));
        assert!(
            cli(&["connect", "status", "--json"])
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(!home.join("link/native-enroll.json").exists());
        assert!(!home.join("client-connect-pending").exists());
        assert!(!connect(flags).status.success());
        let status = cli(&["disconnect", "--expect-link", link, "--json"])
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        if flags.is_empty() {
            assert!(
                !catalog.exists(),
                "disconnect must restore the missing catalog"
            );
            fs::write(&catalog, original).unwrap();
        } else {
            assert_eq!(fs::read(&catalog).unwrap(), original);
        }
        assert!(!home.join("service-api-token").exists());
    }

    let mut previous: Value = serde_json::from_slice(&routed[2]).unwrap();
    previous["owner"] = json!({"kind":"process","pid":123});
    previous["priorExtension"] = json!({"keep":"original snapshot"});
    fs::write(&main, &routed[0]).unwrap();
    fs::write(&profile, b"# personal edit").unwrap();
    fs::write(&journal, previous.to_string()).unwrap();
    assert!(!connect(&[]).status.success());
    assert_eq!(fs::read(&profile).unwrap(), b"# personal edit");
    assert!(!home.join("service-api-token").exists());
    assert_eq!(fs::read(&catalog).unwrap(), original);
    for no_sync in [false, true] {
        fs::write(&main, &routed[0]).unwrap();
        fs::write(&profile, &routed[1]).unwrap();
        if no_sync {
            previous.as_object_mut().unwrap().remove("owner");
            previous["pid"] = json!(123);
        }
        let prior_journal = serde_json::to_vec_pretty(&previous).unwrap();
        fs::write(&journal, &prior_journal).unwrap();
        let out = connect(if no_sync { &["--no-sync"] } else { &[] });
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if no_sync {
            assert_eq!(fs::read(&journal).unwrap(), prior_journal);
            let sync = cli(&["sync"]).output().unwrap();
            assert!(
                sync.status.success(),
                "{}",
                String::from_utf8_lossy(&sync.stderr)
            );
        }
        let next: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        assert_eq!(next["owner"], json!({"kind":"client","apiKeyId":key}));
        assert_eq!(next["originalConfig"], previous["originalConfig"]);
        assert_eq!(next["priorExtension"], previous["priorExtension"]);
        let args = ["disconnect", "--expect-link", link, "--json"];
        let stock = std::env::var_os("OCX_TEST_ENROLL_STOCK_CLI").filter(|_| no_sync);
        let out = if let Some(stock) = stock {
            Command::new(stock)
                .env_clear()
                .env("HOME", home)
                .env("CODEX_HOME", &codex)
                .env("OPENCODEX_HOME", home)
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .args(args)
                .output()
                .unwrap()
        } else {
            cli(&args).output().unwrap()
        };
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read(&main).unwrap(), personal);
        assert_eq!(fs::read(&profile).unwrap(), personal_profile);
        assert_eq!(fs::read(&catalog).unwrap(), original);
    }
}

#[cfg(unix)]
#[test]
fn offline_link_status_identifies_child_owned_tunnels() {
    use serde_json::{Value, json};
    let scratch = Scratch::new("child-sidecar-status");
    let home = &scratch.0;
    let link = "lnk_0123456789abcdef";
    let port = pick_ephemeral_link_port().unwrap();
    let tunnel = if port == 21234 { 21235 } else { 21234 };
    let config = fixture_link_config(port, tunnel, link, "link:fixture", &"a".repeat(64));
    fs::write(home.join("config.json"), config.to_string()).unwrap();
    fs::create_dir(home.join("link")).unwrap();
    let path = home.join("link/client-link.json");
    let marker = home.join("link/child-initiated.json");
    let valid = json!({"linkId":link,"alias":"mac@home","hubHostKeyFingerprint":"SHA256:abcdefghijklmnop","peerListenerPort":443,"tunnelPort":tunnel});
    let status = |binary: &std::ffi::OsStr| -> Value {
        let out = Command::new(binary)
            .args(["link", "status", "--json"])
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .env("CODEX_HOME", home.join(".codex"))
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut dto: Value = serde_json::from_slice(&out.stdout).unwrap();
        if dto["child"]["state"] == "failed" {
            assert!(
                chrono::DateTime::parse_from_rfc3339(dto["child"]["since"].as_str().unwrap())
                    .is_ok()
            );
            dto["child"]["since"] = Value::Null;
        }
        dto
    };
    for (side, has_marker, direction, failed) in [
        (None, false, Some("hub-initiated"), false),
        (Some(valid.clone()), false, Some("client-initiated"), false),
        (Some(valid.clone()), true, Some("client-initiated"), false),
        (None, true, None, false),
        (
            Some({
                let mut s = valid.clone();
                s["linkId"] = json!("lnk_1111111111111111");
                s
            }),
            true,
            None,
            false,
        ),
        (
            Some({
                let mut s = valid.clone();
                s["alias"] = json!("-V");
                s
            }),
            false,
            None,
            true,
        ),
        (
            Some({
                let mut s = valid.clone();
                s["extra"] = json!(1);
                s
            }),
            false,
            None,
            true,
        ),
    ] {
        if let Some(s) = side {
            fs::write(&path, s.to_string()).unwrap();
        } else if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        if has_marker {
            fs::write(&marker, json!({"linkId":link}).to_string()).unwrap();
        } else if marker.exists() {
            fs::remove_file(&marker).unwrap();
        }
        let report = Command::new(env!("CARGO_BIN_EXE_ocx"))
            .args(["connect", "status", "--json"])
            .env_clear()
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .env("PATH", "")
            .output()
            .unwrap();
        assert!(
            report.status.success(),
            "{}",
            String::from_utf8_lossy(&report.stderr)
        );
        let connected: Value = serde_json::from_slice(&report.stdout).unwrap();
        assert_eq!(connected["link"]["linkId"], link);
        assert_eq!(connected["linkTunnel"]["reason"], "runtime_not_running");
        let dto = status(env!("CARGO_BIN_EXE_ocx").as_ref());
        assert_eq!(
            dto["links"].as_array().unwrap().len(),
            usize::from(direction.is_some())
        );
        if let Some(d) = direction {
            assert_eq!(dto["links"][0]["direction"], d);
        }
        assert_eq!(
            dto["child"]["reason"],
            if failed {
                json!("sidecar_invalid")
            } else {
                Value::Null
            }
        );
        if direction == Some("client-initiated") {
            assert_eq!(dto["child"]["alias"], "mac@home");
        }
        if let Some(stock) = std::env::var_os("OCX_TEST_LINK_STATUS_CLI") {
            assert_eq!(dto, status(&stock));
        }
    }
}

#[cfg(unix)]
#[test]
fn offline_link_diagnostics_matches_rotated_stock_files() {
    use serde_json::Value;
    let scratch = Scratch::new("offline-link-diagnostics");
    let home = &scratch.0;
    let dir = home.join("link");
    let current = dir.join("diagnostics.jsonl");
    let compare = |args: &[&str]| {
        let invoke = |bin: &std::ffi::OsStr| {
            let out = Command::new(bin)
                .args(["link", "diagnostics"])
                .args(args)
                .env_clear()
                .env("HOME", home)
                .env("OPENCODEX_HOME", home)
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!String::from_utf8_lossy(&out.stdout).contains("secret-fixture"));
            out.stdout
        };
        let result = invoke(env!("CARGO_BIN_EXE_ocx").as_ref());
        let json = args.contains(&"--json");
        let parse = |bytes: &[u8]| {
            if json {
                serde_json::from_slice::<Value>(bytes).unwrap()
            } else {
                Value::from(std::str::from_utf8(bytes).unwrap())
            }
        };
        if let Some(stock) = std::env::var_os("OCX_TEST_LINK_STATUS_CLI") {
            assert_eq!(parse(&result), parse(&invoke(&stock)));
        }
        parse(&result)
    };
    assert_eq!(compare(&["--json"])["files"][0]["state"], "absent");
    assert!(!dir.exists());
    fs::create_dir(&dir).unwrap();
    let mut rotated = vec![b'x'; 256 * 1024];
    rotated.extend_from_slice(
        b"\n{\"event\":\"owner_lookup\",\"outcome\":\"match\",\"timestamp\":1}\n",
    );
    fs::write(dir.join("diagnostics.jsonl.1"), rotated).unwrap();
    fs::write(&current,concat!(
        "broken\n",
        "{\"event\":\"secret-fixture\",\"outcome\":\"match\"}\n",
        "{\"event\":\"tunnel_transition\",\"outcome\":\"connected\",\"timestamp\":2,\"previousState\":\"connecting\",\"state\":\"connected\",\"attempt\":1,\"tunnelPort\":21000,\"suppressed\":3,\"unknown\":\"secret-fixture\"}\n",
        "{\"event\":\"link_ws_close\",\"outcome\":\"protocol\",\"elapsedMs\":12.5,\"requestId\":\"secret-fixture\"}\n")).unwrap();
    let r = compare(&["--limit", "2", "--json"]);
    assert_eq!(
        (r["matched"].as_u64(), r["skipped"].as_u64()),
        (Some(3), Some(3))
    );
    assert_eq!(r["records"][0]["tunnelPort"], 21000);
    compare(&[]);
    assert_eq!(
        compare(&["--since", "1970-01-01T00:00:00.002Z", "--json"])["matched"],
        1
    );
    fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink(dir.join("diagnostics.jsonl.1"), &current).unwrap();
    assert_eq!(compare(&["--json"])["files"][1]["state"], "refused");
    compare(&["--since", "3"]);
}

#[cfg(unix)]
#[test]
fn capture_controls_work_offline_and_share_a_window_with_stock() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let scratch = Scratch::new("ssh-capture");
    let dir = scratch.0.join("link/ssh-capture");
    let control = dir.join("control.json");
    let run = |args: &[&str]| {
        let result = Command::new(env!("CARGO_BIN_EXE_ocx"))
            .env_clear()
            .env("HOME", &scratch.0)
            .env("OPENCODEX_HOME", &scratch.0)
            .args(["link", "capture"])
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()
    };
    assert_eq!(run(&["status"])["enabled"], false);
    assert!(!dir.exists());
    let initial = run(&["start", "--minutes", "+1_0"]);
    assert_eq!(initial["enabled"], true);
    assert_eq!(
        fs::metadata(&control).unwrap().permissions().mode() & 0o777,
        0o600
    );
    if let Some(stock) = std::env::var_os("OCX_TEST_LINK_STATUS_CLI") {
        let out = Command::new(stock)
            .env_clear()
            .env("HOME", &scratch.0)
            .env("OPENCODEX_HOME", &scratch.0)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .args(["link", "capture", "status", "--json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
            initial
        );
    }
    let extended = run(&["start", "--minutes", "60"]);
    assert_eq!(initial["startedAt"], extended["startedAt"]);
    assert!(initial["expiresAt"].as_str() < extended["expiresAt"].as_str());
    for i in 0..5 {
        fs::write(dir.join(format!("ssh-170000000000{i}.jsonl")), b"data").unwrap();
    }
    let personal = scratch.0.join("personal");
    fs::write(&personal, b"keep").unwrap();
    symlink(&personal, dir.join("ssh-1700000000005.jsonl")).unwrap();
    fs::hard_link(&personal, dir.join("ssh-1700000000006.jsonl")).unwrap();
    let limited = run(&["start"]);
    assert_eq!(limited["removed"], 2);
    assert_eq!(limited["files"].as_array().unwrap().len(), 3);
    assert_eq!(run(&["stop"])["logLevel"], "ERROR");
    assert!(!control.exists());
    fs::write(
        &control,
        br#"{"version":1,"startedAt":1700000000000,"expiresAt":1700000100000}"#,
    )
    .unwrap();
    assert_eq!(run(&["status"])["enabled"], false);
    assert!(!control.exists());
    assert_eq!(fs::read(personal).unwrap(), b"keep");
}

#[cfg(all(
    debug_assertions,
    feature = "link-ws-test-gate",
    any(target_os = "linux", target_os = "macos")
))]
#[test]
#[ignore = "requires the isolated sshd from tests/fixtures/verify_ssh_forward.py"]
fn child_initiated_ssh_join() {
    let ssh = std::path::PathBuf::from(std::env::var_os("OCX_TEST_SSH_HOME").unwrap());
    let scratch = Scratch::new("native-ssh-join");
    let home = &scratch.0;
    let port = pick_ephemeral_link_port().unwrap();
    let original =
        format!(r#"{{"port":{port},"runtimeRole":"standalone","customSetting":"retain"}}"#);
    fs::write(home.join("config.json"), &original).unwrap();
    let link = "lnk_1234567890abcdef";
    let token = format!("ocx_data_{}", "4".repeat(40));
    let server = MockHomeServer::start(&token, "link:join", link);
    fs::write(ssh.join("join-listener"), server.port.to_string()).unwrap();
    let fingerprint = Command::new("/usr/bin/ssh-keygen")
        .args(["-lf"])
        .arg(ssh.join("host.pub"))
        .output()
        .unwrap();
    let fingerprint = std::str::from_utf8(&fingerprint.stdout)
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap();
    let command = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ocx"));
        cmd.args(args)
            .env_clear()
            .env("PATH", "")
            .env("HOME", home)
            .env("OPENCODEX_HOME", home)
            .env("TMPDIR", &ssh)
            .env("OCX_TEST_SSH_CONFIG", ssh.join("config"));
        cmd
    };
    let cli = |args: &[&str]| {
        let result = command(args).output().unwrap();
        assert!(!String::from_utf8_lossy(&result.stderr).contains(&token));
        assert!(!String::from_utf8_lossy(&result.stdout).contains(&token));
        result
    };
    let known = home.join("link/known_hosts");
    fs::create_dir_all(known.parent().unwrap()).unwrap();
    let valid_pin = format!(
        "joinfixture {}",
        fs::read_to_string(ssh.join("host.pub")).unwrap()
    );
    let unrelated = format!(
        "other {}",
        fs::read_to_string(ssh.join("other.pub")).unwrap()
    );
    fs::write(&known, format!("{valid_pin}{unrelated}")).unwrap();
    assert!(
        Command::new("/usr/bin/ssh-keygen")
            .args(["-H", "-f"])
            .arg(&known)
            .output()
            .unwrap()
            .status
            .success()
    );
    let hashed = fs::read_to_string(&known).unwrap();
    assert!(hashed.starts_with("|1|"));
    let args = [
        "link",
        "join",
        "joinfixture",
        "--expect-fingerprint",
        fingerprint,
        "--clients",
        "opencode",
        "--json",
    ];
    let wrong = format!(
        "joinfixture {}",
        fs::read_to_string(ssh.join("other.pub")).unwrap()
    );
    fs::write(&known, wrong).unwrap();
    assert!(
        Command::new("/usr/bin/ssh-keygen")
            .args(["-H", "-f"])
            .arg(&known)
            .output()
            .unwrap()
            .status
            .success()
    );
    let conflict = format!("{valid_pin}{}", fs::read_to_string(&known).unwrap());
    fs::write(&known, &conflict).unwrap();
    let refused = cli(&args);
    assert!(String::from_utf8_lossy(&refused.stderr).contains("existing SSH pin differs"));
    assert_eq!(fs::read_to_string(&known).unwrap(), conflict);
    assert!(!ssh.join("join-actions").exists());
    fs::write(&known, &hashed).unwrap();
    server
        .state
        .spoof_listener_proof
        .store(true, Ordering::SeqCst);
    let failed = cli(&args);
    assert!(!failed.status.success());
    assert_eq!(
        fs::read_to_string(home.join("config.json")).unwrap(),
        original
    );
    for f in [
        "link/client-link.json",
        "link/client-tunnel.pid",
        "service-api-token",
    ] {
        assert!(!home.join(f).exists(), "{f}");
    }
    let actions = || fs::read_to_string(ssh.join("join-actions")).unwrap();
    assert!(
        actions().contains(r#"["link", "revoke", "--link-id", "lnk_1234567890abcdef"]"#),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
    let refuse = ssh.join("join-refuse-revoke");
    fs::write(&refuse, "").unwrap();
    let failed = cli(&args);
    assert!(String::from_utf8_lossy(&failed.stderr).contains("could not confirm revocation"));
    assert!(home.join("link/client-link.json").is_file());
    assert_eq!(fs::read_to_string(&known).unwrap(), hashed);
    let before_retry = actions();
    let failed = cli(&args);
    assert!(String::from_utf8_lossy(&failed.stderr).contains("unfinished link"));
    let after_retry = actions();
    assert!(
        !after_retry
            .strip_prefix(&before_retry)
            .unwrap()
            .contains("issue")
    );
    fs::remove_file(refuse).unwrap();
    server
        .state
        .spoof_listener_proof
        .store(false, Ordering::SeqCst);
    let uncertain = ssh.join("join-uncertain");
    fs::write(&uncertain, "").unwrap();
    let before_uncertain = actions();
    assert!(!cli(&args).status.success());
    assert_eq!(
        actions()
            .strip_prefix(&before_uncertain)
            .unwrap()
            .matches(r#""issue""#)
            .count(),
        1
    );
    fs::remove_file(uncertain).unwrap();
    fs::write(ssh.join("join-legacy"), "").unwrap();
    let crash = |barrier: &str| {
        let mut child = command(&args)
            .env("OCX_CHILD_TEST_BARRIER_DIR", home)
            .env("OCX_CHILD_TEST_BARRIERS", barrier)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !home.join(format!("{barrier}.reached")).exists() {
            if child.try_wait().unwrap().is_some() {
                let out = child.wait_with_output().unwrap();
                panic!(
                    "join exited before {barrier}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            assert!(std::time::Instant::now() < deadline, "{barrier}");
            thread::sleep(Duration::from_millis(30));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(home.join("link/native-enroll.json").is_file());
        assert!(home.join("link/client-tunnel.pid").is_file());
    };
    crash("enrollment-before-config");
    assert_eq!(
        fs::read_to_string(home.join("config.json")).unwrap(),
        original
    );
    let catalog = home.join(".codex/opencodex-catalog.json");
    let staged = fs::read(&catalog).unwrap();
    fs::write(&catalog, b"later user edit").unwrap();
    let history = actions();
    let conflict = cli(&args);
    assert!(!conflict.status.success());
    assert_eq!(actions(), history);
    assert_eq!(fs::read(&catalog).unwrap(), b"later user edit");
    fs::write(&catalog, staged).unwrap();
    crash("enrollment-after-config");
    let recovered = actions();
    let retry_log = recovered.strip_prefix(&history).unwrap();
    assert!(retry_log.find("revoke").unwrap() < retry_log.find("issue").unwrap());
    let config_after = fs::read(home.join("config.json")).unwrap();
    let saved_token = fs::read(home.join("service-api-token")).unwrap();
    let success = cli(&args);
    // Stop even when a post-commit assertion fails.
    struct Stop<'a>(&'a dyn Fn(&[&str]) -> std::process::Output);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            let _ = (self.0)(&["stop"]);
        }
    }
    let _stop = Stop(&cli);
    assert!(
        success.status.success(),
        "{}",
        String::from_utf8_lossy(&success.stderr)
    );
    assert_eq!(
        actions(),
        recovered,
        "a committed join retains its key on recovery"
    );
    assert_eq!(
        fs::read(home.join("service-api-token")).unwrap(),
        saved_token
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&config_after).unwrap()["client"]["connectedAt"],
        serde_json::from_slice::<serde_json::Value>(&fs::read(home.join("config.json")).unwrap())
            .unwrap()["client"]["connectedAt"]
    );
    assert!(!home.join("link/native-enroll.json").exists());
    let output: serde_json::Value = serde_json::from_slice(&success.stdout).unwrap();
    assert_eq!(output["linkId"], link);
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("config.json")).unwrap()).unwrap();
    assert_eq!(config["customSetting"], "retain");
    assert_eq!(config["client"]["link"]["linkId"], link);
    assert!(home.join("link/child-initiated.json").is_file());
    let models = cli(&["models", "--json"]);
    assert!(
        models.status.success(),
        "{}",
        String::from_utf8_lossy(&models.stderr)
    );
    assert!(String::from_utf8_lossy(&models.stdout).contains("ocx-codex-fixture"));
    let history = actions();
    assert!(!cli(&args).status.success());
    assert_eq!(
        actions(),
        history,
        "an enrolled client must not issue another link"
    );
}
