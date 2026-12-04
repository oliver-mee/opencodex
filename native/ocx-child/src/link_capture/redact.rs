//! Closed OpenSSH event and rendering allowlist, matching src/link/ssh-capture-redact.ts.
use regex_lite::{Captures, Regex};
use std::sync::LazyLock;
const KEX: &[&str] = &[
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768x25519-sha256",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group1-sha1",
];
const HOST_KEY_ALGORITHMS: &[&str] = &[
    "ssh-ed25519",
    "ssh-ed25519-cert-v01@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "ssh-rsa",
    "ssh-rsa-cert-v01@openssh.com",
    "ssh-dss",
];
const CIPHERS: &[&str] = &[
    "chacha20-poly1305@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "3des-cbc",
];
const MACS: &[&str] = &[
    "<implicit>",
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "umac-64@openssh.com",
    "umac-128@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
    "hmac-sha1",
];
const COMPRESSION: &[&str] = &["none", "zlib@openssh.com", "zlib"];
const AUTH_METHODS: &[&str] = &[
    "publickey",
    "password",
    "keyboard-interactive",
    "hostbased",
    "gssapi-with-mic",
    "gssapi-keyex",
    "none",
];
const KEY_TYPES: &[&str] = &[
    "ED25519",
    "ED25519-CERT",
    "ED25519-SK",
    "ECDSA",
    "ECDSA-CERT",
    "ECDSA-SK",
    "RSA",
    "RSA-CERT",
    "DSA",
];
const CHANNEL_TYPES: &[&str] = &[
    "client-session",
    "port listener",
    "port-listener",
    "direct-tcpip",
    "forwarded-tcpip",
    "session",
    "dynamic-tcpip",
    "x11",
    "auth-listener",
    "stdio-forward",
    "mux-control",
];
const GLOBAL_REQUESTS: &[&str] = &[
    "hostkeys-00@openssh.com",
    "keepalive@openssh.com",
    "no-more-sessions@openssh.com",
];
const CHANNEL_REQUESTS: &[&str] = &[
    "exit-status",
    "exit-signal",
    "eow@openssh.com",
    "keepalive@openssh.com",
];
const PLEDGES: &[&str] = &["network", "filesystem", "proc", "fork", "stdio"];
const REASONS: &[&str] = &[
    "Connection refused",
    "Operation timed out",
    "Connection timed out",
    "No route to host",
    "Network is unreachable",
    "Connection reset by peer",
    "Broken pipe",
    "Host is down",
    "Host is unreachable",
    "Permission denied",
    "No such file or directory",
    "Address already in use",
    "Can't assign requested address",
    "Cannot assign requested address",
    "nodename nor servname provided, or not known",
    "Name or service not known",
    "Temporary failure in name resolution",
    "No address associated with hostname",
    "Unknown error",
    "Software caused connection abort",
    "Resource temporarily unavailable",
];
const OPEN_FAILURES: &[&str] = &[
    "connect failed",
    "administratively prohibited",
    "open failed",
    "resource shortage",
    "unknown channel type",
];
const KEX_IDENTIFICATION: &[&str] = &[
    "read: Connection reset by peer",
    "Connection closed by remote host",
    "read: Connection timed out",
    "read: Operation timed out",
    "banner line contains invalid characters",
    "write: Broken pipe",
];
const KEY_LOAD_REASONS: &[&str] = &[
    "invalid format",
    "bad permissions",
    "error in libcrypto",
    "incorrect passphrase supplied to decrypt private key",
    "No such file or directory",
    "Permission denied",
];

fn pick<'a>(value: &'a str, allowed: &[&str]) -> &'a str {
    if allowed.contains(&value) {
        value
    } else {
        "<other>"
    }
}
fn reason(value: &str) -> &str {
    if REASONS.contains(&value) {
        value
    } else {
        "<reason>"
    }
}
fn methods(value: &str) -> String {
    value
        .split(',')
        .filter(|s| AUTH_METHODS.contains(s))
        .collect::<Vec<_>>()
        .join(",")
}
fn open_failure(value: &str) -> String {
    value
        .split(": ")
        .map(|s| {
            if OPEN_FAILURES.contains(&s) {
                s
            } else {
                reason(s)
            }
        })
        .collect::<Vec<_>>()
        .join(": ")
}
fn software(value: &str) -> &str {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(OpenSSH_(?:for_Windows_)?[0-9]{1,2}\.[0-9]{1,2}(?:p[0-9]{1,2})?)(?: |$)")
            .unwrap()
    });
    VERSION
        .captures(value)
        .and_then(|v| v.get(1))
        .map_or("<software>", |m| m.as_str())
}
struct Rule {
    id: &'static str,
    level: &'static str,
    pattern: Regex,
    render: fn(&Captures) -> String,
}
fn rule(
    id: &'static str,
    level: &'static str,
    pattern: &str,
    render: fn(&Captures) -> String,
) -> Rule {
    Rule {
        id,
        level,
        pattern: Regex::new(pattern).unwrap(),
        render,
    }
}
static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        rule(
            "client.version",
            "verbose",
            r#"^(OpenSSH_(?:for_Windows_)?\d{1,2}\.\d{1,2}(?:p\d{1,2})?)(?: [^,]{0,60})?(?:, (OpenSSL|LibreSSL|BoringSSL) (\d{1,2}\.\d{1,2}(?:\.\d{1,2})?[a-z]?)\b.{0,40})?$"#,
            |m| {
                if m.get(2).is_some() {
                    format!("{}, {} {}", &m[1], &m[2], &m[3])
                } else {
                    m[1].to_owned()
                }
            },
        ),
        rule(
            "config.read",
            "verbose",
            r#"^Reading configuration data .+$"#,
            |_| "Reading configuration data <path>".into(),
        ),
        rule(
            "config.apply",
            "verbose",
            r#"^.+ line (\d{1,6}): Applying options for .+$"#,
            |m| format!("<path> line {}: Applying options for <host>", &m[1]),
        ),
        rule(
            "config.include",
            "verbose",
            r#"^.+ line (\d{1,6}): include .+ matched no files$"#,
            |m| format!("<path> line {}: include <path> matched no files", &m[1]),
        ),
        rule(
            "proxy.command",
            "verbose",
            r#"^Executing proxy command: .*$"#,
            |_| "Executing proxy command: <command>".into(),
        ),
        rule(
            "connect.start",
            "verbose",
            r#"^Connecting to .+ port \d{1,5}\.$"#,
            |_| "Connecting to <host> [<address>] port <port>.".into(),
        ),
        rule(
            "connect.established",
            "verbose",
            r#"^Connection established\.$"#,
            |_| "Connection established.".into(),
        ),
        rule(
            "identity.file",
            "verbose",
            r#"^identity file .+ type (-?\d{1,2})$"#,
            |m| format!("identity file <path> type {}", &m[1]),
        ),
        rule(
            "version.local",
            "verbose",
            r#"^Local version string SSH-2\.0-(.+)$"#,
            |m| format!("Local version string SSH-2.0-{}", software(&m[1])),
        ),
        rule(
            "version.remote",
            "verbose",
            r#"^Remote protocol version (\d\.\d{1,2}), remote software version (.+)$"#,
            |m| {
                format!(
                    "Remote protocol version {}, remote software version {}",
                    &m[1],
                    software(&m[2])
                )
            },
        ),
        rule(
            "version.compat",
            "verbose",
            r#"^compat_banner: .*$"#,
            |_| "compat_banner: <software>".into(),
        ),
        rule(
            "auth.target",
            "verbose",
            r#"^Authenticating to .+ as '.*'$"#,
            |_| "Authenticating to <host>:<port> as <user>".into(),
        ),
        rule(
            "hostkeys.load",
            "verbose",
            r#"^load_hostkeys: fopen .+: ([^:]+)$"#,
            |m| format!("load_hostkeys: fopen <path>: {}", reason(&m[1])),
        ),
        rule(
            "kex.message",
            "verbose",
            r#"^(SSH2_MSG_(?:KEXINIT|NEWKEYS|SERVICE_ACCEPT|SERVICE_REQUEST|EXT_INFO|KEX_ECDH_REPLY|KEX_ECDH_INIT)) (sent|received)$"#,
            |m| format!("{} {}", &m[1], &m[2]),
        ),
        rule(
            "kex.expect",
            "verbose",
            r#"^expecting (SSH2_MSG_(?:KEX_ECDH_REPLY|KEX_DH_GEX_GROUP|KEX_DH_GEX_REPLY|NEWKEYS))$"#,
            |m| format!("expecting {}", &m[1]),
        ),
        rule(
            "kex.ext_info",
            "verbose",
            r#"^Sending SSH2_MSG_EXT_INFO$"#,
            |_| "Sending SSH2_MSG_EXT_INFO".into(),
        ),
        rule(
            "kex.algorithm",
            "verbose",
            r#"^kex: algorithm: (\S+)$"#,
            |m| format!("kex: algorithm: {}", pick(&m[1], KEX)),
        ),
        rule(
            "kex.host_key_algorithm",
            "verbose",
            r#"^kex: host key algorithm: (\S+)$"#,
            |m| {
                format!(
                    "kex: host key algorithm: {}",
                    pick(&m[1], HOST_KEY_ALGORITHMS)
                )
            },
        ),
        rule(
            "kex.cipher",
            "verbose",
            r#"^kex: (server->client|client->server) cipher: (\S+) MAC: (\S+) compression: (\S+)$"#,
            |m| {
                format!(
                    "kex: {} cipher: {} MAC: {} compression: {}",
                    &m[1],
                    pick(&m[2], CIPHERS),
                    pick(&m[3], MACS),
                    pick(&m[4], COMPRESSION)
                )
            },
        ),
        rule(
            "kex.server_sig_algs",
            "verbose",
            r#"^kex_ext_info_client_parse: server-sig-algs=<.*>$"#,
            |_| "kex_ext_info_client_parse: server-sig-algs=<list>".into(),
        ),
        rule(
            "kex.ext_version",
            "verbose",
            r#"^kex_ext_info_check_ver: .*$"#,
            |_| "kex_ext_info_check_ver: <extension>".into(),
        ),
        rule(
            "hostkey.server",
            "verbose",
            r#"^Server host key: (\S+) \S+$"#,
            |m| {
                format!(
                    "Server host key: {} <fingerprint>",
                    pick(&m[1], HOST_KEY_ALGORITHMS)
                )
            },
        ),
        rule(
            "hostkey.known",
            "verbose",
            r#"^Host .+ is known and matches the (\S+) host key\.$"#,
            |m| {
                format!(
                    "Host <host> is known and matches the {} host key.",
                    pick(&m[1], KEY_TYPES)
                )
            },
        ),
        rule(
            "hostkey.found",
            "verbose",
            r#"^Found key in .+:(\d{1,7})$"#,
            |m| format!("Found key in <path>:{}", &m[1]),
        ),
        rule(
            "kex.rekey",
            "verbose",
            r#"^rekey (in|out) after (\d{1,20}) blocks$"#,
            |m| format!("rekey {} after {} blocks", &m[1], &m[2]),
        ),
        rule(
            "auth.continue",
            "verbose",
            r#"^Authentications that can continue: (\S*)$"#,
            |m| format!("Authentications that can continue: {}", methods(&m[1])),
        ),
        rule(
            "auth.next",
            "verbose",
            r#"^Next authentication method: (\S+)$"#,
            |m| format!("Next authentication method: {}", pick(&m[1], AUTH_METHODS)),
        ),
        rule(
            "auth.will_attempt",
            "verbose",
            r#"^Will attempt key: .*$"#,
            |_| "Will attempt key: <key>".into(),
        ),
        rule(
            "auth.offer",
            "verbose",
            r#"^Offering public key: .*$"#,
            |_| "Offering public key: <key>".into(),
        ),
        rule(
            "auth.accepted_key",
            "verbose",
            r#"^Server accepts key: .*$"#,
            |_| "Server accepts key: <key>".into(),
        ),
        rule(
            "auth.try_private",
            "verbose",
            r#"^Trying private key: .*$"#,
            |_| "Trying private key: <path>".into(),
        ),
        rule(
            "auth.no_signature",
            "verbose",
            r#"^send_pubkey_test: no mutual signature algorithm$"#,
            |_| "send_pubkey_test: no mutual signature algorithm".into(),
        ),
        rule(
            "auth.exhausted",
            "verbose",
            r#"^No more authentication methods to try\.$"#,
            |_| "No more authentication methods to try.".into(),
        ),
        rule(
            "auth.succeeded",
            "verbose",
            r#"^Authentication succeeded \((\S+)\)\.$"#,
            |m| format!("Authentication succeeded ({}).", pick(&m[1], AUTH_METHODS)),
        ),
        rule(
            "auth.authenticated",
            "verbose",
            r#"^Authenticated to .+ \((?:\[[^\]]*\]:\d{1,5}|via proxy)\) using "(\S+)"\.$"#,
            |m| {
                format!(
                    "Authenticated to <host> ([<address>]:<port>) using \"{}\".",
                    pick(&m[1], AUTH_METHODS)
                )
            },
        ),
        rule(
            "agent.identities",
            "verbose",
            r#"^get_agent_identities: .*$"#,
            |_| "get_agent_identities: <message>".into(),
        ),
        rule(
            "channel.new",
            "verbose",
            r#"^channel (\d{1,6}): new (?:\S+ )?\[([a-z -]{1,30})\](?: \(inactive timeout: \d{1,10}\))?$"#,
            |m| format!("channel {}: new [{}]", &m[1], pick(&m[2], CHANNEL_TYPES)),
        ),
        rule(
            "session.no_more",
            "verbose",
            r#"^Requesting no-more-sessions@openssh\.com$"#,
            |_| "Requesting no-more-sessions@openssh.com".into(),
        ),
        rule(
            "session.interactive",
            "verbose",
            r#"^Entering interactive session\.$"#,
            |_| "Entering interactive session.".into(),
        ),
        rule("session.pledge", "verbose", r#"^pledge: (\S+)$"#, |m| {
            format!("pledge: {}", pick(&m[1], PLEDGES))
        }),
        rule(
            "session.environment",
            "verbose",
            r#"^Sending environment\.$"#,
            |_| "Sending environment.".into(),
        ),
        rule("session.env", "verbose", r#"^Sending env .*$"#, |_| {
            "Sending env <redacted>".into()
        }),
        rule(
            "global.request",
            "verbose",
            r#"^client_input_global_request: rtype (\S+) want_reply (\d)$"#,
            |m| {
                format!(
                    "client_input_global_request: rtype {} want_reply {}",
                    pick(&m[1], GLOBAL_REQUESTS),
                    &m[2]
                )
            },
        ),
        rule(
            "hostkeys.update",
            "verbose",
            r#"^client_input_hostkeys: .*$"#,
            |_| "client_input_hostkeys: <message>".into(),
        ),
        rule("remote.message", "verbose", r#"^Remote: .*$"#, |_| {
            "Remote: <message>".into()
        }),
        rule(
            "forward.remote_result",
            "verbose",
            r#"^remote forward (success|failure) for: listen .+, connect .+$"#,
            |m| {
                format!(
                    "remote forward {} for: listen <address>:<port>, connect <address>:<port>",
                    &m[1]
                )
            },
        ),
        rule(
            "forward.all_replies",
            "verbose",
            r#"^forwarding_success: all expected forwarding replies received$"#,
            |_| "forwarding_success: all expected forwarding replies received".into(),
        ),
        rule(
            "forward.setup",
            "verbose",
            r#"^(Local|Remote) connections (to|from) .+ forwarded to (remote|local) address .+$"#,
            |m| {
                format!(
                    "{} connections {} <address>:<port> forwarded to {} address <address>:<port>",
                    &m[1], &m[2], &m[3]
                )
            },
        ),
        rule(
            "forward.listening",
            "verbose",
            r#"^Local forwarding listening on .+ port \d{1,5}\.$"#,
            |_| "Local forwarding listening on <address> port <port>.".into(),
        ),
        rule(
            "forward.requested",
            "verbose",
            r#"^Connection to port \d{1,5} forwarding to .+ port \d{1,5} requested\.$"#,
            |_| "Connection to port <port> forwarding to <address> port <port> requested.".into(),
        ),
        rule(
            "channel.open_request",
            "verbose",
            r#"^client_input_channel_open: ctype (\S+) rchan (\d{1,10}) win (\d{1,10}) max (\d{1,10})$"#,
            |m| {
                format!(
                    "client_input_channel_open: ctype {} rchan {} win {} max {}",
                    pick(&m[1], CHANNEL_TYPES),
                    &m[2],
                    &m[3],
                    &m[4]
                )
            },
        ),
        rule(
            "channel.forwarded",
            "verbose",
            r#"^client_request_forwarded_tcpip: listen .+ port \d{1,5}, originator .+ port \d{1,5}$"#,
            |_| {
                "client_request_forwarded_tcpip: listen <address> port <port>, originator <address> port <port>".into()
            },
        ),
        rule(
            "channel.connecting",
            "verbose",
            r#"^connect_next: host .+ \(\[[^\]]*\]:\d{1,5}\) in progress, fd=(\d{1,6})$"#,
            |m| {
                format!(
                    "connect_next: host <host> ([<address>]:<port>) in progress, fd={}",
                    &m[1]
                )
            },
        ),
        rule(
            "channel.connected",
            "verbose",
            r#"^channel (\d{1,6}): connected to .+ port \d{1,5}$"#,
            |m| format!("channel {}: connected to <address> port <port>", &m[1]),
        ),
        rule(
            "channel.free",
            "verbose",
            r#"^channel (\d{1,6}): free: .*, nchannels (\d{1,6})$"#,
            |m| format!("channel {}: free, nchannels {}", &m[1], &m[2]),
        ),
        rule(
            "channel.request",
            "verbose",
            r#"^client_input_channel_req: channel (\d{1,6}) rtype (\S+) reply (\d)$"#,
            |m| {
                format!(
                    "client_input_channel_req: channel {} rtype {} reply {}",
                    &m[1],
                    pick(&m[2], CHANNEL_REQUESTS),
                    &m[3]
                )
            },
        ),
        rule(
            "channel.fd_mode",
            "verbose",
            r#"^fd (\d{1,6}) (clearing|setting) O_NONBLOCK$"#,
            |m| format!("fd {} {} O_NONBLOCK", &m[1], &m[2]),
        ),
        rule(
            "channel.open_failed",
            "verbose",
            r#"^channel (\d{1,6}): open failed: (.+)$"#,
            |m| format!("channel {}: open failed: {}", &m[1], open_failure(&m[2])),
        ),
        rule(
            "forward.connect_failed",
            "error",
            r#"^connect_to .+ port \d{1,5}: failed\.$"#,
            |_| "connect_to <host> port <port>: failed.".into(),
        ),
        rule(
            "session.transferred",
            "verbose",
            r#"^Transferred: sent (\d{1,20}), received (\d{1,20}) bytes, in (\d{1,10}(?:\.\d{1,3})?) seconds$"#,
            |m| {
                format!(
                    "Transferred: sent {}, received {} bytes, in {} seconds",
                    &m[1], &m[2], &m[3]
                )
            },
        ),
        rule(
            "session.rate",
            "verbose",
            r#"^Bytes per second: sent (\d{1,20}(?:\.\d{1,3})?), received (\d{1,20}(?:\.\d{1,3})?)$"#,
            |m| format!("Bytes per second: sent {}, received {}", &m[1], &m[2]),
        ),
        rule(
            "session.exit_status",
            "verbose",
            r#"^Exit status (-?\d{1,3})$"#,
            |m| format!("Exit status {}", &m[1]),
        ),
        rule(
            "session.disconnect_send",
            "error",
            r#"^client_loop: send disconnect: (.+)$"#,
            |m| format!("client_loop: send disconnect: {}", reason(&m[1])),
        ),
        rule(
            "session.killed",
            "verbose",
            r#"^Killed by signal (\d{1,2})\.$"#,
            |m| format!("Killed by signal {}.", &m[1]),
        ),
        rule(
            "hostkey.verification_failed",
            "error",
            r#"^Host key verification failed\.$"#,
            |_| "Host key verification failed.".into(),
        ),
        rule(
            "hostkey.changed_banner",
            "error",
            r#"^@+ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @+$"#,
            |_| "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!".into(),
        ),
        rule(
            "hostkey.unknown",
            "error",
            r#"^No (\S+) host key is known for .+ and you have requested strict checking\.$"#,
            |m| {
                format!(
                    "No {} host key is known for <host> and you have requested strict checking.",
                    pick(&m[1], KEY_TYPES)
                )
            },
        ),
        rule(
            "auth.denied",
            "error",
            r#"^.+: Permission denied \((\S*)\)\.$"#,
            |m| format!("<user>@<host>: Permission denied ({}).", methods(&m[1])),
        ),
        rule(
            "auth.too_many",
            "error",
            r#"^(?:Received disconnect from .+: )?Too many authentication failures(?: \[preauth\])?$"#,
            |_| "Too many authentication failures".into(),
        ),
        rule(
            "connect.failed",
            "error",
            r#"^ssh: connect to host .+ port \d{1,5}: (.+)$"#,
            |m| format!("ssh: connect to host <host> port <port>: {}", reason(&m[1])),
        ),
        rule(
            "connect.resolve_failed",
            "error",
            r#"^ssh: Could not resolve hostname .+?: (.+)$"#,
            |m| format!("ssh: Could not resolve hostname <host>: {}", reason(&m[1])),
        ),
        rule(
            "connect.closed_by",
            "verbose",
            r#"^Connection closed by .+ port \d{1,5}$"#,
            |_| "Connection closed by <address> port <port>".into(),
        ),
        rule(
            "connect.closed_remote",
            "error",
            r#"^Connection (?:to .+ )?closed by remote host\.?$"#,
            |_| "Connection closed by remote host.".into(),
        ),
        rule(
            "connect.reset_by",
            "verbose",
            r#"^Connection reset by .+ port \d{1,5}$"#,
            |_| "Connection reset by <address> port <port>".into(),
        ),
        rule(
            "connect.identification",
            "verbose",
            r#"^kex_exchange_identification: (Connection closed by remote host|banner line contains invalid characters)$"#,
            |m| format!("kex_exchange_identification: {}", &m[1]),
        ),
        rule(
            "connect.identification",
            "error",
            r#"^kex_exchange_identification: (.+)$"#,
            |m| {
                format!(
                    "kex_exchange_identification: {}",
                    if KEX_IDENTIFICATION.contains(&&m[1]) {
                        &m[1]
                    } else {
                        "<reason>"
                    }
                )
            },
        ),
        rule(
            "connect.banner_timeout",
            "error",
            r#"^Connection timed out during banner exchange$"#,
            |_| "Connection timed out during banner exchange".into(),
        ),
        rule(
            "connect.server_timeout",
            "verbose",
            r#"^Timeout, server .+ not responding\.$"#,
            |_| "Timeout, server <host> not responding.".into(),
        ),
        rule(
            "connect.dispatch_fatal",
            "verbose",
            r#"^ssh_dispatch_run_fatal: Connection to .+ port \d{1,5}: (.+)$"#,
            |m| {
                format!(
                    "ssh_dispatch_run_fatal: Connection to <address> port <port>: {}",
                    reason(&m[1])
                )
            },
        ),
        rule(
            "connect.timed_out",
            "verbose",
            r#"^Connection to .+ port \d{1,5} timed out$"#,
            |_| "Connection to <address> port <port> timed out".into(),
        ),
        rule(
            "connect.disconnect_received",
            "error",
            r#"^Received disconnect from .+ port \d{1,5}:(\d{1,3}): .*$"#,
            |m| {
                format!(
                    "Received disconnect from <address> port <port>:{}: <message>",
                    &m[1]
                )
            },
        ),
        rule(
            "connect.disconnected",
            "verbose",
            r#"^Disconnected from .+ port \d{1,5}$"#,
            |_| "Disconnected from <address> port <port>".into(),
        ),
        rule(
            "key.bad_permissions",
            "error",
            r#"^Bad owner or permissions on .+$"#,
            |_| "Bad owner or permissions on <path>".into(),
        ),
        rule(
            "key.load_failed",
            "error",
            r#"^Load key ".+": (.+)$"#,
            |m| {
                format!(
                    "Load key <path>: {}",
                    if KEY_LOAD_REASONS.contains(&&m[1]) {
                        &m[1]
                    } else {
                        "<reason>"
                    }
                )
            },
        ),
        rule(
            "forward.remote_failed",
            "error",
            r#"^(Warning|Error): remote port forwarding failed for listen port \d{1,5}$"#,
            |m| {
                format!(
                    "{}: remote port forwarding failed for listen port <port>",
                    &m[1]
                )
            },
        ),
        rule(
            "forward.bind_failed",
            "error",
            r#"^bind (?:\[.+\]:\d{1,5}|.+ port \d{1,5}): (.+)$"#,
            |m| format!("bind <address>:<port>: {}", reason(&m[1])),
        ),
        rule(
            "forward.cannot_listen",
            "error",
            r#"^channel_setup_fwd_listener_tcpip: cannot listen to port: \d{1,5}$"#,
            |_| "channel_setup_fwd_listener_tcpip: cannot listen to port: <port>".into(),
        ),
        rule(
            "forward.local_failed",
            "error",
            r#"^Could not request local forwarding\.$"#,
            |_| "Could not request local forwarding.".into(),
        ),
        rule(
            "hostkey.added",
            "verbose",
            r#"^Warning: Permanently added .+ to the list of known hosts\.$"#,
            |_| "Warning: Permanently added <host> to the list of known hosts.".into(),
        ),
    ]
});
pub(super) struct Line {
    pub event: &'static str,
    pub level: &'static str,
    pub text: Option<String>,
}
pub(super) fn sanitize(raw: &str) -> Line {
    static ANSI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-_]").unwrap()
    });
    let cleaned = ANSI.replace_all(raw, "");
    let line=cleaned.replace(|c:char| c.is_control() || matches!(c,'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}')," ");
    let line = line.trim();
    let debug = line.starts_with("debug1: ")
        || line.starts_with("debug2: ")
        || line.starts_with("debug3: ");
    let body = line.strip_prefix("debug1: ").unwrap_or(line);
    if line.encode_utf16().count() <= 1024 && !(debug && body == line) {
        for r in RULES.iter() {
            if let Some(m) = r.pattern.captures(body) {
                let text = (r.render)(&m);
                return Line {
                    event: r.id,
                    level: if debug { "debug" } else { r.level },
                    text: Some(if debug {
                        format!("debug1: {text}")
                    } else {
                        text
                    }),
                };
            }
        }
    }
    Line {
        event: "unrecognized",
        level: if debug { "debug" } else { "error" },
        text: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_stock_capture_renderings() {
        let secret = sanitize("debug1: Remote: Bearer example-sensitive-value");
        assert_eq!(secret.text.as_deref(), Some("debug1: Remote: <message>"));
        for (raw, event, level, text) in [
            (
                "debug1: Reading configuration data /private/config",
                "config.read",
                "debug",
                Some("debug1: Reading configuration data <path>"),
            ),
            ("debug2: Remote: sensitive", "unrecognized", "debug", None),
            ("PRIVATE KEY DATA", "unrecognized", "error", None),
            (
                "debug1: kex: algorithm: sensitive",
                "kex.algorithm",
                "debug",
                Some("debug1: kex: algorithm: <other>"),
            ),
            (
                "channel 3: open failed: connect failed: sensitive",
                "channel.open_failed",
                "verbose",
                Some("channel 3: open failed: connect failed: <reason>"),
            ),
            (
                "a@b: Permission denied (publickey,sensitive).",
                "auth.denied",
                "error",
                Some("<user>@<host>: Permission denied (publickey)."),
            ),
            (
                "debug1: Remote: \x1b[31msensitive",
                "remote.message",
                "debug",
                Some("debug1: Remote: <message>"),
            ),
        ] {
            let actual = sanitize(raw);
            assert_eq!(
                (actual.event, actual.level, actual.text.as_deref()),
                (event, level, text)
            );
        }
        let Some(path) = std::env::var_os("OCX_TEST_SSH_REDACTION_SAMPLES") else {
            return;
        };
        let rows = std::fs::read_to_string(path).unwrap();
        assert!(!rows.is_empty());
        for line in rows.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            let actual = sanitize(row["raw"].as_str().unwrap());
            assert_eq!(actual.event, row["event"]);
            assert_eq!(actual.text.as_deref(), row["text"].as_str());
            assert_eq!(actual.level, row["level"]);
            assert_eq!(actual.level == "error", row["classify"]);
        }
    }
}
