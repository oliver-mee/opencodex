"""Exercise managed foreground startup against the temporary sshd from verify_ssh_forward.py."""
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import signal
import socket
import subprocess
import sys
import threading
import time
from urllib.request import urlopen


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def check(exe, case, home):
    token = "ocx_data_" + "d" * 40
    link = "lnk_1234567890abcdef"
    model = {"data": [{"id": "ssh-fixture", "owned_by": "openai"}]}

    memory_query = "/v1/link-management/api/system/memory?limit=2"
    memory = {"samples": [{"rss": 12345}]}
    class Peer(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if self.path in ("/v1/models", memory_query):
                assert self.headers.get("Authorization") == "Bearer " + token
                assert self.authenticated
                body = json.dumps(model if self.path == "/v1/models" else memory).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            query = parse_qs(urlsplit(self.path).query)
            assert query["link"] == [link] and query["key"] == ["link:test"]
            def proof(role):
                message = "\0".join(["opencodex-link-relay-v2", role, "link:test", link, query["nonce"][0]])
                return hmac.digest(hashlib.sha256(token.encode()).digest(), message.encode(), "sha256").hex()
            assert query["proof"] == [proof("caller")]
            self.authenticated = True
            self.send_response(204)
            self.send_header("x-opencodex-link-proof", proof("listener"))
            self.end_headers()

        def do_POST(self):
            self.send_error(404)

        def log_message(self, *args):
            pass

    peer = ThreadingHTTPServer(("127.0.0.1", 0), Peer)
    threading.Thread(target=peer.serve_forever, daemon=True).start()
    local, port = free_port(), free_port()
    origin = f"http://127.0.0.1:{local}"
    config = {"runtimeRole": "client", "port": port, "client": {
        "transport": "link", "managementUrl": origin, "serverUrl": origin,
        "protocolVersion": 1, "tokenEnv": "OPENCODEX_API_AUTH_TOKEN", "managementTransport": "direct",
        "link": {"linkId": link, "tunnelPort": local}, "apiKeyId": "link:test",
        "connectedAt": "2026-12-02T00:00:00Z", "tokenFingerprint": hashlib.sha256(token.encode()).hexdigest()}}
    (home / ".opencodex").mkdir(exist_ok=True)
    (home / "config.json").write_text(json.dumps(config))
    (home / "service-api-token").write_text(token)
    (home / "service-api-token").chmod(0o600)
    sidecar = {"alias": "fixture", "linkId": link, "tunnelPort": local,
               "peerListenerPort": peer.server_port, "hubHostKeyFingerprint": "SHA256:" + "a" * 43}
    (home / "link/client-link.json").write_text(json.dumps(sidecar))
    marker = home / "link/child-initiated.json"
    assert not marker.exists()
    env = dict(os.environ, HOME=str(home), OPENCODEX_HOME=str(home), CODEX_HOME=str(home / ".codex"),
               OCX_TEST_SSH_CONFIG=str(home / "config"), OCX_TEST_FOREGROUND="1")
    args = [exe, "--exact", case, "--ignored"]
    record = home / "link/client-tunnel.pid"

    def refused():
        result = subprocess.run(args, env=env, capture_output=True, timeout=10)
        assert result.returncode != 0
        assert not record.exists()

    def ready(proc):
        end = time.monotonic() + 10
        while not record.exists():
            assert proc.poll() is None and time.monotonic() < end, "foreground startup failed"
            time.sleep(.03)
        assert json.loads(marker.read_text()) == {"linkId": link}
        assert marker.stat().st_mode & 0o777 == 0o600

    marker.write_bytes(b"truncated")
    refused()
    assert marker.read_bytes() == b"truncated"
    marker.unlink()
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", port))
        occupied.listen()
        refused()
        assert not marker.exists()
    proc = subprocess.Popen(args, env=env)
    try:
        ready(proc)
        def request():
            with urlopen(f"http://127.0.0.1:{port}/v1/models", timeout=8) as response:
                assert json.load(response) == model
        def models():
            return subprocess.run([env["OCX_TEST_CAPTURE_CLI"], "models", "--json"],
                                  env={**env,"PATH":""},text=True,capture_output=True,timeout=12)
        def check_models():
            out = models()
            assert out.returncode == 0, out.stderr
            rows = json.loads(out.stdout)
            assert [r["selector"] for r in rows] == ["ssh-fixture"]
        request()
        check_models()
        cli = env["OCX_TEST_CAPTURE_CLI"]
        read_env = {**env, "PATH": ""}
        result = subprocess.check_output([cli, "memory", "--limit", "2", "--json"], env=read_env, text=True)
        assert json.loads(result) == memory
        result = subprocess.check_output([cli, "export", "--client", "hermes", "--json"], env=read_env, text=True)
        provider = json.loads(result)["providers"]["opencodex"]
        assert "ssh-fixture" in provider["models"] and provider["api"] == f"http://127.0.0.1:{port}/v1"
        original_record = json.loads(record.read_text())
        assert "LogLevel=ERROR" in original_record["argv"]
        for field, value in [("ownerPid", os.getpid()), ("startTime", "wrong"), ("argv", ["ssh"]), ("pid", proc.pid)]:
            record.write_text(json.dumps({**original_record,field:value}))
            assert models().returncode != 0, f"CLI accepted invalid tunnel {field}"
        record.write_text(json.dumps(original_record))
        check_models()
        capture = home / "link/ssh-capture"
        def capture_cli(action, *flags):
            return json.loads(subprocess.check_output(
                [env["OCX_TEST_CAPTURE_CLI"], "link", "capture", action, "--json", *flags],
                env={**env, "PATH": ""}, text=True))
        assert capture_cli("start", "--minutes", "1")["enabled"]
        start = json.loads((capture / "control.json").read_text())["startedAt"]
        original = original_record["pid"]
        os.kill(original, signal.SIGTERM)
        end = time.monotonic() + 5
        while record.exists() and json.loads(record.read_text())["pid"] == original:
            assert time.monotonic() < end, "foreground did not observe SSH exit"
            time.sleep(.03)
        request()
        check_models()
        replacement = json.loads(record.read_text())
        assert replacement["pid"] != original and "LogLevel=DEBUG1" in replacement["argv"]
        log = capture / f"ssh-{start}.jsonl"
        end = time.monotonic() + 5
        while True:
            rows = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
            if any(r["event"] == "connect.established" for r in rows):
                break
            assert time.monotonic() < end, "missing SSH capture events"
            time.sleep(.05)
        assert log.stat().st_mode & 0o777 == 0o600
        assert all(r.get("linkId") == link and r["tunnel"] == "child" for r in rows)
        assert not any(secret in log.read_text() for secret in [str(home), token, "127.0.0.1", "fixture"])
        status = capture_cli("status")
        assert status["enabled"] and [f["name"] for f in status["files"]] == [log.name]
        assert not capture_cli("stop")["enabled"]
        old = log.read_bytes()
        request()
        assert log.read_bytes() == old
        (home / "link/child-initiated.json").write_text(json.dumps({"linkId": "lnk_ffffffffffffffff"}))
        end = time.monotonic() + 5
        while record.exists():
            assert time.monotonic() < end, "foreground kept SSH after link ownership changed"
            time.sleep(.03)
        proc.terminate()
        assert proc.wait(timeout=8) == 0
        assert not record.exists(), "foreground left a tunnel record"
        # A later startup can reconcile the older link marker using the intact sidecar.
        proc = subprocess.Popen(args, env=env)
        ready(proc)
        request()
        proc.terminate()
        assert proc.wait(timeout=8) == 0
        assert not record.exists()
        # A surviving marker prevents treating a lost sidecar as a Home-owned forward.
        (home / "link/client-link.json").unlink()
        refused()
        assert json.loads(marker.read_text()) == {"linkId": link}
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)
        peer.shutdown()
        peer.server_close()


if __name__ == "__main__":
    check(sys.argv[1], sys.argv[2], Path(os.environ["OCX_TEST_SSH_HOME"]))
