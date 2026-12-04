"""Exercise restart with the release ocx binary and an offline child-initiated Link."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def verify(binary, root):
    home = root / ".opencodex"
    link_dir = home / "link"
    link_dir.mkdir(parents=True)
    link = "lnk_1234567890abcdef"
    listen, tunnel = port(), port()
    origin = f"http://127.0.0.1:{tunnel}"
    token = "ocx_data_" + "d" * 40
    config = {"runtimeRole": "client", "port": listen, "client": {
        "transport": "link", "managementUrl": origin, "serverUrl": origin,
        "protocolVersion": 1, "tokenEnv": "OPENCODEX_API_AUTH_TOKEN", "managementTransport": "direct",
        "link": {"linkId": link, "tunnelPort": tunnel}, "apiKeyId": "link:test",
        "connectedAt": "2026-12-02T00:00:00Z", "tokenFingerprint": hashlib.sha256(token.encode()).hexdigest()}}
    sidecar = {"alias": "ocx-offline-fixture.invalid", "linkId": link, "tunnelPort": tunnel,
               "peerListenerPort": 10100, "hubHostKeyFingerprint": "SHA256:" + "a" * 43}
    saved = {home / "config.json": json.dumps(config), home / "service-api-token": token,
             link_dir / "client-link.json": json.dumps(sidecar)}
    for path, content in saved.items():
        path.write_text(content)
        path.chmod(0o600)
    env = {"HOME": str(root), "OPENCODEX_HOME": str(home), "CODEX_HOME": str(root / ".codex"), "PATH": ""}
    args = [binary, "start", "--foreground"]
    proc = subprocess.Popen(args, env=env)
    runtime = home / "runtime-port.json"
    try:
        end = time.monotonic() + 8
        while not runtime.is_file():
            assert proc.poll() is None and time.monotonic() < end, "fixture runtime failed to start"
            time.sleep(.04)
        before = json.loads(runtime.read_text())
        assert before["pid"] == proc.pid
        subprocess.run([binary, "restart"], env=env, check=True, timeout=20)
        after = json.loads(runtime.read_text())
        assert proc.wait(timeout=8) == 0 and after["pid"] != proc.pid
        assert after["clientLinkOwner"] == before["clientLinkOwner"]
        assert after["servingGeneration"] != before["servingGeneration"]
        assert all(path.read_text() == content for path, content in saved.items())
        subprocess.run([binary, "stop"], env=env, check=True, timeout=15)
        assert not runtime.exists()
    finally:
        if runtime.exists():
            subprocess.run([binary, "stop"], env=env, timeout=15)
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ocx-child-restart-") as folder:
        verify(str(Path(sys.argv[1]).resolve()), Path(folder))
