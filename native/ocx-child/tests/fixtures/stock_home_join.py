"""Exercise the native SSH join with a stock OpenCodex Home. Run in an isolated loopback network."""

import getpass
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def environment(home):
    return {
        "HOME": str(home),
        "OPENCODEX_HOME": str(home / ".opencodex"),
        "CODEX_HOME": str(home / ".codex"),
        "PATH": "/opt/homebrew/bin:/usr/bin:/bin"
        if sys.platform == "darwin"
        else "/usr/bin:/bin",
        "TMPDIR": str(home),
        "OCX_NO_DESKTOP_HANDOFF": "1",
    }


def remote(folder):
    # This disposable account accepts only the probe or a stock Home CLI invocation.
    if (folder / "add-child").is_file():
        os.execve(
            "/bin/sh",
            ["sh", "-c", os.environ["SSH_ORIGINAL_COMMAND"]],
            environment(folder / "child"),
        )
    command = shlex.split(os.environ["SSH_ORIGINAL_COMMAND"])
    if command == ["echo", "ocx-link-probe"]:
        print("ocx-link-probe")
        return
    resolver = Path(__file__).resolve().parents[2] / "src/ssh_tunnel/home-ocx.sh"
    if command[:4] != ["sh", "-c", resolver.read_text(), "ocx"]:
        raise ValueError("unexpected remote command")
    os.execve("/bin/sh", command, environment(folder / "stock"))


def exercise(folder):
    home, child = folder / "stock", folder / "child"
    for user in [home, child]:
        (user / ".opencodex").mkdir(parents=True, mode=0o700)
    (home / ".codex").mkdir()
    (home / ".codex/opencodex-catalog.json").write_text(
        json.dumps({"models": [{"slug": "fixture/stock-join-model"}]})
    )
    add = "--add-child" in sys.argv
    ssh_port = next(
        int(line.split()[1])
        for line in (folder / "daemon").read_text().splitlines()
        if line.startswith("Port ")
    )
    listener = free_port()
    if add:
        (folder / "add-child").touch()
        (home / ".opencodex/link").mkdir()
        (home / ".opencodex/link/links.json").write_text(
            json.dumps({"version": 1, "listenerPort": listener, "links": []})
        )
    port = free_port()
    config = {
        "hostname": "127.0.0.1",
        "port": port,
        "runtimeRole": "hub",
        "defaultProvider": "fixture",
        "providers": {
            "fixture": {
                "adapter": "openai-chat",
                "baseUrl": "http://127.0.0.1:9/v1",
                "allowPrivateNetwork": True,
                "models": ["stock-join-model"],
            }
        },
        "clientIntegrations": {"codex": False},
        "codexAutoStart": False,
    }
    (home / ".opencodex/config.json").write_text(json.dumps(config))
    (child / ".opencodex/config.json").write_text(
        json.dumps({"port": free_port(), "customField": "preserved"})
    )
    cli = Path(__file__).resolve().parents[4] / "src/cli/index.ts"
    stock_cmd = (
        [os.environ["OCX_TEST_STOCK_BIN"]]
        if "OCX_TEST_STOCK_BIN" in os.environ
        else [os.environ["OCX_TEST_STOCK_BUN"], str(cli)]
    )
    if sys.platform == "darwin":
        policy = f'(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote tcp "localhost:{port}"))'
        if add:
            policy += f'(allow network-outbound (remote tcp "localhost:{ssh_port}") (remote tcp "localhost:{listener}"))'
        stock_cmd = ["/usr/bin/sandbox-exec", "-p", policy, *stock_cmd]
    stock = home / ".opencodex-desktop/bin/ocx"
    stock.parent.mkdir(parents=True)
    stock.write_text("#!/bin/sh\nexec " + shlex.join(stock_cmd) + ' "$@"\n')
    stock.chmod(0o700)
    build = subprocess.check_output(
        [
            "cargo",
            "build",
            "--locked",
            "--offline",
            "--bin",
            "ocx",
            "--features",
            "link-ws-test-gate",
            "--message-format=json",
        ],
        text=True,
    )
    native = next(
        row["executable"]
        for row in map(json.loads, build.splitlines())
        if row.get("executable")
    )
    env = {
        **environment(child),
        "PATH": "",
        "OCX_TEST_SSH_CONFIG": str(folder / "config"),
    }

    def run(args):
        proc = subprocess.run(
            [native, *args],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=90,
        )
        if proc.returncode:
            raise RuntimeError(
                re.sub(r"ocx_data_[0-9a-f]+", "[redacted]", proc.stderr[-1000:])
            )
        return proc.stdout

    if add:
        (child / ".opencodex-desktop/bin").mkdir(parents=True)
        (child / ".opencodex-desktop/bin/ocx").symlink_to(native)
    with (folder / "stock.log").open("w+") as log:
        server = subprocess.Popen(
            [stock, "start", "--port", str(port)],
            env=environment(home),
            stdout=log,
            stderr=log,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + 40
            while not (home / ".opencodex/runtime-port.json").is_file():
                if server.poll() is not None or time.monotonic() > deadline:
                    log.seek(0)
                    raise RuntimeError(
                        "isolated Home startup: "
                        + re.sub(
                            r"ocx_data_[0-9a-f]+", "[redacted]", log.read()[-1200:]
                        )
                    )
                time.sleep(0.1)
            fp = subprocess.check_output(
                ["ssh-keygen", "-lf", folder / "host.pub"], text=True
            ).split()[1]
            if add:
                record = child / ".opencodex/runtime-port.json"
                run(["ensure"])
                initial_pid = json.loads(record.read_text())["pid"]
                run(["ensure"])
                assert json.loads(run(["health", "--json"]))["pid"] == initial_pid
                assert json.loads(run(["ready", "--json"]))["ready"]
                run(["restart"])
                assert json.loads(record.read_text())["pid"] != initial_pid
                # Reverse SSH is restricted to this test's server, identity and listener.
                nc = shutil.which("nc")
                proxy = (
                    f"{nc} 127.0.0.1 {ssh_port}"
                    if nc
                    else f"{shutil.which('socat')} - TCP4:127.0.0.1:{ssh_port}"
                )
                args = [
                    stock,
                    "link",
                    "add",
                    "joinfixture",
                    "--expect-fingerprint",
                    fp,
                    "--exclusive",
                    "--proxy-command",
                    proxy,
                    "--ssh-user",
                    getpass.getuser(),
                    "--ssh-port",
                    str(ssh_port),
                    "--ssh-identity-file",
                    str((folder / "join").resolve()),
                    "--json",
                ]
                out = subprocess.run(
                    args,
                    env=environment(home),
                    text=True,
                    capture_output=True,
                    timeout=120,
                )
                if out.returncode:
                    raise RuntimeError(
                        "stock Add Child: "
                        + re.sub(
                            r"ocx_data_[0-9a-f]+", "[redacted]", out.stderr[-1700:]
                        )
                    )
                result = json.loads(out.stdout)
            else:
                result = json.loads(
                    run(
                        [
                            "link",
                            "join",
                            "joinfixture",
                            "--expect-fingerprint",
                            fp,
                            "--clients",
                            "opencode",
                            "--json",
                        ]
                    )
                )
            store = json.loads((home / ".opencodex/link/links.json").read_text())
            assert [r["id"] for r in store["links"]] == [result["linkId"]]
            assert store["links"][0]["direction"] == (
                "hub-initiated" if add else "client-initiated"
            )
            rows = json.loads(run(["models", "--json"]))
            assert any("stock-join-model" in r["selector"] for r in rows)
            flags = ["export", "--client", "zcode", "--json"]
            native_provider = json.loads(run(flags))["provider"]["opencodex"]
            stock_provider = json.loads(
                subprocess.check_output(
                    [stock, *flags], env=environment(home), timeout=30
                )
            )["provider"]["opencodex"]
            child_config = json.loads((child / ".opencodex/config.json").read_text())
            assert stock_provider["options"]["baseURL"] == f"http://127.0.0.1:{port}/v1"
            stock_provider["options"]["baseURL"] = (
                f"http://127.0.0.1:{child_config['port']}/v1"
            )
            assert native_provider == stock_provider
            assert (
                json.loads((child / ".opencodex/config.json").read_text())[
                    "customField"
                ]
                == "preserved"
            )
            print(
                "stock Home issued the link, native client synced and served the stock model",
                flush=True,
            )
        finally:
            subprocess.run(
                [native, "stop"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            try:
                os.killpg(server.pid, signal.SIGTERM)
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(server.pid, signal.SIGKILL)
                server.wait()
            except ProcessLookupError:
                pass


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("--"):
        remote(Path(sys.argv[1]))
    else:
        from verify_ssh_forward import verify

        with tempfile.TemporaryDirectory(prefix="stock-home-join-") as tmp:
            verify(
                Path(tmp),
                exercise,
                Path(__file__).resolve(),
                reverse="--add-child" in sys.argv,
            )
