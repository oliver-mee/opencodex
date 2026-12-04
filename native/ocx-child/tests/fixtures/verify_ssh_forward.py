"""Run from the crate root with python3 tests/fixtures/verify_ssh_forward.py."""
import getpass
import json
import os
from pathlib import Path
import shlex
import sys
import socket
import subprocess
import tempfile
import time


def verify(home, exercise=None, remote=None, reverse=False):
    for name in ("host", "client", "other", "restricted", "join"):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(home / name)],
            check=True,
        )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    # This sshd reads only the disposable public key in the private test directory.
    # StrictModes would also check ownership of machine-specific scratch ancestors.
    join = remote or Path(__file__).resolve().with_name("join_home_command.py")
    forced = shlex.join([sys.executable, str(join), str(home)])
    (home / "authorized_keys").write_text(
        (home / "client.pub").read_text() + 'command="true" ' + (home / "restricted.pub").read_text()
        + f'command="{forced}" ' + (home / "join.pub").read_text()
    )
    (home / "daemon").write_text(f"""ListenAddress 127.0.0.1
Port {port}
HostKey {home}/host
PidFile {home}/sshd.pid
AuthorizedKeysFile {home}/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
AllowUsers {getpass.getuser()}
AllowTcpForwarding {"yes" if reverse else "local"}
PermitTTY no
""")
    (home / "config").write_text(f"""Host fixture untrusted restricted joinfixture
  HostName 127.0.0.1
  Port {port}
  User {getpass.getuser()}
  IdentitiesOnly yes
Host fixture untrusted
  IdentityFile {home}/client
Host joinfixture
  IdentityFile {home}/join
Host restricted
  IdentityFile {home}/restricted
""")
    (home / "link").mkdir()
    (home / "link/known_hosts").write_text(
        "fixture " + (home / "host.pub").read_text()
        + "untrusted " + (home / "other.pub").read_text()
    )
    build = subprocess.check_output(["cargo", "build", "--locked", "--offline", "--bin", "ocx",
                                     "--message-format=json"], text=True)
    native = next(row["executable"] for row in map(json.loads, build.splitlines()) if row.get("executable"))
    with (home / "log").open("w+") as log:
        daemon = subprocess.Popen(
            ["/usr/sbin/sshd", "-D", "-e", "-f", str(home / "daemon")], stderr=log
        )
        try:
            for _ in range(100):
                if daemon.poll() is not None:
                    raise RuntimeError("isolated sshd exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                        break
                except OSError:
                    time.sleep(0.03)
            else:
                raise TimeoutError("isolated sshd failed to listen")
            if exercise is not None:
                exercise(home)
                return
            if "--join-only" not in sys.argv:
                subprocess.run(
                    ["cargo", "test", "--locked", "--offline", "--lib",
                     "ssh_tunnel::tests::openssh_forward_and_host_key_rejection",
                     "--", "--ignored", "--exact"],
                    check=True,
                    env={**os.environ, "OCX_TEST_SSH_HOME": str(home), "OCX_TEST_CAPTURE_CLI": native},
                )
            subprocess.run(
                ["cargo", "test", "--locked", "--offline", "--features", "link-ws-test-gate",
                 "--test", "relay_and_lifecycle", "child_initiated_ssh_join", "--", "--ignored", "--exact"],
                check=True, env={**os.environ, "OCX_TEST_SSH_HOME": str(home)},
            )
        except BaseException:
            log.seek(0)
            print(log.read()[-2500:])
            raise
        finally:
            daemon.terminate()
            daemon.wait(timeout=8)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ocx-test-sshd-") as folder:
        verify(Path(folder))
