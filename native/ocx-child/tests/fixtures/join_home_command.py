"""Forced command on a disposable sshd for the native Child-initiated enrollment test."""
import json
import os
from pathlib import Path
import shlex
import sys

home = Path(sys.argv[1])
command = shlex.split(os.environ["SSH_ORIGINAL_COMMAND"])
if command == ["echo", "ocx-link-probe"]:
    print("ocx-link-probe")
    sys.exit(0)
assert command[:2] == ["sh", "-c"] and command[3] == "ocx"
args = command[4:]
if args == ["--version"]:
    print("opencodex 2.100.11")
    sys.exit(0)
link = "lnk_1234567890abcdef"
with (home / "join-actions").open("a") as out:
    print(json.dumps(args), file=out)
if args[:3] == ["link", "issue", "--alias"]:
    assert args[3] and args[4] == "--tunnel-port" and 1024 <= int(args[5]) <= 65535
    expected = ["--clients", "opencode", "--json"]
    if (home / "join-legacy").exists():
        if args[6:] == expected:
            print("Error: Unexpected argument(s): --clients opencode", file=sys.stderr)
            sys.exit(2)
        expected = ["--json"]
    if (home / "join-uncertain").exists():
        print("issue result unavailable", file=sys.stderr)
        sys.exit(2)
    assert args[6:] == expected
    print(json.dumps(dict(linkId=link, apiKeyId="link:join", key="ocx_data_" + "4" * 40,
                          listenerPort=int((home / "join-listener").read_text()))))
else:
    assert args == ["link", "revoke", "--link-id", link]
    sys.exit(1 if (home / "join-refuse-revoke").exists() else 0)
