#!/usr/bin/env bun
/** Optional stock interop check invoked via OCX_TEST_SSH_RECORD_ORACLE. */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { reapOrphanTunnel } from "../../../../src/client/link-tunnel";

const dir = process.argv[2];
const path = dir + "/link/client-tunnel.pid";
const record = JSON.parse(readFileSync(path, "utf8"));
assert.equal(statSync(path).mode & 0o777, 0o600);
if (process.platform === "linux") {
  const stat = readFileSync(`/proc/${record.pid}/stat`, "utf8");
  const argv = readFileSync(`/proc/${record.pid}/cmdline`, "utf8").split("\0").slice(0, -1);
  assert.deepEqual(argv, record.argv);
  assert.equal(stat.slice(stat.lastIndexOf(") ") + 2).trim().split(/\s+/)[19], record.startTime);
} else {
  const ps = execFileSync("/bin/ps", ["-ww", "-o", "ppid=", "-o", "lstart=", "-o", "args=", "-p", String(record.pid)], { encoding: "utf8" });
  const fields = /^\s*(\d+)\s+(\S+\s+\S+\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.+)$/.exec(ps.trimEnd());
  assert.ok(fields);
  assert.equal(Number(fields[1]), record.ownerPid);
  assert.equal(fields[2], record.startTime);
  assert.equal(fields[3], record.argv.join(" "));
}
assert.deepEqual(
  await reapOrphanTunnel({ configDir: dir, signal() { throw Error("unexpected signal"); } }),
  { tunnel: "owned", pid: record.pid },
);
