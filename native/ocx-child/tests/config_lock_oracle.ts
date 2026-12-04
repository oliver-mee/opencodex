import assert from "node:assert/strict";
import { release, tryAcquire } from "../../../src/codex/prompt-lock";

const [path, mode] = process.argv.slice(2);
const got = tryAcquire(path!);
if (mode === "busy") {
  assert.deepEqual(got,{ok:false,error:"locked"});
} else {
  assert(got.ok);
  // Leaving the stock record behind exercises recovery after process death.
  if (mode !== "abandon") assert(release(got.handle));
}
