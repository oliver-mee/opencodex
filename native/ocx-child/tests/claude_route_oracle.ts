// Compare the native config and stock write-ahead record on a dedicated fixture home.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { persistNativeRouteIntent } from "../../../src/client/route-intent-apply";
import { nativeIntentFields, readNativeIntentOriginals } from "../../../src/client/route-intent-native-originals";

const home = process.env.OPENCODEX_HOME!;
const read = (name: string) => JSON.parse(readFileSync(join(home, name), "utf8"));
for (const { enabled, config, record } of read("expected.json")) {
  const result = persistNativeRouteIntent("claude", enabled, () => {}, read("config.json"), true);
  // Each process independently stamps its first migration.
  const stamp = config.claudeCode.authModeMigratedAt;
  const actualStamp = result.claudeCode?.authModeMigratedAt;
  assert.ok(actualStamp && Number.isFinite(Date.parse(actualStamp)));
  assert.ok(Number.isFinite(Date.parse(stamp)));
  const normalized = JSON.parse(JSON.stringify({config, record}, (_, v) => v === stamp ? actualStamp : v));
  assert.deepEqual(nativeIntentFields(result), nativeIntentFields(normalized.config));
  assert.deepEqual(readNativeIntentOriginals(), normalized.record);
}
