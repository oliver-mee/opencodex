// Read a Rust-written journal with stock OCX in a separate fixture home.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { captureJournalConfigFields } from "../../../src/codex/journal-config-restore";
import { restoreJournalState } from "../../../src/codex/journal";
import { buildProfileFileForTarget } from "../../../src/codex/inject/config-toml";

const dir = process.env.CODEX_HOME!;
const read = (file: string) => readFileSync(join(dir, file), "utf8");
const j = JSON.parse(read("opencodex-journal.json"));
const config = read("config.toml");
assert.deepEqual(captureJournalConfigFields(config, j), j.injectedConfigFields);
assert.equal(read("opencodex.config.toml"), buildProfileFileForTarget({
  baseUrl: j.injectedOpenaiBaseUrl,
  requiresAdmissionToken: false,
  tokenEnv: "OPENCODEX_API_AUTH_TOKEN",
}, "opencodex-catalog.json", false, true));
const result = restoreJournalState();
assert.equal(result.configRestored, true);
assert.equal(result.profileRestored, true);
assert.equal(read("config.toml"), Buffer.from(j.originalConfig, "base64").toString("utf8"));
