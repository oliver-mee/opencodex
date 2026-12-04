// Confirm byte parity and mutual exclusion with the installed stock writer contract.
import assert from "node:assert/strict";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { withCatalogWriteSerialization } from "../../../src/codex/catalog-write-serialization";
import { invalidateCodexModelsCacheWithPermitOutcome } from "../../../src/codex/catalog/retained-sync";

const dir = realpathSync(process.env.CODEX_HOME!);
const path = join(dir, "models_cache.json");
const actual = readFileSync(path);
writeFileSync(path, readFileSync(join(dir, "fixture-original.json")));
const result = withCatalogWriteSerialization(dir, permit => {
  const nested = spawnSync(process.argv[2]!, ["sync-cache", "--json"], {encoding:"utf8"});
  assert.equal(nested.status, 0);
  assert.equal(JSON.parse(nested.stdout).skippedReason, "contended");
  return invalidateCodexModelsCacheWithPermitOutcome(permit, dir, {allowWhenDesiredDisabled:true});
}, {intent:"cache",writer:"cache-invalidate"});
assert.deepEqual(result, {kind:"completed",value:"written"});
assert.deepEqual(readFileSync(path), actual);
