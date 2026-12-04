// Compare the persistent client's decisions with the stock connected-sync resolver.
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { homeCodexSettingsPath, resolveHomeCodexSettings } from "../../../src/client/link-home";

const inputs = JSON.parse(readFileSync(0, "utf8"));
const path = homeCodexSettingsPath();
mkdirSync(dirname(path), {recursive:true});
const connection = {transport:"link" as const, link:{linkId:inputs.link, tunnelPort:10102}, apiKeyId:"fixture"};
const run = (status:number) => resolveHomeCodexSettings(connection, "fixture", {
  fetchImpl:async () => new Response(JSON.stringify(inputs.fresh.document), {status}),
  now:() => new Date(inputs.fresh.fetchedAt),
});
assert.deepEqual(await run(200),inputs.fresh);
assert.equal(existsSync(path),false);
const record = {linkId:inputs.link, fetchedAt:inputs.cached.fetchedAt, document:inputs.fresh.document};
writeFileSync(path,JSON.stringify(record));
assert.deepEqual(await run(503),inputs.cached);
writeFileSync(path,JSON.stringify({...record,linkId:"lnk_ffffffffffffffff"}));
assert.deepEqual(await run(503),inputs.foreign);
assert.deepEqual(await run(404),inputs.unsupported);
assert.equal(existsSync(path),false);
