// Optional compatibility check against the stock implementation, run on fixture files only.
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { listOperations, matchesOperationResult, readSnapshot } from "../../../src/integrations/journal";
import { canonicalContribution, fingerprint, readRecordsStrict, semanticContribution } from "../../../src/integrations/ownership";
import { classifyIntegration } from "../../../src/integrations/state";

const [home, configPath, op, exportsPath] = process.argv.slice(2);
const dir = join(home!, "integrations");
const record = readRecordsStrict(dir).opencode;
assert(record);
const fileText = readFileSync(configPath!, "utf8");
const parsed = JSON.parse(fileText);
const contribution = { clientId: "opencode" as const, fragments: record.fragmentPaths.map(path => ({
  path, value: path.reduce((node, key) => node[key], parsed),
})) };
assert.equal(record.fileFingerprint, fingerprint(fileText));
assert.equal(record.blockFingerprint, fingerprint(canonicalContribution(contribution)));
assert.equal(record.semanticBlockFingerprint, fingerprint(semanticContribution(contribution)));
assert.equal(classifyIntegration({ clientId: "opencode", configPath, contribution, record,
  fileIsRegular: true, fileText, parsed }).state, "current");
const [entry] = listOperations("opencode", 10, dir);
assert(entry && entry.opId === op && matchesOperationResult(entry, fileText));
const backup = readSnapshot(entry, dir);
assert(backup.kind === "stored");
assert.equal(backup.text, '{"provider":{"mine":{"z":1,"a":2}},"model":"mine/keep"}');

const { readRouteIntentReceiptStrict } = await import("../../../src/integrations/route-intent-state");
const { readHomeRouteIntentRecord } = await import("../../../src/client/link-home");
const receipt = readRouteIntentReceiptStrict(join(home!, "route-intent"));
assert(receipt?.linkId && receipt.appliedRouteIntentDigest === null);
assert.equal(receipt.outcomes.length, 28);
assert.equal(receipt.outcomes.find(row => row.client === "opencode")?.outcome,"current");
const homeReceipt = readHomeRouteIntentRecord(receipt.linkId, join(home!,"link/home-route-intent.json"));
assert.equal(homeReceipt?.routeClientOutcomes.length,28);
assert(homeReceipt?.routeClientOutcomes.every(row=>!row.target && !row.message));

const {readFileIntentOriginals} = await import("../../../src/client/route-intent-file-originals");
assert.deepEqual(readFileIntentOriginals()?.clients, {pi:{modelNames:"alias"}});

const {buildClientConfigText} = await import("../../../src/clients/config-export");
const config = JSON.parse(readFileSync(join(home!, "config.json"), "utf8"));
const documents = JSON.parse(readFileSync(exportsPath!, "utf8"));
for (const client of ["opencode", "pi", "prime", "aside", "omo", "cline", "hermes", "mcode", "gajae", "omp", "commandcode", "kilo", "zcode", "qoder", "qoder-cn", "workbuddy", "workbuddy-ai", "t3code", "openclaw", "raycast", "kimi", "droid", "dsh"] as const) {
  const expected = buildClientConfigText(client, {
    baseUrl: `http://127.0.0.1:${config.port}/v1`, models: receipt.models ?? [], config,
  });
  assert.deepEqual(documents[client], expected.document, client);
  if (client === "kimi") assert.equal(readFileSync(join(home!,"generated-kimi.toml"),"utf8"),expected.text);
  if (client === "hermes" || client === "mcode" || client === "gajae" || client === "omp" || client === "raycast" || client === "dsh") assert.equal(readFileSync(join(home!, `generated-${client}.yaml`), "utf8"), expected.text);
}

const {ompModelsConfigPath,zcodeConfigPath} = await import("../../../src/clients/config-export");
const binary = process.argv[6]!;
const fallbackDir = join(home!, "omp-fallback");
mkdirSync(fallbackDir);
writeFileSync(join(fallbackDir,"models.yaml"),"personal\n");
for (const overrides of [
  {}, { PI_PROFILE:"legacy" }, { PI_PROFILE:"legacy",OMP_PROFILE:"", PI_CODING_AGENT_DIR:fallbackDir },
  { OMP_PROFILE:"default", PI_CODING_AGENT_DIR:"~//omp-fallback" },
  { OMP_PROFILE:"work", PI_CONFIG_DIR:"/settings/../omp profiles", PI_CODING_AGENT_DIR:fallbackDir },
  { OMP_PROFILE:"aux.test" }, { OMP_PROFILE:"A" }, { OMP_PROFILE:"name." },
  { PI_CODING_AGENT_DIR:"relative" },
]) {
  const env = {HOME:home,OPENCODEX_HOME:home,PATH:"",...overrides};
  let dest;
  try {dest = ompModelsConfigPath(env,home);}
  catch(e) {dest = "unknown ("+(e as Error).message+")";}
  const output = Bun.spawnSync([binary,"export","--client","omp"],{env});
  assert.equal(output.exitCode,0,output.stderr.toString());
  assert.ok(output.stdout.toString().includes("\nDestination: "+dest+"\n"),"omp destination mismatch: "+dest);
}
assert.equal(readFileSync(join(fallbackDir,"models.yaml"),"utf8"),"personal\n");

const bootstrap = join(home!, ".zcode/v2/setting.json");
mkdirSync(join(home!, ".zcode/v2"), {recursive:true});
for (const [settings, override] of [
  ["{}", ""], [JSON.stringify({dataBaseDir:join(home!, "nested/../relocated")}), ""],
  ['{"dataBaseDir":"relative"}', ""], ["[]", ""], ["bad json", ""],
  ["bad json", "~//custom"], ["{}", "relative"],
]) {
  writeFileSync(bootstrap, settings!);
  const env = {HOME:home,OPENCODEX_HOME:home,PATH:"",ZCODE_DATA_DIR:override};
  let dest;
  try { dest = zcodeConfigPath(env,home); }
  catch (e) { dest = "unknown ("+(e as Error).message+")"; }
  const output = Bun.spawnSync([binary,"export","--client","zcode"],{env});
  assert.equal(output.exitCode,0,output.stderr.toString());
  assert.ok(output.stdout.toString().includes("\nDestination: "+dest+"\n"),"ZCode destination mismatch: "+dest);
  assert.equal(readFileSync(bootstrap,"utf8"),settings);
}

const {t3codeConfigPath} = await import("../../../src/clients/config-export");
for (const override of ["", "~", "~/space/../t3 home", join(home!, "chosen"), "relative"]) {
  const env = {HOME:home,OPENCODEX_HOME:home,PATH:"",T3CODE_HOME:override};
  let destination;
  try { destination = t3codeConfigPath(env,home); }
  catch (error) { destination = "unknown ("+(error as Error).message+")"; }
  const result = Bun.spawnSync([binary,"export","--client","t3code"],{env});
  assert.equal(result.exitCode,0,result.stderr.toString());
  assert.ok(result.stdout.toString().includes("\nDestination: "+destination+"\n"),override);
}

const {openclawConfigPath} = await import("../../../src/clients/config-export");
for (const overrides of [{}, {OPENCLAW_PROFILE:"DEFAULT"}, {OPENCLAW_PROFILE:"personal"},
  {OPENCLAW_HOME:"~/openclaw account",OPENCLAW_STATE_DIR:"~/configured"},
  {OPENCLAW_CONFIG_PATH:"~/chosen.json5",OPENCLAW_STATE_DIR:"relative-ignored"},
  {OPENCLAW_CONFIG_PATH:"relative"},
]) {
  const env = {HOME:home,OPENCODEX_HOME:home,PATH:"",...overrides};
  let destination;
  try { destination = openclawConfigPath(env,home); }
  catch (error) { destination = "unknown ("+(error as Error).message+")"; }
  const result = Bun.spawnSync([binary,"export","--client","openclaw"],{env});
  assert.equal(result.exitCode,0,result.stderr.toString());
  assert.ok(result.stdout.toString().includes("\nDestination: "+destination+"\n"),JSON.stringify(overrides));
}
