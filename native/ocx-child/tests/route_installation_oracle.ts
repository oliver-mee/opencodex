// Compare Home-visible sync outcomes with stock using the same disposable app directories.
import assert from "node:assert/strict";
import { linkSync, mkdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { setLocalRouteIntentOff } from "../../../src/integrations/route-intent-state";
import { materializeRouteIntent } from "../../../src/integrations/route-intent";

import { canonicalContribution, fingerprint, semanticContribution } from "../../../src/integrations/ownership";
import { patchOmpYamlSource } from "../../../src/integrations/omp-yaml-source";
import { renderYaml } from "../../../src/integrations/serialize";

const home = process.env.HOME!;
const load = (path: string) => JSON.parse(readFileSync(join(home, path), "utf8"));
const native = load("route-intent/receipt.json");
const [binary, ...ids] = process.argv.slice(2);
const actual = await materializeRouteIntent({
  home, config: load("config.json"), document: native.document, models: native.models,
  linkId: native.linkId, statePath: join(home, "stock-route-intent"), localOff: [],
  onlyClients: ids as Parameters<typeof materializeRouteIntent>[0]["onlyClients"],
});
for (const id of ids) {
  assert.deepEqual(native.outcomes.find((row: {client: string}) => row.client === id),
    actual.outcomes.find(row => row.client === id), id);
}

// The pinned sync reports per-user lifecycle lock contention as pending_operation.
function runNative(args:string[], env:NodeJS.ProcessEnv) {
  const command = () => spawnSync(binary!,args,{env,encoding:"utf8"});
  let result = command();
  for (let i=0; i<20 && /another writer holds the mutation lock|child_link_mismatch: pending_operation/.test(result.stderr); i++) {
    Bun.sleepSync(50);
    result = command();
  }
  return result;
}

// Start from stock journal entries and let native undo its own restores.
if (native.document.clients.pi.enabled) {
  const cases = [
    ["pi", "custom pi/models.json", "PI_CODING_AGENT_DIR"],
    ["prime", "custom prime/models.json", "PRIME_AGENT_CODING_AGENT_DIR"],
    ["omo", "custom omo/models.json", "OMO_CODING_AGENT_DIR"],
    ["gentle-shell", "custom gentle/models.json", "GENTLE_SHELL_HOME"],
    ["commandcode", ".commandcode/providers.json", null],
    ["hermes", "custom hermes/config.yaml", "HERMES_HOME"],
    ["mcode", "custom mcode/config.yaml", "MINIMAX_DATA_DIR"],
    ["gajae", ".gjc/agent/models.yml", null],
    ["omp", "omp home/profiles/work/agent/models.yaml", null],
    ["kilo", "custom xdg/kilo/config.json", null],
    ["qoder", "custom qoder/settings.json", "QODER_CONFIG_DIR"],
    ["qoder-cn", "custom qoder cn/settings.json", "QODERCN_CONFIG_DIR"],
  ] as const;
  for (const [client, relative, variable] of cases) {
    const path = join(home, relative);
    const dir = dirname(path);
    mkdirSync(dir, {recursive:true});
    const env: NodeJS.ProcessEnv = { ...process.env, OMP_PROFILE:"absent", OMO_CODING_AGENT_DIR: join(home, "absent omo"), ...(variable ? { [variable]: dir } : {}) };
    if (client === "omp") { env.OMP_PROFILE = "work"; env.PI_CONFIG_DIR = "omp home"; }
    if (client === "kilo") env.XDG_CONFIG_HOME = dirname(dir);
    if (client === "gentle-shell") {
      env.GENTLE_SHELL_CONFIG = join(home,"gentle launcher.json");
      writeFileSync(env.GENTLE_SHELL_CONFIG, JSON.stringify({home:dir}));
      env.GENTLE_SHELL_HOME = join(home, "ignored gentle home");
    }
    const original = client === "kilo" ? '{// personal comment\n"provider":{"mine":{}},}' : client === "omp" || client === "gajae" || client === "mcode" || client === "hermes" ? "# keep this comment\nextra: keep\n"
      : '{"providers":{"mine":{"models":[]}},"extra":"keep"}\n';
    writeFileSync(path, original);
    const applied = await materializeRouteIntent({
      home, env, config: load("config.json"), document: native.document, models: native.models,
      linkId: native.linkId, statePath: join(home, "stock-route-intent"), localOff: [], onlyClients: [client],
    });
    const row = applied.outcomes.find(row => row.client === client);
    assert.equal(row?.outcome, "current", JSON.stringify(row));
    const owner = load("integrations/records.json")[client];
    const generated = readFileSync(path, "utf8");
    const run = (...args:string[]) => runNative(args,env);
    const restore = (op: string, ...flags: string[]) => run("integration", "client", "restore", "--op", op, "--json", ...flags);
    const newcomer = join(dir,"kilo.jsonc");
    if (client === "kilo") writeFileSync(newcomer, '{"personal":true}');
    const edited = generated + "\n";
    writeFileSync(path, edited);
    assert.notEqual(restore(owner.opId).status, 0);
    assert.equal(readFileSync(path, "utf8"), edited);
    if (client === "omp") {
      const preferred = join(dir,"models.yml");
      writeFileSync(preferred,"personal: true\n");
      assert.notEqual(restore(owner.opId,"--confirm-drift").status,0);
      assert.equal(readFileSync(path,"utf8"),edited);
      assert.equal(readFileSync(preferred,"utf8"),"personal: true\n");
      assert.deepEqual(load("integrations/records.json")[client],owner);
      unlinkSync(preferred);
    }
    const first = restore(owner.opId, "--confirm-drift");
    assert.equal(first.status, 0, first.stderr);
    assert.equal(readFileSync(path, "utf8"), original);
    assert.equal(load("integrations/records.json")[client], undefined);
    if (client === "kilo") {
      // The higher-priority file can become the new owner after the original is undone.
      const appliedToNew = await materializeRouteIntent({
        home, env, config:load("config.json"), document:native.document, models:native.models,
        linkId:native.linkId, statePath:join(home,"stock-route-intent"), localOff:[], onlyClients:[client],
      });
      assert.equal(appliedToNew.outcomes.find(r => r.client === client)?.outcome, "current");
      const newOwner = load("integrations/records.json")[client];
      assert.equal(newOwner.configPath, newcomer);
      const newBytes = readFileSync(newcomer,"utf8");
      assert.notEqual(restore(JSON.parse(first.stdout).opId,"--confirm-drift").status, 0);
      assert.equal(readFileSync(path,"utf8"), original);
      assert.equal(readFileSync(newcomer,"utf8"), newBytes);
      assert.deepEqual(load("integrations/records.json")[client], newOwner);
      assert.equal(restore(newOwner.opId).status, 0);
    }
    const second = restore(JSON.parse(first.stdout).opId);
    assert.equal(second.status, 0, second.stderr);
    assert.deepEqual(load("integrations/records.json")[client], owner);
    assert.equal(readFileSync(path, "utf8"), edited);
    if (client === "kilo") {
      const status = () => JSON.parse(run("integration","client","status","--client",client,"--json").stdout);
      const local = (action: string) => run("route","to",client,action,"--local","--device",native.linkId,"--json");
      const sync = (...args:string[]) => run("sync","--expect-link",native.linkId,"--json",...args);
      const desired = JSON.parse(generated).provider.opencodex;
      assert.equal(status().configPath, path);
      assert.equal(local("off").status,0);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), {provider:{mine:{}}});
      // With no owner, Kilo now selects the higher-priority file.
      const personal = '{/*keep in backup*/"personal":"https://a/b//c","list":[1,2,],}';
      writeFileSync(newcomer, personal);
      const enabled = local("inherit");
      assert.equal(enabled.status,0,enabled.stderr);
      assert.equal(status().state, "current");
      assert.equal(status().configPath, newcomer);
      const active = load("integrations/records.json").kilo;
      assert.deepEqual(active.fragmentPaths,owner.fragmentPaths);
      assert.equal(active.semanticBlockFingerprint,owner.semanticBlockFingerprint);
      assert.equal(readFileSync(join(home,"integrations/snapshots/kilo",active.opId),"utf8"),personal);
      const expected = {personal:"https://a/b//c",list:[1,2],provider:{opencodex:desired}};
      assert.deepEqual(JSON.parse(readFileSync(newcomer,"utf8")),expected);
      assert.equal(sync().status,0);
      assert.deepEqual(load("integrations/records.json").kilo,active);
      writeFileSync(path,'{"provider":{"opencodex":null}}');
      assert.deepEqual(status().conflictPaths,[path]);
      assert.notEqual(sync("--overwrite-conflict","--overwrite-client","kilo").status,0);
      writeFileSync(path,'{"x":1/* comment */2}');
      assert.equal(status().reason,"unparseable");
      assert.equal(status().candidateFailurePath,path);
      assert.notEqual(sync().status,0);
      assert.deepEqual(load("integrations/records.json").kilo,active);
      writeFileSync(path,original);
      const editedConfig = structuredClone(expected);
      editedConfig.provider.opencodex.name = "edited by me";
      writeFileSync(newcomer, JSON.stringify(editedConfig));
      assert.equal(status().reason,"foreign-edit");
      assert.notEqual(sync().status,0);
      assert.equal(sync("--overwrite-conflict","--overwrite-client","kilo").status,0);
      assert.deepEqual(JSON.parse(readFileSync(newcomer,"utf8")),expected);
      writeFileSync(path,'{"provider":{"opencodex":{"name":"personal"}}}');
      assert.equal(local("off").status,0);
      assert.equal(readFileSync(path,"utf8"),'{"provider":{"opencodex":{"name":"personal"}}}');
      writeFileSync(path,original);
      assert.deepEqual(JSON.parse(readFileSync(newcomer,"utf8")),{personal:expected.personal,list:[1,2]});
      assert.equal(readFileSync(path,"utf8"),original);
      setLocalRouteIntentOff(client,false,join(home,"route-intent"));
    } else if (client === "omp" || client === "hermes") {
      const local = (action:string) => run("route","to",client,action,"--local","--device",native.linkId,"--json");
      const sync = (...flags:string[]) => run("sync","--expect-link",native.linkId,"--json",...flags);
      const desired = Bun.YAML.parse(generated).providers.opencodex;
      assert.equal(local("off").status,0);
      const personal = "# personal config\r\nproviders: # my providers\r\n    mine: {timeout: 10} # keep\r\nend: personal";
      writeFileSync(path,personal);
      const expected = patchOmpYamlSource(personal,{kind:"upsert",value:desired},{...Bun.YAML.parse(personal),providers:{mine:{timeout:10},opencodex:desired}});
      assert.ok(expected);
      const on = local("inherit");
      assert.equal(on.status,0,on.stderr);
      assert.equal(readFileSync(path,"utf8"),expected);
      let current = load("integrations/records.json")[client];
      assert.equal(current.blockFingerprint,owner.blockFingerprint);
      if (client === "hermes") {
        assert.equal(current.modelNames,"routed");
        // Stock receipts written before session affinity own the provider without that one field.
        const oldText = expected.replace(/^ +session_affinity_header: session-id\r?\n/m,"");
        assert.notEqual(oldText,expected);
        const contribution = {clientId:client,fragments:[{path:["providers","opencodex"],value:Bun.YAML.parse(oldText).providers.opencodex}]} as const;
        const legacy = {...current,blockFingerprint:fingerprint(canonicalContribution(contribution)),semanticBlockFingerprint:fingerprint(semanticContribution(contribution)),fileFingerprint:fingerprint(oldText)};
        const records = load("integrations/records.json");
        records.hermes = legacy;
        writeFileSync(join(home,"integrations/records.json"),JSON.stringify(records));
        writeFileSync(path,oldText);
        assert.equal(sync().status,0);
        assert.equal(readFileSync(path,"utf8"),oldText);
        assert.match(load("route-intent/receipt.json").outcomes.find((r:{client:string})=>r.client===client).message,/session affinity requires Apply/);
        writeFileSync(path,expected);
        const status = JSON.parse(run("integration","client","status","--client",client,"--json").stdout);
        assert.equal(status.state,"stale");
        assert.equal(sync().status,0);
        assert.deepEqual(load("integrations/records.json").hermes,legacy);
        assert.equal(sync("--overwrite-conflict","--overwrite-client",client).status,0);
        current=load("integrations/records.json").hermes;
        assert.equal(current.blockFingerprint,owner.blockFingerprint);
        assert.notEqual(current.opId,legacy.opId);
      }
      const sibling = expected.replace("end: personal","end: changed # keep");
      writeFileSync(path,sibling);
      assert.equal(sync().status,0);
      assert.equal(readFileSync(path,"utf8"),sibling);
      assert.deepEqual(load("integrations/records.json")[client],current);
      const apiLine = client === "omp" ? "api: openai-completions" : "api_mode: chat_completions";
      const changedLeaf = sibling.replace(apiLine,apiLine.replace(/: .+$/,": foreign"));
      writeFileSync(path,changedLeaf);
      assert.notEqual(sync().status,0);
      assert.equal(readFileSync(path,"utf8"),changedLeaf);
      const refreshed = sync("--overwrite-conflict","--overwrite-client",client);
      assert.equal(refreshed.status,0,refreshed.stderr);
      assert.equal(readFileSync(path,"utf8"),sibling);
      const annotated = sibling.replace(apiLine,apiLine+" # keep my comment");
      assert.notEqual(annotated,sibling);
      writeFileSync(path,annotated);
      assert.notEqual(local("off").status,0);
      assert.equal(readFileSync(path,"utf8"),annotated);
      writeFileSync(path,sibling);
      assert.equal(local("off").status,0);
      assert.equal(readFileSync(path,"utf8"),personal.replace("end: personal","end: changed # keep"));
      const flow = "providers: {mine: {timeout: 1}}";
      writeFileSync(path,flow);
      assert.notEqual(local("inherit").status,0);
      assert.equal(readFileSync(path,"utf8"),flow);
      setLocalRouteIntentOff(client,false,join(home,"route-intent"));
    } else if (client === "gajae" || client === "mcode") {
      const root = client === "gajae" ? "providers" : "custom_provider";
      const read = () => Bun.YAML.parse(readFileSync(path,"utf8"));
      const expected = Bun.YAML.parse(generated)[root].opencodex;
      const local = (action: string) => run("route","to",client,action,"--local","--device",native.linkId,"--json");
      const sync = (...flags:string[]) => run("sync","--expect-link",native.linkId,"--json",...flags);
      const status = () => JSON.parse(run("integration","client","status","--client",client,"--json").stdout);
      const annotated = generated+"# sibling comment\n";
      writeFileSync(path,annotated);
      assert.equal(status().reason,"foreign-edit");
      assert.notEqual(sync().status,0);
      assert.notEqual(local("off").status,0);
      assert.equal(readFileSync(path,"utf8"),annotated);
      assert.deepEqual(load("integrations/records.json")[client],owner);
      writeFileSync(path,generated);
      assert.equal(local("off").status,0);
      assert.deepEqual(read(),{extra:"keep"});
      const personal = '# personal YAML\nextra: [null, [1, 2], "on", false, 008, "008", -0x10]\n' + root + ': {mine: {enabled: true}}\n';
      writeFileSync(path,personal);
      if (client === "mcode") {
        writeFileSync(path+".lock","stock writer lock\n");
        assert.notEqual(local("inherit").status,0);
        assert.equal(readFileSync(path,"utf8"),personal);
        unlinkSync(path+".lock");
      }
      const on = local("inherit");
      assert.equal(on.status,0,on.stderr);
      assert.deepEqual(read(),{extra:[null,[1,2],"on",false,8,"008",-16],[root]:{mine:{enabled:true},opencodex:expected}});
      assert.equal(readFileSync(path,"utf8"),renderYaml({...Bun.YAML.parse(personal), [root]:{mine:{enabled:true},opencodex:expected}}));
      const applied = load("integrations/records.json")[client];
      assert.equal(applied.blockFingerprint,owner.blockFingerprint);
      assert.equal(applied.semanticBlockFingerprint,owner.semanticBlockFingerprint);
      assert.equal(readFileSync(join(home,"integrations/snapshots",client,applied.opId),"utf8"),personal);
      assert.equal(status().state,"current");
      assert.equal(sync().status,0);
      assert.deepEqual(load("integrations/records.json")[client],applied);
      const conflict = read();
      conflict[root].opencodex.api = "foreign";
      writeFileSync(path,JSON.stringify(conflict));
      assert.equal(status().reason,"foreign-edit");
      assert.notEqual(sync().status,0);
      assert.deepEqual(read(),conflict);
      const overwrite = sync("--overwrite-conflict", "--overwrite-client", client);
      assert.equal(overwrite.status, 0, `${client}: ${overwrite.stderr} ${overwrite.stdout}`);
      assert.deepEqual(read()[root].opencodex,expected);
      assert.equal(local("off").status,0);
      assert.deepEqual(read(),{extra:[null,[1,2],"on",false,8,"008",-16],[root]:{mine:{enabled:true}}});
      setLocalRouteIntentOff(client,false,join(home,"route-intent"));
    } else if (client === "qoder" || client === "qoder-cn") {
      const status = () => JSON.parse(run("integration","client","status","--client",client,"--json").stdout);
      const local = (action: string) => run("route","to",client,action,"--local","--device",native.linkId,"--json");
      const expected = JSON.parse(generated).providers.opencodex;
      assert.equal(local("off").status, 0);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), JSON.parse(original));
      const config = JSON.parse(original);
      config.modelConfigs = {customModels: [{provider:"opencodex", model:expected.defaultModel}]};
      const collision = JSON.stringify(config);
      writeFileSync(path, collision);
      assert.notEqual(local("inherit").status, 0);
      const takeover = run("sync","--expect-link",native.linkId,"--overwrite-conflict","--overwrite-client",client,"--json");
      assert.notEqual(takeover.status, 0);
      assert.equal(status().reason, "unowned-key");
      assert.equal(readFileSync(path,"utf8"), collision);
      assert.equal(load("integrations/records.json")[client], undefined);
      config.modelConfigs.customModels[0].provider = "mine";
      writeFileSync(path, JSON.stringify(config));
      const applied = local("inherit");
      assert.equal(applied.status, 0, applied.stderr);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), {
        ...config, providers:{...config.providers,opencodex:expected},
      });
      const current = load("integrations/records.json")[client];
      assert.equal(current.blockFingerprint, owner.blockFingerprint);
      assert.equal(current.semanticBlockFingerprint, owner.semanticBlockFingerprint);
      const older = JSON.parse(readFileSync(path,"utf8"));
      const ownedRow = {provider:"opencodex",model:expected.defaultModel,baseURL:expected.baseUrl};
      older.modelConfigs.customModels.push(ownedRow);
      const legacy = {
        clientId: client,
        fragments: [
          {path:["providers","opencodex"],value:expected},
          {path:["modelConfigs","customModels",`[v2:provider=opencodex,model=${ownedRow.model}]`],value:ownedRow},
        ],
      };
      const records = load("integrations/records.json");
      const olderBytes = JSON.stringify(older);
      records[client] = {...current, fragmentPaths:legacy.fragments.map(f => f.path),
        fileFingerprint:fingerprint(olderBytes), blockFingerprint:fingerprint(canonicalContribution(legacy)),
        semanticBlockFingerprint:fingerprint(semanticContribution(legacy))};
      writeFileSync(join(home,"integrations/records.json"),JSON.stringify(records));
      const foreign = structuredClone(older);
      foreign.modelConfigs.customModels[1].baseURL = "foreign";
      const foreignBytes = JSON.stringify(foreign);
      writeFileSync(path,foreignBytes);
      assert.equal(status().reason,"foreign-edit");
      assert.notEqual(run("sync","--expect-link",native.linkId,"--json").status,0);
      assert.equal(readFileSync(path,"utf8"),foreignBytes);
      writeFileSync(path,olderBytes);
      assert.equal(status().state,"stale");
      const migration = run("sync","--expect-link",native.linkId,"--json");
      assert.equal(migration.status,0,migration.stderr);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")).modelConfigs,config.modelConfigs);
      const ownerAfterMigration = load("integrations/records.json")[client];
      assert.equal(readFileSync(join(home,"integrations/snapshots",client,ownerAfterMigration.opId),"utf8"),olderBytes);
      assert.equal(local("off").status, 0);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), config);
      setLocalRouteIntentOff(client,false,join(home,"route-intent"));
    } else if (client === "pi" || client === "prime" || client === "omo" || client === "gentle-shell" || client === "commandcode") {
      const state = join(home, "route-intent");
      setLocalRouteIntentOff(client, true, state);
      const sync = (...flags: string[]) => run("sync", "--expect-link", native.linkId, "--json", ...flags);
      const config = JSON.parse(edited);
      config.personal = "added later";
      const foreign = structuredClone(config);
      foreign.providers.opencodex.apiKey = "user edit";
      writeFileSync(path, JSON.stringify(foreign));
      assert.notEqual(sync().status, 0);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), foreign);
      const receiptRow = () => load("route-intent/receipt.json").outcomes.find((r: {client:string}) => r.client === client);
      assert.equal(receiptRow().outcome, "conflict");
      writeFileSync(path, JSON.stringify(config));
      sync();
      assert.equal(receiptRow().outcome, "current");
      delete config.providers.opencodex;
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), config);
      assert.equal(load("integrations/records.json")[client], undefined);
      const local = (action: string) => run("route", "to", client, action, "--local", "--device", native.linkId, "--json");
      const activated = local("inherit");
      assert.equal(activated.status, 0, activated.stderr);
      assert.equal(receiptRow().outcome, "current");
      const desired = JSON.parse(generated).providers.opencodex;
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")).providers.opencodex, desired);
      const appliedOwner = load("integrations/records.json")[client];
      const status = () => {
        const result = run("integration", "client", "status", "--client", client, "--json");
        assert.equal(result.status, 0, result.stderr);
        return JSON.parse(result.stdout);
      };
      assert.equal(status().state, "current");
      assert.equal(status().lastOpId, appliedOwner.opId);
      assert.equal(appliedOwner.semanticBlockFingerprint, owner.semanticBlockFingerprint);
      assert.deepEqual(appliedOwner.fragmentPaths, owner.fragmentPaths);
      assert.equal(sync().status, 0);
      assert.deepEqual(load("integrations/records.json")[client], appliedOwner);
      const changed = JSON.parse(readFileSync(path,"utf8"));
      changed.more = "another setting";
      writeFileSync(path, JSON.stringify(changed));
      assert.equal(sync().status, 0);
      assert.notEqual(load("integrations/records.json")[client].opId, appliedOwner.opId);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), changed);
      const conflict = structuredClone(changed);
      conflict.providers.opencodex.apiKey = "edited";
      writeFileSync(path, JSON.stringify(conflict));
      const wrongTarget = sync("--overwrite-conflict", "--overwrite-client", "opencode");
      assert.notEqual(wrongTarget.status, 0);
      assert.equal(receiptRow().outcome, "conflict");
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), conflict);
      assert.equal(status().reason, "foreign-edit");
      const takeover = sync("--overwrite-conflict", "--overwrite-client", client);
      assert.equal(takeover.status, 0, takeover.stderr);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), changed);
      const replaced = load("integrations/records.json")[client];
      assert.deepEqual(load(`integrations/snapshots/${client}/${replaced.opId}`), conflict);
      if (client === "gentle-shell") {
        const other = join(home, "user pi");
        mkdirSync(other);
        linkSync(path, join(other, "models.json"));
        const shared = { ...env, GENTLE_SHELL_USER_PI_HOME: other };
        const expected = await materializeRouteIntent({
          home, env: shared, config: load("config.json"), document: native.document, models: native.models,
          linkId: native.linkId, statePath: join(home, "stock-route-intent"), localOff: [], onlyClients: [client],
        });
        const failed = spawnSync(binary!, ["sync", "--expect-link", native.linkId, "--json"], {env: shared, encoding:"utf8"});
        assert.notEqual(failed.status, 0);
        assert.deepEqual(receiptRow(), expected.outcomes.find(r => r.client === client));
        assert.equal(readFileSync(path, "utf8"), readFileSync(join(other, "models.json"), "utf8"));
        unlinkSync(join(other,"models.json"));
        rmdirSync(other);
      }
      if (client === "commandcode") {
        assert.equal(replaced.modelNames, "routed");
        const aliasDocument = structuredClone(native.document);
        aliasDocument.clients.commandcode.modelNames = "alias";
        const alias = await materializeRouteIntent({home, env, config: load("config.json"),
          document: aliasDocument, models: native.models, linkId: native.linkId,
          statePath: join(home, "stock-route-intent"), localOff: [], onlyClients: [client]});
        assert.equal(alias.outcomes.find(r => r.client === client)?.outcome, "current");
        const inherited = load("integrations/records.json")[client];
        assert.equal(inherited.modelNames, "alias");
        assert.equal(sync().status, 0);
        assert.deepEqual(load("integrations/records.json")[client], inherited);
        const both = JSON.parse(readFileSync(path,"utf8"));
        both.provider = {personal:{id:"keep"}};
        writeFileSync(path, JSON.stringify(both));
        writeFileSync(path + ".lock", "stock writer lock\n");
        const locked = sync();
        assert.notEqual(locked.status, 0);
        assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),both);
        assert.equal(readFileSync(path + ".lock","utf8"),"stock writer lock\n");
        unlinkSync(path + ".lock");
        const migrated = sync();
        assert.equal(migrated.status, 0, migrated.stderr);
        const file = JSON.parse(readFileSync(path,"utf8"));
        assert.deepEqual(file.provider, {personal:{id:"keep"}, opencodex:desired});
        assert.equal(load("integrations/records.json")[client].modelNames, "alias");
        assert.deepEqual(file.providers, {mine:{models:[]}});
        assert.deepEqual(load("integrations/records.json")[client].fragmentPaths,[["provider","opencodex"]]);
      }
      const disabled = local("off");
      assert.equal(disabled.status, 0, disabled.stderr);
      const stopped = JSON.parse(readFileSync(path,"utf8"));
      assert.equal(stopped.providers?.opencodex, undefined);
      assert.equal(stopped.provider?.opencodex, undefined);
      if (client === "commandcode") {
        const blocked = '{"provider":"user setting","providers":{"mine":{}}}';
        writeFileSync(path, blocked);
        assert.notEqual(local("inherit").status, 0);
        assert.equal(readFileSync(path,"utf8"), blocked);
        assert.equal(status().reason, "blocked-container");
        writeFileSync(path, '{"provider":null,"providers":{"mine":{}}}');
        assert.equal(sync().status, 0);
        const plural = JSON.parse(readFileSync(path,"utf8"));
        assert.equal(plural.provider, null);
        assert.deepEqual(plural.providers, {mine:{},opencodex:desired});
        assert.equal(local("off").status, 0);
        unlinkSync(path);
        assert.equal(local("inherit").status, 0);
        const fresh = JSON.parse(readFileSync(path,"utf8"));
        assert.deepEqual(fresh, {provider:{opencodex:desired}});
        assert.equal(local("off").status, 0);
        assert.deepEqual(JSON.parse(readFileSync(path,"utf8")), {});
      }
      setLocalRouteIntentOff(client, false, state);
    } else {
      assert.equal(restore(owner.opId, "--confirm-drift").status, 0);
    }
    if (client === "kilo") {
      unlinkSync(newcomer);
    }
    unlinkSync(path);
    rmdirSync(dir);
    if (client === "gajae") rmdirSync(dirname(dir));
    if (client === "gentle-shell") unlinkSync(env.GENTLE_SHELL_CONFIG!);
  }
}

if (native.document.clients.aside.enabled) {
  const root = join(home, ".aside");
  const registry = join(root, "accounts.json");
  const first = join(root, "u/0/models.json");
  const second = join(root, "u/3/models.json");
  mkdirSync(dirname(first), {recursive:true});
  mkdirSync(dirname(second), {recursive:true});
  writeFileSync(registry, JSON.stringify({currentAccountId:0, accounts:[
    {id:0,userId:"fixture-primary"}, {id:3,userId:"fixture-secondary"},
  ]}));
  const original = '{"providers":{"personal":{"keep":true}},"extra":3}\n';
  writeFileSync(first, original);
  writeFileSync(second, original);
  const run = (...args: string[]) => runNative(args, process.env);
  const local = (action: string) => run("route", "to", "aside", action, "--local", "--device", native.linkId, "--json");
  const status = (profile: string) => {
    const result = run("integration", "client", "status", "--client", "aside", "--profile", profile, "--json");
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  const stock = await materializeRouteIntent({
    home, config: load("config.json"), document: native.document, models: native.models, linkId: native.linkId,
    statePath: join(home, "stock-route-intent"), localOff: [], onlyClients: ["aside"],
  });
  assert.equal(stock.outcomes.find(row => row.client === "aside")?.outcome, "current");
  const stockOwners = ["0","3"].map(id => load(`integrations/aside-profiles/${id}/records.json`).aside);
  const expected = [first, second].map(file => readFileSync(file, "utf8"));
  assert.equal(status("0").state, "current");
  assert.equal(status("3").state, "current");
  const misbound = run("integration", "client", "restore", "--op", stockOwners[0].opId, "--client", "aside", "--profile", "3", "--json");
  assert.notEqual(misbound.status, 0);
  for (const [index, profile] of ["0","3"].entries()) {
    const undo = run("integration", "client", "restore", "--op", stockOwners[index].opId, "--client", "aside", "--profile", profile, "--json");
    assert.equal(undo.status, 0, undo.stderr);
    assert.equal(readFileSync([first, second][index], "utf8"), original);
  }
  const enabled = local("inherit");
  assert.equal(enabled.status, 0, enabled.stderr);
  for (const [index, profile] of ["0","3"].entries()) {
    assert.equal(readFileSync([first, second][index], "utf8"), expected[index]);
    const record = load(`integrations/aside-profiles/${profile}/records.json`).aside;
    for (const key of ["blockFingerprint","semanticBlockFingerprint","fileFingerprint","fragmentPaths"])
      assert.deepEqual(record[key], stockOwners[index][key], key);
  }
  const disabled = local("off");
  assert.equal(disabled.status, 0, disabled.stderr);
  for (const file of [first, second]) assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), JSON.parse(original));
  setLocalRouteIntentOff("aside", false, join(home, "route-intent"));
  for (const file of [first, second]) { unlinkSync(file); rmdirSync(dirname(file)); }
  unlinkSync(registry);
  rmdirSync(join(root,"u"));
  rmdirSync(root);
}

if (native.document.clients.dsh.enabled) {
  const dir = join(home, "dsh home");
  const desktop = join(dir, "profiles/desktop");
  const env = {...process.env, DSH_HOME:dir};
  const legacy = join(dir, "settings.yaml");
  const patch = join(desktop, "cordis.patch.yml");
  const manifest = join(desktop, "package.json");
  const config = load("config.json");
  const run = (...args: string[]) => runNative(args, env);
  const local = (action: string) => run("route", "to", "dsh", action, "--local", "--device", native.linkId, "--json");
  const status = () => {
    const result = run("integration", "client", "status", "--client", "dsh", "--json");
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  const stockApply = async () => (await materializeRouteIntent({
    home, env, config, document: native.document, models: native.models, linkId: native.linkId,
    statePath: join(home, "stock-route-intent"), localOff: [], onlyClients: ["dsh"],
  })).outcomes.find(row => row.client === "dsh");
  mkdirSync(desktop, {recursive:true});
  writeFileSync(manifest, "{}");
  assert.equal(status().supersededReason, "missing-store");
  assert.equal(status().missingStoreDocument, "[]");
  assert.notEqual(local("inherit").status, 0);
  assert.equal(await Bun.file(legacy).exists(), false);
  const livedIn = "# DSH profile\n- id: session-persistence-jsonl\n  config:\n    root: !!js dshHomePath('sessions')\n"
    + "- id: llm-pi-ai\n  config:\n    providers:\n      mine: # personal\n        api: openai-completions\n"
    + "- id: ui-chat\n  config:\n    transcriptView: detailed\n";
  for (const [path, original] of [[patch, "# Desktop profile\r\n[]"], [patch, livedIn], [legacy, "preferences:\n  keep: true\n"]]) {
    if (path === legacy) unlinkSync(manifest);
    writeFileSync(path, original);
    const row = await stockApply();
    assert.equal(row?.outcome, "current", JSON.stringify(row));
    const owner = load("integrations/records.json").dsh;
    const expected = readFileSync(path, "utf8");
    assert.equal(owner.configPath, path);
    assert.equal(status().state, "current");
    const undo = run("integration", "client", "restore", "--op", owner.opId, "--json");
    assert.equal(undo.status, 0, undo.stderr);
    assert.equal(readFileSync(path, "utf8"), original);
    const enabled = local("inherit");
    assert.equal(enabled.status, 0, enabled.stderr);
    assert.equal(readFileSync(path, "utf8"), expected);
    const nativeOwner = load("integrations/records.json").dsh;
    for (const key of ["fragmentPaths", "createdContainers", "blockFingerprint", "semanticBlockFingerprint", "fileFingerprint"])
      assert.deepEqual(nativeOwner[key], owner[key], key);
    if (original === livedIn) {
      const duplicate = expected + "- id: llm-pi-ai\n  config: {}\n";
      writeFileSync(path, duplicate);
      assert.equal(status().reason, "ambiguous-selector");
      assert.notEqual(local("off").status, 0);
      assert.equal(readFileSync(path, "utf8"), duplicate);
      setLocalRouteIntentOff("dsh", false, join(home, "route-intent"));
      writeFileSync(path, expected);
    }
    const disabled = local("off");
    assert.equal(disabled.status, 0, disabled.stderr);
    assert.equal(readFileSync(path, "utf8"), original);
    assert.equal(load("integrations/records.json").dsh, undefined);
    setLocalRouteIntentOff("dsh", false, join(home, "route-intent"));
    unlinkSync(path);
  }
  rmdirSync(desktop);
  rmdirSync(dirname(desktop));
  rmdirSync(dir);
}

if (native.document.clients.droid.enabled) {
  const dir = join(home, ".factory");
  mkdirSync(dir);
  const path = join(dir, "settings.json");
  const original = {
    customModels: [
      {model: "ocx-codex-fixture", displayName: "My model", baseUrl: "https://personal.example"},
      {model: "mine", displayName: "OpenCodex: ocx-codex-fixture", vendorMetadata: {keep: true}},
    ],
    extra: "keep",
  };
  const originalText = JSON.stringify(original);
  writeFileSync(path, originalText);
  const stock = await materializeRouteIntent({home, config: load("config.json"), document: native.document,
    models: native.models, linkId: native.linkId, statePath: join(home, "stock-route-intent"), localOff: [], onlyClients: ["droid"]});
  const row = stock.outcomes.find(r => r.client === "droid");
  assert.equal(row?.outcome, "current", JSON.stringify(row));
  const owner = load("integrations/records.json").droid;
  const expected = readFileSync(path, "utf8");
  const run = (...args: string[]) => runNative(args, process.env);
  const local = (action: string) => run("route", "to", "droid", action, "--local", "--device", native.linkId, "--json");
  const status = () => {
    const result = run("integration", "client", "status", "--client", "droid", "--json");
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  assert.equal(status().state, "current");
  const restored = run("integration", "client", "restore", "--op", owner.opId, "--json");
  assert.equal(restored.status, 0, restored.stderr);
  assert.equal(readFileSync(path, "utf8"), originalText);
  const enabled = local("inherit");
  assert.equal(enabled.status, 0, enabled.stderr);
  assert.equal(readFileSync(path, "utf8"), expected);
  const nativeOwner = load("integrations/records.json").droid;
  for (const key of ["fragmentPaths", "createdContainers", "blockFingerprint", "semanticBlockFingerprint", "fileFingerprint"])
    assert.deepEqual(nativeOwner[key], owner[key], key);
  const managed = load(".factory/settings.json").customModels[2];
  assert.deepEqual(nativeOwner.fragmentPaths[0], ["customModels", `[v2:model=${managed.model},displayName=${managed.displayName}]`]);

  const normalized = load(".factory/settings.json");
  Object.assign(normalized.customModels[2], {id: "custom-model-1", index: 1});
  const normalizedText = JSON.stringify(normalized, null, 2) + "\n";
  writeFileSync(path, normalizedText);
  assert.equal(status().state, "current");
  const repeated = local("inherit");
  assert.equal(repeated.status, 0, repeated.stderr);
  assert.equal(readFileSync(path, "utf8"), normalizedText);
  assert.equal(load("integrations/records.json").droid.opId, nativeOwner.opId);

  const duplicate = JSON.stringify({...normalized, customModels: [...normalized.customModels, managed]});
  writeFileSync(path, duplicate);
  assert.equal(status().reason, "ambiguous-selector");
  const overwrite = () => run("sync", "--expect-link", native.linkId, "--overwrite-conflict", "--overwrite-client", "droid", "--json");
  assert.notEqual(overwrite().status, 0);
  assert.equal(readFileSync(path, "utf8"), duplicate);
  writeFileSync(path, normalizedText);
  const override = join(dir, "settings.local.json");
  writeFileSync(override, '{"customModels":[]}');
  assert.equal(status().reason, "factory-settings-precedence");
  assert.notEqual(overwrite().status, 0);
  assert.equal(readFileSync(path, "utf8"), normalizedText);
  unlinkSync(override);

  const legacy = join(dir, "config.json");
  const base = new URL(managed.baseUrl);
  base.hostname = "localhost";
  writeFileSync(legacy, JSON.stringify({custom_models:[{model:"legacy", base_url:base.href+"/"}]}));
  assert.equal(status().reason, "factory-settings-precedence");
  assert.notEqual(overwrite().status, 0);
  unlinkSync(legacy);
  const disabled = local("off");
  assert.equal(disabled.status, 0, disabled.stderr);
  assert.deepEqual(load(".factory/settings.json"), original);
  assert.equal(load("integrations/records.json").droid, undefined);
  setLocalRouteIntentOff("droid", false, join(home, "route-intent"));
  unlinkSync(path);
  rmdirSync(dir);
}

if (native.document.clients.kimi.enabled) {
  const dir=join(home,"kimi profile");
  mkdirSync(dir);
  const path=join(dir,"config.toml");
  const env={...process.env,KIMI_CODE_HOME:dir};
  const original='# personal settings\r\n[providers.other]\r\ntype = "openai"\r\n\r\n[models.mine]\r\nprovider = "other"';
  writeFileSync(path,original);
  const stock=await materializeRouteIntent({home,env,config:load("config.json"),document:native.document,
    models:native.models,linkId:native.linkId,statePath:join(home,"stock-route-intent"),localOff:[],onlyClients:["kimi"]});
  assert.equal(stock.outcomes.find(r=>r.client==="kimi")?.outcome,"current");
  const owner=load("integrations/records.json").kimi;
  const expected=readFileSync(path,"utf8");
  const run=(...args:string[])=>runNative(args,env);
  const local=(action:string)=>run("route","to","kimi",action,"--local","--device",native.linkId,"--json");
  const status=()=>JSON.parse(run("integration","client","status","--client","kimi","--json").stdout);
  assert.equal(status().state,"current");
  const restored=run("integration","client","restore","--op",owner.opId,"--json");
  assert.equal(restored.status,0,restored.stderr);
  assert.equal(readFileSync(path,"utf8"),original);
  const applied=local("inherit");
  assert.equal(applied.status,0,applied.stderr);
  assert.equal(readFileSync(path,"utf8"),expected);
  const record=load("integrations/records.json").kimi;
  for (const key of ["fragmentPaths","blockFingerprint","semanticBlockFingerprint","sourceMissingTrailingNewlineFingerprint"])
    assert.deepEqual(record[key],owner[key]);
  const comment=expected.replace('type = "openai"\r\nbase_url','type = "openai" # preserve\r\nbase_url');
  assert.notEqual(comment,expected);
  writeFileSync(path,comment);
  assert.notEqual(local("off").status,0);
  assert.equal(readFileSync(path,"utf8"),comment);
  writeFileSync(path,expected);
  const disabled=local("off");
  assert.equal(disabled.status,0,disabled.stderr);
  assert.equal(readFileSync(path,"utf8"),original);
  setLocalRouteIntentOff("kimi",false,join(home,"route-intent"));
  unlinkSync(path);
  rmdirSync(dir);
}

if (native.document.clients.raycast.enabled) {
  const dir = join(home,".config/raycast/ai");
  mkdirSync(dir,{recursive:true});
  const path = join(dir,"providers.yaml");
  const personal = "# local settings\nproviders: [{id: personal, name: Personal, base_url: 'http://localhost:1234/v1'}]\nextra: keep\n";
  writeFileSync(path,personal);
  const config = load("config.json");
  const stock = await materializeRouteIntent({home,config,document:native.document,models:native.models,
    linkId:native.linkId,statePath:join(home,"stock-route-intent"),localOff:[],onlyClients:["raycast"]});
  assert.equal(stock.outcomes.find(r=>r.client==="raycast")?.outcome,"current");
  const owner = load("integrations/records.json").raycast;
  const expected = readFileSync(path,"utf8");
  const run = (...args:string[]) => runNative(args,process.env);
  const status = () => JSON.parse(run("integration","client","status","--client","raycast","--json").stdout);
  const local = (action:string) => run("route","to","raycast",action,"--local","--device",native.linkId,"--json");
  assert.equal(status().state,"current");
  const restored = run("integration","client","restore","--op",owner.opId,"--json");
  assert.equal(restored.status,0,restored.stderr);
  assert.equal(readFileSync(path,"utf8"),personal);
  const on = local("inherit");
  assert.equal(on.status,0,on.stderr);
  assert.equal(readFileSync(path,"utf8"),expected);
  const applied = load("integrations/records.json").raycast;
  for (const key of ["fragmentPaths","blockFingerprint","semanticBlockFingerprint"]) assert.deepEqual(applied[key],owner[key]);
  const overwrite = () => run("sync","--expect-link",native.linkId,"--overwrite-conflict","--overwrite-client","raycast","--json");
  const ambiguous = Bun.YAML.parse(expected);
  ambiguous.providers.push(ambiguous.providers[1]);
  const duplicate = renderYaml(ambiguous);
  writeFileSync(path,duplicate);
  assert.equal(status().reason,"ambiguous-selector");
  assert.notEqual(overwrite().status,0);
  assert.equal(readFileSync(path,"utf8"),duplicate);
  assert.deepEqual(load("integrations/records.json").raycast,applied);
  const edited = expected+"# user's new comment\n";
  writeFileSync(path,edited);
  assert.equal(status().reason,"foreign-edit");
  assert.notEqual(local("off").status,0);
  assert.equal(readFileSync(path,"utf8"),edited);
  setLocalRouteIntentOff("raycast",false,join(home,"route-intent"));
  const overwritten = overwrite();
  assert.equal(overwritten.status,0,overwritten.stderr);
  const replacement = load("integrations/records.json").raycast;
  assert.equal(readFileSync(join(home,"integrations/snapshots/raycast",replacement.opId),"utf8"),edited);
  assert.equal(local("off").status,0);
  assert.deepEqual(Bun.YAML.parse(readFileSync(path,"utf8")),Bun.YAML.parse(personal));
  setLocalRouteIntentOff("raycast",false,join(home,"route-intent"));
  unlinkSync(path);
  rmdirSync(dir);
  rmdirSync(dirname(dir));
}

if (native.document.clients.openclaw.enabled) {
  const root = join(home,"openclaw fixture");
  const modern = join(root,".openclaw"), legacy = join(root,".clawdbot");
  mkdirSync(modern,{recursive:true});
  mkdirSync(legacy);
  const path = join(legacy,"clawdbot.json");
  const env = {...process.env,OPENCLAW_HOME:root,OPENCLAW_PROFILE:"DEFAULT"};
  const original = "{ // personal settings\n models:{mode:'replace',providers:{mine:{keep:true}}},personal:{limit:400,ratio:0.25,hex:0x10},}\n";
  writeFileSync(path,original);
  const stock = await materializeRouteIntent({home,env,config:load("config.json"),document:native.document,
    models:native.models,linkId:native.linkId,statePath:join(home,"stock-route-intent"),localOff:[],onlyClients:["openclaw"]});
  assert.equal(stock.outcomes.find(r=>r.client==="openclaw")?.outcome,"current");
  const owner = load("integrations/records.json").openclaw;
  assert.equal(owner.configPath,path);
  const expected = readFileSync(path,"utf8");
  const run = (...args:string[]) => runNative(args,env);
  const local = (action:string) => run("route","to","openclaw",action,"--local","--device",native.linkId,"--json");
  const status = () => JSON.parse(run("integration","client","status","--client","openclaw","--json").stdout);
  const undo = run("integration","client","restore","--op",owner.opId,"--json");
  assert.equal(undo.status,0,undo.stderr);
  assert.equal(readFileSync(path,"utf8"),original);
  const applied = local("inherit");
  assert.equal(applied.status,0,applied.stderr);
  assert.equal(readFileSync(path,"utf8"),expected);
  assert.equal(status().state,"current");
  const record = load("integrations/records.json").openclaw;
  assert.equal(record.blockFingerprint,owner.blockFingerprint);
  assert.equal(record.semanticBlockFingerprint,owner.semanticBlockFingerprint);
  assert.deepEqual(record.fragmentPaths,owner.fragmentPaths);
  const drifted = expected+"// added by the user\n";
  writeFileSync(path,drifted);
  assert.equal(status().reason,"foreign-edit");
  assert.notEqual(local("off").status,0);
  assert.equal(readFileSync(path,"utf8"),drifted);
  setLocalRouteIntentOff("openclaw",false,join(home,"route-intent"));
  const overwritten = run("sync","--expect-link",native.linkId,"--overwrite-conflict","--overwrite-client","openclaw","--json");
  assert.equal(overwritten.status,0,overwritten.stderr);
  const replacement = load("integrations/records.json").openclaw;
  assert.equal(readFileSync(join(home,"integrations/snapshots/openclaw",replacement.opId),"utf8"),drifted);
  assert.equal(local("off").status,0);
  assert.deepEqual(Bun.JSON5.parse(readFileSync(path,"utf8")),Bun.JSON5.parse(original));
  setLocalRouteIntentOff("openclaw",false,join(home,"route-intent"));
  const nonfinite = "{ personal:{limit:Infinity,ratio:NaN} }";
  writeFileSync(path,nonfinite);
  assert.equal(local("inherit").status,0);
  assert.deepEqual(Bun.JSON5.parse(readFileSync(path,"utf8")).personal,{limit:Infinity,ratio:NaN});
  assert.equal(local("off").status,0);
  assert.deepEqual(Bun.JSON5.parse(readFileSync(path,"utf8")),Bun.JSON5.parse(nonfinite));
  setLocalRouteIntentOff("openclaw",false,join(home,"route-intent"));
  unlinkSync(path);
  rmdirSync(modern);
  rmdirSync(legacy);
  rmdirSync(root);
}

if (native.document.clients.t3code.enabled) {
  const dir = join(home,"custom t3","userdata");
  mkdirSync(dir,{recursive:true});
  const path = join(dir,"settings.json");
  const env = {...process.env,T3CODE_HOME:dirname(dir)};
  const before = '{"providerInstances":{"mine":{"driver":"local"}},"personal":true}\n';
  writeFileSync(path,before);
  const configPath = join(home,"config.json");
  const configBytes = readFileSync(configPath,"utf8");
  const config = JSON.parse(configBytes);
  const stock = await materializeRouteIntent({home,env,config,
    document:native.document,models:native.models,linkId:native.linkId,statePath:join(home,"stock-route-intent"),
    localOff:[],onlyClients:["t3code"]});
  assert.equal(stock.outcomes.find(r=>r.client==="t3code")?.outcome,"current");
  const owner = load("integrations/records.json").t3code;
  const expected = readFileSync(path,"utf8");
  const run = (...args:string[]) => runNative(args,env);
  const local = (action:string) => run("route","to","t3code",action,"--local","--device",native.linkId,"--json");
  const status = () => JSON.parse(run("integration","client","status","--client","t3code","--json").stdout);
  assert.equal(status().state,"current");
  const undo = run("integration","client","restore","--op",owner.opId,"--json");
  assert.equal(undo.status,0,undo.stderr);
  assert.equal(readFileSync(path,"utf8"),before);
  const applied = local("inherit");
  assert.equal(applied.status,0,applied.stderr);
  assert.equal(readFileSync(path,"utf8"),expected);
  const current = load("integrations/records.json").t3code;
  assert.equal(current.blockFingerprint,owner.blockFingerprint);
  assert.equal(current.semanticBlockFingerprint,owner.semanticBlockFingerprint);
  const closed = {...config,apiSurfaces:{...config.apiSurfaces,messages:{enabled:false}}};
  try {
    writeFileSync(configPath,JSON.stringify(closed));
    assert.equal(status().state,"current");
    const refused = local("inherit");
    assert.notEqual(refused.status,0);
    assert.match(refused.stderr+refused.stdout,/needs the Messages API/);
    assert.equal(readFileSync(path,"utf8"),expected);
    const disabled = local("off");
    assert.equal(disabled.status,0,disabled.stderr);
    assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),JSON.parse(before));
    for (const messages of [{enabled:"false"}, undefined]) {
      const blocked = {...closed,apiSurfaces:{...closed.apiSurfaces,messages},claudeCode:{enabled:false}};
      writeFileSync(configPath,JSON.stringify(blocked));
      assert.notEqual(local("inherit").status,0);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),JSON.parse(before));
    }
  } finally {
    writeFileSync(configPath,configBytes);
  }
  setLocalRouteIntentOff("t3code",false,join(home,"route-intent"));
  unlinkSync(path);
  rmdirSync(dir);
  rmdirSync(dirname(dir));
}

if (native.document.clients.cline.enabled) {
  const dir = join(home,"custom cline");
  mkdirSync(dir);
  const path = join(dir,"providers.json"), catalog = join(dir,"models.json");
  const env = {...process.env,CLINE_PROVIDER_SETTINGS_PATH:path};
  const initial = {
    settings:'{"version":1,"modes":{"plan":{"provider":"mine"}},"providers":{"mine":{"keep":true}}}\n',
    catalog:'{"version":1,"providers":{"mine":{"models":{"personal":{}}}}}',
  };
  writeFileSync(path,initial.settings);
  writeFileSync(catalog,initial.catalog);
  const readPair = () => ({settings:readFileSync(path,"utf8"),catalog:readFileSync(catalog,"utf8")});
  const run = (...args:string[]) => runNative(args,env);
  const local = (action:string) => run("route","to","cline",action,"--local","--device",native.linkId,"--json");
  const status = () => JSON.parse(run("integration","client","status","--client","cline","--json").stdout);
  const restore = (op:string) => run("integration","client","restore","--op",op,"--json");
  const stock = await materializeRouteIntent({home,env,config:load("config.json"),
    document:native.document,models:native.models,linkId:native.linkId,statePath:join(home,"stock-route-intent"),
    localOff:[],onlyClients:["cline"]});
  assert.equal(stock.outcomes.find(r=>r.client==="cline")?.outcome,"current");
  const first = load("integrations/records.json").cline;
  const expected = readPair();
  assert.equal(status().state,"current");
  assert.equal(restore(first.opId).status,0);
  assert.deepEqual(readPair(),initial);
  const installed = local("inherit");
  assert.equal(installed.status,0,installed.stderr);
  const owner = load("integrations/records.json").cline;
  for (const key of ["blockFingerprint","semanticBlockFingerprint","protectedBlockFingerprint",
    "semanticProtectedBlockFingerprint","fragmentPaths","refreshablePaths"]) assert.deepEqual(owner[key],first[key],key);
  assert.deepEqual(readPair(),expected);
  const selected = JSON.parse(expected.settings);
  selected.providers.opencodex.settings.model = Object.keys(JSON.parse(expected.catalog).providers.opencodex.models)[0];
  selected.providers.opencodex.updatedAt = "2026-12-03T00:00:00.000Z";
  writeFileSync(path,JSON.stringify(selected));
  assert.equal(status().state,"stale");
  const reconciled = local("inherit");
  assert.equal(reconciled.status,0,reconciled.stderr);
  assert.deepEqual(JSON.parse(readPair().settings),selected);
  assert.equal(status().state,"current");
  const current = readPair();
  const ownerNow = load("integrations/records.json").cline;
  const mixed = JSON.stringify({...JSON.parse(current.settings), recoveryFixture:true});
  const staged = {settings:mixed,catalog:current.catalog+"  "};
  const opId = "cline-uncommitted-fixture";
  const marker = join(home,"integrations",`cline-pending-${fingerprint(path)}.json`);
  const entry = {opId,at:"2026-12-03T00:00:00.000Z",kind:"disable",configPath:path,clientId:"cline",
    resultFingerprint:fingerprint(JSON.stringify(staged)),resultAbsent:false,priorRecord:ownerNow,snapshot:{kind:"none"}};
  writeFileSync(marker,JSON.stringify({entry,before:JSON.stringify(current),nextText:JSON.stringify(staged),
    priorRecord:ownerNow,record:null}));
  writeFileSync(path,mixed);
  writeFileSync(catalog,current.catalog+" ");
  assert.equal(status().state,"unsafe");
  assert.notEqual(local("inherit").status,0);
  assert.equal(readFileSync(path,"utf8"),mixed);
  assert.equal(readFileSync(catalog,"utf8"),current.catalog+" ");
  writeFileSync(catalog,current.catalog);
  const recovered = local("inherit");
  assert.equal(recovered.status,0,recovered.stderr);
  assert.deepEqual(readPair(),current);
  const sha = (text:string) => new Bun.CryptoHasher("sha256").update(text).digest("hex");
  const nativeId = "798ba83e-4000-4000-8000-000000000001";
  const nativeEntry = {...entry,opId:nativeId,snapshot:{kind:"stored",relPath:`snapshots/cline/${nativeId}`}};
  const nativeMarker = join(home,"integrations/native-cline-pending.json");
  writeFileSync(join(home,"integrations",nativeEntry.snapshot.relPath),JSON.stringify(current));
  writeFileSync(nativeMarker, JSON.stringify({version:1,entry:nativeEntry,record:null,
    before:sha(JSON.stringify(current)),after:sha(JSON.stringify(staged)),
    clineBefore:[sha(current.settings),sha(current.catalog)],clineAfter:[sha(staged.settings),sha(staged.catalog)]}));
  writeFileSync(path,mixed);
  const interrupted = local("inherit");
  assert.equal(interrupted.status,0,interrupted.stderr);
  assert.deepEqual(readPair(),current);
  const disabled = local("off");
  assert.equal(disabled.status,0,disabled.stderr);
  const cleaned = readPair();
  assert.deepEqual(JSON.parse(cleaned.settings),JSON.parse(initial.settings));
  assert.deepEqual(JSON.parse(cleaned.catalog),JSON.parse(initial.catalog));
  setLocalRouteIntentOff("cline",false,join(home,"route-intent"));
  unlinkSync(path);
  unlinkSync(catalog);
  rmdirSync(dir);
}

for (const client of ["workbuddy", "workbuddy-ai"] as const) {
  if (!native.document.clients[client].enabled) continue;
  for (const arrayRoot of [false, true]) {
    const dir = join(home, client + (arrayRoot ? "-array" : "-object"));
    mkdirSync(dir);
    const path = join(dir,"models.json");
    const env = {...process.env, WORKBUDDY_CONFIG_DIR:dir};
    const foreign = {id:"personal/model",name:"Keep my model"};
    const original = arrayRoot ? [foreign] : {theme:"dark",models:[foreign]};
    const bytes = JSON.stringify(original,null,4)+"\n";
    writeFileSync(path,bytes);
    const stock = await materializeRouteIntent({home,env,config:load("config.json"),
      document:native.document,models:native.models,linkId:native.linkId,statePath:join(home,"stock-route-intent"),
      localOff:[],onlyClients:[client]});
    assert.equal(stock.outcomes.find(r=>r.client===client)?.outcome,"current");
    const owner = load("integrations/records.json")[client];
    const generated = readFileSync(path,"utf8");
    const run = (...args:string[]) => runNative(args,env);
    const local = (action:string) => run("route","to",client,action,"--local","--device",native.linkId,"--json");
    const status = () => JSON.parse(run("integration","client","status","--client",client,"--json").stdout);
    assert.equal(status().state,"current");
    const undo = run("integration","client","restore","--op",owner.opId,"--json");
    assert.equal(undo.status,0,undo.stderr);
    assert.equal(readFileSync(path,"utf8"),bytes);
    const installed = local("inherit");
    assert.equal(installed.status,0,installed.stderr);
    const own = load("integrations/records.json")[client];
    assert.equal(own.blockFingerprint,owner.blockFingerprint);
    assert.equal(own.semanticBlockFingerprint,owner.semanticBlockFingerprint);
    assert.deepEqual(own.fragmentPaths,owner.fragmentPaths);
    assert.equal(readFileSync(path,"utf8"),generated);
    if (!arrayRoot) {
      const restricted = JSON.parse(generated);
      restricted.availableModels = ["personal/model"];
      const restrictedBytes = JSON.stringify(restricted);
      writeFileSync(path,restrictedBytes);
      const sync = run("sync","--expect-link",native.linkId,"--json");
      assert.notEqual(sync.status,0);
      assert.equal(readFileSync(path,"utf8"),restrictedBytes);
    }
    assert.equal(local("off").status,0);
    const cleaned = JSON.parse(readFileSync(path,"utf8"));
    assert.deepEqual(cleaned,arrayRoot ? original : {...original,availableModels:["personal/model"]});
    setLocalRouteIntentOff(client,false,join(home,"route-intent"));
    unlinkSync(path);
    rmdirSync(dir);
  }
}

if (native.document.clients.zcode.enabled) {
  for (const modern of [false,true]) {
    const root = join(home,modern ? "relocated store" : "legacy store");
    const dir = join(root,"v2");
    mkdirSync(dir,{recursive:true});
    const path = join(dir,modern ? "custom-provider.json" : "config.json");
    const env = {...process.env,ZCODE_DATA_DIR:root,ZCODE_PERSONAL_PROVIDER_CONFIG_FILE:join(dir,"custom-provider.json")};
    const personal = modern
      ? '{"schemaVersion":1,"config":{"providerConfigRules":{"providerRules":[{"providerId":"personal","enabled":true}]}},"personal":1}\n'
      : '{"provider":{"personal":{"keep":1}}}\n';
    writeFileSync(path,personal);
    const applied = await materializeRouteIntent({home,env,config:load("config.json"),
      document:native.document,models:native.models,linkId:native.linkId,statePath:join(home,"stock-route-intent"),
      localOff:[],onlyClients:["zcode"]});
    const outcome = applied.outcomes.find(row=>row.client==="zcode");
    assert.equal(outcome?.outcome,"current",JSON.stringify(outcome));
    const owner = load("integrations/records.json").zcode;
    assert.equal(owner.configPath,path);
    const generated = readFileSync(path,"utf8");
    const restore = (op:string, args:string[]=[], overrides={}) => runNative(["integration","client","restore","--op",op,"--json",...args],{...env,...overrides});
    const moved = {ZCODE_DATA_DIR:join(home,"other-zcode"),ZCODE_PERSONAL_PROVIDER_CONFIG_FILE:""};
    assert.notEqual(restore(owner.opId,["--confirm-drift"],moved).status,0);
    assert.equal(readFileSync(path,"utf8"),generated);
    writeFileSync(path,generated+"\n");
    assert.notEqual(restore(owner.opId).status,0);
    const restored = restore(owner.opId,["--confirm-drift"]);
    assert.equal(restored.status,0,restored.stderr);
    assert.equal(readFileSync(path,"utf8"),personal);
    const undo = restore(JSON.parse(restored.stdout).opId);
    assert.equal(undo.status,0,undo.stderr);
    assert.deepEqual(load("integrations/records.json").zcode,owner);
    assert.equal(readFileSync(path,"utf8"),generated+"\n");
    assert.equal(restore(owner.opId,["--confirm-drift"]).status,0);
    const run = (...args:string[]) => runNative(args,env);
    const local = (action:string) => run("route","to","zcode",action,"--local","--device",native.linkId,"--json");
    const status = () => JSON.parse(run("integration","client","status","--client","zcode","--json").stdout);
    const enable = local("inherit");
    assert.equal(enable.status,0,enable.stderr);
    assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),JSON.parse(generated));
    const installed=load("integrations/records.json").zcode;
    assert.equal(installed.semanticBlockFingerprint,owner.semanticBlockFingerprint);
    assert.deepEqual(installed.fragmentPaths,owner.fragmentPaths);
    assert.deepEqual(installed.createdContainers.toSorted(),owner.createdContainers.toSorted());
    assert.equal(status().state,"current");
    assert.equal(local("inherit").status,0);
    assert.deepEqual(load("integrations/records.json").zcode,installed);
    const drift=JSON.parse(generated);
    if (modern) drift.config.providerConfigRules.providerRules.find((r:any)=>r.providerId==="opencodex").providerName="edited";
    else drift.provider.opencodex.name="edited";
    writeFileSync(path,JSON.stringify(drift));
    assert.equal(status().reason,"foreign-edit");
    assert.notEqual(local("inherit").status,0);
    assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),drift);
    const overwrite=run("sync","--expect-link",native.linkId,"--overwrite-conflict","--overwrite-client","zcode","--json");
    assert.equal(overwrite.status,0,overwrite.stderr);
    assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),JSON.parse(generated));
    if (!modern) {
      writeFileSync(env.ZCODE_PERSONAL_PROVIDER_CONFIG_FILE,'{"schemaVersion":1,"personal":"new-store"}');
      assert.equal(status().supersededBy, env.ZCODE_PERSONAL_PROVIDER_CONFIG_FILE);
      assert.equal(status().supersededReason,"owned-config-file");
      assert.notEqual(local("inherit").status,0);
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),JSON.parse(generated));
      assert.equal(readFileSync(env.ZCODE_PERSONAL_PROVIDER_CONFIG_FILE,"utf8"),'{"schemaVersion":1,"personal":"new-store"}');
    }
    const disable=local("off");
    assert.equal(disable.status,0,disable.stderr);
    assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),JSON.parse(personal));
    assert.equal(load("integrations/records.json").zcode,undefined);
    if (!modern) {
      const other=env.ZCODE_PERSONAL_PROVIDER_CONFIG_FILE;
      writeFileSync(other,'{"schemaVersion":99,"keep":"future format"}');
      assert.equal(status().supersededReason,"unestablished-schema");
      assert.notEqual(local("inherit").status,0);
      assert.equal(readFileSync(other,"utf8"),'{"schemaVersion":99,"keep":"future format"}');
      assert.deepEqual(JSON.parse(readFileSync(path,"utf8")),JSON.parse(personal));
    }
    setLocalRouteIntentOff("zcode",false,join(home,"route-intent"));
  }
}
