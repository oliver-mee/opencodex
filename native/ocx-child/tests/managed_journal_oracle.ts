import assert from "node:assert/strict";
import { existsSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { withConfigWriteLockHeld } from "../../../src/codex/config-write-lock";
import { adoptJournalForClient, journalOwner, restoreJournalState, writeJournal, markJournalInjectedState } from "../../../src/codex/journal";

const [binary,keyId] = process.argv.slice(2);
const config = join(process.env.CODEX_HOME!, "config.toml");
const refused = withConfigWriteLockHeld(config,undefined,()=>{
  const result=spawnSync(binary!,["internal","handover-codex-journal","--json"],{encoding:"utf8"});
  assert.notEqual(result.status,0);
  assert.match(result.stderr,/another opencodex process is writing Codex configuration/);
  const restore=spawnSync(binary!,["internal","restore-codex-journal","--json"],{encoding:"utf8"});
  assert.equal(restore.status,0);
  assert.deepEqual(JSON.parse(restore.stdout),restoreJournalState());
});
assert.equal(refused.ok,true);
assert.deepEqual(journalOwner({readOnly:true}),{kind:"client",apiKeyId:keyId});
assert.equal(adoptJournalForClient(keyId!),"owned");
const ownedFiles=[config,join(process.env.CODEX_HOME!,"opencodex-journal.json")];
const beforeRefusal=ownedFiles.map(p=>readFileSync(p));
const wrongKey=spawnSync(binary!,["internal","restore-codex-journal","--recover-client","other","--json"],{encoding:"utf8"});
assert.notEqual(wrongKey.status,0);
assert.match(wrongKey.stderr,/must belong to the connected client key/);
assert.deepEqual(ownedFiles.map(p=>readFileSync(p)),beforeRefusal);
assert.equal(restoreJournalState().configRestored,true);
assert.equal(readFileSync(config,"utf8"),"# native\nmodel = 'original'\n");

const profile=join(process.env.CODEX_HOME!,"opencodex.config.toml");
const journal=join(process.env.CODEX_HOME!,"opencodex-journal.json");
const original="# native\nmodel = 'original'\n";
const route='openai_base_url = "http://127.0.0.1:12345/v1"\n';
const get=(p:string)=>existsSync(p)?readFileSync(p,"utf8"):null;
for (const scenario of ["exact","remove-generated-profile","edited-config","edited-profile","already-restored","interrupted-before-record","profile-link","managed-default","edited-default","orphan-default","foreign-home","malformed-journal","edited-route","earlier-route","provider-drift","provider-capabilities","inline-provider","web-search","removed-fields"]) {
  const marked=scenario.endsWith("-default");
  const table='[model_providers.opencodex]\nname = "OpenCodex"\n';
  const injected=marked?route+'[agents]\n# Managed by opencodex: native subagent default\n'+(scenario==="orphan-default"?"# orphan\n":"")+'default_subagent_model = "test"\n'
    :scenario.startsWith("provider-")||scenario==="inline-provider"?route+table
    :scenario==="web-search"?route+'web_search = "disabled"\n':route;
  const baseline=scenario==="removed-fields"?original+'model_provider = "original"\n[profiles.opencodex]\nmodel = "original"\n':original;
  const prepare=()=>{
    for(const p of [config,profile,journal])rmSync(p,{force:true});
    writeFileSync(config,baseline);
    if(scenario!=="remove-generated-profile")writeFileSync(profile,"# original profile\n");
    writeJournal({configContent:baseline,currentStateIsNative:true,owner:{kind:"client",apiKeyId:keyId!}});
    writeFileSync(config,injected);
    writeFileSync(profile,"# generated profile\n");
    if(scenario!=="interrupted-before-record")markJournalInjectedState(injected,get(profile),{
      injectedOpenaiBaseUrl:"http://127.0.0.1:12345/v1",injectedRealtimeWsBaseUrl:null,
      injectedCatalogBinding:null,injectedCatalogPath:null,
      injectedRootWebSearch:scenario==="web-search"?"disabled":null,
      replacedRootWebSearch:scenario==="web-search"?'web_search = "cached" # my preference':null,
      injectedSubagentDefaults:marked?{default_subagent_model:scenario==="edited-default"?"other":"test"}:null,
    });
    if(scenario==="foreign-home"){
      const foreign=JSON.parse(get(journal)!);foreign.opencodexHome=process.env.CODEX_HOME;
      writeFileSync(journal,JSON.stringify(foreign));
    }
    if(scenario==="malformed-journal")writeFileSync(journal,"{");
    if(scenario==="edited-route")writeFileSync(config,injected.replace("12345","43210"));
    if(scenario==="earlier-route"){
      writeFileSync(config,injected.replace("12345","43210"));
      const j=JSON.parse(get(journal)!);j.injectedRootHistory={openai_base_url:["http://127.0.0.1:43210/v1"]};writeFileSync(journal,JSON.stringify(j));
    }
    if(scenario==="provider-drift")writeFileSync(config,injected.replace('name = "OpenCodex"','name = "User"'));
    if(scenario==="provider-capabilities")writeFileSync(config,injected+'capabilities = { cyber_access_programs = true }\n');
    if(scenario==="inline-provider")writeFileSync(config,route+'model_providers = { opencodex = { name = "OpenCodex" } }\n');
    if(scenario==="removed-fields"||scenario==="web-search")writeFileSync(config,injected+'# leave my comment\n');
    if(scenario==="edited-config")writeFileSync(config,injected+"# user edit\n");
    if(scenario==="edited-profile")writeFileSync(profile,"# user profile\n");
    if(scenario==="already-restored")writeFileSync(config,original);
    if(scenario==="profile-link"){
      const target=join(process.env.CODEX_HOME!,"user-profile");
      writeFileSync(target,get(profile)!);rmSync(profile);symlinkSync(target,profile);
    }
  };
  for(const mode of ["plain","preserve","disconnect"]){
    prepare();
    const opts=mode==="disconnect"?{recoverConfigForClient:keyId}:{preserveConfigEdits:mode==="preserve"};
    const expected=restoreJournalState(opts);
    const files=[get(config),get(profile),existsSync(journal)];
    prepare();
    const before=[get(config),get(profile),JSON.parse(scenario==="malformed-journal"?"null":get(journal)!)];
    const flags=mode==="disconnect"?["--recover-client",keyId!]:mode==="preserve"?["--preserve-config-edits"]:[];
    const result=spawnSync(binary!,["internal","restore-codex-journal",...flags,"--json"],{encoding:"utf8"});
    assert.equal(result.status,0,result.stderr);
    const actual=JSON.parse(result.stdout);
    if(expected.recoveryBackupDir){
      const dir=actual.recoveryBackupDir;
      assert.equal(statSync(dir).mode & 0o777,0o700);
      const snapshot=join(dir,"snapshot.json");
      assert.equal(statSync(snapshot).mode & 0o777,0o600);
      const saved=JSON.parse(get(snapshot)!);
      assert.deepEqual([saved.config,saved.profile,saved.journal],before);
      assert.equal(saved.version,1);
      actual.recoveryBackupDir=expected.recoveryBackupDir;
    }
    assert.deepEqual(actual,expected,scenario+" "+mode);
    assert.deepEqual([get(config),get(profile),existsSync(journal)],files,scenario+" "+mode);
  }
}
