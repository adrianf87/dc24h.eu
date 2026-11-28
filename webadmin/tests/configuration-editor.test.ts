import assert from "node:assert/strict";
import {test} from "node:test";
import {configurationChanges, configurationForm, parseConfigurationReview, parseConfigurationValidation,
  parseConfigurationWrite, validSetting} from "../src/lib/configuration-editor.ts";

const revision="a".repeat(64);
const saved={network_max_connections:"128",network_idle_timeout:"120",logging_level:"info",general_language:"us"};
const review={schema:2,maintenance:true,read_only:true,restart_required:true,active_scope:"maintenance_process",
  hub_active_available:false,can_disable_idle_timeout:false,revision,matches_active:true,saved,active:saved};

test("configuration editor accepts only four non-secret settings",()=>{
  assert.deepEqual(parseConfigurationReview({...review,token:"secret",saved:{...saved,password_file:"/secret"}}),review);
  const changes=configurationChanges(saved,{...saved,network_max_connections:"256",general_language:"pl"});
  assert.deepEqual(changes,{network_max_connections:"256",general_language:"pl"});
  assert.equal(configurationForm(revision,changes).toString(),"revision="+revision+"&network_max_connections=256&general_language=pl");
  assert.deepEqual(parseConfigurationValidation({valid:true,written:false,restart_required:true,secret:"none"}),
    {valid:true,written:false,restart_required:true});
  assert.deepEqual(parseConfigurationWrite({written:true,restart_required:true,revision,backup_available:true,secret:"none"}),
    {written:true,restart_required:true,revision,backup_available:true});
  const off = {...saved, network_idle_timeout:"0"};
  assert.deepEqual(parseConfigurationReview({...review, saved:off, matches_active:false}).saved, off);
  assert.equal(configurationForm(revision, configurationChanges(saved, off)).get("network_idle_timeout"), "0");
});

test("configuration editor fails closed on malformed payloads and invalid values",()=>{
  for(const patch of [{schema:1},{revision:"abc"},{maintenance:false},{hub_active_available:true},
    {active_scope:"hub"},{read_only:false},{matches_active:false},{can_disable_idle_timeout:"true"},
    {saved:{...saved,general_language:"de"}},{saved:{network_max_connections:"128"}}]) {
    assert.throws(()=>parseConfigurationReview({...review,...patch}));
  }
  for(const value of ["0","01","-1","65536","70000","1e3"," 100","100\nsecret=1","1&key=3"]) {
    assert.equal(validSetting("network_max_connections",value),false);
  }
  for (const value of ["0", "1", "86400"]) assert.equal(validSetting("network_idle_timeout",value),true);
  for (const value of ["", "00", "-1", "+0", "1.5", "1e3", "86401", "18446744073709551615"])
    assert.equal(validSetting("network_idle_timeout",value),false);
  assert.throws(()=>configurationForm(revision,{}));
  assert.throws(()=>configurationForm(revision,{network_max_connections:"0"}));
  assert.throws(()=>configurationChanges(saved,{...saved,logging_level:"debug"}));
  assert.throws(()=>parseConfigurationValidation({valid:true,written:true,restart_required:true}));
  assert.throws(()=>parseConfigurationWrite({written:false,restart_required:true,revision,backup_available:true}));
  assert.throws(()=>parseConfigurationWrite({written:true,restart_required:true,revision,backup_available:false}));
});
