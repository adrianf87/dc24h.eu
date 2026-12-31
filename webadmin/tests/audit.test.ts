import assert from "node:assert/strict";
import {test} from "node:test";
import {parseAudit, parseAuditEvent} from "../src/lib/audit.ts";
const event={id:"1",occurred_at:10,action:"accounts.create",actor_id:"2",target_kind:"account",target_id:"3",outcome:"succeeded"};
const page=(events:unknown[],next:string|null)=>({maintenance:true,restart_required:true,events,next_after:next});
test("audit pages keep fixed facts and drop secret fields",()=>{
 assert.deepEqual(parseAuditEvent({...event,proof:"secret",reason:"Private"}),event);
 assert.deepEqual(parseAudit(page([{...event,name:"Owner"}],null)),page([event],null));
 const full=Array.from({length:16},(_,index)=>({...event,id:String(index+1)}));
 assert.equal(parseAudit(page(full,"16")).next_after,"16");
 assert.deepEqual(parseAudit(page(full,null)),page(full,null));
 const config = {id:"17",occurred_at:11,action:"configuration.write",actor_id:"2",target_kind:"configuration",target_id:"1",outcome:"started"};
 assert.deepEqual(parseAuditEvent({...config,configuration:"secret"}),config);
 assert.deepEqual(parseAuditEvent({...config,action:"configuration.restore",outcome:"failed"}),
  {...config,action:"configuration.restore",outcome:"failed"});
 const service={id:"18",occurred_at:12,action:"hub.restart",actor_id:"2",target_kind:"service",target_id:"1",outcome:"started"};
 assert.deepEqual(parseAuditEvent({...service,token:"hidden"}),service);
 assert.deepEqual(parseAuditEvent({...service,action:"hub.stop",outcome:"failed"}),{...service,action:"hub.stop",outcome:"failed"});
});
test("malformed audit pages and unknown actions fail closed",()=>{
 for(const patch of [{id:"01"},{id:"9223372036854775808"},{occurred_at:-1},{occurred_at:253402300800},
  {action:"users.kick",target_kind:"session"},{action:"users.mute",target_kind:"session"},
  {target_kind:"ip"},{outcome:"refused"},{actor_id:2},{action:"configuration.write"},{action:"bans.create"},{target_kind:"ban"}]) {
  assert.throws(()=>parseAuditEvent({...event,...patch}));
 }
 for (const patch of [{target_id:"2"},{action:"accounts.create"},{outcome:"unknown"},{target_kind:"account"}]) {
  assert.throws(()=>parseAuditEvent({...event,action:"configuration.write",target_kind:"configuration",target_id:"1",outcome:"started",...patch}));
 }
 for (const patch of [{target_id:"2"},{action:"configuration.write"},{outcome:"unknown"},{target_kind:"configuration"}]) {
  assert.throws(()=>parseAuditEvent({...event,action:"hub.start",target_kind:"service",target_id:"1",outcome:"started",...patch}));
 }
 assert.throws(()=>parseAudit(page([event,{...event,id:"1"}],null)));
 assert.throws(()=>parseAudit(page([event],"1")));
 assert.throws(()=>parseAudit({...page([event],null),maintenance:false}));
 assert.throws(()=>parseAudit({...page([event],null),restart_required:false}));
});
test("audit pages advance from their requested cursor without rounding IDs", () => {
  const after = "9007199254740992";
  const next = { ...event, id: "9007199254740993" };
  assert.deepEqual(parseAudit(page([next], null), after), page([next], null));
  assert.deepEqual(parseAudit(page([], null), after), page([], null));
  assert.throws(() => parseAudit(page([next], null), next.id));
  assert.throws(() => parseAudit(page([event, next], null), after));
});
