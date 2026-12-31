import assert from "node:assert/strict";
import test from "node:test";
import {controller} from "../control.ts";
import {deny,type Action} from "../adapter.ts";
async function setup(){
 const state={now:1000,boot:"A",turns:[] as string[],forgotten:[] as string[],bad:false,fail:false};
 const run=controller(async q=>{
   if(q.op==="info")return {state:"Running",agentMode:"provider",agentReady:true};
   if(q.op==="identify")return {boot:state.boot};
   if(q.boot!==state.boot)deny();
   if(q.op==="jobPlan")return {body:"Task",key:"job"};
   if(q.op==="job"){
     state.turns.push(String(q.conversation));
     return {turn:state.bad?0:q.turn,continued:Number(q.turn)>1,code:state.fail?1:0,network:"guest",text:"answer"};
   }
   if(q.op==="forget"){state.forgotten.push(String(q.conversation));return {forgotten:true}}
   return deny();
 },()=>state.now);
 const act=async (op:Action,input="")=>{
   const ticket=await run.review("owner",op,input);
   return run.decide("owner",{...ticket,approve:true});
 };
 const bind=async()=>{await run.tool("session",{op:"list"});await act("connect")};
 const ask=async()=>run.tool("session",{op:"test",text:"vault agent fix"});
 await bind();
 return {state,run,act,bind,ask};
}
test("each turn needs review and only one session can use its transcript",async()=>{
 const {state,run,act,ask}=await setup();
 await ask();await act("agent","fix");
 await assert.rejects(run.tool("other",{op:"test",text:"vault agent fix"}));
 await assert.rejects(run.review("owner","agent","fix"));
 await ask();assert.equal(state.turns.length,1);
 const view=await act("agent","fix");
 assert.equal(view.conversation?.turn,2);
 assert.match(state.turns[0]!,/^[0-9a-f]{32}$/);
 assert.equal(state.turns[0],state.turns[1]);
 assert.ok(!JSON.stringify(view).includes(state.turns[0]!));
 const ticket=await run.review("owner","forget");
 await assert.rejects(run.decide("wrong",{...ticket,approve:true}));
 await run.decide("owner",{...ticket,approve:true});
 await assert.rejects(run.decide("owner",{...ticket,approve:true}));
 await assert.rejects(run.tool("session",{op:"test",text:"vault result"}));
 assert.deepEqual(state.forgotten,[state.turns[0]]);
});
test("owner prompts cannot leak into a session or cross revocation",async()=>{
 const {state,act,bind,ask}=await setup();await act("agent","private");
 await assert.rejects(ask());await act("revoke");await bind();await ask();await act("agent","fix");
 assert.notEqual(state.turns[0],state.turns[1]);
 assert.deepEqual(state.forgotten,[state.turns[0]]);
});
test("next request after expiry retires conversation and cancels pending turn",async()=>{
 const {state,run,act}=await setup();await act("agent","a");
 const t=await run.review("owner","agent","b");
 state.now+=1800001;
 await assert.rejects(run.decide("owner",{...t,approve:true}));
 assert.equal((await run.view()).conversation,undefined);
 assert.deepEqual(state.forgotten,state.turns);
});
test("forged continuation and nonzero exit retire history",async()=>{
 for(const bad of [true,false]){
   const {state,run,act}=await setup();
   await act("agent","a");state.bad=bad;state.fail=!bad;
   if(bad)await assert.rejects(act("agent","b"));else await act("agent","b");
   assert.equal((await run.view()).conversation,undefined);
   assert.deepEqual(state.forgotten,[state.turns[0]]);
 }
});
test("different guest boot cannot use a prepared continuation",async()=>{
 const {state,run,act}=await setup();
 await act("agent","a");const t=await run.review("owner","agent","b");
 state.boot="B";await assert.rejects(run.decide("owner",{...t,approve:true}));
 assert.equal(state.turns.length,1);assert.equal((await run.view()).conversation,undefined);
});
