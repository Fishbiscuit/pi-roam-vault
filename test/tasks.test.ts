import test from "node:test";
import assert from "node:assert/strict";
import {controller} from "../control.ts";
import {deny,type Action} from "../adapter.ts";
function mock(){
 const vm={calls:0,accepted:0,rev:"old",boot:"a",profile:0};
 const run=controller(async q=>{
  if(q.op==="info")return {state:"Running",revision:vm.rev,changes:["src.py"],commandMode:"offline",agentMode:"offline",agentReady:true,profiles:[{alias:"demo",mode:"macos"}]};
  if(q.op==="identify")return {boot:vm.boot};
  if(q.op==="profilePlan")return {title:"Profile",body:"Review",key:"fixed"};
  if(q.op==="profileRun"&&q.key==="fixed"){vm.profile++;return {status:"Done"}}
  if(q.boot!==vm.boot)deny();
  if(q.op==="jobPlan")return {key:vm.rev,body:q.input};
  if(q.op==="job"&&q.key===vm.rev){
    vm.calls++;
    return {turn:q.turn,continued:Number(q.turn)>1,text:"guest output",code:0,network:"loopback",changed:["src.py"],diff:"-a\n+b",key:vm.rev,candidate:{file:"x"},tools:["read","edit"]};
  }
  if(q.op==="adopt"&&q.key===vm.rev){vm.rev="next";vm.accepted++;return {adopted:true}}
  return deny();
 });
 const act=async(op:Action,input="",approve=true)=>{
   const ticket=await run.review("owner",op,input);await run.decide("owner",{...ticket,approve});return ticket;
 };
 const tool=(text:string)=>run.tool("one",{op:"test",text});
 const connect=async()=>{await run.tool("one",{op:"list"});await act("connect")};
 return {run,act,vm,tool,connect};
}
test("guest task request executes only after matching review and result stays session-bound",async()=>{
 const {run,act,vm,tool,connect}=mock();await connect();
 assert.deepEqual(await tool("vault exec echo abc"),{pending:"guest task"});
 await assert.rejects(tool("vault result"));
 await assert.rejects(run.review("owner","command","echo xyz"));
 const ticket=await act("command","echo abc",false);
 assert.equal(vm.calls,0);
 await assert.rejects(run.decide("owner",{...ticket,approve:true}));
 await act("command","echo abc");
 assert.equal(vm.calls,1);assert.equal(vm.accepted,0);
 assert.deepEqual(await tool("vault result"),{text:"guest output",code:0});
 await assert.rejects(run.tool("two",{op:"test",text:"vault result"}));
 assert.deepEqual((await run.view()).candidate,["src.py"]);
 await act("adopt");assert.equal(vm.accepted,1);
 await assert.rejects(run.review("owner","adopt"));
});
test("owner guest command output cannot be read back by the Roam agent",async()=>{
 const {act,tool,connect}=mock();await connect();await act("command","ls");await assert.rejects(tool("vault result"));
});
test("stale execution, wrong owner and stale adoption",async()=>{
 const {run,act,vm,connect}=mock();await connect();
 const t=await run.review("owner","command","ls");
 await assert.rejects(run.decide("stranger",{...t,approve:true}));
 vm.rev="drift";await assert.rejects(run.decide("owner",{...t,approve:true}));
 assert.equal(vm.calls,0);
 await act("command","ls");vm.rev="changed";await assert.rejects(act("adopt"));
 assert.equal(vm.accepted,0);
});
test("offline trial rejects a different prompt and cannot adopt after revocation",async()=>{
 const {run,act,vm,tool,connect}=mock();await connect();
 await assert.rejects(tool("vault agent some other task"));
 await tool("vault agent Run offline compatibility trial");
 await act("agent","Run offline compatibility trial");
 await act("revoke");await assert.rejects(run.review("owner","adopt"));assert.equal(vm.accepted,0);
});
test("profile operations require valid alias and exact action, and reject session crossover",async()=>{
 const {act,run,vm,connect}=mock();
 await assert.rejects(run.review("owner","profile","demo run;pwd"));
 await act("profile","demo run");assert.equal(vm.profile,1);
 await connect();await assert.rejects(run.review("owner","profile","demo run"));
});
