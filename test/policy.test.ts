import test from "node:test";
import assert from "node:assert/strict";
import {controller} from "../control.ts";
import {pathOf,deny,type Action} from "../adapter.ts";
const edit={op:"write",path:"src/a.py",text:"modified"};
function setup(){
 let clock=1000;
 const vm={state:"Running",boot:"one",writes:0,stages:0,code:0,revision:"r1",reviewed:false};
 const c=controller(async q=>{
   if(q.op==="info")return {...vm,test:"python3 test.py",changes:["src/a.py"]};
   if(q.op==="identify"||q.op==="stopIdentity")return {boot:vm.boot};
   if(q.boot!==vm.boot||vm.state!=="Running")deny();
   switch(q.op){
    case "list":return {paths:["src/a.py"]};
    case "read":return {text:"original"};
    case "test":return {code:vm.code,revision:vm.revision};
    case "propose":return {diff:"patch",key:JSON.stringify([q.text,vm.revision]),path:q.path};
    case "write":vm.writes++;vm.revision+="x";return {};
    case "preview":return {files:[],diff:"",key:vm.revision,revision:vm.revision};
    case "pull":if(q.key!==vm.revision)deny();vm.stages++;vm.reviewed=true;return {};
    case "stop":vm.state="Stopped";return {};
   }
   return deny();
 },()=>clock);
 const review=(op:Action)=>c.review("owner",op);
 async function confirm(op:Action,approve=true){
  const ticket=await review(op);await c.decide("owner",{...ticket,approve});return ticket;
 }
 const tool=(q:{op:string;path?:string;text?:string}=edit)=>c.tool("one",q);
 const run=()=>tool({op:"test",text:"vault test"});
 async function grant(){assert.deepEqual(await tool(),{pending:"session"});await confirm("connect")}
 return {vm,c,advance:(n:number)=>clock+=n,review,confirm,tool,grant,run};
}
test("only relative project paths and the canonical guest root",()=>{
 assert.equal(pathOf("/workspace/src/a.py"),"src/a.py");
 for(const p of ["../x","/Users/a","/workspace/../x","/workspace//a","a\\b",".env","a/.git/config","a/key.pem","x/credentials.json","id_dsa","a//b","a.",".","x\0","a/..","a/..%2f"])assert.throws(()=>pathOf(p));
});
test("no lifecycle action without a live owner ticket",async()=>{
 const {c,review,advance,vm}=setup();
 await assert.rejects(review("pull"));await assert.rejects(review("start"));
 const t=await review("stop");
 await assert.rejects(c.decide("other",{...t,approve:true}));
 await assert.rejects(c.decide("owner",{...t,op:"lock",approve:true}));
 advance(120000);await assert.rejects(c.decide("owner",{...t,approve:true}));
 assert.equal(vm.state,"Running");
});
test("a cancelled session grants no access, and a new boot invalidates a ticket",async()=>{
 const {c,vm,tool,review,confirm}=setup();
 await tool();const t=await confirm("connect",false);
 await assert.rejects(c.decide("owner",{...t,approve:true}));
 const next=await review("connect");vm.boot="two";
 await assert.rejects(c.decide("owner",{...next,approve:true}));
 assert.equal(c.owner(),undefined);
});
test("bound owner and session only, even for read",async()=>{
 const {c,grant,tool,vm}=setup();await grant();
 await assert.rejects(c.tool("other",{op:"read",path:edit.path}));
 await assert.rejects(c.review("other","stop"));
 assert.deepEqual(await tool({op:"read",path:edit.path}),{text:"original"});
 vm.boot="other";await assert.rejects(tool({op:"list"}));
});
test("no shell fragments or test command substitutions",async()=>{
 const {grant,tool}=setup();await grant();
 for(const text of ["vault test; pwd","vault test\n","env","sh -c true","ls /","vault files || uname"])await assert.rejects(tool({op:"test",text}));
});
test("one matching write, no substitution or replay",async()=>{
 const {grant,tool,confirm,c,vm}=setup();await grant();await tool();
 const ticket=await confirm("edit");assert.equal(vm.writes,0);
 await assert.rejects(c.decide("owner",{...ticket,approve:true}));
 await assert.rejects(tool({...edit,text:"different"}));
 await assert.rejects(tool({...edit,path:"b.py"}));
 await tool();assert.deepEqual(await tool(),{pending:"edit"});assert.equal(vm.writes,1);
});
test("stale revision, expired and revoked permits",async()=>{
 const {grant,tool,confirm,advance,vm}=setup();await grant();await tool();await confirm("edit");
 vm.revision="r9";await assert.rejects(tool());advance(120001);
 assert.deepEqual(await tool(),{pending:"edit"});await confirm("edit");await confirm("revoke");
 assert.deepEqual(await tool(),{pending:"session"});assert.equal(vm.writes,0);
});
test("expiry clears the session",async()=>{
 const {grant,advance,tool}=setup();await grant();advance(1800000);
 assert.deepEqual(await tool({op:"list"}),{pending:"session"});
});
test("pull needs passing tests against the exact revision, once",async()=>{
 const {grant,review,run,confirm,c,vm}=setup();await grant();
 vm.code=1;await run();await assert.rejects(review("pull"));
 vm.code=0;await run();const t=await review("pull");vm.revision="new";
 await assert.rejects(c.decide("owner",{...t,approve:true}));await assert.rejects(review("pull"));
 await run();await confirm("pull",false);assert.equal(vm.stages,0);
 await confirm("pull");await assert.rejects(review("pull"));assert.equal(vm.stages,1);
});
test("stopped VM rejects all work and drops the grant",async()=>{
 const {grant,tool,confirm,c}=setup();await grant();await confirm("stop");
 await assert.rejects(tool());await assert.rejects(tool({op:"list"}));assert.equal(c.owner(),undefined);
});
