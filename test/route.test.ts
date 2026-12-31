import assert from "node:assert/strict";
import test from "node:test";
import {files,routeGuest} from "../worker.ts";
function setup(){
 const calls:any[]=[];
 const grants=new Set(["work","project"]);
 let reply:unknown;
 const env=files(()=>({ref:{state:{value:{kind:"live"}},granted:grants,tool:async(q:any)=>{calls.push(q);return JSON.stringify(reply);}}} as any));
 return {calls,grants,run:(text:string,r:unknown)=>{reply=r;return routeGuest(env,text,{} as any)}};
}
test("Chat requires a Vault environment and both current grants",async()=>{
 const {run,grants,calls}=setup();
 await assert.rejects(routeGuest({},"Test",{} as any));
 await assert.rejects(run("a\0b",{}));
 grants.delete("work");await assert.rejects(run("Connect",{}));
 grants.add("work");grants.delete("project");await assert.rejects(run("Test",{}));
 assert.equal(calls.length,0);
});
test("Chat distinguishes requests from approval, never dispatches raw commands",async()=>{
 const {run,calls}=setup();
 assert.match(await run("Connect",{pending:"session"}),/Allow session/);
 assert.match(await run("Connect",{paths:["a","b"]}),/2 files/);
 assert.match(await run("vault exec ls",{pending:"guest task"}),/Run Pi agent/);
 assert.deepEqual(calls.at(-1),{op:"test",path:"",text:"vault agent vault exec ls"});
 await assert.rejects(run("Test",{pending:"other"}));
});
test("Chat shows the guest summary and preserves failed test output",async()=>{
 const {run,calls}=setup();
 const answer={code:0,text:JSON.stringify({engine:"Pi coding agent",summary:"Done",tools:[{},{}]})};
 assert.equal(await run("Result",answer),"Done\n\nPi in Ubuntu · 2 tool calls");
 assert.equal(calls.at(-1).text,"vault result");
 assert.match(await run("VAULT TEST",{code:1,text:"example failed"}),/exit 1\n\nexample failed/);
 assert.equal(calls.at(-1).text,"vault test");
});
