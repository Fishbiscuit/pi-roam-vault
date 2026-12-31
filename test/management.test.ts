import test from "node:test";
import assert from "node:assert/strict";
import {controller} from "../control.ts";
import {deny} from "../adapter.ts";

function setup(){
 const vm={state:"Broken",key:"original",runs:0,time:0};
 const control=controller(async q=>{
   if(q.op==="info")return {state:vm.state,desktop:true,desktopActions:["linux/list","keys/list",
     vm.state==="Broken"?"linux/repair-current":"linux/stop-running"].map(id=>({id,label:id}))};
   if(q.op==="managementPlan")return {key:vm.key,body:"Review exact disk"};
   if(q.op==="managementRun"&&q.key===vm.key){vm.runs++;vm.state="Stopped";return {summary:"Disk retained"};}
   if(q.op==="desktop"&&q.action==="keys/list")return {opened:true,inventory:"OpenAI · Missing"};
   return deny();
 },()=>vm.time);
 const plan=()=>control.review("owner","desktop","linux/repair-current");
 return {vm,control,plan};
}
test("Broken project permits inspection and an exact repair but no guest or arbitrary Mac request",async()=>{
 const {vm,control,plan}=setup();
 assert.deepEqual((await control.view()).available,["desktop"]);
 await assert.rejects(control.tool("session",{op:"list"}));
 for(const id of ["","linux/repair-current another","linux/stop-running","key-remove/github"])await assert.rejects(control.review("owner","desktop",id));
 const check=await control.review("owner","desktop","keys/list");
 assert.equal((await control.decide("owner",{...check,approve:true})).result,"OpenAI · Missing");
 const t=await plan();
 assert.equal(t.body,"Review exact disk");
 await assert.rejects(control.decide("other",{...t,approve:true}));
 assert.equal(vm.runs,0);
 const after=await control.decide("owner",{...t,approve:true});
 assert.equal(after.state,"Stopped");assert.equal(after.result,"Disk retained");
 await assert.rejects(control.decide("owner",{...t,approve:true}));
 await assert.rejects(plan());assert.equal(vm.runs,1);
});
test("repair cancellation, expiry and drift consume the approval without acting",async()=>{
 const {vm,control,plan}=setup();
 const cancelled=await plan();await control.decide("owner",{...cancelled,approve:false});
 await assert.rejects(control.decide("owner",{...cancelled,approve:true}));
 const expired=await plan();vm.time+=120001;
 await assert.rejects(control.decide("owner",{...expired,approve:true}));
 const changed=await plan();vm.key="changed";
 await assert.rejects(control.decide("owner",{...changed,approve:true}));
 vm.key="original";await assert.rejects(control.decide("owner",{...changed,approve:true}));
 assert.equal(vm.runs,0);
});
test("fresh copy enrollment is owner scoped, bound to the review and never starts the guest",async()=>{
 let state="Running",key="source-1",runs=0;
 const api=controller(async q=>{
  if(q.op==="info")return {state,alias:"old",desktop:true};
  if(q.op==="forkPlan")return {body:"Review new",key,alias:q.input,vm:"fresh"};
  if(q.op==="forkRun"&&q.key===key&&q.input==="new"){runs++;return {summary:"Enrolled",alias:q.input,vm:"fresh"}}
  return deny();
 });
 const plan=()=>api.review("owner","fork","new");
 await assert.rejects(plan());
 state="Stopped";
 for(const alias of ["old","../copy","-env","other run","a\n",""])await assert.rejects(api.review("owner","fork",alias));
 const stale=await plan();key="source-2";
 await assert.rejects(api.decide("owner",{...stale,approve:true}));
 const p=await plan();
 await assert.rejects(api.decide("other",{...p,approve:true}));
 assert.equal(runs,0);
 const view=await api.decide("owner",{...p,approve:true});
 assert.equal(view.state,"Stopped");assert.equal(view.result,"Enrolled");
 await assert.rejects(api.decide("owner",{...p,approve:true}));
 assert.equal(runs,1);
});
