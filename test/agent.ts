import assert from "node:assert/strict";
import {readdirSync} from "node:fs";
import {dirname} from "node:path";
import {createInterface} from "node:readline/promises";
import {createServer} from "node:http";
import {BACKGROUND_CONTEXT as base,Workspace,withAbortSignal,type IdOf,type JsonValue} from "@earendil-works/pi-roam/v1";
import {placedLocation} from "@earendil-works/pi-roam/v1/server/environments";
import {Things,ServerCommands} from "@earendil-works/pi-roam/v1/server";
import {builtInPlugin,owner,TEST_MODEL_PROVIDER,testHarness,testServer,type TestHarness,person} from "@earendil-works/pi-roam/v1/testing";
import {fauxAssistantMessage,fauxText,fauxToolCall} from "@earendil-works/pi-roam/v1/worker";

import {Vault} from "../contract.ts";
import {profile,type Review,type View,type Action} from "../adapter.ts";
const input=profile(process.argv[3]!);

const mode=process.argv[2],interactive=mode==="ui";
const ctx=withAbortSignal(AbortSignal.timeout(2700000),base);
const root=process.cwd();
if(process.env.PI_ROAM_VAULT_PLUGIN)assert.equal(root,process.env.PI_ROAM_VAULT_PLUGIN);
const keep=new Set(["sessions","commands","preferences","environments","files","sign-in","harness",
 "mentions","providers","secrets","auth","tools","runner",...(interactive?["chrome","things","control","translations","transcript","layout","home","coding"]:[])]);
const leaveOut=readdirSync(dirname(builtInPlugin("tools")),{withFileTypes:true})
 .filter(d=>d.isDirectory()&&!keep.has(d.name)).map(d=>d.name);
const t=await testServer({plugins:[root,TEST_MODEL_PROVIDER],leaveOut},ctx);
console.log("Disposable Roam on 127.0.0.1 port",t.port);
let h:TestHarness|undefined;
const cli=createInterface({input:process.stdin,output:process.stdout});
let redirect:ReturnType<typeof createServer>|undefined;
try{
 const principal=await owner(t,ctx);
 const pi=await t.host.root(async c=>(await c.get(Things,{})).pi({},c),ctx);
 const machine=await t.host.root(async c=>{
   const place=await c.get(Workspace,{workspace:pi});
   const make=(profile:typeof input)=>place.makeThing!({kind:Vault.name,name:"AI Vault · "+input.project,input:profile},c);
   await assert.rejects(make({...input,mounts:["/forbidden"]}));
   return (await make(input)).thing as IdOf<typeof Vault>;
 },ctx,{principal});
 const admin=await person(t,{name:"Test administrator",role:"admin",in:[pi]},ctx);
 await t.host.root(async c=>{
   const ref=await c.get(Vault.contract,{workspace:pi,thing:machine});
   await assert.rejects(ref.activity!({},c),/Vault request refused/);
   await assert.rejects(ref.terminalIO!({id:"a".repeat(32),input:"",cursor:0,rows:24,cols:90},c),/Vault request refused/);
   await assert.rejects(ref.inspect!({},c),/Vault request refused/);
   for(const op of ["pull","desktop","agent","command","adopt","profile","fork","forget","terminal","finish-terminal","discard-terminal"] as const)await assert.rejects(ref.review!({op,input:""},c),/Vault request refused/);
 },ctx,{principal:admin});
 await t.host.root(async c=>{
   const ref=await c.get(Vault.contract,{workspace:pi,thing:machine});
   const data=JSON.parse(await ref.activity!({},c));
   assert.deepEqual(Object.keys(data),["activity"]);
   assert.ok(Array.isArray(data.activity));
 },ctx,{principal});
 const location=await t.host.root(c=>placedLocation(pi,{machine,folder:"/workspace"},c),ctx);
 const harness=h=await testHarness(t,{plugins:[root,builtInPlugin("environments"),builtInPlugin("tools")],location},ctx);
 const held=await harness.held(machine,a=>a.granted.has("work"),withAbortSignal(AbortSignal.timeout(8000),ctx));
 assert.ok(!held.granted.has("manage")); assert.ok(held.granted.has("project"),"Missing project grant");
 console.log("PASS • native machine, placement, Work, mount rejection and non-owner refusal");
 async function tool(name:string,args:Record<string,JsonValue>,fail?:boolean){
   harness.respond([fauxAssistantMessage([fauxToolCall(name,args)],{stopReason:"toolUse"}),fauxAssistantMessage([fauxText("Finished.")])]);
   const n=harness.results().length;
   assert.equal((await harness.ask("Work on the registered source project.",ctx)).status,"done");
   const r=harness.results().at(-1)!;
   assert.equal(harness.results().length,n+1);
   assert.equal(r.tool,name);
   assert.match(harness.sections().get("machine")??"",/AI Vault.*\/workspace/);
   if(fail!==undefined&&r.isError!==fail)console.log("Unexpected tool result",name,r.text.replace(/\/Users\S*|\/Volumes\S*/g,"[path]").slice(0,160));
   if(fail!==undefined)assert.equal(r.isError,fail);
   if(r.isError)assert.doesNotMatch(r.text,/Darwin|Linux|\/Users|\/Volumes|child_process|private-key|AI_VAULT/);
   return {failed:r.isError,text:r.text};
 }
    if(interactive){
      const command=(await t.host.registry(ServerCommands,ctx)).value.get("owner-link")!;
      const url=await command.run(ctx);
      assert.ok(typeof url==="string" && url.startsWith("http://127.0.0.1:"+t.port+"/"));
      const route="/"+crypto.randomUUID();
      redirect=createServer((req,res)=>{
        if(req.url!==route||req.method!=="GET"||req.headers.host!=="127.0.0.1:"+port){res.writeHead(404).end();return;}
        res.writeHead(302,{Location:url as string,"Cache-Control":"no-store"}).end();
        redirect?.close();
      });
      await new Promise<void>(done=>redirect!.listen(0,"127.0.0.1",done));
      const addr=redirect.address();if(!addr||typeof addr==="string")throw Error();
      const port=addr.port;
      console.log("One-time local test sign-in http://127.0.0.1:"+port+route);
      console.log("Owner Settings http://127.0.0.1:"+t.port+"/w/"+pi+"/-/~settings?app=pi.coding.app");
    }


 let terminalId="",terminalCursor=0;
 let ticket:Review|undefined,prior:Review|undefined;
 const request=async(line:string)=>{
  const [cmd,arg]=line.split(" ");
  if(cmd==="second"){
    const second=await testHarness(t,{plugins:[root,builtInPlugin("environments"),builtInPlugin("tools")],location},ctx);
    try{
      assert.notEqual(second.session,harness.session);
      await second.held(machine,a=>a.granted.has("work"),withAbortSignal(AbortSignal.timeout(8000),ctx));
      second.respond([fauxAssistantMessage([fauxToolCall("read",{path:"README.md"})],{stopReason:"toolUse"}),fauxAssistantMessage([fauxText("Finished.")])]);
      assert.equal((await second.ask("Read the registered project.",ctx)).status,"done");
      const denied=second.results().at(-1)!;
      assert.equal(denied.tool,"read");assert.equal(denied.isError,true);
      assert.doesNotMatch(denied.text,/\/Users|\/Volumes|child_process/);
      console.log("PASS • second session with Work could not read the bound project");
    }finally{await second.close(base);}

    return;
  }
  if(line.startsWith("{")){
   const q=JSON.parse(line);
   const r=await tool(q.tool,q.args,q.fail);
   console.log(JSON.stringify({failed:r.failed,text:r.text.slice(0,3300)}));return;
  }
  await t.host.root(async c=>{
    const ref=await c.get(Vault.contract,{workspace:pi,thing:machine});
    if(cmd==="activity"){
      const value=JSON.parse(await ref.activity!({},c));
      assert.deepEqual(Object.keys(value),["activity"]);assert.ok(Array.isArray(value.activity));
      console.log("Matched Vault logs",value.activity.length,JSON.stringify(value.activity[0]??{}).slice(0,700));
    }else if(cmd==="status"){
      const v=JSON.parse(await ref.inspect!({},c)) as View;
      console.log(JSON.stringify({...v,events:v.events.slice(0,4),activity:v.activity?.slice(0,3)}));
     }else if(cmd==="io"&&!interactive){
      const r=JSON.parse(await ref.terminalIO!({id:terminalId,cursor:terminalCursor,input:JSON.parse(line.slice(3)),rows:24,cols:90},c));
      terminalCursor=r.cursor;console.log(JSON.stringify(r));
    }else if(cmd==="review"&&!interactive){
      const r=await ref.review!({op:arg as Action,input:line.split(" ").slice(2).join(" ")},c);
      ticket=JSON.parse(r) as Review;
      console.log(ticket.op,ticket.body.slice(0,6000));
    }else if((cmd==="approve"||cmd==="cancel")&&!interactive){
      assert.ok(ticket);
      const {op,token}=ticket;prior=ticket;ticket=undefined;
      const v=JSON.parse(await ref.decide!({op,token,approve:cmd==="approve"},c)) as View;
      if(v.terminal&&v.terminal.id!==terminalId){terminalId=v.terminal.id;terminalCursor=0}
      console.log(op,cmd,v.state,v.review??"",v.events[0]?.label);
    }else if(cmd==="replay"&&!interactive){
      assert.ok(prior);const {op,token}=prior;
      await assert.rejects(ref.decide!({op,token,approve:true},c));
      console.log("PASS • replay refused");
    }else throw Error("Unsupported command");
  },ctx,{principal});
 };
 for(;;){
   const line=await cli.question("vault > ",{signal:ctx.abortSignal});
   if(line==="quit")break;
   try{await request(line)}catch(e){console.log("Request failed",String(e).slice(0,190))}
 }
 console.log("Harness errors",harness.errors.length);
}finally{
 cli?.close();redirect?.close();
 try{await h?.close(base);}finally{await t.close(base);}
 console.log("Closed disposable session and server");
}
