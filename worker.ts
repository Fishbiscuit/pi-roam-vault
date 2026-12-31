import {obj,str,contribute,defineFacet,type Context} from "@earendil-works/pi-roam/v1";
import type {ExecutionEnv} from "@earendil-works/pi-roam/v1/worker";
import {MachineEnvs} from "@earendil-works/pi-roam/v1/worker/environments";
import {defineTool,thingHarness,type HeldThing} from "@earendil-works/pi-roam/v1/worker/harness";
import {Vault,vault} from "./contract.ts";
import {deny,exact,pathOf,workspace} from "./adapter.ts";
const refused=async():Promise<never>=>deny();
const ok=<T>(value:T)=>({ok:true as const,value});
// Only an environment we constructed can dispatch a chat request. Never
// give a conversation on another machine a generic process or shell call.
const routes=new WeakMap<object,(message:string,c:Context)=>Promise<string>>();
export async function routeGuest(env:object|undefined,message:string,c:Context){
 const route=env&&routes.get(env);
 if(!route)throw Error("Select AI Vault and /workspace for this conversation.");
 return route(message,c);
}
export function files(current:()=>HeldThing<typeof Vault>){
 const allowed=()=>{const h=current();if(h.ref.state.value.kind!=="live" || !h.ref.granted.has("work") ||
     !h.ref.granted.has("project"))deny();return h.ref;};
 async function request(op:"read"|"write"|"list"|"test"|"blocked",c:Context,path="",text=""){
    const ref=allowed();if(!ref.tool)deny();
    return JSON.parse(await ref.tool({op,path,text},c));
 }
 async function tool(op:"read"|"write"|"list"|"test"|"blocked",c:Context,path="",text=""){
    const result=await request(op,c,path,text);
    if(result.pending==="guest task")throw Error("AI Vault owner approval required in Machines. After confirmation use vault result.");
    if(result.pending)throw Error("AI Vault owner approval required for "+result.pending+". Retry the same request after approval in Machines.");
    return result;
 }
 async function read(p:string,c:Context){
   const name=pathOf(p);
   const result=await tool("read",c,name);
   if(typeof result.text!=="string")deny();
   return result.text as string;
 }
 async function list(p:string,c:Context){
   const folder=pathOf(p,true),prefix=folder?folder+"/":"";
   const paths:string[]=(await tool("list",c)).paths;
   const rows=new Map<string,"directory"|"file">();
   for(const full of paths){
    if(!full.startsWith(prefix))continue;
    const name=full.slice(prefix.length).split("/")[0]!;
    rows.set(name,prefix+name===full?"file":"directory");
   }
   return Array.from(rows,([name,kind])=>({name,kind,path:workspace+"/"+prefix+name,size:0,mtimeMs:0}));
 }
 const meta=(p:string,s:string)=>({name:p.split("/").at(-1)!,kind:"file" as const,path:exact(p),size:new TextEncoder().encode(s).length,mtimeMs:0});
 const env:ExecutionEnv={
   id:"ai-vault",cwd:workspace,absolutePath:async p=>ok(exact(p)),canonicalPath:async p=>ok(exact(p)),
   joinPath:async parts=>ok(exact(parts.join("/"))),exists:async(p,c)=>{
     const name=pathOf(p,true);const files:string[]=(await tool("list",c)).paths;
     return ok(!name||files.some(f=>f===name||f.startsWith(name+"/")));
   },
   fileInfo:async(p,c)=>{
     const name=pathOf(p,true);const paths:string[]=(await tool("list",c)).paths;
     if(!name||paths.some(f=>f.startsWith(name+"/")))return ok({kind:"directory" as const,name:name.split("/").at(-1)||"workspace",path:exact(p),mtimeMs:0,size:0});
     return ok(meta(p,await read(p,c)));
   },
   readTextFile:async(p,c)=>ok(await read(p,c)),
   openBinaryReader:async(p,_,c)=>{
     const line=await read(p,c),bytes=new TextEncoder().encode(line),n=bytes.length;
     let closed=false;
     const offsets=[0];
     for(let i=0;i<n;i++)if(bytes[i]===10)offsets.push(i+1);
     function check(){if(closed)deny();allowed();}
     return ok({
       info:async()=>{check();return ok(meta(p,line));},
       read:async(offset,count)=>{check();if(offset<0||count<0)deny();return ok(bytes.slice(offset,offset+count));},
       scanLines:async({startLine,endLine})=>{
         check();
         if(!Number.isSafeInteger(startLine)||startLine<0)deny();
         const start=offsets[startLine]??n;
         const stop=Math.min(endLine??offsets.length,offsets.length);
         const end=stop<=startLine?start:stop<offsets.length?offsets[stop]!-1:n;
         const firstLineEnd=Math.min(end,(offsets[startLine+1]??(n+1))-1);
         const lastLineStart=Math.max(start,offsets[stop-1]??start);
         return ok({newlines:offsets.length-1,start,end,firstLineEnd,lastLineStart,selectedBytes:end-start,firstLineBytes:firstLineEnd-start});
       },close:async()=>{closed=true;}
     });
   },
   writeFile:async(p,s,c)=>{
     if(typeof s!=="string")deny();
     if(!(await tool("write",c,pathOf(p),s)).ok)deny();
     return ok(undefined);
   },
   listDir:async(p,c)=>ok(await list(p,c)),openDirReader:async(p,c)=>{
     const entries=await list(p,c);let sent=false;
     return ok({next:async()=>{const page=sent?[]:entries;sent=true;return ok({entries:page,done:true})},close:async()=>{sent=true}});
   },readBinaryFile:refused,readTextLines:refused,openTextLineReader:refused,
   appendFile:refused,truncateFile:refused,flushFile:refused,flushDir:refused,renameFile:refused,watch:refused,
   createDir:refused,createTempDir:refused,createTempFile:refused,remove:refused,exec:async(command,options,c)=>{
     if(typeof command!=="string"||options?.cwd!==workspace||!options.onOutput||options.timeout!==undefined||Object.keys(options.env??{}).length!==0||command.length>4016)deny();
     if(command==="vault files"){
       const r=await tool("list",c);options.onOutput(r.paths.join("\n")+"\nTest: vault test\nUse vault agent <task> or vault exec <command> when enabled. Ask the owner to review in Machines, then use vault result. Follow-up tasks resume the same guest conversation until it ends.\n",c,{stream:"stdout"});
       return ok({exitCode:0});
     }
     const result=await tool("test",c,"",command);
     options.onOutput(result.text,c,{stream:"stdout"});
     return ok({exitCode:result.code});
   },cleanup:async()=>{}
 };
 routes.set(env,async(message,c)=>{
   const task=message.trim();
   if(!task||task.length>4000||/[\x00-\x08\x0b-\x1f\x7f]/.test(task))deny();
   const action=task.toLowerCase();
   const connect=action==="connect";
   const command=/^(vault )?test$/.test(action)?"vault test":/^(vault )?result$/.test(action)?"vault result":"vault agent "+task;
   const answer=connect?await request("list",c):await request("test",c,"",command);
   if(answer.pending==="session")return "Waiting for access. In Global Settings, open AI Vault and choose Allow session. Then send your task here.";
   if(answer.pending==="guest task")return "Waiting for approval. In AI Vault, choose Run Pi agent and review the task. When it finishes, send Result here.";
   if(answer.pending)deny();
   if(connect){
     if(!Array.isArray(answer.paths))deny();
     return "Connected to AI Vault. "+answer.paths.length+" files in the guest project.";
   }
   if(!Number.isInteger(answer.code)||typeof answer.text!=="string")deny();
   if(command==="vault result" && answer.code===0){
     let receipt;
     try{receipt=JSON.parse(answer.text);}catch{/* Guest commands can also return plain text. */}
     if(receipt?.engine==="Pi coding agent" && typeof receipt.summary==="string" && Array.isArray(receipt.tools))
       return receipt.summary+"\n\nPi in Ubuntu · "+receipt.tools.length+" tool calls";
   }
   return (command==="vault test"?"Guest tests":"Guest task")+" · exit "+answer.code+"\n\n"+answer.text;
 });
 return env;
}
import {registerNativeChatWorker} from "./native-chat.worker.ts";
export default defineFacet((host,self)=>{
 registerNativeChatWorker(self);
 let held:readonly HeldThing<typeof Vault>[]=[];
 thingHarness(self,Vault,things=>{
   held=things;
   if(!things.some(h=>h.granted.has("work")&&h.granted.has("project")))return {};
   return {tools:[defineTool({
     name:"vault_project",direct:true,scope:"main",
     description:"Send a message to Pi in the selected AI Vault guest. Connect requests access. Result retrieves approved output. Test runs the enrolled suite. All other text is a coding task requiring owner review.",
     parameters:obj({message:str({min:1,max:4000})}),
     execute:async({message},api,c)=>{
       const text=await routeGuest(api.env,message,c);
       return {output:[{type:"text" as const,text}]};
     }
   })]};
 });
 contribute(host,vault.id("envs"),part=>part.contribute(MachineEnvs,[{
   kind:Vault.name,process:refused,fetch:refused,uploads:refused,
   async env(machine,where,location){
     if(location.machine!==machine || location.folder!==workspace)deny();
     return files(()=>held.find(h=>h.thing===machine && h.workspace===where)??deny());
   }
 }]));
});
