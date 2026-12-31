import {execFile} from "node:child_process";
import {readFileSync,writeFileSync,mkdirSync,lstatSync,realpathSync} from "node:fs";
import {join} from "node:path";
import {homedir} from "node:os";
import {createHash} from "node:crypto";
import {int,callerKeyOf,contribute,defineFacet,forbidden,type Ctx,type PiRoamPrincipal,type PersonId} from "@earendil-works/pi-roam/v1";
import {OwnerAccess,thingServer} from "@earendil-works/pi-roam/v1/server";
import {MachineHosts,machineGone,machineStatus} from "@earendil-works/pi-roam/v1/server/environments";
import {Vault,vault} from "./contract.ts";
import {connector} from "./environment.ts";
import {controller} from "./control.ts";
import {deny,refusal} from "./adapter.ts";
const home=process.env.PI_ROAM_VAULT_HOME??join(homedir(),".config","pi-roam-vault");
const python=process.env.PI_ROAM_VAULT_PYTHON??"/usr/bin/python3";
const script=join(process.env.PI_ROAM_VAULT_PLUGIN??home,"backend","broker.py");
function binding(machine:string){
 if(realpathSync(home)!==home||(lstatSync(home).mode&0o077)!==0)deny();
 const d=join(home,"bindings");
 mkdirSync(d,{mode:0o700,recursive:true});if(realpathSync(d)!==d||(lstatSync(d).mode&0o077)!==0)deny();
 return join(d,createHash("sha256").update(machine).digest("hex"));
}
function rpc(alias:string,params:Record<string,unknown>,config?:string):Promise<any>{
 return new Promise((resolve,reject)=>{
   const fail=()=>reject(Error(refusal));
   // The upstream Linux setup and upgrade can include a full package and image build.
   const maintenance=params.op==="desktop"&&["linux/setup","linux/upgrade"].includes(String(params.action));
   const child=execFile(python,["-I","-B",script],{cwd:home,env:{PATH:"/usr/bin:/bin",PI_ROAM_VAULT_HOME:home},
      timeout:maintenance?3600000:360000,maxBuffer:12*1024*1024,encoding:"utf8"},(error,out)=>{
    if(error)return fail();
    try{resolve(JSON.parse(out))}catch{fail()}
   });
   child.stdin!.on("error",fail);child.stdin!.end(JSON.stringify({...params,alias,config}));
 });
}
async function owner(person:PersonId|undefined,c:Ctx<PiRoamPrincipal>){
 if(person && (await c.get(OwnerAccess,{callerKey:callerKeyOf({kind:"person",person})})).owner.value===true)return person;
 throw forbidden(refusal);
}
const Revision=vault.thingValue(Vault,"revision",{version:1,schema:int(),empty:0});
import {registerNativeChatServer} from "./native-chat.server.ts";
export default defineFacet((host,self)=>{
 registerNativeChatServer(host,self);
 const controllers=new Map<string,ReturnType<typeof controller>>();
 const active=new Map<string,string>();
 const busy=new Set<string>();
 const snapshots=new Map<string,Promise<string>>();
 function load(machine:string){
   let api=controllers.get(machine);if(api)return api;
   const file=binding(machine),stat=lstatSync(file);
   if(!stat.isFile()||stat.nlink!==1||stat.mode&0o077)deny();
   const {alias,config}=JSON.parse(readFileSync(file,"utf8"));
   if(!alias||!config||active.has(alias)&&active.get(alias)!==machine)deny();
   active.set(alias,machine);
   api=controller(async params=>{const {config:_,...rest}=await rpc(alias,params,config);return rest});
   controllers.set(machine,api);return api;
 }
 contribute(host,vault.id("connector"),self=>self.contribute(MachineHosts,connector));
 thingServer(host,Vault,{
  values:[Revision],policy:{restrict:{}},
  making:async({by,input,thing},c)=>{
    await owner(by.kind==="person"?by.person:undefined,c);
    if(input.mode!=="copy"||input.mounts.length||input.folder!=="/workspace"||!(/^[a-z][a-z0-9-]{0,30}$/).test(input.project))throw forbidden(refusal);
    try{
     const alias=input.project;
     if(active.has(alias))deny();
     const {config}=await rpc(alias,{op:"info"});
     if(active.has(alias))deny();
     writeFileSync(binding(thing),JSON.stringify({alias,config}),{mode:0o600,flag:"wx"});
     load(thing);
    }catch{throw forbidden(refusal)}
  },
  implement:({caller,thing,self})=>{
    const revision=Revision.at(self,thing);
    const person=(c:Ctx<PiRoamPrincipal>)=>owner(caller.kind==="person"?caller.person:undefined,c);
    async function run(f:(api:ReturnType<typeof controller>)=>Promise<unknown>){
     if(busy.has(thing))throw forbidden(refusal);
     busy.add(thing);
     try{return JSON.stringify(await f(load(thing)))}catch{throw forbidden(refusal)}finally{busy.delete(thing)}
    }
    return {revision:()=>revision.value,status:machineStatus(self,thing),
     activity:async(_,c)=>{
       await person(c);
       const current=snapshots.get(thing);if(current)return current;
       const read=Promise.resolve().then(()=>load(thing).activity()).then(v=>JSON.stringify({activity:v.activity}))
          .catch(()=>{throw forbidden(refusal)}).finally(()=>snapshots.delete(thing));
       snapshots.set(thing,read);return read;
     },
     terminalIO:async(q,c)=>{const id=await person(c);return run(api=>api.terminalIO(id,q))},
     inspect:async(_,c)=>{await person(c);return run(api=>api.view())},
     review:async({op,input},c)=>{const id=await person(c);return run(api=>api.review(id,op,input))},
     decide:async(r,c)=>{const id=await person(c);return run(api=>api.decide(id,r))},
     tool:async(q,c)=>{
       if(caller.kind!=="agent")throw forbidden(refusal);
       try{return await run(async api=>{
         const id=api.owner();
         if(id)try{await owner(id as PersonId,c)}catch{await api.close();deny()}
         return api.tool(caller.session,q);
       })}finally{await revision.update(n=>n+1,c)}
     }};
  },
  deleted:async(thing,c)=>{
    await controllers.get(thing)?.close();controllers.delete(thing);
    for(const [alias,id] of active)if(thing===id)active.delete(alias);
    await machineGone(thing,c);
  }
 });
});
