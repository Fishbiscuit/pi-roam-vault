export const workspace="/workspace",refusal="Vault request refused";
export function deny():never{throw Error(refusal)}
export function pathOf(p:string,root=false){
 if(root&&[".","","/workspace"].includes(p))return "";
 if(p.startsWith("/workspace/"))p=p.slice(11);
 const parts=p.split("/");
 if(!p||p.length>512||parts.length>24||parts.some(x=>!/^[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,95}$/.test(x)||x.endsWith(".")||/^(id_(rsa|ecdsa|ed25519|dsa)|credentials|service-account|node_modules$|__pycache__$|.*\.(pem|p8|p12|key|pfx|tfstate|tfvars|mobileprovision)$)/i.test(x)))deny();
 return p;
}
export function exact(p:string){const r=pathOf(p,true);return r?workspace+"/"+r:workspace;}
export const actions=["start","connect","edit","pull","revoke","stop","lock","probe","reject","agent","command","profile","fork","adopt","desktop","forget","terminal","finish-terminal","discard-terminal"] as const;
export type Action=typeof actions[number];
export type Event={time:number;label:string;blocked:boolean};
export type TerminalInput={id:string;input:string;cursor:number;rows:number;cols:number};
export type TerminalView={id:string;kind:"shell"|"opencode";state:"running"|"exited";network?:string};
export type View={terminal?:TerminalView;conversation?:{turn:number;mode:string};desktopActions?:Array<{id:string;label:string}>;agentReady?:boolean;candidate?:string[];profiles?:Array<{alias:string;mode:string;repairAvailable?:boolean;scope?:"project"|"second"|"shared";vm?:string;title?:string}>;result?:string;telemetry?:{usedMiB:number;totalMiB:number;load:number};agentMode?:string;runtime?:string;commandMode?:string;request?:{op:"agent"|"command";input:string};alias:string;vm:string;state:string;cpus?:number;memoryMiB?:number;diskMiB?:number;capacityMiB?:number;
 test:string;service:string;review?:string;count?:number;changes?:string[];activity?:Array<{
   time:number;where:string;proxy:boolean;status:number;blocked:number;state?:"open"|"ended";endedAt?:number|null;partial?:boolean;
   details?:Array<{time:number;kind:"blocked"|"proxy"|"tool"|"file"|"limit";title:string;detail:string}>;
 }>;
 session?:string;pending?:string;edit?:string;events:Event[];available:Action[];expires?:number;permitted?:string;testCode?:number};
export type Review={token:string;op:Action;body:string};
export type Args={op:string;path?:string;text?:string};
export const profile=(project:string)=>({project,mode:"copy" as const,folder:"/workspace" as const,mounts:[] as string[]});
