import {int,admin,arr,bool,viewer,lit,method,obj,oneOf,str} from "@earendil-works/pi-roam/v1";
import {Machine} from "@earendil-works/pi-roam/v1/environments";
import {vaultPlugin as vault} from "./plugin.ts";
import {actions} from "./adapter.ts";
export {vault};
export const messages=vault.messages({en:{localTitle:"Vault Local",title:"AI Vault",manage:"Manage AI Vault",project:"Request project access"}});
const operation=oneOf(...actions);
const response=str({max:12582912});
export const Vault=vault.thing("machine",{
 version:5,implements:Machine,make:{atLeast:admin,for:"people"},
 input:obj({project:str({min:1,max:31}),mode:lit("copy"),folder:lit("/workspace"),mounts:arr(str(),{max:0})}),
 state:{revision:int()},
 methods:{
   terminalIO:method(obj({id:str({min:32,max:32}),input:str({max:2048}),cursor:int(),rows:int(),cols:int()}),response),
   activity:method(obj({}),response),inspect:method(obj({}),response),review:method(obj({op:operation,input:str({max:4000})}),response),
   decide:method(obj({op:operation,token:str({min:36,max:36}),approve:bool()}),response),
   tool:method(obj({op:oneOf("read","write","list","test","blocked"),path:str({max:550}),text:str({max:1048576})}),response)
 },
 ticks:{
   manage:{for:"people",atLeast:admin,label:messages.message("manage"),gives:["revision","activity","inspect","review","decide","terminalIO"]},
   project:{for:"agents",atLeast:viewer,label:messages.message("project"),gives:["tool"]}
 }
});
