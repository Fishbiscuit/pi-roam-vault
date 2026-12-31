import {deny,pathOf,type Args,type Action,type Event,type View,type TerminalView,type TerminalInput} from "./adapter.ts";
export type Call=(args:Record<string,unknown>)=>Promise<any>;
type Change={path:string;key:string;diff:string;bytes:number;until:number};
export function controller(call:Call,now=Date.now){
 let candidate:{changed:string[];candidate:unknown;diff:string;key:string}|undefined;
 type Dialog={id:string;turn:number;mode:string;source:"session"|"owner";boot:string};
 let dialog:Dialog|undefined;
 const retired:Dialog[]=[];
 function retire(){if(dialog){retired.push(dialog);dialog=undefined}}
 async function flush(){
   while(abandoned.length){
     const t=abandoned.shift()!;
     try{if(!(await call({op:"terminalDiscard",id:t.id,boot:t.boot})).discarded)deny()}
     catch{log("Terminal cleanup unconfirmed · check VM",true)}
   }
   while(retired.length){
     const old=retired.shift()!;
     try{if(!(await call({op:"forget",conversation:old.id,boot:old.boot})).forgotten)deny()}
     catch{log("Conversation closed · guest cleanup unconfirmed",true)}
   }
 }
 async function forget(){
   retire();result="";reply=undefined;await flush();
 }
 type Terminal=TerminalView & {owner:string;boot:string;session:string};
 let terminal:Terminal|undefined;
 const abandoned:Terminal[]=[];
 function retireTerminal(){if(terminal){abandoned.push(terminal);terminal=undefined}}
 async function close(){await discard();clear();await flush()}
 let result="",reply:{text:string;code:number}|undefined;
 let request:{op:"agent"|"command";input:string}|undefined;
 let grant:{session:string;owner:string;boot:string;until:number}|undefined;
 let tested="",pending="", requestUntil=0, edit:Change|undefined,permit:Change|undefined,testCode:number|undefined;
 let ticket:{op:Action;owner:string;token:string;until:number;run:()=>Promise<void>}|undefined;
 const events:Event[]=[];
 function log(label:string,blocked=false){events.unshift({time:now(),label,blocked});events.splice(50)}
 function clear(){retireTerminal();retire();candidate=request=reply=undefined;result="";grant=undefined;pending="";edit=permit=ticket=undefined;testCode=undefined;}
 async function discard(){
   const held=candidate;
   if(!held||!grant)return;
   candidate=undefined;
   try{await call({op:"discard",boot:grant.boot,key:held.key,candidate:held.candidate})}
   catch{log("Review expired · check guest scratch files",true)}
 }
 function expire(){
   if(grant&&now()>=grant.until){clear();log("Session expired",true)}
   if(pending&&now()>=requestUntil){pending="";ticket=undefined}
   if(permit&&now()>=permit.until){permit=undefined;log("Permit expired",true)}
   if(edit&&now()>=edit.until){edit=undefined;ticket=undefined}
 }
 const grantOK=(session:string)=>{expire();if(!grant||grant.session!==session)deny();return grant;};
 async function view():Promise<View>{
   expire();
   await flush();
   const {config,...info}=await call({op:"info"});
   if(info.state!=="Running"&&(grant||pending)){clear();await flush();log("Machine unavailable",true)}
   if(testCode!==undefined&&info.revision!==tested)testCode=undefined;
   const available:Action[]=[];
   if(info.state==="New"||info.state==="Stopped")available.push("start");
   if(info.state==="Stopped"&&info.canLock)available.push("lock");
   if(info.state==="Running"){
    if(terminal){
      available.push("finish-terminal","discard-terminal");
    }else{
    if(pending&&!grant)available.push("connect");
    if(edit&&grant&&!permit)available.push("edit");
    if(edit||permit||pending||candidate||request)available.push("reject");
    if(grant&&!edit&&!permit){
      if(candidate)available.push("adopt");
      else {
        if(!request&&!dialog&&["offline","network"].includes(info.commandMode))available.push("terminal");
        if(info.agentReady&&(!request||request.op==="agent")&&(!dialog||dialog.turn<(dialog.mode==="offline"?2:32)))available.push("agent");
        if(dialog&&!request)available.push("forget");
        if(["offline","network"].includes(info.commandMode)&&(!request||request.op==="command"))available.push("command");
      }
    }
    if(grant&&!candidate&&!request&&testCode===0&&tested===info.revision&&!info.reviewed&&info.changes?.length&&!edit&&!permit)available.push("pull");
    if(info.service==="pilot")available.push("probe");
    }
    available.push("stop");
   }
   if(grant)available.push("revoke");
   if(info.desktop&&!grant&&!pending)available.push("desktop");
   if(info.desktop&&info.state==="Stopped"&&!grant&&!pending&&!terminal)available.push("fork");
   if(info.state!=="Broken"&&info.profiles?.length&&!grant&&!pending)available.push("profile");
   const visibleTerminal=terminal?{id:terminal.id,kind:terminal.kind,state:terminal.state,network:terminal.network}:undefined;
   return {...info,terminal:visibleTerminal,result,request,conversation:dialog?{mode:dialog.mode,turn:dialog.turn}:undefined,candidate:candidate?.changed,events,available,session:grant?.session,expires:grant?.until,pending,edit:edit?.path,permitted:permit?.path,testCode};
 }
 async function review(owner:string,op:Action,input=""){
   ticket=undefined;
   const state=await view();
   if(!owner||!state.available.includes(op)||grant&&grant.owner!==owner)deny();
   let body:string,run:()=>Promise<void>;
   if(op==="terminal"){
      const active=grant!;
      if(input!=="shell"&&input!=="opencode")deny();
      const kind=input,id=crypto.randomUUID().replaceAll("-",""),boot=active.boot;
      const plan=await call({op:"terminalPlan",kind,boot});
      body=plan.body;
      run=async()=>{
        if(grant!==active||terminal||dialog||request||candidate||permit||edit)deny();
        grantOK(active.session);
        const t:Terminal={owner,session:active.session,boot,id,kind,state:"running",network:plan.network};
        try{
          if(!(await call({op:"terminalStart",id,kind,boot,key:plan.key,until:active.until})).opened)deny();
          grantOK(active.session);terminal=t;
        }catch(error){abandoned.push(t);await flush();throw error}
        reply=undefined;result="";testCode=undefined;
      };
   }else if(op==="finish-terminal"||op==="discard-terminal"){
      const t=terminal!,active=grant!,drop=op==="discard-terminal";
      if(!t||t.owner!==owner||input)deny();
      body=drop?"Close the interactive guest terminal and discard all unreviewed changes?":"End this guest terminal and collect changes for review? The host and persistent guest files will stay unchanged until separate approval.";
      run=async()=>{
        if(terminal!==t||grant!==active||candidate||request)deny();
        const r=await call({op:drop?"terminalDiscard":"terminalFinish",id:t.id,boot:t.boot});
        terminal=undefined;grantOK(active.session);
        if(drop?r.discarded!==true:(!Number.isInteger(r.code)||r.reviewRefused))deny();
        if(!drop&&r.candidate)candidate=r;
        result=drop?"Terminal discarded.":r.candidate?"Review the proposed guest changes.":"Guest terminal ended · exit "+r.code;
      };
   }else if(op==="desktop"){
    const managed=input==="linux/repair-current"||input==="linux/stop-running";
    let maintenanceKey:string|undefined;
    if(state.state==="Broken"&&!input)deny();
    body="Open the original AI Vault controls on the server Mac? Use the local macOS prompts there for setup, unlock and Keychain. No passphrase, secret or sign-in link will be sent to Roam.";
    if(input){
      const target=state.desktopActions?.find((a:{id:string;label:string})=>a.id===input);
      if(!target)deny();
      if(managed){
        const plan=await call({op:"managementPlan",action:input});
        if(!plan.key||!plan.body)deny();
        maintenanceKey=plan.key;body=plan.body;
      }else if(input==="keys/list")body="Check whether the six supported credentials are saved in the server Mac’s Keychain? Only availability is returned. This does not test provider access.";
      else if(input==="linux/list")body="List Linux Vault machines, resource allocations and mount counts in this owner panel? Folder paths are excluded.";
      else if(input==="terminal/refresh-copy"||input==="terminal/rebind")body=target.label+"\n\nThis can replace the guest copy or change which project is attached. Confirm the project and impact at the server Mac. Preserve any unexported work first.";
      else if(input.startsWith("linux/"))body=target.label+"\n\nConfirm the exact scope at the server Mac. Setup and upgrades can download software and run for up to an hour here. If disconnected, check AI Vault on the Mac before retrying. Stopping or repairing a VM can interrupt work. Deletion permanently removes the selected VM and its data.";
      else body=target.label+"\n\nContinue only at the server Mac. This opens a native AI Vault dialog outside this Roam session. A terminal may expose a live project folder, modify files, use the network or spend provider credits. Use a separate disposable project. No passwords or folder names go into Roam.";
    }
    run=async()=>{
      if(grant||pending)deny();
      if(managed){
        if(!maintenanceKey)deny();
        const response=await call({op:"managementRun",action:input,key:maintenanceKey});
        if(!response.summary)deny();
        result=response.summary;return;
      }
      const response=await call({op:"desktop",action:input});if(!response.opened)deny();
      result=input==="linux/list"||input==="keys/list"?response.inventory:response.summary?response.summary:input?"Native request handled on the Mac. Check its outcome there.":"AI Vault opened on the Mac.";
    };
   }else if(op==="command"||op==="agent"){
    const active=grant!,target=request;
    if(!input.trim()||input.length>4000||target&&(target.op!==op||target.input!==input))deny();
    const source=target?"session":"owner",previous=dialog;
    if(op==="agent"&&previous&&previous.source!==source)deny();
    const next:Dialog|undefined=op==="agent"?{
      id:previous?.id??crypto.randomUUID().replaceAll("-",""),turn:(previous?.turn??0)+1,
      mode:state.agentMode!,source,boot:active.boot}:undefined;
    if(next?.mode==="offline"&&input!==(next.turn===1?"Run offline compatibility trial":"Continue offline compatibility trial"))deny();
    const task={action:op,boot:active.boot,input,...(next?{conversation:next.id,turn:next.turn}:{})};
    const plan=await call({op:"jobPlan",...task});
    body=(target?"Requested by the current session. The result will be visible to that session.\n":"Owner task. Output stays in the owner panel.\n")+plan.body;
    run=async()=>{
      if(grant!==active||target!==request||candidate||edit||permit||dialog!==previous)deny();
      request=reply=undefined;result="";testCode=undefined;
      let r;
      try{
        r=await call({op:"job",...task,key:plan.key});
        if(next&&r.code!==0){if(dialog?.id!==next.id)retired.push(next);await forget()}
        if(next&&r.code===0){
          if(r.turn!==next.turn||r.continued!==(next.turn>1))deny();
          dialog=next;
        }
        grantOK(active.session);
      }catch(error){
        if(next){if(dialog?.id!==next.id&&!retired.some(d=>d.id===next.id))retired.push(next);await forget()}
        throw error;
      }
      result="Guest exit "+r.code+" · "+r.network+"\n"+r.text;
      if(target)reply={code:r.code,text:r.text};
      if(r.candidate)candidate=r;
      if(r.tools)for(const name of r.tools)log("Guest Pi · "+name);
      log("Guest "+op+" · exit "+r.code,r.code!==0);
    };
   }else if(op==="forget"){
    const previous=dialog;
    body="End this guest conversation and remove its stored Pi transcript? Approved project files and staged snapshots will remain unchanged.";
    run=async()=>{if(!previous||dialog!==previous||candidate||request)deny();await forget()};
   }else if(op==="adopt"){
    const active=grant!,change=candidate!;
    body="Update the persistent guest copy only. Run tests again before staging a pull.\n\n"+change.diff;
    run=async()=>{
      if(grant!==active||candidate!==change||edit||permit)deny();
      candidate=undefined;testCode=undefined;
      if(!(await call({op:"adopt",boot:active.boot,candidate:change.candidate,key:change.key})).adopted)deny();
      for(const path of change.changed)log("Guest updated · "+path);
    };
   }else if(op==="fork"){
    if(!/^[a-z][a-z0-9-]{0,30}$/.test(input)||input===state.alias)deny();
    const plan=await call({op:"forkPlan",input});
    if(plan.alias!==input||!plan.key||!plan.body)deny();
    body=plan.body;
    run=async()=>{
      if(grant||pending||terminal)deny();
      const r=await call({op:"forkRun",input,key:plan.key});
      if(r.alias!==input||r.vm!==plan.vm||!r.summary)deny();
      result=r.summary;
    };
   }else if(op==="profile"){
    if(!/^[a-z][a-z0-9-]{0,30} (run|stop|pull|repair)$/.test(input))deny();
    const p=await call({op:"profilePlan",input});body=p.title+"\n"+p.body;
    run=async()=>{
      if(grant||pending)deny();
      const r=await call({op:"profileRun",input,key:p.key});
      result=[r.status,r.text,r.review].filter(Boolean).join("\n");
    };
   }else if(op==="start"){
    const plan=await call({op:"plan"});
    body=(plan.state==="New"?"Create a dedicated Ubuntu VM and copy ":"Start the retained VM for ")+state.alias+" · "+plan.files.length+" files\nReview the local source before copying. The configured test runs with loopback networking only.\n\n"+plan.files.join("\n")+"\n\nTest command\n"+plan.test+"\nService proxy · "+(plan.service||"off");
    run=async()=>{await call({op:"start",key:plan.key});clear()};
   }else if(op==="connect"){
    const session=pending, {boot}=await call({op:"identify"});
    body="Allow this Roam session to read the copied files and run the configured test for 30 minutes?\n\n"+session+"\n\n"+state.test+"\nService proxy · "+(state.service||"off")+"\n\nEach write still needs approval. Reviewed Pi tasks can resume a transcript held in guest memory for this grant. Tests run in a temporary guest copy with loopback networking only.";
    run=async()=>{if(!session||pending!==session||grant||now()>=requestUntil||(await call({op:"identify"})).boot!==boot)deny();
      grant={owner,session,boot,until:now()+1800000};pending="";};
   }else if(op==="edit"){
    const proposed=edit!;
    body=proposed.path+" · "+proposed.bytes+" bytes\nOne matching write within two minutes.\n\n"+proposed.diff;
    run=async()=>{if(!grant||edit!==proposed||now()>=proposed.until)deny();permit={...proposed,until:now()+120000};edit=undefined;};
   }else if(op==="pull"){
    const active=grant!;
    const r=await call({op:"preview",boot:active.boot});
    if(!tested||tested!==r.revision)deny();
    body="Stage "+r.files.length+" files in a fresh review folder. Originals will remain unchanged.\n\n"+r.diff+"\n\nManifest\n"+r.files.join("\n");
    run=async()=>{if(grant!==active||testCode!==0||edit||permit)deny();
     await call({op:"pull",boot:active.boot,key:r.key});};
   }else if(op==="stop"||op==="probe"){
    const {boot}=await call({op:op==="stop"?"stopIdentity":"identify"});
    body=op==="stop"?"Revoke this grant and stop only "+state.vm+"? Its disk will be retained.":"Test the local service rule with a deliberately disallowed path. No provider key is used.";
    run=async()=>{if(op==="stop"){retireTerminal();await discard();await forget();clear();}const result=await call({op,boot});if(op==="probe"){if(result.blocked!==403)deny();log("Proxy denied the route · HTTP 403",true)}};
   }else if(op==="lock"){
    body="Detach the entire dedicated encrypted volume. All guests must already be stopped. Unlock locally to use it again.";
    run=async()=>{clear();await call({op:"lock"})};
   }else if(op==="reject"){
    body="Reject the outstanding request or guest changes and discard any permit? Discarding job changes also closes the guest conversation.";
    run=async()=>{if(candidate&&dialog)await forget();await discard();edit=permit=undefined;candidate=request=undefined;pending="";};
   }else if(op==="revoke"){
    body="Revoke this session, end its guest conversation and discard outstanding permits?";
    run=async()=>{retireTerminal();await discard();await forget();clear()};
   }else return deny();
   const token=crypto.randomUUID();ticket={owner,op,token,until:now()+120000,run};return {op,token,body};
 }
 async function decide(owner:string,r:{op:Action;token:string;approve:boolean}){
   expire();const item=ticket;
   if(!item||item.owner!==owner||r.token!==item.token||r.op!==item.op||now()>=item.until||typeof r.approve!=="boolean")deny();
   ticket=undefined;
   if(r.approve){try{await item.run();log("Owner approved · "+item.op)}catch{log("Action refused · "+item.op,true);throw Error("Refused")}}
   else log("Cancelled · "+item.op);
   return view();
 }
 async function tool(session:string,q:Args){
  expire();
  try{
   await flush();
   if(terminal||!session||q.op==="blocked")deny();
   if(!grant){
    if(!pending){if((await call({op:"info"})).state!=="Running")deny();pending=session;requestUntil=now()+300000;log("Session requested access")}
    if(pending!==session)deny();
    return {pending:"session"};
   }
   const active=grantOK(session),boot=active.boot;
   if(q.op==="list"){const result=await call({op:"list",boot});grantOK(session);log("Listed project files");return result;}
   if(q.op==="test"){
    if(q.text==="vault result"){
      if(!reply||(await call({op:"identify"})).boot!==boot)deny();
      grantOK(session);return reply;
    }
    if(q.text?.startsWith("vault agent ")||q.text?.startsWith("vault exec ")){
      const op=q.text.startsWith("vault agent ")?"agent":"command";
      const input=q.text.slice(op==="agent"?12:11);
      if(!input.trim()||input.length>4000||request||candidate||permit||edit||/[\x00-\x08\x0b-\x1f\x7f]/.test(input))deny();
      if(op==="agent"&&dialog?.source==="owner")deny();
      if(op==="agent"&&(await call({op:"info"})).agentMode==="offline"&&input!==(dialog?"Continue offline compatibility trial":"Run offline compatibility trial"))deny();
      if(!(await view()).available.includes(op))deny();
      grantOK(session);
      request={op,input};reply=ticket=undefined;
      log("Requested guest "+op);
      return {pending:"guest task"};
    }
    if(!["vault test",(await call({op:"info"})).test].includes(q.text))deny();
    testCode=undefined;ticket=undefined;
    const data=await call({op:"test",boot});grantOK(session);
    tested=data.revision;testCode=data.code;log("Tests · exit "+testCode);return data;
   }
   if(!q.path)deny();const path=pathOf(q.path);
   if(q.op==="read"){
     const result=await call({op:"read",path,boot});grantOK(session);log("Read · "+path);return result;
   }
   if(candidate||request||q.op!=="write"||typeof q.text!=="string"||q.text.length>1048576)deny();
   const proposal=await call({op:"propose",path,text:q.text,boot});
   grantOK(session);
   if(!permit){
     if(edit&&edit.key!==proposal.key)deny();
     if(!edit){edit={...proposal,until:now()+300000};ticket=undefined;log("Edit requested · "+path)}
     return {pending:"edit"};
   }
   if(permit.key!==proposal.key||permit.path!==path)deny();
   const key=permit.key;permit=ticket=undefined;testCode=undefined;
   await call({op:"write",boot,key,path,text:q.text});
   log("Edited · "+path);return {ok:true};
  }catch{log("Denied · "+(q.op==="test"?(q.text?.startsWith("vault agent ")?"guest agent":q.text?.startsWith("vault exec ")?"guest command":q.text==="vault result"?"result":q.text==="vault test"?"test":"command"):q.op),true);return deny()}
 }
 async function terminalIO(owner:string,q:TerminalInput){
   expire();await flush();
   const t=terminal;
   if(!t||t.owner!==owner||q.id!==t.id||!owner||typeof q.input!=="string"||q.input.length>2048||
     !Number.isSafeInteger(q.cursor)||q.cursor<0||!Number.isInteger(q.rows)||q.rows<8||q.rows>80||
     !Number.isInteger(q.cols)||q.cols<24||q.cols>200||q.input&&(ticket||t.state==="exited"))deny();
   const active=grantOK(t.session);
   if(active.owner!==owner||active.boot!==t.boot)deny();
   const r=await call({op:"terminalIO",boot:t.boot,id:t.id,input:q.input,cursor:q.cursor,rows:q.rows,cols:q.cols});
   if(terminal!==t||grantOK(t.session)!==active||r.id!==t.id||!Number.isSafeInteger(r.cursor)||
     r.cursor<0||(r.cursor<q.cursor&&r.reset!==true)||typeof r.output!=="string"||r.output.length>262144||!["running","exited"].includes(r.state))deny();
   t.state=r.state;
   return {id:t.id,cursor:r.cursor,output:r.output,state:r.state,reset:r.reset===true,exitCode:r.exitCode};
 }
 return {view,review,decide,tool,clear,close,terminalIO,activity:()=>call({op:"activity"}),owner:()=>grant?.owner};
}
