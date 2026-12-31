"""Single RPC per request, private config and diagnostics. No raw errors cross the boundary."""
import sys,os,json,re,time,hashlib,difflib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from engine import Engine,private,safe,need,read,save,folder,manifest,digest,scan,valid
def redacted(s):
    s=re.sub(r"(?i)(?:ai_cap_|sk-|gh[pousr]_|github_pat_|AKIA)[a-z0-9_-]{6,}|(?:bearer|password|token|secret|api[_-]?key)[=: ]+\S+","[filtered]",s)
    s=re.sub(r"/(?:Users|Volumes|private|home|tmp)/[^ \n\"']+","[path]",s)
    return "".join(x for x in s if x in "\n\t" or x.isprintable())[:10000]
def token(obj):return digest(json.dumps(obj,sort_keys=True).encode())
def difference(path,old,new):
    def display(s):
        return [line.replace("\r","\\r") for line in s.splitlines(True)]
    for value in (old,new):
        need(all(c.isprintable() or c in "\t\n\r" for c in value))
    delta=difflib.unified_diff(display(old),display(new),fromfile="before/"+path,tofile="after/"+path,n=3)
    lines="".join(line if line.endswith("\n") else line+"\n\\ No newline at end of file\n" for line in delta)
    need(len(lines.encode())<=48000)
    return lines
def audit(v):
    from activity import read_activity
    return read_activity(v.vol / "activity", v.vm)

def profiles(v):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"profiles"))
    from profile_backend import Profiles
    return Profiles(v.root)

def planned(v,boot,op,text,conversation=None,turn=None):
    need(op in ("command","agent"))
    need(type(text)==str and 0<len(text)<=4000 and text.strip() and all(c.isprintable() or c in "\t\n" for c in text))
    need(v.status()["state"]=="Running" and v.witness()==boot)
    revision=v.state()["files"]
    mode=v.agent if op=="agent" else v.command
    need(mode!="off")
    task=dict(input=text,mode=mode)
    if op=="agent":
        need(type(conversation) is str and re.fullmatch("[a-f0-9]{32}",conversation))
        need(type(turn) is int and 1<=turn<=32)
        if mode=="offline":
            need(turn<=2 and text==("Run offline compatibility trial" if turn==1 else "Continue offline compatibility trial"))
        task.update(conversation=conversation,turn=turn)
    else:need(turn is None and conversation is None)
    if mode=="provider":task.update(provider=v.project["provider"],model=v.project["model"])
    if mode=="provider" and v.relay:
        from relay import read_lease,lease_fingerprint
        task["lease"]=lease_fingerprint(read_lease(v))
    return task,token([v.c,op,boot,task,revision])

def pi_evidence(receipt,mode,result,turn=None):
    need(isinstance(receipt,dict) and receipt.get("engine")=="Pi coding agent")
    need(receipt.get("platform")=="linux" and receipt.get("architecture")=="arm64" and receipt.get("version")=="1.10.0")
    if turn is not None:
        need(type(turn) is int and 1<=turn<=32)
        need(type(receipt.get("turnCount")) is int and receipt["turnCount"]==turn and receipt.get("continued") is (turn>1))
    tools=receipt.get("tools")
    need(isinstance(tools,list) and len(tools)<=100)
    if mode=="offline":
        name="bin/ai_vault_activity.py"
        need(receipt.get("model")=="offline scripted provider" and receipt.get("originalsPreserved") is True)
        parser_hashes = (
            "f12d820a3615fa305e4c7ae5a10f67f0aaae429066cd9b0d7e7bb952b2052fca",
            "32b4970aa0d5bb2269587110c170579acdcde682728521085dd5192b8a136e70",
            "e512ae61901718251be8aff0f9b9dc1e73ae203a9cd347bcec7b8d2dbe9411ab",
        )
        if turn==2:
            need(receipt.get("tests")==[4,4] and tools==["read","bash","edit","bash"])
        else:
            need(turn in (None,1) and receipt.get("tests")==[2,3,4] and tools==["bash","read","edit","bash","edit","bash"])
        need(type(receipt.get("pid"))==int and receipt["pid"]>1 and receipt.get("edited")==name)
        before=result["hashes"];after=result.get("after",{})
        need(result.get("network")=="loopback" and result.get("candidate") and name in before)
        need(set(before)==set(after) and [k for k in before if before[k]!=after[k]]==[name])
        index = 1 if turn == 2 else 0
        need(before[name] == parser_hashes[index])
        need(receipt.get("sha256") == after[name] == parser_hashes[index + 1])
        return tools
    need(mode=="provider" and receipt.get("transport")=="AI Vault proxy" and result.get("network")=="guest")
    need(all(isinstance(t,dict) and t.get("name") in ("read","edit","bash","write","ls","find","grep")
             and type(t.get("error"))==bool for t in tools))
    return [t["name"]+(" · failed" if t["error"] else "") for t in tools[:80]]

def guest_task(v,q):
    op=q["action"];boot=q["boot"]
    task,key=planned(v,boot,op,q["input"],q.get("conversation"),q.get("turn"))
    if q["op"]=="jobPlan":
        body=("Run Pi inside this VM" if op=="agent" else "Run Bash inside this VM")+" on a temporary project copy.\n"
        body+=("Loopback only. No provider or external access requested." if task["mode"]=="offline" else
               "Guest networking enabled. Project data can leave the VM.")
        if op=="agent":
            body+="\nPi conversation · turn "+str(task["turn"])+". The guest keeps prior messages and tool results in temporary memory until closed or the VM stops."
        if task["mode"]=="provider":
            if v.relay:body+="\nApproved public project only. The Mac runs the local Codex relay under its ChatGPT login. Prompts and tool results go to OpenAI."
            body+="\nProvider "+task["provider"]+" / "+task["model"]+" via AI Vault. Model charges may apply."
        if task["mode"]=="network" and v.service:body+="\nTemporary proxy access to "+v.service+". This may incur charges."
        body+="\nThis authorizes guest code execution, including subprocesses. Review resulting changes separately.\n\n"+q["input"]
        return dict(key=key,body=body)
    need(q.get("key")==key)
    result=v.guest(op,boot,task=task)
    need(isinstance(result["code"],int))
    output=redacted(result["text"])
    value=dict(text=output,code=result["code"],network=result["network"])
    if op=="agent" and result["code"]==0:
        receipt=json.loads(result["text"])
        if task["mode"]=="provider":need(receipt.get("model")==task["model"])
        value["tools"]=pi_evidence(receipt,task["mode"],result,task["turn"])
        value.update(turn=receipt["turnCount"],continued=receipt["continued"])
    return checked_candidate(v,boot,result,value)

def checked_candidate(v,boot,result,value):
    if result.get("candidate"):
        after=result["after"];prior=result["hashes"]
        need(result["code"]==0 and set(prior)<=set(after) and len(after)<=4096)
        for path,h in after.items():
            valid(path);need(re.fullmatch("[a-f0-9]{64}",h))
        changed=[n for n,h in after.items() if h!=prior.get(n)]
        need(changed and len(result["diff"].encode())<=120000)
        need(not re.search(r"ai_cap_[A-Za-z0-9_-]+",result["diff"]))
        need(re.fullmatch("vault-change-[a-f0-9]{32}",result["candidate"]))
        candidate=dict(candidate=result["candidate"],after=after,delta=digest(result["diff"].encode()))
        value.update(diff=result["diff"],changed=changed,candidate=candidate,
                     key=token([v.c,boot,prior,candidate]))
    return value

def info(v):
    data=v.status(inspect_broken=True)
    data.update(alias=v.alias,vm=v.vm,service="ALL configured AI providers (may incur cost)" if v.providers else ("OpenAI via owner-started ChatGPT relay" if v.relay else v.service),test=" ".join(v.argv),canLock=v.c.get("allowDetach") is True)
    data.update(agentMode=v.agent,commandMode=v.command,desktop=bool(v.c.get("desktop")) and v.base=="vault-base")
    if data["desktop"]:
        from desktop import choices
        data["desktopActions"]=choices(data["state"])
    if data["state"]=="Broken":return data
    if (v.root/"profiles.json").is_file():data["profiles"]=profiles(v).list_profiles(inspect=True)
    if data["state"]=="Locked":return data
    if data["state"]=="Running" and v.record.is_file():
        try:
            sample=v.run("limactl","shell","--workdir","/",v.vm,"/usr/bin/python3","-I","-B","-c",
                "from pathlib import Path\nimport json\n"+(Path(__file__).parent/"tasks.py").read_text()+"\nprint(json.dumps(probe()))",timeout=8)
            m=json.loads(sample)
            need(all(0<=float(m["telemetry"][k])<1e9 for k in ("totalMiB","usedMiB","load")))
            data.update(agentReady=m["agentReady"] is True and v.agent!="off",runtime="Pi CLI · Linux ARM64" if m["agentReady"] is True else "Pi CLI not provisioned",
                        telemetry={k:float(m["telemetry"][k]) for k in ("totalMiB","usedMiB","load")})
        except Exception:data["agentReady"]=False
    data["activity"]=audit(v)
    if v.record.is_file():
        r=read(v.record)
        data.update(reviewed=r["files"] in r["reviews"] or r["files"]==r["base"],revision=token(r["files"]))
        data.update(count=len(r["files"]),changes=sorted(n for n,h in r["files"].items() if r["base"].get(n)!=h),review=r.get("latest",""))
    return data
def dispatch(v,q):
    op=q["op"];boot=q.get("boot","");name=q.get("path","")
    if op=="info":return info(v)
    if op in {"terminalPlan","terminalStart","terminalIO","terminalFinish","terminalDiscard"}:
        import interactive
        need(v.command!="off")
        if op not in ("terminalIO","terminalDiscard"):need(v.status()["state"]=="Running")
        if op=="terminalPlan":return interactive.plan(v,boot,q["kind"])
        identifier=q["id"]
        need(type(identifier) is str and re.fullmatch("[a-f0-9]{32}",identifier))
        if op=="terminalStart":
            interactive.start(v,boot,identifier,q["kind"],q["key"],q["until"])
            return dict(opened=True)
        if op=="terminalIO":
            result=interactive.io(v,boot,q)
            need(result.get("id")==identifier and type(result.get("output")) is str)
            return result
        discard=op=="terminalDiscard"
        r=interactive.finish(v,boot,identifier,discard)
        if discard:return {"discarded":True}
        need(v.witness()==boot and r["hashes"]==v.state()["files"])
        return checked_candidate(v,boot,r,dict(code=r["code"],reviewRefused=bool(r.get("reviewRefused"))))
    if op=="forget":
        cid=q["conversation"]
        need(type(cid) is str and re.fullmatch("[a-f0-9]{32}",cid))
        return dict(forgotten=v.guest("forget",boot,task=dict(conversation=cid)).get("forgotten") is True)
    if op in ("managementPlan","managementRun"):
        from management import plan, execute
        need(v.c.get("desktop") and v.base=="vault-base")
        for path,h in v.c["desktop"].items():need(digest(safe(v.src/path).read_bytes())==h)
        if op=="managementPlan":return plan(v,q["action"])[0]
        return execute(v,q["action"],q["key"])
    if op=="desktop":
        need(v.base=="vault-base" and v.c.get("desktop"))
        for path,h in v.c["desktop"].items():need(digest(safe(v.src/path).read_bytes())==h)
        if not q.get("action"):need(v.status()["state"]!="Broken")
        # Opens upstream browser on the owner's Mac. Never relay its private URL.
        if q.get("action"):
            from desktop import invoke
            return invoke(v,q["action"])
        v.run(v.src/"bin/ai-sandbox","ui",timeout=25)
        return dict(opened=True)
    if op in ("jobPlan","job"):return guest_task(v,q)
    if op in ("forkPlan","forkRun"):
        import refresh
        need(v.c.get("desktop") and v.base=="vault-base")
        if op=="forkPlan":return refresh.plan(v,q["input"])
        return refresh.execute(v,q["input"],q["key"])
    if op in ("profilePlan","profileRun"):
        alias,action=q["input"].split()
        need(action in ("run","pull","stop","repair"))
        p=profiles(v)
        if op=="profilePlan":return p.plan(alias,action)
        return p.execute(alias,action,q["key"])
    if op in ("adopt","discard"):
        task=q["candidate"]
        need(token([v.c,boot,v.state()["files"],task])==q["key"])
        if op=="discard":return {"discarded":v.guest("discard",boot,task=task)["discarded"]}
        return {"adopted":v.guest("adopt",boot,task=task)["changed"]}
    if op in ("plan","start"):
        items=manifest(scan(v.source,True))
        if v.relay and "publicTree" in v.project:need(token(items)==v.project["publicTree"])
        state=v.status()["state"]
        need(state in ("New","Stopped"))
        key=token([state,items,v.c])
        if op=="plan":
            return dict(key=key,files=list(items),service="ALL configured AI providers (may incur cost)" if v.providers else ("OpenAI via owner-started ChatGPT relay" if v.relay else v.service),test=" ".join(v.argv),vm=v.vm,state=state)
        need(q["key"]==key)
        return dict(boot=v.start(items))
    if op=="stop":
        need(v.status()["state"]=="Running" and v.witness()==boot)
        v.stop();return {}
    if op=="lock":
        v.lock();return {}
    if op=="stopIdentity":
        need(v.status()["state"]=="Running" and v.record.is_file())
        return dict(boot=v.witness())
    if op=="identify":
        need(v.status()["state"]=="Running")
        boot=v.witness();v.guest("check",boot);return dict(boot=boot)
    if op=="probe":return {"blocked":v.guest("probe",boot)["blocked"]}
    if op=="test":
        result=v.guest("test",boot)
        return {"text":redacted(result["text"]),"code":result["code"],"revision":token(result["hashes"])}
    if op=="list":
        r=v.guest("check",boot)
        return {"paths":list(r["hashes"]),"test":" ".join(v.argv)}
    if op in ("read","propose","write"):
        valid(name)
        r=v.state()
        if op=="read":return {"text":v.guest("read",boot,name)["text"]}
        text=q["text"]
        need(type(text)==str and len(text.encode())<=1048576 and all(x.isprintable() or x in "\t\r\n" for x in text))
        next_files={**r["files"],name:digest(text.encode())}
        need(len(set(k.lower() for k in next_files))==len(next_files))
        need(not any(k.startswith(name+"/") for k in r["files"]))
        if name in r["files"]:
            old=v.guest("read",boot,name)["text"]
            need(text!=old)
        else:
            v.guest("check",boot);old=""
            need(len(r["files"])<4096 and ("/" not in name or any(p.startswith(name.rsplit("/",1)[0]+"/") for p in r["files"])))
        key=token([v.c,boot,r["files"],name,text])
        if op=="propose":
            need(text or name in r["files"])
            return dict(key=key,diff=difference(name,old,text),path=name,bytes=len(text.encode()))
        need(key==q["key"])
        v.guest("write",boot,name,text);return {}
    if op in ("preview","pull"):
        r=v.state();need(r["files"]!=r["base"] and r["files"] not in r["reviews"])
        key=token([v.c,boot,r])
        if op=="pull":
            need(key==q["key"])
            return dict(review=v.stage_copy(boot,r["files"]))
        files=scan(v.mirror)
        changes=[]
        for path,h in r["files"].items():
            if r["base"].get(path)==h:continue
            value=v.guest("read",boot,path)["text"]
            changes.append(difference(path,files.get(path,""),value))
        need(v.state()==r and sum(len(s.encode()) for s in changes)<=180000)
        return dict(revision=token(r["files"]),key=key,diff="\n".join(changes),files=list(r["files"]))
    raise ValueError()
def main():
    os.umask(0o077)
    root=private(Path(os.environ["PI_ROAM_VAULT_HOME"]))
    q=json.loads(sys.stdin.buffer.read(10*1024*1024))
    alias=q["alias"]
    if q["op"]=="activity":
        v=Engine(root,alias)
        need(q.get("config")==token(v.c))
        return dict(activity=audit(v) if v.mounted() else [])
    with folder(root,lock=True):
        v=Engine(root,alias)
        if q.get("config"):need(q["config"]==token(v.c))
        result=dispatch(v,q)
        result["config"]=token(v.c)
        return result
if __name__=="__main__":
    try:print(json.dumps(main(),ensure_ascii=False))
    except Exception:
        print("Vault operation refused",file=sys.stderr);sys.exit(1)
