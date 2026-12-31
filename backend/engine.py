"""Transport for a preconfigured, dedicated, encrypted AI Vault installation."""
import contextlib,shutil,json,os,sys,subprocess,plistlib,time,stat,re,tempfile,difflib
from pathlib import Path
from tree import *
HERE=Path(__file__).resolve().parent
def safe(p):
    need(p.resolve()==p and p.is_file() and p.stat().st_nlink==1)
    return p
def private(p):
    need(p.resolve()==p and p.is_dir() and p.stat().st_mode&0o077==0 and p.stat().st_uid==os.getuid())
    return p
def save(p,obj):
    with tempfile.NamedTemporaryFile("w",dir=p.parent,delete=False) as f:
        json.dump(obj,f);f.flush();os.fsync(f.fileno())
    os.replace(f.name,p)
def read(p):
    return json.loads(safe(p).read_text())
def checkcfg(data,name,template=False,*,inspect_broken=False):
    c=data["config"]
    need(data["name"]==name and (data["status"] in ("Stopped","Running") or (inspect_broken and data["status"]=="Broken")))
    need(c["vmType"]=="vz" and c["arch"]=="aarch64" and c["os"]=="Linux")
    need(not c.get("mounts") and not c.get("networks") and not c.get("additionalDisks") and not c.get("blockDevices"))
    need(c["networkOpts"]["hostLoopback"] is False)
    if template:
        need(data["status"]=="Stopped")
        return data
    need(c["propagateProxyEnv"] is False)
    need(not any(c["ssh"].get(k) for k in ("forwardAgent","loadDotSSHPubKeys","forwardX11")))
    need(not any(c["containerd"].get(k) for k in ("system","user")))
    need(1<=len(c["portForwards"])<=2 and c["portForwards"][0]==c["portForwards"][-1] and c["portForwards"][0]["ignore"] is True and c["portForwards"][0]["proto"]=="any" and c["portForwards"][0]["guestPortRange"]==[1,65535])
    return data
def check_argv(argv):
    need(isinstance(argv,list) and 0<len(argv)<20 and argv[0] in ("/usr/bin/python3","/usr/bin/node","/opt/roam-pi/node","/usr/bin/go","/usr/bin/cargo","/usr/bin/make"))
    need(all(type(s)==str and re.fullmatch(r"[A-Za-z0-9_./+=-]{1,130}",s) and ".." not in s and not s.startswith("/") for s in argv[1:]))
    need(not any(s in ["-c","-e","--eval","--require","-r","--exec"] for s in argv))
    return argv
# Existing installations keep a copy of the backend. Reject a new backend paired
# with stale enrollment pins, even if the old upstream files still match them.
CORE_SET = "c654a39b5a58388495c1d47cc7b4542e895fa8349d4a138878ff07f195dca68a"
DESKTOP_SET = "2b3eb8dde7eabca97fcbef6605c6a65592cc82b5dfb01c586653dbfb5e931276"

def verify_release(c):
    for key, expected in (("pins",CORE_SET),("desktop",DESKTOP_SET)):
        if key=="desktop" and key not in c:continue
        need(digest(json.dumps(c[key],sort_keys=True).encode())==expected,"Enroll against the current AI Vault release")
        for name,h in c[key].items():
            need(digest(safe(Path(c["upstream"])/name).read_bytes())==h,"AI Vault version mismatch")

def guard_project(c,source):
    """Apply the pinned upstream host policy to the *real* project before copying."""
    verify_release(c)
    need(source.is_absolute() and source.resolve()==source and source.is_dir())
    env=dict(HOME=c["home"],PATH=c["path"],LANG="en_US.UTF-8",AI_VAULT_VOL=c["volume"],
             AI_VAULT_LIMA=str(Path(c["volume"])/"lima"),AI_VAULT_BUNDLE=c["bundle"],
             AI_VAULT_HOME=c["upstream"],AI_VAULT_SERVICES=c["services"])
    result=subprocess.run(["/bin/zsh","-f","-c",
        'source "$AI_VAULT_HOME/shell/ai-sandbox.zsh" && _ai_vault_check_safe_dir "$1" "Pi Roam copy"',
        "vault-guard",str(source)],cwd="/",env=env,stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
    need(result.returncode==0,"AI Vault rejected the project directory")

@contextlib.contextmanager
def transfer_source(root,vm,files):
    """A stable upstream source identity, populated only while sending or comparing files."""
    need(re.fullmatch("roam-[a-f0-9]{14}",vm))
    slot=private(root)/("transfer-"+vm)
    slot.mkdir(mode=0o700) # Interrupted or concurrent transactions require inspection.
    identity=slot.lstat()
    try:
        target=slot/"source"
        if files is None:target.mkdir(mode=0o700)
        else:
            materialize(target,files)
            need(scan(target)==files)
        yield target
    finally:
        # Never claim a pre-existing or replaced directory during cleanup.
        need(os.path.samestat(identity,slot.lstat()) and shutil.rmtree.avoids_symlink_attacks)
        shutil.rmtree(slot)

class Engine:
    def __init__(self,root,alias):
        self.root=private(root)
        config=safe(root/"vault.json")
        need(config.stat().st_uid==os.getuid() and not config.stat().st_mode&0o077)
        c=self.c=read(config)
        need(re.fullmatch("[a-z][a-z0-9-]{0,30}",alias))
        self.alias=alias;self.project=c["projects"][alias]
        # Adding another alias must not invalidate a previously approved binding.
        self.c={**c,"projects":{alias:self.project}}
        self.vm="roam-"+digest((alias+"\n"+self.project["source"]).encode())[:14]
        self.vol=Path(c["volume"]);self.image=Path(c["bundle"])
        self.home=Path(c["home"]);self.src=Path(c["upstream"])
        self.lima=self.vol/"lima";self.vmstate=self.lima/self.vm
        self.store=self.vol/"roam"/self.vm
        self.source=Path(self.project["source"])
        self.mirror=self.store/"source"
        self.transfer=self.root/("transfer-"+self.vm)/"source"
        self.record=self.store/"manifest.json"
        self.stage=self.store/"reviews"
        self.base=c.get("base","vault-base")
        need(self.base in ("vault-base","vault-pilot"))
        self.service=self.project.get("service","")
        need(not self.service or re.fullmatch("[a-z][a-z0-9-]{0,30}",self.service))
        self.providers=self.project.get("providers",False)
        need(type(self.providers)==bool and not (self.providers and self.service))
        if self.base=="vault-pilot":need(not self.providers and self.service in ("","pilot"))
        if self.service:
            cfg=safe(Path(c["services"]))
            if self.base=="vault-base":
                need(self.service!="pilot" and digest(cfg.read_bytes())==self.project["serviceHash"])
                need("key_command" not in read(cfg)[self.service])
            else:
                need(read(cfg)=={"pilot":{"url":"https://example.invalid","allow":["GET /allowed"],"key_command":["/usr/bin/printf","fixture-value-only"]}})
        self.agent=self.project.get("agent","off")
        self.command=self.project.get("command","off")
        need(self.agent in ("offline","provider","off") and self.command in ("offline","network","off"))
        self.relay=self.project.get("chatgptRelay",False)
        need(type(self.relay) is bool)
        if self.relay:
            need(not self.providers and not self.service and self.command!="network" and self.agent=="provider")
            need(self.project.get("provider")=="openai" and self.project.get("model") in ("gpt-6-luna","gpt-5.3-codex"))
        if self.base=="vault-pilot":need((self.agent!="provider" or self.relay) and self.command!="network")
        if self.agent=="provider":
            need((self.providers or self.relay) and self.project["provider"] in ("openai","anthropic","openrouter","gemini","ollama"))
            model=self.project["model"]
            need(type(model) is str and len(model)<=120 and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]*"+
                 (r"(?::[a-zA-Z0-9][a-zA-Z0-9._-]*)?" if self.project["provider"]=="ollama" else ""),model))
        self.argv=check_argv(self.project["test"])
        self.env=dict(HOME=str(self.home),USER=c["user"],LOGNAME=c["user"],LANG="en_US.UTF-8",
            SSL_CERT_FILE="/etc/ssl/cert.pem",PATH=c["path"],TMPDIR=c["tmp"],AI_VAULT_HOME=str(self.src),AI_VAULT_VOL=str(self.vol),
            AI_VAULT_BUNDLE=str(self.image),LIMA_HOME=str(self.lima),AI_VAULT_LIMA=str(self.lima),
            AI_VAULT_RSYNC=c["rsync"],AI_VAULT_SERVICES=c["services"],ROAM_SOURCE=str(self.transfer),ROAM_VM=self.vm,
            AI_VAULT_SETTINGS=str(self.root/"ai-vault-settings.json"))
        need(all(x.startswith("/") for x in c["path"].split(":")))
        need(self.vol.parent==Path("/Volumes") and re.fullmatch("[A-Za-z0-9_-]+",self.vol.name))
        need(self.source.is_absolute() and self.source.resolve()==self.source )
        for d in [self.home,Path.home(),self.vol,self.root,self.src,Path(c["services"])]:
            need(not d.is_relative_to(self.source) and (d==self.home or d==Path.home() or not self.source.is_relative_to(d)))
        need(len(self.source.parts)>3)
        for parent in [Path.home(),self.home]:
            if self.source.is_relative_to(parent):
                parts=self.source.relative_to(parent).parts
                need(len(parts)>=2 and parts[0]!="Library" and all(not x.startswith(".") for x in parts))
        need(not self.source.is_relative_to(self.image))
        need(not any(x.startswith(".") for x in self.source.parts))
        verify_release(c)
    def check_transfer(self):
        guard_project(self.c,self.source)
        settings=self.root/"ai-vault-settings.json"
        if os.path.lexists(settings):
            policy=read(settings)
            need(type(policy) is dict and policy.get("activity_log",True) is True and
                 policy.get("activity_keep_days") is None,"Activity recording must be enabled without automatic deletion")
        need(not os.path.lexists(self.transfer.parent),"An earlier transfer needs inspection")
    def mounted(self):
        if not self.vol.is_mount():return False
        info=plistlib.loads(subprocess.check_output(["/usr/bin/hdiutil","info","-plist"],env={"PATH":"/usr/bin:/bin"}))
        images=[i for i in info["images"] if any(e.get("mount-point")==str(self.vol) for e in i["system-entities"])]
        need(len(images)==1 and images[0]["image-path"]==str(self.image.resolve()) and images[0]["image-encrypted"])
        need(self.vol.resolve()==self.vol and self.lima.resolve()==self.lima and self.lima.is_dir())
        return True
    def run(self,*args,stdin=None,timeout=45,service=""):
        proc=subprocess.run([str(a) for a in args],input=stdin or b"",cwd=self.root,env=dict(self.env,ROAM_SERVICE=service),
                    capture_output=True,timeout=timeout)
        if proc.returncode:
            if os.environ.get("VAULT_TEST_DEBUG")=="1":sys.stderr.write(proc.stderr.decode(errors="ignore")[-700:])
            raise ValueError("vault operation failed")
        return proc.stdout.decode()
    def machines(self):
        need(self.mounted())
        rows=[json.loads(row) for row in self.run("limactl","list","--json").splitlines() if row.strip()]
        return {row["name"]:row for row in rows}
    def status(self,*,inspect_broken=False):
        if not self.mounted():return {"state":"Locked"}
        row=self.machines().get(self.vm)
        if not row:return {"state":"New"}
        checkcfg(row,self.vm,inspect_broken=inspect_broken)
        if row["status"]=="Broken":need(self.record.is_file())
        need(self.vmstate.resolve()==self.vmstate and self.vmstate.is_dir())
        safe(self.vmstate/"lima.yaml");disk=safe(self.vmstate/"disk")
        if self.record.exists():
            r=read(self.record)
            need(r["disk"]==disk.stat().st_ino and r["vm"]==self.vm and r["config"]==digest((self.vmstate/"lima.yaml").read_bytes()))
        return dict(state=row["status"],cpus=row["cpus"],memoryMiB=row["memory"]//1048576,
                    diskMiB=disk.stat().st_blocks//2048,capacityMiB=row["disk"]//1048576)
    def witness(self):
        boot=self.run("limactl","shell","--workdir","/",self.vm,"cat","/proc/sys/kernel/random/boot_id").strip()
        need(re.fullmatch("[a-f0-9-]{36}",boot))
        return boot
    def vault(self,op,*args,**kw):
        if op=="stop":
            return self.run("/bin/zsh","-f",HERE/"action.zsh",op,*args,**kw)
        need(op in ("copy","pull","run","providers"))
        self.check_transfer()
        # Reusing an initialized workspace needs only the identical directory
        # name. Never send guest edits, excluded files or an unreviewed source.
        files=None
        if op in ("copy","pull"):
            files=scan(self.mirror)
            need(files==scan(self.source,True))
        with transfer_source(self.root,self.vm,files) as target:
            need(target==self.transfer)
            return self.run("/bin/zsh","-f",HERE/"action.zsh",op,*args,**kw)
    def start(self,expected):
        before=self.status()["state"];need(before in ("New","Stopped"))
        self.check_transfer()
        files=scan(self.source,True);need(manifest(files)==expected)
        if before=="New":
            base=checkcfg(self.machines()[self.base],self.base,template=True)
            safe(self.lima/self.base/"disk");safe(self.lima/self.base/"lima.yaml")
            if self.base=="vault-base":
                need(not any((self.lima/self.base).glob(".copy-*")))
            need(base["status"]=="Stopped" and not self.store.exists() and not os.path.lexists(self.vmstate))
            if self.base=="vault-pilot":
                need(self.vol.name=="VaultTestFixture" and (self.vol/".pilot-owner").read_text().strip()==str(self.src.parent))
            self.store.parent.mkdir(mode=0o700,exist_ok=True);private(self.store.parent)
            self.store.mkdir(mode=0o700);self.stage.mkdir(mode=0o700)
            materialize(self.mirror,files)
            settings=('.ssh.loadDotSSHPubKeys=false | .ssh.forwardAgent=false | .ssh.forwardX11=false | '
                      '.vmOpts.vz.rosetta.enabled=false | .vmOpts.vz.rosetta.binfmt=false | '
                      '.containerd.system=false | .containerd.user=false | .propagateProxyEnv=false | '
                      '.portForwards=[{"guestIP":"0.0.0.0","proto":"any","ignore":true}]')
            self.run("limactl","clone",self.base,self.vm,"--mount-none","--start=false","--set",settings,timeout=150)
            need(self.status()["state"]=="Stopped")
            need((self.vmstate/"disk").stat().st_ino!=(self.lima/self.base/"disk").stat().st_ino)
            self.prepare_clone()

        else:
            need(self.state()["base"]==expected)
        try:return self.boot(before,expected)
        except Exception:
            # Only roll back a start we initiated for a previously stopped clone.
            if self.status()["state"]=="Running":
                self.run("limactl","stop",self.vm,timeout=90)
            raise
    def prepare_clone(self):
        need(self.status()["state"]=="Stopped" and not self.record.exists())
        if self.base=="vault-pilot":
            need(self.vol.name=="VaultTestFixture" and (self.vol/".pilot-owner").read_text().strip()==str(self.src.parent))
            need((self.vmstate/"disk").stat().st_ino!=(self.lima/self.base/"disk").stat().st_ino)
            prior=self.store/"inherited"
            prior.mkdir(mode=0o700)
            for n in (".copy-source",".copy-baseline",".copy-generation"):
                target=self.vmstate/n
                need(target.resolve()==target and target.stat().st_ino!=(self.lima/self.base/n).stat().st_ino)
                target.rename(prior/n)
        need(not os.path.lexists(self.vmstate/".copy-source"))
    def boot(self,before,expected):
        need(manifest(scan(self.mirror))==expected and manifest(scan(self.source,True))==expected)
        self.run("limactl","start","-y","--timeout=150s",self.vm,timeout=175)
        need(self.status()["state"]=="Running")
        if before=="New":
            if self.base=="vault-pilot":
                # Only the newly cloned synthetic lab image has an existing /workspace.
                self.run("limactl","shell","--workdir","/",self.vm,"sudo","/usr/bin/python3","-I","-B","-c",
                    "from pathlib import Path; p=Path('/workspace'); q=Path('/roam-pilot-archive'); assert p.is_dir() and not p.is_symlink() and not q.exists() and (p/'alpha.txt').read_bytes()==b'Release channel: alpha'; p.rename(q)")
            need(manifest(scan(self.mirror))==expected)
            self.vault("copy",timeout=90)
            save(self.record,dict(vm=self.vm,base=expected,files=expected,generation=self.generation(),edits=[],reviews=[],
                 disk=(self.vmstate/"disk").stat().st_ino,config=digest((self.vmstate/"lima.yaml").read_bytes())))
        boot=self.witness()
        self.guest("check",boot)
        return boot
    def generation(self):
        need(safe(self.vmstate/".copy-source").read_text().rstrip("\n")==str(self.transfer))
        return safe(self.vmstate/".copy-generation").read_text().strip()
    def state(self):
        private(self.store);r=read(self.record)
        need(r["generation"]==self.generation())
        need(manifest(scan(self.source,True))==manifest(scan(self.mirror))==manifest(scan(self.vmstate/".copy-baseline"))==r["base"])
        return r
    def guest(self,op,boot,path="",text="",task=None):
        need(self.status()["state"]=="Running" and boot==self.witness())
        r=self.state();expected=r["files"].copy()
        service=self.service if op=="probe" or (op=="command" and self.command=="network") else ""
        need(op!="probe" or service=="pilot" and self.base=="vault-pilot" and read(Path(self.c["services"]))=={"pilot":{"url":"https://example.invalid","allow":["GET /allowed"],"key_command":["/usr/bin/printf","fixture-value-only"]}})
        providers=self.providers and op=="agent" and self.agent=="provider"
        req=json.dumps(dict(task=task,providers=providers,op=op,path=path,text=text,boot=boot,expected=expected,argv=self.argv,service=service),ensure_ascii=False).encode()
        need(len(req)<=GUEST_WIRE_LIMIT)
        code="\n".join((HERE/file).read_text() for file in ("tree.py","tasks.py","guest.py"))
        logs=set((self.vol/"activity").glob("*.jsonl"))
        if self.relay and op=="agent":
            from relay import open_relay
            need(task["mode"]=="provider" and task["provider"]=="openai" and task["model"]==self.project["model"])
            with open_relay(self,boot,task["lease"]) as transient:
                packet=json.loads(req);packet["task"].pop("lease");packet["transient"]=transient
                out=self.vault("run",code,stdin=json.dumps(packet).encode(),timeout=220)
        else:
            out=self.vault("providers" if providers else "run",code,stdin=req,service=service,timeout=220 if op in ("command","agent") else 65)
        records=[]
        for lp in set((self.vol/"activity").glob("*.jsonl"))-logs:
            rows=[json.loads(x) for x in safe(lp).read_text().splitlines()]
            if rows and rows[0].get("vm")==self.vm and rows[0].get("mode")!="relay":records.append(rows)
        need(len(records)==1);rows=records[0]
        need(rows[0]["mode"]=="copy" and rows[0]["where"]=="vault" and rows[0]["proxy"]==bool(service or providers) and rows[-1]["k"]=="end" and rows[-1]["status"]==0)
        if op=="probe":need(any(x["k"]=="blocked" and x["reason"]=="route_not_allowed" for x in rows))
        values=[x[12:] for x in out.splitlines() if x.startswith("ROAM_RESULT ")]
        need(len(values)==1);result=json.loads(values[0])
        if op=="write":expected[path]=digest(text.encode())
        if op=="adopt":expected=task["after"]
        need(result["hashes"]==expected and result["boot"]==boot==self.witness())
        need(self.state()==r)
        if op=="read":need(digest(result["text"].encode())==expected[path])
        if op in ("write","adopt"):
            r["edits"].extend(n for n,h in expected.items() if r["files"].get(n)!=h)
            r["files"]=expected;save(self.record,r)
        return result
    def verify_review(self):
        r=self.state()
        need(re.fullmatch("[a-f0-9]{20}",r["latest"]))
        dest=private(self.stage)/r["latest"]
        need(dest.resolve()==dest and manifest(scan(dest/"files"))==r["reviews"][-1])
        need(self.run("python3","-I",self.src/"bin/ai-vault-stage.py","check",dest,self.transfer).strip()==str(self.vmstate))
        return dest/"files"
    def stage_copy(self,boot,revision):
        self.guest("check",boot);r=self.state()
        need(r["files"]==revision and r["reviews"].count(revision)==0)
        dest=private(self.stage)/secrets.token_hex(10)
        self.vault("pull",dest,timeout=100)
        need(self.witness()==boot and self.state()==r)
        need(dest.resolve()==dest and manifest(scan(dest/"files"))==r["files"])
        for n in ["receipt.json","preview.txt"]:safe(dest/n)
        need(self.run("python3","-I",self.src/"bin/ai-vault-stage.py","check",dest,self.transfer).strip()==str(self.vmstate))
        r["reviews"].append(revision);r["latest"]=dest.name;save(self.record,r)
        return dest.name
    def stop(self):
        need(self.status()["state"]=="Running")
        self.vault("stop",timeout=95)
        need(self.status()["state"]=="Stopped")
    def lock(self):
        need(self.c.get("allowDetach") is True and self.status()["state"]=="Stopped")
        machines=self.machines()
        need(self.vm in machines and all(x["status"]=="Stopped" for x in machines.values()))
        self.run("/usr/bin/hdiutil","detach",self.vol)
        need(not self.mounted())
