"""Local owner enrollment. Never installs or changes Roam or starts a VM."""
from pathlib import Path
import os,sys,argparse,shutil,tempfile,getpass,json,subprocess
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here/"backend"))
from engine import Engine,checkcfg,private,safe,read,save,folder,need,scan,digest,check_argv,manifest,guard_project
os.umask(0o077)
parser=argparse.ArgumentParser()
parser.add_argument("--config",type=Path,default=Path.home()/".config/pi-roam-vault")
commands=parser.add_subparsers(dest="action",required=True)
setup=commands.add_parser("setup",help="Open upstream AI Vault on this Mac for local setup and Keychain prompts")
setup.add_argument("--upstream",required=True,type=Path)
init=commands.add_parser("init")
init.add_argument("--upstream",required=True,type=Path)
init.add_argument("--bundle",type=Path,default=Path.home()/".ai-vault.sparsebundle")
init.add_argument("--volume",type=Path,default=Path("/Volumes/AIVault"))
init.add_argument("--rsync",required=True,type=Path,help="Trusted rsync 3 executable")
init.add_argument("--lima",required=True,type=Path,help="Trusted limactl executable")
init.add_argument("--services",type=Path,default=Path.home()/".config/ai-vault/services.json")
init.add_argument("--desktop-controls",action="store_true",help="Allow an owner to open the upstream AI Vault application on this Mac")
init.add_argument("--allow-detach",action="store_true")
add=commands.add_parser("add")
add.add_argument("alias")
add.add_argument("source",type=Path)
group=add.add_mutually_exclusive_group()
group.add_argument("--service")
group.add_argument("--chatgpt-relay",action="store_true",help="Use an owner-started Codex subscription relay for an approved public project.")
group.add_argument("--ai-providers",action="store_true",help="Allow the enrolled Pi agent to use upstream provider proxy capabilities. Costs may apply.")
add.add_argument("--public-project",action="store_true",help="Confirm every enrolled file is public and may be shared with OpenAI")
add.add_argument("--agent",choices=["offline","provider","off"],default="off")
add.add_argument("--provider",choices=["anthropic","openai","openrouter","gemini","ollama"])
add.add_argument("--model")
add.add_argument("--command",choices=["offline","network","off"],default="off")
add.add_argument("--test",nargs=argparse.REMAINDER,required=True)
for cmd in ["status","review"]:
    commands.add_parser(cmd).add_argument("alias")
a=parser.parse_args()
root=Path(os.path.abspath(a.config))
def main():
    if a.action=="setup":
        upstream=a.upstream.resolve(strict=True)
        for name,h in {**read(here/"upstream.json"),**read(here/"desktop.json")}.items():
            need(digest(safe(upstream/name).read_bytes())==h,"AI Vault version mismatch")
        subprocess.run([upstream/"bin/ai-sandbox","ui"],cwd=upstream,env=dict(HOME=str(Path.home()),USER=getpass.getuser(),
            PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",LANG="en_US.UTF-8"),
            check=True,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        print("Opened the upstream AI Vault controls locally. Finish setup on the Mac.")
        return
    if a.action=="init":
        upstream=a.upstream.resolve(strict=True)
        pins=read(here/"upstream.json")
        for name,expected in pins.items():
            need(digest(safe(upstream/name).read_bytes())==expected,"AI Vault version mismatch")
        for exe,name in [(a.lima,"limactl"),(a.rsync,"rsync")]:
            need(exe.name==name and exe.is_absolute() and os.access(exe,os.X_OK) and ":" not in str(exe))
        need(a.bundle.exists() and a.volume.parent==Path("/Volumes"))
        cfg=dict(base="vault-base",upstream=str(upstream),home=str(Path.home()),user=getpass.getuser(),
            volume=str(a.volume),bundle=str(a.bundle.resolve()),services=str(a.services.absolute()),
            path=":".join([str(a.lima.parent),str(a.rsync.parent),str(Path(sys.executable).parent),"/usr/bin:/bin:/usr/sbin:/sbin"]),
            tmp=str(Path(tempfile.gettempdir()).resolve())+"/",allowDetach=a.allow_detach,projects={},pins=pins,rsync=str(a.rsync))
        if a.desktop_controls:
            cfg["desktop"]=read(here/"desktop.json")
            for name,h in cfg["desktop"].items():need(digest(safe(upstream/name).read_bytes())==h)
        need(not root.exists() and root.resolve()==root,"Use a new private configuration directory")
        root.mkdir(mode=0o700,parents=True)
        shutil.copytree(here/"backend",root/"backend",ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(here/"profiles",root/"profiles",ignore=shutil.ignore_patterns("__pycache__"))
        save(root/"vault.json",cfg)
        print("Saved private configuration. Enroll a project with add.")
        return
    private(root)
    with folder(root,lock=True):
        if a.action=="add":
            cfg=read(root/"vault.json")
            need(a.alias not in cfg["projects"],"Alias already enrolled")
            source=Path(os.path.abspath(a.source))
            need(source.resolve()==source and source.is_dir())
            guard_project(cfg,source)
            project=dict(source=str(source),test=check_argv(a.test),providers=a.ai_providers,agent=a.agent,provider=a.provider,model=a.model,command=a.command)
            need(not a.public_project or a.chatgpt_relay,"Use --public-project with --chatgpt-relay")
            if a.chatgpt_relay:
                items=manifest(scan(source,True))
                need(a.public_project or items==read(here/"test/sample-source.json"),"Confirm a public project with --public-project")
                project.update(chatgptRelay=True,publicTree=digest(json.dumps(items,sort_keys=True).encode()))
            need(not a.ai_providers or a.agent=="provider","Enable provider mode to use this setting")
            if a.service:
                need(a.command=="network","Custom services require a network-enabled guest command")
                project.update(service=a.service,serviceHash=digest(safe(Path(cfg["services"])).read_bytes()))
            cfg["projects"][a.alias]=project
            # Validate the candidate before replacing any active configuration.
            with tempfile.TemporaryDirectory(dir=root) as name:
                candidate=Path(name)
                save(candidate/"vault.json",cfg)
                v=Engine(candidate,a.alias)
                need(not source.is_relative_to(root))
                need(v.status()["state"]=="New","Expected an unlocked volume and a fresh project")
                checkcfg(v.machines()[v.base],v.base,template=True)
                files=scan(source,True)
                print("Enrolled",a.alias,"with",len(files),"files. Review the full list in Machines before creation.")
                save(root/"vault.json",cfg)
            return
        v=Engine(root,a.alias)
        state=v.status()["state"]
        if a.action=="status":
            print(a.alias,v.vm,state)
        else:
            need(state in ("Running","Stopped"))
            print("Verified latest staged files",v.verify_review())
if __name__=="__main__":
    try:main()
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        sys.exit("Configuration refused. Check the local paths, pinned upstream, permissions, project rules and template. "+(str(exc) if type(exc)==ValueError else ""))
