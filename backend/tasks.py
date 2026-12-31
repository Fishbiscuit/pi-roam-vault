"""Guest-only tasks. Appended after tree.py. The host never interprets task strings."""
import contextlib,difflib,re,tempfile,signal,subprocess
PI_ROOT=Path("/opt/roam-pi")


# The agent container receives a copy through guest-local pipes. The persistent
# side lives in guest RAM, outside the job's private /tmp and /dev/shm mounts.
SESSION_ROOT=Path("/dev/shm/.roam-pi-sessions-v1")
SESSION_LIMIT=1024*1024
SESSION_RECORD_LIMIT=3*SESSION_LIMIT
SESSION_CAPACITY=128
SESSION_SECONDS=1800
SESSION_TURNS=32
JOB_WIRE_LIMIT=32*1024*1024
SESSION_ID=re.compile("[a-f0-9]{32}")
BOOT_ID=re.compile("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
CAPABILITY=re.compile(r"(?i)ai_cap_[a-z0-9_-]{20,}")


def guest_capabilities():
    return tuple(value for key,value in os.environ.items()
                 if value and (key.endswith("_API_KEY") or key in ("AI_VAULT_TOKEN","VAULT_FIXTURE_TOKEN")))


def validate_session(text):
    need(type(text) is str and 0<len(text.encode("utf-8"))<=SESSION_LIMIT and text.endswith("\n"))
    need(not CAPABILITY.search(text) and not any(secret in text for secret in guest_capabilities()))
    records=text.split("\n")[:-1]
    need(0<len(records)<=4096)
    header=json.loads(records[0])
    need(type(header) is dict and header.get("type")=="session" and header.get("version")==3)
    need(type(header.get("id")) is str and 0<len(header["id"])<=64)
    for line in records[1:]:
        item=json.loads(line)
        need(type(item) is dict and type(item.get("type")) is str and item["type"]!="session")
    return text


@contextlib.contextmanager
def session_store(root=None):
    if root is None:
        need(os.getuid() not in (0,65534))
        # Provider and offline jobs both remount this directory before dropping
        # privileges. Refuse a disk-backed guest installation instead of persisting here.
        need(any(line.split()[1:3]==["/dev/shm","tmpfs"]
                 for line in Path("/proc/mounts").read_text().splitlines()))
        root=SESSION_ROOT
    need(root.resolve()==root)
    try:root.mkdir(mode=0o700)
    except FileExistsError:pass
    with folder(root,lock=True) as fd:
        info=os.fstat(fd)
        need(info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700)
        yield fd


def session_record(fd,name):
    try:info=os.stat(name,dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:return None
    need(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o600)
    need(info.st_nlink==1 and 0<info.st_size<=SESSION_RECORD_LIMIT and info.st_dev==os.fstat(fd).st_dev)
    with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),"rb") as stream:
        need(meta(os.fstat(stream.fileno()))==meta(info))
        raw=stream.read(SESSION_RECORD_LIMIT+1)
        need(len(raw)==info.st_size and meta(os.fstat(stream.fileno()))==meta(info)
             and meta(os.stat(name,dir_fd=fd,follow_symlinks=False))==meta(info))
    value=json.loads(raw)
    need(type(value) is dict and set(value)=={"boot","phase","turn","expires","binding","jsonl"})
    need(type(value["boot"]) is str and BOOT_ID.fullmatch(value["boot"]))
    need(type(value["expires"]) is int and value["expires"]>=0 and type(value["turn"]) is int
         and 0<=value["turn"]<=SESSION_TURNS)
    need(value["phase"] in ("running","ready","forgotten"))
    need(type(value["binding"]) is str and re.fullmatch("[a-f0-9]{64}|",value["binding"]))
    if value["phase"]=="ready":need(type(value["jsonl"]) is str and 0<len(value["jsonl"].encode())<=SESSION_LIMIT)
    else:need(value["jsonl"] is None)
    return value


def put_session_record(fd,name,value):
    raw=json.dumps(value,ensure_ascii=False,separators=(",",":")).encode()
    need(0<len(raw)<=SESSION_RECORD_LIMIT)
    temp=".write-"+secrets.token_hex(16)
    descriptor=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        with os.fdopen(descriptor,"wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd)
    finally:
        try:os.unlink(temp,dir_fd=fd)
        except FileNotFoundError:pass


def tombstone(fd,name,record):
    put_session_record(fd,name,{**record,"phase":"forgotten","expires":0,"jsonl":None})


def prune_sessions(fd,boot,now):
    names=os.listdir(fd)
    need(len(names)<=SESSION_CAPACITY+8)
    live_bytes=0
    count=0
    for name in names:
        if re.fullmatch(r"\.write-[a-f0-9]{32}",name):
            info=os.stat(name,dir_fd=fd,follow_symlinks=False)
            need(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
                 and stat.S_IMODE(info.st_mode)==0o600)
            os.unlink(name,dir_fd=fd)
            continue
        need(SESSION_ID.fullmatch(name))
        record=session_record(fd,name)
        if record["boot"]!=boot:
            os.unlink(name,dir_fd=fd)
            continue
        if record["phase"] != "forgotten" and now>=record["expires"]:
            tombstone(fd,name,record)
        elif record["phase"]=="ready":
            live_bytes+=len(record["jsonl"].encode("utf-8"))
        count+=1
    return count,live_bytes


@contextlib.contextmanager
def agent_turn(req,root=None):
    from time import monotonic
    task=req["task"]
    if "conversation" not in task and "turn" not in task:
        yield None
        return
    name=task.get("conversation");turn=task.get("turn");boot=req.get("boot")
    need(type(name) is str and SESSION_ID.fullmatch(name) and type(turn) is int and 1<=turn<=SESSION_TURNS)
    need(type(boot) is str and BOOT_ID.fullmatch(boot))
    mode=task.get("mode")
    need(mode in ("offline","provider") and req.get("op")=="agent")
    need(mode!="offline" or turn<=2)
    fields=[mode]
    if mode=="provider":
        for key in ("provider","model"):
            value=task.get(key)
            need(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:+-]{0,149}",value))
            fields.append(value)
    binding=digest(json.dumps(fields).encode())
    with session_store(root) as fd:
        now=int(monotonic())
        count,live_bytes=prune_sessions(fd,boot,now)
        previous=session_record(fd,name)
        prior=None
        if turn==1:
            need(previous is None and count<SESSION_CAPACITY)
        else:
            need(previous is not None and previous["phase"]=="ready" and previous["turn"]==turn-1
                 and previous["binding"]==binding and previous["expires"]>now)
            prior=validate_session(previous["jsonl"])
            live_bytes-=len(prior.encode("utf-8"))
        # Consume before the job starts. An interrupted or failed attempt cannot
        # replay, and a running marker contains no historical content.
        record=dict(boot=boot,phase="running",turn=turn,expires=now+SESSION_SECONDS,binding=binding,jsonl=None)
        put_session_record(fd,name,record)
        scope=dict(turn=turn,history=prior)
        try:
            yield scope
            if "next" not in scope:
                tombstone(fd,name,record)
            else:
                history=validate_session(scope["next"])
                need(live_bytes+len(history.encode("utf-8"))<=16*SESSION_LIMIT)
                put_session_record(fd,name,{**record,"phase":"ready","jsonl":history,"expires":int(monotonic())+SESSION_SECONDS})
        except BaseException:
            tombstone(fd,name,record)
            raise


def forget_conversation(req,root=None):
    from time import monotonic
    task=req["task"]
    need(type(task) is dict and set(task)=={"conversation"})
    name=task["conversation"];boot=req.get("boot")
    need(type(name) is str and SESSION_ID.fullmatch(name) and type(boot) is str and BOOT_ID.fullmatch(boot))
    with session_store(root) as fd:
        count,_=prune_sessions(fd,boot,int(monotonic()))
        record=session_record(fd,name)
        need(record is not None or count<SESSION_CAPACITY)
        fresh=dict(boot=boot,phase="forgotten",turn=0,expires=0,binding="",jsonl=None)
        tombstone(fd,name,record or fresh)
    return {"forgotten":True}

def runners_support_sessions(runners):
    for runner in runners:
        with runner.open("rb") as source:
            data=source.read(8*1024*1024+1)
        if len(data)>8*1024*1024 or b"ROAM_PI_SESSION_DIR" not in data:
            return False
    return True


def probe():
    values={k:int(v.split()[0])//1024 for k,v in
            (s.split(":",1) for s in Path("/proc/meminfo").read_text().splitlines())}
    runners=[PI_ROOT/"offline.mjs",PI_ROOT/"provider.mjs"]
    files=[PI_ROOT/n for n in ("node","manifest.json","pi-package/dist/bundle/cli.js")]+runners
    trusted=all(p.resolve()==p and p.is_file() and p.stat().st_uid==0 and not p.stat().st_mode&0o022 for p in files)
    ready=trusted and runners_support_sessions(runners)
    return dict(telemetry=dict(totalMiB=values["MemTotal"],usedMiB=values["MemTotal"]-values["MemAvailable"],
                               load=float(Path("/proc/loadavg").read_text().split()[0])),
                agentReady=ready,runtime="Pi CLI · Linux ARM64" if ready else "Guest Pi runtime unavailable")

def diff_text(old,new):
    result = []
    budget = 120000

    def add(line):
        nonlocal budget
        budget -= len(line.encode("utf-8"))
        need(budget >= 0)
        result.append(line)

    for name in sorted(set(old)|set(new)):
        if old.get(name)==new.get(name):continue
        need(name in new) # A candidate cannot silently delete source.
        before=old.get(name,"");after=new[name]
        need(all(ch.isprintable() or ch in "\r\n\t" for ch in before+after))
        add(("Edit " if name in old else "Create ") + name + "\n")
        for line in difflib.unified_diff(before.splitlines(True),after.splitlines(True),"before/"+name,"after/"+name):
            add(line.replace("\r", "\\r") + ("" if line.endswith("\n") else "\n\\ No newline at end of file\n"))
    return "".join(result)

# Root touches only fixed namespace mounts. Work files and task arguments
# reach the payload process on stdin after privileges have been dropped.
BOOTSTRAP="""
import os,subprocess
def mount(*args):
    subprocess.run(['/usr/bin/mount',*args],check=True)
mount('--make-rprivate','/')
for path in ('/workspace','/home'):
    mount('-t','tmpfs','-o','ro,mode=000,nosuid,nodev,noexec','tmpfs',path)
mount('-t','tmpfs','-o','mode=1777,size=256m,nosuid,nodev','tmpfs','/tmp')
if os.path.isdir('/dev/shm'):
    mount('-t','tmpfs','-o','mode=1777,size=32m,nosuid,nodev,noexec','tmpfs','/dev/shm')
if %r:
    mount('-t','tmpfs','-o','ro,mode=000,nosuid,nodev,noexec','tmpfs','/run')
    subprocess.run(['/usr/sbin/ip','link','set','lo','up'],check=True)
os.execv('/usr/bin/setpriv',['setpriv','--reuid=65534','--regid=65534','--clear-groups',
    '--no-new-privs','--bounding-set=-all','--','/usr/bin/python3','-I','-B','-c',%r])
"""
EXECUTE="""
import base64,ctypes,json,os,sys,resource,socket,subprocess,tempfile,stat,re
from pathlib import Path
assert os.getuid()==os.geteuid()==65534 and not os.getgroups()
assert os.getpid()==1
assert ctypes.CDLL(None).prctl(4,0,0,0,0)==0  # PR_SET_DUMPABLE
os.umask(0o077)
raw=sys.stdin.buffer.read(JOB_WIRE_LIMIT+1)
assert len(raw)<=JOB_WIRE_LIMIT
r=json.loads(raw)
del raw
if r['offline']:assert {n for _,n in socket.if_nameindex()}=={'lo'}
cwd=Path(r['cwd'])
assert re.fullmatch(r'/tmp/roam-[a-z0-9_]{8}/src',str(cwd))
cwd.mkdir(mode=0o700,parents=True)
assert cwd.parent.stat().st_uid==65534
def safe_parts(name):
    parts=name.split("/")
    assert 0<len(name)<=MAX_PATH and len(parts)<=MAX_DEPTH
    assert all(re.fullmatch(COMPONENT,part) and not part.endswith(".")
               and not re.match(SENSITIVE,part) for part in parts)
    return parts

projects=r.pop("files")
assert type(projects) is dict and 0<len(projects)<=MAX_FILES
total=0
for key,value in projects.items():
    dest=cwd.joinpath(*safe_parts(key))
    assert type(value) is str and len(value)<=MAX_B64_FILE
    data=base64.b64decode(value,validate=True)
    total+=len(data)
    assert len(data)<=MAX_FILE and total<=MAX_TREE and b'\\x00' not in data
    dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with dest.open('xb') as out:out.write(data)
del projects,data
session_fd=None
session_dir=None
session=r["session"]
if session is not None:
    session_dir=cwd.parent/"pi-session"
    session_dir.mkdir(mode=0o700)
    session_fd=os.open(session_dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    assert os.fstat(session_fd).st_uid==65534
    if session["history"] is not None:
        with (session_dir/"session.jsonl").open("xb") as out:out.write(session["history"].encode())
    r["env"]["ROAM_PI_SESSION_DIR"]=str(session_dir)
    if session["turn"]>1:r["env"]["ROAM_PI_FOLLOWUP"]="1"
os.chdir(cwd)
for key,value in [(resource.RLIMIT_FSIZE,32*1024*1024),(resource.RLIMIT_NOFILE,256),(resource.RLIMIT_CPU,100),(resource.RLIMIT_NPROC,128),(resource.RLIMIT_CORE,0)]:
    resource.setrlimit(key,(value,value))
with tempfile.TemporaryFile() as output:
    p=subprocess.run(r['argv'],cwd=cwd,env=r['env'],input=r['input'].encode(),stdout=output,stderr=subprocess.STDOUT,timeout=r['timeout'])
    output.seek(0);text=output.read(32768).decode('utf-8','replace')
if r['collect'] and p.returncode==0:
    # Drain children before reading any output files. Namespace PID 1 remains
    # the trusted reader and exits once the checked receipt is emitted.
    import signal,time
    deadline=time.monotonic()+3
    while True:
        remaining=[int(item.name) for item in Path('/proc').iterdir() if item.name.isdecimal() and int(item.name)>1]
        if not remaining:break
        assert time.monotonic()<deadline
        for pid in remaining:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            try:os.waitpid(pid,os.WNOHANG)
            except ChildProcessError:pass
        time.sleep(0.01)
    total=0
    files={}
    count=0
    device=cwd.lstat().st_dev
    for path,dirs,names,fd in os.fwalk(cwd,follow_symlinks=False):
        relative=Path(path).relative_to(cwd)
        entries=dirs+names
        assert len(relative.parts)<MAX_DEPTH and len(entries)<=MAX_ENTRIES
        assert len({item.casefold() for item in entries})==len(entries)
        for name in entries:
            info=os.stat(name,dir_fd=fd,follow_symlinks=False)
            assert info.st_dev==device and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))
        dirs[:]=[name for name in dirs if name not in EXCLUDED]
        count+=len(dirs)+sum(name not in EXCLUDED for name in names)
        assert count<=MAX_ENTRIES
        for name in dirs:
            safe_parts((relative/name).as_posix())
        for name in names:
            if name in EXCLUDED:continue
            entry=(relative/name).as_posix()
            safe_parts(entry)
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            assert st.st_dev==device and stat.S_ISREG(st.st_mode) and st.st_nlink==1
            assert st.st_size<=MAX_FILE and total+st.st_size<=MAX_TREE and len(files)<MAX_FILES
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(f,'rb') as src:
                opened=os.fstat(src.fileno())
                assert (opened.st_dev,opened.st_ino,opened.st_size,opened.st_nlink)==(st.st_dev,st.st_ino,st.st_size,1)
                data=src.read(st.st_size+1)
                final=os.fstat(src.fileno())
                assert (final.st_size,final.st_mtime_ns,final.st_ctime_ns)==(opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns)
            assert len(data)==st.st_size and b'\\x00' not in data
            total+=len(data)
            data.decode('utf-8')
            files[entry]=base64.b64encode(data).decode('ascii')
    assert files
else:
    files=None
out=dict(code=p.returncode,text=text,files=files)
if session_fd is not None:
    if p.returncode==0:
        # This follows process reaping. Keep the opened, distinct directory and
        # refuse any replacement, extra file, link, FIFO or non-private history.
        directory=os.fstat(session_fd)
        actual=session_dir.lstat()
        assert (actual.st_dev,actual.st_ino)==(directory.st_dev,directory.st_ino)
        assert stat.S_IMODE(directory.st_mode)==0o700 and os.listdir(session_fd)==["session.jsonl"]
        info=os.stat("session.jsonl",dir_fd=session_fd,follow_symlinks=False)
        assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid==65534
        assert info.st_dev==directory.st_dev and stat.S_IMODE(info.st_mode)==0o600
        assert 0<info.st_size<=1024*1024
        fd=os.open("session.jsonl",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=session_fd)
        with os.fdopen(fd,"rb") as history:
            opened=os.fstat(history.fileno())
            assert (opened.st_dev,opened.st_ino)==(info.st_dev,info.st_ino)
            raw=history.read(1024*1024+1)
            final=os.fstat(history.fileno())
            assert len(raw)==info.st_size and (final.st_size,final.st_mtime_ns,final.st_ctime_ns)==(opened.st_size,opened.st_mtime_ns,opened.st_ctime_ns)
            out["session_jsonl"]=raw.decode("utf-8")
    os.close(session_fd)
print(json.dumps(out,ensure_ascii=False,separators=(",",":")))
"""

def sandbox_script():
    limits = {
        "JOB_WIRE_LIMIT": JOB_WIRE_LIMIT, "MAX_FILE": MAX_FILE, "MAX_TREE": MAX_TREE,
        "MAX_FILES": MAX_FILES, "MAX_ENTRIES": MAX_ENTRIES, "MAX_PATH": MAX_PATH,
        "MAX_DEPTH": MAX_DEPTH, "MAX_B64_FILE": MAX_B64_FILE, "EXCLUDED": tuple(sorted(EXCLUDED)),
        "COMPONENT": COMPONENT, "SENSITIVE": SENSITIVE,
    }
    return "".join(name+"="+repr(value)+"\n" for name,value in limits.items())+EXECUTE


def bounded_job_json(value):
    wire = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    need(len(wire) <= JOB_WIRE_LIMIT)
    return wire


def isolated(files,argv,env,stdin="",offline=True,collect=False,timeout=185,session=None):
    need(session is None or collect)
    with tempfile.TemporaryDirectory(prefix="roam-",dir="/tmp") as name:
        root=Path(name);src=root/"src"
        env={**env,"HOME":str(root),"TMPDIR":str(root)}
        # Network mode retains the guest network for the reverse tunnel. Every
        # job receives its own PID and private mount namespace.
        options=["--mount","--mount-proc","--pid","--fork","--kill-child=KILL"]
        if offline:options.append("--net")
        command=["/usr/bin/sudo","-n","/usr/bin/unshare",*options,
                 "/usr/bin/python3","-I","-B","-c",BOOTSTRAP%(offline,sandbox_script())]
        if argv[0]==str(PI_ROOT/"node") and argv[3]=="<workspace>":argv=[*argv[:3],str(src),*argv[4:]]
        wire=bounded_job_json(dict(argv=argv,env=env,cwd=str(src),input=stdin,offline=offline,
                                   session=session,collect=collect,files=pack_tree(files),timeout=timeout-7))
        with tempfile.TemporaryFile() as output:
            p=subprocess.Popen(command,env={"PATH":"/usr/bin:/bin"},stdin=subprocess.PIPE,stdout=output,
                               stderr=subprocess.DEVNULL,start_new_session=True,cwd="/")
            try:p.communicate(wire,timeout=timeout)
            finally:
                if p.poll() is None:
                    try:os.killpg(p.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                p.wait()
            need(p.returncode==0)
            output.seek(0);reply=output.read(JOB_WIRE_LIMIT+1)
            need(len(reply)<=JOB_WIRE_LIMIT)
        result=json.loads(reply)
        need(type(result["code"])==int and type(result["text"])==str)
        if result["files"] is not None:
            result["files"]=unpack_tree(result["files"])
        return result

def job(req,files):
    response={}
    try:
        with agent_turn(req) as session:
            response=run_job(req,files,session)
    except BaseException:
        if response.get("candidate"):
            cleanup_candidate(response)
        raise
    return response


def run_job(req,files,session):
    alias=req["op"];q=req["task"];mode=q["mode"]
    need(alias in ("agent","command") and mode in ("offline","provider","network"))
    need(alias!="agent" or mode in ("offline","provider"))
    need(alias!="command" or mode in ("offline","network"))
    env=dict(PATH="/opt/roam-pi:/usr/local/bin:/usr/bin:/bin:/snap/bin",
             LANG="C.UTF-8",CI="1",PYTHONDONTWRITEBYTECODE="1",GIT_CONFIG_NOSYSTEM="1",GIT_TERMINAL_PROMPT="0")
    stdin=""
    if alias=="agent":
        need(probe()["agentReady"])
        # The runner takes its physical working directory as an argument. The
        # sandbox replaces this fixed placeholder with its own path.
        argv=[str(PI_ROOT/"node"),str(PI_ROOT/(mode+".mjs")),str(PI_ROOT/"pi-package"),"<workspace>"]
        if mode=="provider":
            name=q["provider"]
            url,key={"openai":("OPENAI_BASE_URL","OPENAI_API_KEY"),"anthropic":("ANTHROPIC_BASE_URL","ANTHROPIC_API_KEY"),
                     "ollama":("OLLAMA_BASE_URL","OLLAMA_API_KEY"),
                     "openrouter":("OPENROUTER_BASE_URL","OPENROUTER_API_KEY"),"gemini":("GOOGLE_GENERATIVE_AI_BASE_URL","GEMINI_API_KEY")}[name]
            need(os.environ[url].startswith("http://127.0.0.1:") and os.environ[key])
            for k in (url,key):env[k]=os.environ[k]
            argv.extend([name,q["model"]]);stdin=q["input"]
        else:
            need(q["input"]==("Continue offline compatibility trial" if session and session["turn"]>1 else "Run offline compatibility trial"))
    else:
        argv=["/bin/bash","--noprofile","--norc","-c",q["input"]]
        service=req.get("service","")
        if service:
            from urllib.parse import urlsplit
            need(mode=="network" and re.fullmatch(r"[a-z][a-z0-9-]{0,30}",service))
            name="AI_VAULT_"+service.upper().replace("-","_")+"_URL"
            url=urlsplit(os.environ[name])
            need(url.scheme=="http" and url.hostname=="127.0.0.1" and url.port and
                 not url.username and not url.password and not url.query and not url.fragment and url.path=="/"+service)
            need(re.fullmatch(r"ai_cap_[a-f0-9]{48}",os.environ["AI_VAULT_TOKEN"]))
            env.update({name:os.environ[name],"AI_VAULT_TOKEN":os.environ["AI_VAULT_TOKEN"]})
    offline=mode=="offline"
    result=isolated(files,argv,env,stdin,offline,collect=True,session=session)
    text=result["text"]
    for secret in guest_capabilities():text=text.replace(secret,"[filtered]")
    text=CAPABILITY.sub("[filtered]",text)
    history=result.pop("session_jsonl",None)
    headers=[]
    if session:
        need((result["code"]==0)==(history is not None))
        if history is not None:
            session["next"]=validate_session(history)
        for content in (session["history"],history):
            if content:
                header=content.split("\n",1)[0]
                headers.extend((header,json.dumps(header)[1:-1]))
        need(not any(header in text for header in headers))
    else:need(history is None)
    changes=result["files"]
    diff=""
    if result["code"]==0:
        validate_files(changes)
        need(set(files) <= set(changes))
        for name,value in changes.items():
            valid(name)
            need(type(value)==str)
            if files.get(name)==value:continue
            need(not CAPABILITY.search(value) and not any(secret in value for secret in guest_capabilities()))
            if session:
                need(name.split("/")[-1].casefold()!="session.jsonl" and not any(header in value for header in headers))
        diff=diff_text(files,changes)
    response=dict(code=result["code"],text=text,network="loopback" if offline else "guest",diff=diff)
    if session:
        response.update(turn=session["turn"],continued=session["turn"]>1)
    if diff:
        candidate=Path("/tmp")/("vault-change-"+secrets.token_hex(16))
        materialize(candidate,changes)
        response.update(candidate=candidate.name,after=manifest(changes))
    return response

def cleanup_candidate(q):
    import shutil
    need(re.fullmatch("vault-change-[a-f0-9]{32}",q["candidate"]))
    dest=Path("/tmp")/q["candidate"]
    need(dest.resolve()==dest and dest.stat().st_uid==os.getuid() and not dest.stat().st_mode&0o077)
    need(shutil.rmtree.avoids_symlink_attacks)
    with folder(dest,lock=True):
        need(manifest(scan(dest))==q["after"])
    shutil.rmtree(dest)

def adopt(req,files):
    q=req["task"]
    need(re.fullmatch("vault-change-[a-f0-9]{32}",q["candidate"]))
    dest=Path("/tmp")/q["candidate"]
    base=Path("/workspace")
    originals=files.copy()
    attempted=[]
    created=[]
    with folder(dest,lock=True), project_root(base) as root:
        device = os.fstat(root).st_dev
        changes=scan(dest)
        need(manifest(changes)==q["after"] and digest(diff_text(originals,changes).encode())==q["delta"])
        need(manifest(scan(base))==req["expected"])
        try:
            for name,value in changes.items():
                if originals.get(name)==value:continue
                need(not re.search(r"ai_cap_[a-f0-9]{48}",value,re.I))
                with contextlib.ExitStack() as stack:
                    d=root
                    path=base
                    for part in valid(name)[:-1]:
                        path=path/part
                        try:
                            os.mkdir(part,mode=0o700,dir_fd=d)
                            entry=os.stat(part,dir_fd=d,follow_symlinks=False)
                            created.append((path,meta(entry)[:2]))
                        except FileExistsError:pass
                        d=stack.enter_context(folder(part,d))
                        need(os.fstat(d).st_dev==device)
                attempted.append(name)
                put(base,name,req["expected"].get(name),value)
            need(scan(base)==changes)
        except Exception:
            for name in reversed(attempted):
                with project_root((base/name).parent) as parent:
                    need(os.fstat(parent).st_dev==device)
                    n=(base/name).name
                    try:actual=digest(readfile(parent,n))
                    except FileNotFoundError:
                        need(name not in originals);continue
                    if actual==req["expected"].get(name):continue
                    need(actual==q["after"][name])
                    if name in originals:put(base,name,actual,originals[name])
                    else:os.unlink(n,dir_fd=parent)
            for path,identity in reversed(created):
                with project_root(path.parent) as parent:
                    need(os.fstat(parent).st_dev==device)
                    need(meta(os.stat(path.name,dir_fd=parent,follow_symlinks=False))[:2]==identity)
                    os.rmdir(path.name,dir_fd=parent)
            need(scan(base)==originals)
            raise
        files.clear()
        files.update(changes)
    return dict(changed=True)
