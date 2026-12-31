"""Appended to tree.py by the trusted host. This program runs in Linux only."""
import platform,http.client,urllib.parse
def execute_test(files,argv):
    env={"PATH":"/opt/roam-pi:/usr/local/bin:/usr/bin:/bin","LANG":"C.UTF-8",
         "PYTHONDONTWRITEBYTECODE":"1","GIT_CONFIG_NOSYSTEM":"1","GIT_TERMINAL_PROMPT":"0"}
    result=isolated(files,argv,env,offline=True,collect=False,timeout=35)
    return {"code":result["code"],"text":result["text"][:16384]}
def read_guest_request(stream):
    raw = stream.read(GUEST_WIRE_LIMIT + 1)
    need(len(raw) <= GUEST_WIRE_LIMIT)
    request = json.loads(raw)
    need(type(request) is dict)
    return request


def main():
    req=read_guest_request(sys.stdin.buffer)
    need(sys.platform=="linux" and platform.machine()=="aarch64" and "SSH_AUTH_SOCK" not in os.environ)
    base=Path("/workspace")
    need(Path.cwd()==base and Path("/proc/sys/kernel/random/boot_id").read_text().strip()==req["boot"])
    need(not any(x in Path("/proc/mounts").read_text() for x in (" virtiofs "," 9p "," fuse.sshfs ")))
    op=req["op"];out={}
    if "transient" in req:
        env=req.pop("transient")
        need(op=="agent" and not req["providers"] and not req["service"] and req["task"]["provider"]=="openai")
        need(set(env)=={"OPENAI_BASE_URL","OPENAI_API_KEY"})
        need(re.fullmatch(r"http://127\.0\.0\.1:[0-9]{4,5}/openai/v1",env["OPENAI_BASE_URL"]))
        need(re.fullmatch(r"ai_cap_[a-f0-9]{48}",env["OPENAI_API_KEY"]))
        os.environ.update(env)
    with folder(base,lock=True):
        files=scan(base);need(manifest(files)==req["expected"])
        if op=="read":
            valid(req["path"])
            out["text"]=files[req["path"]]
        elif op=="write":
            n=req["path"]
            files[n]=req["text"]
            validate_files(files)
            put(base,n,req["expected"].get(n),req["text"])
        elif op in ("agent","command"):out=job(req,files)
        elif op=="forget":out=forget_conversation(req)
        elif op in ("adopt","discard"):
            out=adopt(req,files) if op=="adopt" else {"discarded":True}
            cleanup_candidate(req["task"])
        elif op=="test":out=execute_test(files,req["argv"])
        elif op=="probe":
            name=req["service"];u=urllib.parse.urlsplit(os.environ["AI_VAULT_"+name.upper().replace("-","_")+"_URL"])
            need(u.hostname=="127.0.0.1" and u.path=="/"+name and u.scheme=="http")
            http=http_client(u.hostname,u.port,timeout=4)
            http.request("GET",u.path+"/denied",headers={"Authorization":"Bearer "+os.environ["AI_VAULT_TOKEN"]})
            r=http.getresponse();need(r.status==403 and json.loads(r.read()).get("error")=="route_not_allowed");http.close()
            out["blocked"]=403
        else:need(op=="check")
        need(scan(base)==files)
        out.update(boot=req["boot"],hashes=manifest(files))
    print("ROAM_RESULT "+json.dumps(out,separators=(",",":")))
http_client=http.client.HTTPConnection
main()
