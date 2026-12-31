"""Local, scratch-only safety regressions, no VM required."""
import os,sys,subprocess,tempfile,json,unittest
from pathlib import Path
from unittest.mock import patch
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base/"backend"))
import tree
from engine import Engine,checkcfg,check_argv,private,save,read
from broker import redacted,difference,dispatch,pi_evidence
class Safety(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.d=Path(d.name).resolve();self.p=self.d/"src"
        tree.materialize(self.p,{"f.py":"ok","sub/g.py":"value"})
    def refusal(self,f,*args):
        with self.assertRaises((OSError,ValueError)):f(*args)
    def test_offline_evidence(self):
        # These are the expected hashes, not a claim of guest execution.
        name="bin/ai_vault_activity.py"
        source="f12d820a3615fa305e4c7ae5a10f67f0aaae429066cd9b0d7e7bb952b2052fca"
        first="32b4970aa0d5bb2269587110c170579acdcde682728521085dd5192b8a136e70"
        second="e512ae61901718251be8aff0f9b9dc1e73ae203a9cd347bcec7b8d2dbe9411ab"
        event=dict(engine="Pi coding agent",platform="linux",architecture="arm64",version="1.10.0",
            model="offline scripted provider",originalsPreserved=True,pid=27,edited=name,sha256=first,
            tools=["bash","read","edit","bash","edit","bash"],tests=[2,3,4],turnCount=1,continued=False)
        job=dict(hashes={name:source,"test.py":"c"*64},after={name:first,"test.py":"c"*64},
                 candidate="temporary",network="loopback")
        self.assertEqual(pi_evidence(event,"offline",job,1),event["tools"])
        for key,value in dict(platform="darwin",architecture="x64",model="autonomous",tools=["read"],
                              pid=0,tests=[4],sha256="d"*64).items():
            self.refusal(pi_evidence,{**event,key:value},"offline",job,1)
        for values in (dict(network="guest"),dict(candidate=None),dict(after={name:first,"test.py":"e"*64}),
                       dict(hashes={name:"b"*64,"test.py":"c"*64})):
            self.refusal(pi_evidence,event,"offline",{**job,**values},1)
        forged="a"*64
        self.refusal(pi_evidence,{**event,"sha256":forged},"offline",{**job,"after":{name:forged,"test.py":"c"*64}},1)
        continuation={**event,"sha256":second,"tools":["read","bash","edit","bash"],
                      "tests":[4,4],"turnCount":2,"continued":True}
        followup={**job,"hashes":job["after"],"after":{name:second,"test.py":"c"*64}}
        self.assertEqual(pi_evidence(continuation,"offline",followup,2),continuation["tools"])
        self.refusal(pi_evidence,continuation,"offline",{**followup,"hashes":job["hashes"]},2)
        self.refusal(pi_evidence,{**continuation,"sha256":forged},"offline",
                     {**followup,"after":{name:forged,"test.py":"c"*64}},2)
    def test_provider_evidence(self):
        event=dict(engine="Pi coding agent",platform="linux",architecture="arm64",version="1.10.0",
            transport="AI Vault proxy",tools=[dict(name="bash",error=True)])
        self.assertEqual(pi_evidence(event,"provider",dict(network="guest")),["bash · failed"])
        self.refusal(pi_evidence,event,"offline",dict(network="guest"))
        self.refusal(pi_evidence,dict(event,transport="direct"),"provider",dict(network="guest"))
    def test_source(self):
        (self.p/".env").write_text("omitted")
        self.assertEqual(tree.scan(self.p,True),{"f.py":"ok","sub/g.py":"value"})
        self.refusal(tree.scan,self.p)
        (self.p/"safe.key").write_text("denied")
        self.refusal(tree.scan,self.p,True)
    def test_link(self):
        (self.p/"link").symlink_to(self.p/"f.py")
        self.refusal(tree.scan,self.p,True)
        self.refusal(tree.put,self.p,"link",tree.digest(b"ok"),"no")
    def test_directory_link(self):
        (self.d/"other").mkdir()
        (self.p/"escape").symlink_to(self.d/"other")
        self.refusal(tree.put,self.p,"escape/a",None,"no")
        self.assertFalse((self.d/"other/a").exists())
    def test_hardlink(self):
        os.link(self.p/"f.py",self.d/"external")
        self.refusal(tree.scan,self.p)
        self.refusal(tree.put,self.p,"f.py",tree.digest(b"ok"),"bad")
        self.assertEqual((self.d/"external").read_text(),"ok")
    def test_size_and_binary(self):
        for b in (b"\x00",b"\xff",b"x"*(1+tree.MAX_FILE)):
            (self.p/"f.py").write_bytes(b)
            self.refusal(tree.scan,self.p)
    def test_path(self):
        for s in ("/x","../../x","a/./c",".env","x//y","x\\y","a/.ssh/id_rsa","x.pem","a/credentials.json","/workspace/a"):
            self.refusal(tree.valid,s)
    def test_concurrent(self):
        with tree.folder(self.p,lock=True):
            with self.assertRaises(BlockingIOError):
                with tree.folder(self.p,lock=True):self.fail()
        with tree.folder(self.p,lock=True):pass
    def test_replace_during_read(self):
        original=os.read
        def replace(fd,n):
            result=original(fd,n)
            target=self.p/"f.py";tmp=self.d/"swap";tmp.write_bytes(result);os.replace(tmp,target)
            return result
        with patch.object(tree.os,"read",replace):self.refusal(tree.scan,self.p)
    def test_stale(self):
        self.refusal(tree.put,self.p,"f.py",tree.digest(b"stale"),"bad")
        self.assertEqual((self.p/"f.py").read_text(),"ok")
    def test_source_drift(self):
        v=object.__new__(Engine)
        v.source=self.p;v.store=self.d;v.mirror=self.d/"mirror";v.vmstate=self.d/"vm";v.vmstate.mkdir()
        v.record=self.d/"record";v.generation=lambda:"g"
        for p in [v.mirror,v.vmstate/".copy-baseline"]:tree.materialize(p,tree.scan(self.p))
        save(v.record,dict(generation="g",base=tree.manifest(tree.scan(self.p))))
        v.state();(self.p/"f.py").write_text("changed");self.refusal(v.state)
    def test_reject_mounts_and_ssh(self):
        c=dict(vmType="vz",arch="aarch64",os="Linux",mounts=[],networkOpts=dict(hostLoopback=False),
               ssh={},propagateProxyEnv=False,containerd={},portForwards=[dict(ignore=True,proto="any",guestPortRange=[1,65535])])
        row=dict(name="a",status="Running",config=c)
        checkcfg(row,"a")
        self.refusal(checkcfg,row,"b")
        for k,val in dict(mounts=[{"location":"/"}],ssh={"forwardAgent":True},portForwards=[],additionalDisks=["a"],
                          networkOpts={"hostLoopback":True},networks=["user-v2"],propagateProxyEnv=True).items():
            self.refusal(checkcfg,dict(row,config={**c,k:val}),"a")
    def test_fixed_exec(self):
        check_argv(["/usr/bin/python3","-I","-B","tests/test.py"])
        check_argv(["/opt/roam-pi/node","tests/main.js"])
        for cmd in (["/opt/roam-pi/node","-e","unsafe"],["/bin/sh"],["/usr/bin/python3","-c","exit"],["/usr/bin/make","a;pwd"],["/usr/bin/node","../other"]):
            self.refusal(check_argv,cmd)
    def test_redaction(self):
        value=redacted("Bearer abcdefghijkl /Users/test/private /Volumes/drive/key sk-fake-secret AI_VAULT_TOKEN=disposable")
        for s in ("abcdef","private","drive","sk-fake","disposable"):self.assertNotIn(s,value)
    def test_untrusted_error(self):
        proc=subprocess.run([sys.executable,"-I","-B",str(base/"backend/broker.py")],capture_output=True,
              input=b'{"alias":"../../x","op":"arbitrary"}',env={"PI_ROAM_VAULT_HOME":str(self.d)})
        self.assertEqual((proc.returncode,proc.stdout,proc.stderr),(1,b"",b"Vault operation refused\n"))
    def test_review(self):
        self.assertIn("No newline",difference("f","old","new\n"))
        self.refusal(difference,"x","ok","a\u202eb")
    def test_wrong_boot(self):
        v=object.__new__(Engine);v.status=lambda:{"state":"Running"};v.witness=lambda:"actual"
        self.refusal(dispatch,v,dict(op="stop",boot="other"))
        self.refusal(v.guest,"read","other")
if __name__=="__main__":unittest.main()
