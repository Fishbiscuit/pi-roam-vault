"""Load the alpha directory unmodified in a disposable copy of the installed Roam test host."""
from pathlib import Path
from tempfile import TemporaryDirectory
import secrets,re,argparse,os,subprocess,shutil,json,sys
os.umask(0o077)
base=Path(__file__).resolve().parent
parser=argparse.ArgumentParser()
parser.add_argument("mode",choices=["check","test","console","ui"])
parser.add_argument("--config",type=Path)
parser.add_argument("--installed-helper",action="store_true",help="Exercise the private backend copy and default system Python")
parser.add_argument("--tsc",type=Path)
parser.add_argument("--release",type=Path,default=Path.home()/"Library/Application Support/Pi/Install/current")
parser.add_argument("--project",default="activity")
args=parser.parse_args()
release=args.release.resolve(strict=True)
deps=release/"node_modules"
roam=deps/"@earendil-works/pi-roam"
if json.loads((roam/"package.json").read_text())["version"]!="1.10.0": sys.exit("Expected Roam 1.10.0")
with TemporaryDirectory(prefix="qz-aivault-") as name:
    tmp=Path(name).resolve()
    root=tmp/"vault-alpha"
    shutil.copytree(base,root,ignore=shutil.ignore_patterns(".git","node_modules","__pycache__","captures","media"))
    (tmp/"node_modules").symlink_to(deps,target_is_directory=True)
    (tmp/"home").mkdir()
    env=dict(PATH=str(release/"node/bin")+":/usr/bin:/bin",HOME=str(tmp/"home"),TMPDIR=str(tmp),
      XDG_CONFIG_HOME=str(tmp/"config"),XDG_DATA_HOME=str(tmp/"data"),XDG_CACHE_HOME=str(tmp/"cache"),
      CI="1",NO_COLOR="1",PI_ROAM_VAULT_PLUGIN=str(root),PI_ROAM_VAULT_PYTHON=sys.executable)
    def node(*params):
        ret=subprocess.run([release/"node/bin/node",*params],env=env,cwd=root)
        if ret.returncode: sys.exit(ret.returncode)
    if args.mode=="check":
        if args.tsc:node(args.tsc.resolve(),"-p",".")
        node(roam/"dist/pi-roam.js","plugin","check",".")
    elif args.mode=="test":
        node("--import","@earendil-works/pi-roam/v1/testing/register","--test",*sorted(str(p) for p in (root/"test").glob("*.test.ts")))

    else:
        if not args.config:parser.error("--config required")
        env["PI_ROAM_VAULT_HOME"]=str(args.config.resolve(strict=True))
        if args.installed_helper:
            env.pop("PI_ROAM_VAULT_PLUGIN");env.pop("PI_ROAM_VAULT_PYTHON")
        node("--import","@earendil-works/pi-roam/v1/testing/register","test/agent.ts",args.mode,args.project)
