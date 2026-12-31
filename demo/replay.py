"""Re-run the three reviewed NetworkX patches locally. No model, VM or network."""
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse,hashlib,json,subprocess,sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'test'))
from networkx_project import verified_files

def check(condition, error):
    if not condition:
        raise RuntimeError(error)

def sample(path):
    files=verified_files()
    for name in ('TRIAL.md','tests/test_project.py'):
        files[name]=(HERE/name).read_bytes()
    check(len(files)==583,'Expected the exact NetworkX 3.6.1 project.')
    path.mkdir(mode=0o700)
    for name,content in files.items():
        dst=path/name
        dst.parent.mkdir(parents=True,exist_ok=True)
        with dst.open('xb') as f:
            f.write(content)

def hashes(root):
    return {str(f.relative_to(root)):hashlib.sha256(f.read_bytes()).hexdigest()
            for f in root.rglob('*') if f.is_file()}

def replay(root):
    sample(root)
    target='networkx/algorithms/dag.py'
    proof=json.loads((HERE/'second.json').read_text())
    latest=json.loads((HERE/'third.json').read_text())
    check(latest['prior_reviewed']==proof['reviewed'],'Wrong parent for the queue optimization.')
    proof['optimized']=latest['reviewed']
    original=hashes(root)
    for title,change,key in [('Original',None,'original'),('Feature','01-depth.patch','prior_reviewed'),
                             ('Refactor','02-refactor.patch','reviewed'),('Optimized','03-queue.patch','optimized')]:
        if change:
            patch=(HERE/change).read_bytes()
            check([l for l in patch.splitlines() if l.startswith((b'--- ',b'+++ '))]==
                [('--- a/'+target).encode(),('+++ b/'+target).encode()],'Unexpected patch scope')
            subprocess.run(['patch','-s','-p1','-F','0','-f'],input=patch,cwd=root,check=True)
        expected={**original,target:proof[key]}
        check(hashes(root)==expected,'A file differs from the reviewed revision.')
        tests=subprocess.run([sys.executable,'-I','-B','tests/test_project.py'],cwd=root,
                             text=True,capture_output=True,timeout=60)
        count=8 if change else 0
        lines=['Upstream shortest-path cases: 129 passed','Upstream doctest examples: 204 passed',
               f'New depth cases: {count}/8 passed']
        check(tests.returncode==int(not change) and tests.stdout.splitlines()[:3]==lines,
              'Unexpected result in '+title+'\n'+tests.stdout[:1000]+tests.stderr[:1000])
        if key in ('reviewed','optimized'):
            probe=subprocess.run([sys.executable,'-I','-B',HERE/'queue_checks.py'],cwd=root,
                                 text=True,capture_output=True,timeout=30)
            if key=='reviewed':
                check(probe.returncode!=0 and 'A zero-depth search created a work queue' in probe.stderr,
                      'Expected the refactored baseline to allocate a queue at depth zero.')
            else:
                check(probe.returncode==0 and json.loads(probe.stdout)==latest['queue_checks'],
                      'Queue behavior did not match the guest.')
                lines.append('Queue checks: 16/16 passed')
        check(hashes(root)==expected,'Tests modified the trial files.')
        print(title.ljust(10), ' · '.join(lines))
    print('Verified all three reviewed patches. Only dag.py changed across 583 files.')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare',type=Path,help='Create just the original project in a new directory for your own VM trial')
    args=parser.parse_args()
    if args.prepare:
        sample(args.prepare)
        print('Prepared 583 files in the new directory.')
    else:
        with TemporaryDirectory(prefix='networkx-replay-') as tmp:
            replay(Path(tmp)/'project')
