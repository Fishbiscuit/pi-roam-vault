"""Run the alpha checks with local tools and loopback fixtures, without starting a VM."""
from pathlib import Path
import os,sys,subprocess
root=Path(__file__).resolve().parent.parent
def run(*args):
    print('Checking',args[0].split('/')[-1],next((s for s in args if str(s).endswith(('.mjs','.py'))),''),flush=True)
    subprocess.run(args,check=True,cwd=root,timeout=180)
def py(script,*args):
    run(sys.executable,'-I','-B',script,*args)
if __name__=='__main__':
    upstream=os.environ['AI_VAULT_TEST_UPSTREAM']
    pi=os.environ['PI_PACKAGE']
    if not os.environ.get('AI_VAULT_TEST_RSYNC'):sys.exit('Set AI_VAULT_TEST_RSYNC to the full path of the trusted rsync binary.')
    py('run.py','check',*(['--tsc',os.environ['TSC_BIN']] if os.environ.get('TSC_BIN') else []))
    py('run.py','test')
    for name in ('upstream_guard_test','safety','provision_test','refresh_test','key_status_test','management_test','bootstrap_test',
                 'large_test','interactive_test','native_provider_test','opencode_install_test','lifecycle_trial',
                 'desktop_test','desktop_linux_test','apply_test','activity_test','onboard_test','relay_test','session_test'):
        py('test/'+name+'.py')
    for name in ('test_profiles','test_profile_repair','test_linux_parity','test_shared_profiles'):
        py('profiles/'+name+'.py')
    for name in ('provider_matrix','credential_trial','manager_matrix'):
        py('test/'+name+'.py','--upstream',upstream)
    for name in ('live/test-isolated','live/test-hardening','test/session','live/test','live/test-opencode'):
        run('node','runner/'+name+'.mjs',pi)
    py('demo/replay.py')
    print('All checks completed.')
