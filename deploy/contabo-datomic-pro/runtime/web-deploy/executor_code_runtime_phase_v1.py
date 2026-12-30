"""Fixed owner-signed incident phase relay, never a remote shell."""
import os,sys,pathlib,subprocess,re,uuid
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET
from executor_code_runtime_entry_v1 import review,stage as stage_code,activation,emit,resume_timers,folder,stagefolder,read
from candidate_builder import exclusive,sync

def relay(phase,packet,source):
    require(phase in ('stage','complete'),'executor-code-relay-phase')
    args=['/usr/bin/systemd-run','--pipe','--wait','--collect','--quiet','--unit=odisseu-incident-relay-'+uuid.uuid4().hex,'-p','User=odisseu-release-v2-transport','-p','Group=odisseu-release-v2-transport','-p','NoNewPrivileges=yes','-p','CapabilityBoundingSet=','-p','PrivateTmp=yes','-p','PrivateDevices=yes','-p','ProtectSystem=strict','-p','ProtectHome=yes','-p','ProtectKernelTunables=yes','-p','ProtectKernelModules=yes','-p','ProtectControlGroups=yes','-p','RestrictSUIDSGID=yes','-p','RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6','-p','InaccessiblePaths=-/run/docker.sock -/var/run/docker.sock -/opt/odisseu-contabo-production -/opt/odisseu-contabo-sealed-release-v1 -/opt/odisseu-contabo-sealed-release-v2 -/opt/odisseu-independent-recovery-v1','-p','LoadCredential=site-token:/opt/odisseu-contabo-sealed-release-v2/identity/site-token','/usr/bin/python3','-I','-B',str(source/'prior_restore_relay_v2.py'),'executor-code-runtime-reconcile-v1-'+phase]
    r=subprocess.run(args,input=packet,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45);require(r.returncode==0,'executor-code-relay-refused-preserved');v=decode(r.stdout.strip(),131072);require(v['http']==200 and type(v['response']) is dict,'executor-code-site-refused-preserved');return v['response']
def main():
    import argparse
    require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'executor-code-root-entry');p=argparse.ArgumentParser();p.add_argument('phase',choices=('review','stage','activate','relay-stage','relay-complete'));p.add_argument('pin');p.add_argument('digest',nargs='?');q=p.parse_args();src=pathlib.Path(__file__).resolve().parent
    if q.phase=='review':require(matches(HEX40,q.pin) and q.digest is None,'executor-code-review-args');print(canonical(review(q.pin)).decode(),flush=True);return
    if q.phase=='stage':
        require(matches(HEX64,q.pin) and matches(HEX64,q.digest),'executor-code-owner-args');raw=read(folder(q.pin)/'owner-approval-input.json');require(sha(raw)==q.digest,'executor-code-owner-envelope-pin');packet=stage_code(q.pin,raw);phase='stage';ticket=decode(decode(raw)['payload'].encode())['ticket']
    elif q.phase=='activate':
        require(matches(TICKET,q.pin) and matches(HEX64,q.digest),'executor-code-activate-args');ticket=q.pin;raw=read(stagefolder(ticket)/'owner-ack-input.json');require(sha(raw)==q.digest,'executor-code-ack-pin');packet=activation(ticket,raw);phase='complete'
    else:require(matches(TICKET,q.pin) and q.digest is None,'executor-code-relay-args');ticket=q.pin;phase=q.phase.removeprefix('relay-');packet=emit(ticket,phase)
    print('EXECUTOR_CODE_ROOT_PHASE_DURABLE_NO_RELEASE',phase,flush=True);r=relay(phase,packet,src);data=decode(decode(packet)['data'].encode(),131072)
    if phase=='stage':require(r.get('state')=='root-staged' and r.get('rootReceiptSha256')==sha(data['receiptEnvelope'].encode()) and r.get('releaseAuthority') is False,'executor-code-site-stage-ack')
    else:
        require(r.get('state') in ('github-verified','genesis-verified','completed') and r.get('activationCompleteSha256')==sha(data['completionEnvelope'].encode()) and r.get('releaseAuthority') is False and type(r.get('resumeEnvelope')) is str,'executor-code-site-completion-ack');permission=r['resumeEnvelope'].encode();t=stagefolder(ticket);f=t/'site-resume.json'
        if os.path.lexists(f):require(read(f)==permission,'executor-code-resume-permission-drift')
        else:exclusive(f,permission);sync(t)
        require(resume_timers(ticket,permission),'executor-code-resume-refused');print('EXECUTOR_CODE_FOUR_TIMERS_ACTIVE_NO_CANDIDATE_RELEASE',flush=True)
    print('EXECUTOR_CODE_SITE_ACK_NO_RELEASE',r['state'],flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        import traceback
        print('EXECUTOR_CODE_REFUSED_PRESERVED',type(e).__name__,str(e) if re.fullmatch('[a-z][a-z0-9-]{2,100}',str(e)) else '',[(pathlib.Path(f.filename).name,f.lineno,f.name) for f in traceback.extract_tb(e.__traceback__)][-8:],flush=True);raise SystemExit(2)
