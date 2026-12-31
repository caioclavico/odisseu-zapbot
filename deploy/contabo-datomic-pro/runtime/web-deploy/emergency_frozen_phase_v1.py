"""Owner-signed fixed coherent frozen maintenance phases. No generic shell.
Separately reviewed installation of this root-local entry is prerequisite.
"""
import os,sys,pathlib,subprocess,re,uuid
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from plan_contract import canonical,decode,require,sha,matches,HEX40,HEX64,TICKET
from emergency_frozen_entry_v1 import review,prepare,start_prior,activate_epoch,emit,resume_timers,finish_prepared,finish_ready,diagnostic,folder,stagefolder,read

def relay(phase,packet,source):
    require(phase in ('prepared','ready','complete'),'emergency-relay-phase')
    args=['/usr/bin/systemd-run','--pipe','--wait','--collect','--quiet','--unit=odisseu-emergency-witness-relay-'+uuid.uuid4().hex,'-p','User=odisseu-release-v2-transport','-p','Group=odisseu-release-v2-transport','-p','NoNewPrivileges=yes','-p','CapabilityBoundingSet=','-p','PrivateTmp=yes','-p','PrivateDevices=yes','-p','ProtectSystem=strict','-p','ProtectHome=yes','-p','ProtectKernelTunables=yes','-p','ProtectKernelModules=yes','-p','ProtectControlGroups=yes','-p','RestrictSUIDSGID=yes','-p','RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6','-p','InaccessiblePaths=-/run/docker.sock -/var/run/docker.sock -/opt/odisseu-contabo-production -/opt/odisseu-contabo-sealed-release-v1 -/opt/odisseu-contabo-sealed-release-v2 -/opt/odisseu-independent-recovery-v1','-p','LoadCredential=site-token:/opt/odisseu-contabo-sealed-release-v2/identity/site-token','/usr/bin/python3','-I','-B',str(source/'prior_restore_relay_v2.py'),'emergency-witness-image-v1-'+phase]
    r=subprocess.run(args,input=packet,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45);require(r.returncode==0,'emergency-relay-refused-preserved');v=decode(r.stdout.strip(),131072);require(v['http']==200 and type(v['response']) is dict,'emergency-site-refused-preserved');return v['response']
def main():
    import argparse
    require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'emergency-root-entry')
    p=argparse.ArgumentParser();p.add_argument('phase',choices=('review','prepare','start-prior','activate','relay-prepared','relay-ready','relay-complete','finish-prepared','finish-ready','diagnose'));p.add_argument('pin');p.add_argument('digest',nargs='?');q=p.parse_args();src=pathlib.Path(__file__).resolve().parent
    if q.phase=='review':
        require(matches(HEX40,q.pin) and matches(HEX64,q.digest),'emergency-review-args');supervisor=read(src/'supervisor.zip',0o444,32768);executor=read(src/'executor.zip',0o444,16*1024*1024);require(sha(executor)==q.digest,'emergency-review-executor-artifact');print(canonical(review(q.pin,supervisor,executor)).decode(),flush=True);return
    if q.phase=='prepare':
        require(matches(HEX64,q.pin) and matches(HEX64,q.digest),'emergency-prepare-args');raw=read(folder(q.pin)/'owner-approval-input.json');require(sha(raw)==q.digest,'emergency-prepare-pin');prepare(q.pin,raw);ticket=decode(decode(raw)['payload'].encode())['ticket'];phase='prepared'
    elif q.phase=='diagnose':
        require(matches(TICKET,q.pin) and q.digest is None,'emergency-diagnostic-args');print(canonical(diagnostic(q.pin)).decode(),flush=True);return
    elif q.phase=='finish-prepared':
        require(matches(HEX64,q.pin) and q.digest is None,'emergency-finish-prepared-args');v=finish_prepared(q.pin);ticket=decode(decode(v['preparedReceiptEnvelope'].encode())['payload'].encode())['ticket'];phase='prepared'
    elif q.phase=='finish-ready':
        require(matches(TICKET,q.pin) and q.digest is None,'emergency-finish-ready-args');ticket=q.pin;finish_ready(ticket);phase='ready'
    elif q.phase in ('start-prior','activate'):
        require(matches(TICKET,q.pin) and matches(HEX64,q.digest),'emergency-owner-args');ticket=q.pin;raw=read(stagefolder(ticket)/('owner-start-input.json' if q.phase=='start-prior' else 'owner-ack-input.json'));require(sha(raw)==q.digest,'emergency-owner-envelope-pin')
        if q.phase=='start-prior':start_prior(ticket,raw);phase='ready'
        else:activate_epoch(ticket,raw);phase='complete'
    else:
        require(matches(TICKET,q.pin) and q.digest is None,'emergency-relay-args');ticket=q.pin;phase=q.phase.removeprefix('relay-')
    packet=emit(ticket,phase);print('EMERGENCY_ROOT_PHASE_DURABLE_NO_GENERIC_RELEASE_AUTHORITY',phase,flush=True);r=relay(phase,packet,src);data=decode(decode(packet)['data'].encode(),131072)
    if phase=='prepared':
        require(r.get('state')=='prepared-frozen' and r.get('preparedReceiptSha256')==sha(data['preparedReceiptEnvelope'].encode()) and r.get('releaseAuthority') is False,'emergency-site-prepared-ack')
    elif phase=='ready':
        require(r.get('state')=='root-ready' and r.get('readyReceiptSha256')==sha(data['readyReceiptEnvelope'].encode()) and r.get('releaseAuthority') is False,'emergency-site-ready-ack')
    else:
        require(r.get('state') in ('github-verified','genesis-verified','completed') and r.get('activationCompleteSha256')==sha(data['completionEnvelope'].encode()) and r.get('releaseAuthority') is False and type(r.get('resumeEnvelope')) is str,'emergency-site-complete-ack')
        require(resume_timers(ticket,r['resumeEnvelope'].encode()),'emergency-resume-refused');print('EMERGENCY_FOUR_TIMERS_ACTIVE_NO_CANDIDATE_RELEASE',flush=True)
    print('EMERGENCY_SITE_ACK_NO_RELEASE',r['state'],flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        import traceback
        print('EMERGENCY_WITNESS_REFUSED_PRESERVED',type(e).__name__,str(e) if re.fullmatch('[a-z][a-z0-9-]{2,100}',str(e)) else '',[(pathlib.Path(f.filename).name,f.lineno,f.name) for f in traceback.extract_tb(e.__traceback__)][-12:],flush=True);raise SystemExit(2)
