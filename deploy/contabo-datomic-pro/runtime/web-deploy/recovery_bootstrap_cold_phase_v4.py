"""Once-only reviewed bootstrap transport wrapper.
Normal root signs; normal unprivileged transport relays using systemd
credential. Owner-signed ACK conditionally authorizes four timer resume
after independently signed Site CAS confirmation. No repeated activation.
"""
import os,sys,pathlib,subprocess,re,uuid
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from plan_contract import decode,canonical,require,sha,matches,HEX64,TICKET
from preparation_bridge import directory
from candidate_builder import exclusive,sync
from recovery_bootstrap_cold_entry_v4 import adjudicate,activate_review,emit,resume,stagefolder,read,folder
def relay(phase,packet,source_dir):
    require(phase in ('stage','complete') and type(packet) is bytes and 0<len(packet)<=131072,'bootstrap-relay-phase')
    directory(source_dir,0,0o755)
    args=['/usr/bin/systemd-run','--pipe','--wait','--collect','--quiet','--unit=odisseu-bootstrap-v4-cold-relay-'+uuid.uuid4().hex,
        '-p','User=odisseu-release-v2-transport','-p','Group=odisseu-release-v2-transport','-p','NoNewPrivileges=yes','-p','CapabilityBoundingSet=',
        '-p','PrivateTmp=yes','-p','PrivateDevices=yes','-p','ProtectSystem=strict','-p','ProtectHome=yes','-p','ProtectKernelTunables=yes','-p','ProtectKernelModules=yes',
        '-p','ProtectControlGroups=yes','-p','RestrictSUIDSGID=yes','-p','RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
        '-p','InaccessiblePaths=-/run/docker.sock -/var/run/docker.sock -/opt/odisseu-contabo-production -/opt/odisseu-contabo-sealed-release-v1 -/opt/odisseu-contabo-sealed-release-v2',
        '-p','LoadCredential=site-token:/opt/odisseu-contabo-sealed-release-v2/identity/site-token',
        '/usr/bin/python3','-I','-B',str(source_dir/'prior_restore_relay_v2.py'),'bootstrap-v4-cold-'+phase]
    r=subprocess.run(args,input=packet,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45)
    require(r.returncode==0,'bootstrap-relay-refused-original-durable')
    out=decode(r.stdout.strip(),131072);require(out['http']==200 and type(out['response']) is dict,'bootstrap-site-refused-original-durable')
    return out['response']
def accepted(phase,packet,response):
    machine=decode(packet,131072);body=decode(machine['data'].encode('ascii'),131072)
    if phase=='stage':
        digest=sha(body['receiptEnvelope'].encode('ascii'))
        require(response.get('state')=='root-staged' and response.get('rootReceiptSha256')==digest and response.get('releaseAuthority') is False,'bootstrap-stage-ack')
        return None
    digest=sha(body['completionEnvelope'].encode('ascii'));require(response.get('state') in ('github-verified','genesis-verified','completed') and response.get('activationCompleteSha256')==digest and response.get('releaseAuthority') is False and type(response.get('resumeEnvelope')) is str,'bootstrap-complete-cas-ack')
    return response['resumeEnvelope'].encode('ascii')
def main():
    import argparse
    require(os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode,'bootstrap-phase-root')
    a=argparse.ArgumentParser();a.add_argument('phase',choices=('stage','activate','relay-stage','relay-complete'));a.add_argument('pin');a.add_argument('digest',nargs='?');q=a.parse_args()
    source=pathlib.Path(__file__).resolve().parent
    if q.phase=='stage':
        require(matches(HEX64,q.pin) and matches(HEX64,q.digest),'bootstrap-stage-pins');raw=read(folder(q.pin)/'owner-approval.json');ticket=decode(decode(raw)['payload'].encode('ascii'))['ticket'];require(matches(TICKET,ticket),'bootstrap-ticket')
        packet=adjudicate(q.pin,q.digest);phase='stage'
    else:
        ticket=q.pin;require(matches(TICKET,ticket),'bootstrap-phase-ticket')
        if q.phase=='activate':
            require(matches(HEX64,q.digest),'bootstrap-ack-pin');packet=activate_review(ticket,q.digest);phase='complete'
        else:
            require(q.digest is None,'bootstrap-relay-args');phase=q.phase.removeprefix('relay-');packet=emit(ticket,phase)
    print('BOOTSTRAP_ROOT_PHASE_DURABLE_NO_RELEASE',phase,flush=True)
    response=relay(phase,packet,source);permission=accepted(phase,packet,response)
    print('BOOTSTRAP_SITE_ACK_NO_RELEASE',response['state'],flush=True)
    if permission is not None:
        t=stagefolder(ticket);f=t/'site-resume.json'
        if os.path.lexists(f):require(read(f)==permission,'bootstrap-resume-permission-drift')
        else:exclusive(f,permission);sync(t)
        require(not os.path.lexists(t/'resume.intent'),'bootstrap-resume-attempt-preserved')
        require(resume(ticket,permission) is True,'bootstrap-resume-refused-preserved')
        print('BOOTSTRAP_EXACT_FOUR_TIMERS_ACTIVE_NO_CANDIDATE_RELEASE',flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:
        print('BOOTSTRAP_PHASE_REFUSED_PRESERVED',type(e).__name__,str(e) if re.fullmatch('(?:bootstrap|checkpoint|independent|prior|cold|repeat|admitted)-[a-z0-9-]{1,90}',str(e)) else '',flush=True);raise SystemExit(2)
