"""Fixed root-local bootstrap profile transition adapter (not installed).

Owner must separately freeze Site and stop ONLY the two V2 executor timers,
then wait for both oneshot services to finish. This program never controls a
systemd unit, Docker container, database, writer or production bot. Existing
keys/credential files remain in place; only fixed local signer/API operations
are used during an authorized real invocation. No bearer or key is printed.
"""
import argparse,base64,os,pathlib,secrets,subprocess,sys,time,types
from profile_transition_v2 import *
from github_node_provenance_v2 import BASE as GH_BASE,BUILDER_PATH,github_api,repository

BASE=pathlib.Path('/opt/odisseu-contabo-sealed-release-v2')
CODE=pathlib.Path('/opt/odisseu-contabo-release-code-v2')
CONFIG=pathlib.Path('/etc/odisseu-contabo-release-v2')
INBOX=pathlib.Path('/var/lib/odisseu-release-v2-transport')
MIGRATIONS=BASE/'profile-transitions'
CURRENT_MARKER=pathlib.Path('/opt/odisseu-contabo-production/node-release/release.json')
V2_TIMERS=('odisseu-release-v2-root.timer','odisseu-release-v2-transport.timer')
V2_SERVICES=('odisseu-release-v2-root.service','odisseu-release-v2-transport.service')
NO_JOBS=('journal','plans','terminal','candidates','transactions','baseline-rotations')

def systemctl_metadata(unit):
    require(unit in V2_TIMERS+V2_SERVICES,'profile-host-unit')
    keys=('ActiveState','SubState') if unit in V2_TIMERS else ('ActiveState','SubState','MainPID','Result','ExecMainStatus')
    cmd=['/usr/bin/systemctl','show',unit]+[v for k in keys for v in ('-p',k)]
    d=dict(x.split('=',1) for x in subprocess.check_output(cmd,stderr=subprocess.DEVNULL,timeout=10).decode('ascii').splitlines())
    require(set(d)==set(keys),'profile-host-unit-metadata');return d

def idle_metadata(show=systemctl_metadata):
    # A failed unit is NOT silently assumed idle for this migration. Refuse
    # any unexpected state and obtain a separate owner reconciliation.
    return all(show(n)=={'ActiveState':'inactive','SubState':'dead'} for n in V2_TIMERS) and all(
        show(n)=={'ActiveState':'inactive','SubState':'dead','MainPID':'0','Result':'success','ExecMainStatus':'0'} for n in V2_SERVICES)

def local_idle(base,inbox,*,show=systemctl_metadata):
    if not idle_metadata(show):return False
    require(inbox.is_dir() and inbox.resolve()==inbox,'profile-host-inbox')
    # Do not remove opaque tickets or stale receipts to make the guard pass.
    if any(inbox.iterdir()):return False
    for n in NO_JOBS:
        p=base/n;directory(p,0,0o700)
        allowed={'lock'} if n=='journal' else set()
        if any(x.name not in allowed for x in p.iterdir()):return False
    return True

def current_authority(host):
    # Bind semantic controller/holder identity without hashing volatile
    # systemctl timestamps or touching a session or DB history.
    x=host.context();live=host.live_light(x);svc=host.service()
    require(live['ready'] is True and live['writerOpen'] is True and live['sourceRetired'] is True and
       svc['ActiveState']=='active' and svc['Result']=='success' and int(svc['MainPID'])>0,'profile-host-ready')
    holder={}
    require(set(x['top']['roles'])=={'node','writer','writer-tunnel','peer','peer-tunnel','native-reader','postgres','transactor'},'profile-host-topology-roles')
    for k,v in x['top']['roles'].items():
        cid=v['id'];d=host.docker.inspect('container',cid)
        require(d['Id']==cid and d['Image']==x['top']['roles'][k]['image_id'] and
           d['State']['Running'] is True and d['State']['Pid']>0,'profile-host-holder')
        holder[k]={'id':cid,'image':d['Image'],'pid':d['State']['Pid']}
    marker=read_exact(CURRENT_MARKER,0,0o444,4096)
    return sha(canonical({'identity':live['identity'],'controllerPid':int(svc['MainPID']),
       'controllerSha256':x['receipt']['controllerSha256'],'stage':x['stage'].name,
       'holders':holder,'releaseMarkerSha256':sha(marker)}))

def _immutable_live():
    # Invoked only by future explicitly authorized root command. This module
    # has no import-side effects. Validate the installed code before import.
    require(os.geteuid()==0,'profile-host-root')
    raw=read_exact(BASE/'profile.json',0,0o400,32768);p=decode(raw)
    m=read_exact(CODE/'manifest.json',0,0o444,65536)
    c=decode(read_exact(CONFIG/'transport-profile.json',0,0o444,8192))
    require(c=={'protocol':'odisseu-contabo-service-v2','profileSha256':sha(raw),'codeManifestSha256':sha(m)},'profile-host-metadata')
    manifest(m,CODE,0)
    adapter=read_exact(BASE/'admitted_host_v2.py',0,0o400,1024*1024)
    config=read_exact(BASE/'host-profile.json',0,0o400,32768)
    require(sha(adapter)==p['evidenceSha256'] and sha(config)==p['hostProfileSha256'],'profile-host-evidence-pin')
    # Actual root module hash checked above; installed deps were verified.
    sys.path.insert(0,str(CODE))
    mod=types.ModuleType('admitted_host_v2');mod.__file__=str(BASE/'admitted_host_v2.py')
    exec(compile(adapter,mod.__file__,'exec'),mod.__dict__)
    host=mod.Host(BASE,p,decode(config))
    return raw,m,p,host

def _key(name):
    require(name in ('baseline-signing.der','root-signing.der'),'profile-host-key-name')
    from cryptography.hazmat.primitives.serialization import load_der_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key=load_der_private_key(read_exact(BASE/'identity'/name,0,0o600,256),None)
    require(isinstance(key,Ed25519PrivateKey),'profile-host-key');return key

def _reviewed_code(old_raw,p,api):
    # Use exact reviewed GitHub source bytes; never build or execute a
    # candidate artifact during profile migration.
    path='/'.join(BUILDER_PATH)+'/github_node_pack_v2.py'
    d=api(GH_BASE+'/contents/'+path+'?ref='+p['reviewedSourceSha'])
    require(d.get('path')==path and d.get('type')=='file' and d.get('encoding')=='base64','profile-host-packer-file')
    b=base64.b64decode(d['content'].replace('\n',''),validate=True)
    require(type(d.get('size')) is int and 0<len(b)==d['size']<=1024*1024,'profile-host-packer-size')
    old=decode(old_raw);n=canonical({'protocol':old['protocol'],'files':{**old['files'],'github_node_pack_v2.py':sha(b)}})
    require(p.get('newCodeManifestSha256',sha(n))==sha(n),'profile-host-reviewed-code-pin')
    verify_reviewed_source(p,old_raw,n,api)
    return old,b,n

def _new_code(old_raw,p,api,newpath):
    old,b,n=_reviewed_code(old_raw,p,api)
    newpath.mkdir(mode=0o755);os.chmod(newpath,0o755)
    for k in old['files']:
        a=b if k=='github_node_pack_v2.py' else read_exact(CODE/k,0,0o444,1024*1024)
        exclusive(newpath/k,a,0o444)
    exclusive(newpath/'manifest.json',n,0o444);sync(newpath);sync(newpath.parent)
    manifest(n,newpath,0);return n

def relay_existing_transition(transition_id,kind):
    require(os.geteuid()==0 and matches(TICKET,transition_id),'profile-host-relay-id')
    stage=MIGRATIONS/transition_id;s=checked_stage(stage,0)
    t=decode(s['transition']);require(t['transitionId']==transition_id,'profile-host-relay-binding')
    if kind=='emit-prepare':
        # A prepared packet is re-signed for transport; no preparation or
        # mutation is repeated. Site consumes exact digest idempotently.
        require(not os.path.lexists(stage/'activation.intent'),'profile-host-already-activated')
        data={'kind':'root-profile-transition-v2','transition':s['transition'].decode('ascii'),'newBaseline':s['new-baseline'].decode('ascii')}
        route='release/profile-transition'
    else:
        raw=read_exact(stage/'activation.complete',0,0o400,LIMIT);r=decode(raw)
        require(r['status']=='EXECUTOR_PROFILE_SWITCHED_NO_BOT_RESTART_NO_RELEASE' and
          r['transitionId']==transition_id and r['transitionSha256']==sha(s['transition']) and r['profileSha256']==t['newProfileSha256'] and
          r['releaseAuthority'] is False,'profile-host-activation-receipt')
        current,_,_,host=_immutable_live();require(sha(current)==r['profileSha256'] and host.legacy_terminal(t['terminalReceiptSha256'],host.heartbeat()) is True,'profile-host-relay-current')
        data={'kind':'root-profile-transition-complete-v2','transitionId':transition_id,'transitionSha256':sha(s['transition']),
          'activationReceiptSha256':sha(raw),'profileSha256':r['profileSha256'],'claimedAt':r['claimedAt'],'releaseAuthority':False}
        route='release/profile-transition-complete'
    sender=_key('root-signing.der')
    print(machine_message(route,data,sender.sign,int(time.time()),secrets.token_hex(24)).decode('ascii'),flush=True)

def plan_public(args):
    # Exact read-only public pin proposal only. No signing, no stage, no
    # service changes; does not authorize or freeze a Site migration.
    old_raw,old_m,old,host=_immutable_live()
    require(matches(HEX40,args.reviewed_source_sha) and matches(HEX40,args.builder_tree_sha) and
      matches(HEX64,args.workflow_sha256),'profile-host-review-pins')
    p={'reviewedSourceSha':args.reviewed_source_sha,'newBuilderTreeSha':args.builder_tree_sha,'newWorkflowSha256':args.workflow_sha256}
    new=canonical({**old,'builderTreeSha':args.builder_tree_sha,'workflowSha256':args.workflow_sha256})
    require(sha(new)!=sha(old_raw),'profile-host-noop')
    _,_,n=_reviewed_code(old_m,p,host.github())
    from canonical_lineage_v2 import genesis
    g=genesis(old['priorLegacyReceiptSha256'],sha(old_raw));ng={**g,'profileSha256':sha(new)}
    b=read_exact(BASE/'public-baseline.json',0,0o400,LIMIT)
    key=_key('baseline-signing.der')
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    k=key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    pub,pin=base64.b64encode(k).decode('ascii'),sha(k)
    d,policy=verify_enrollment(b,pub,pin)
    from node_successor_v2 import NodeDocker
    a={**p,'oldProfileSha256':sha(old_raw),'newProfileSha256':sha(new),'oldGenesisSha256':sha(canonical(g)),
       'newGenesisSha256':sha(canonical(ng)),'terminalReceiptSha256':old['priorLegacyReceiptSha256'],'oldBaselineSha256':sha(b),
       'oldBuilderTreeSha':old['builderTreeSha'],'oldWorkflowSha256':old['workflowSha256'],
       'oldCodeManifestSha256':sha(old_m),'newCodeManifestSha256':sha(n),'releaseAuthority':False}
    live_identity(a,g,host.heartbeat(),d,policy,NodeDocker().read_slot,host.legacy_terminal)
    print(canonical({'status':'READONLY_PROFILE_TRANSITION_PINS_NO_APPROVAL','pins':a,'sourceSha':d['previousSourceSha'],
      'version':d['previousVersion'],'slotsVerified':len(d['slots']),'releaseAuthority':False}).decode('ascii'),flush=True)

def run(args):
    if args.phase=='plan-public':
        require(args.site_receipt is None and args.approved_receipt_sha256 is None and args.transition_id is None,'profile-host-plan-args')
        return plan_public(args)
    require(args.reviewed_source_sha is None and args.builder_tree_sha is None and args.workflow_sha256 is None,'profile-host-nonplan-args')
    if args.phase in ('emit-prepare','emit-complete'):
        require(args.transition_id and args.site_receipt is None and args.approved_receipt_sha256 is None,'profile-host-relay-args')
        return relay_existing_transition(args.transition_id,args.phase)
    require(args.site_receipt and matches(HEX64,args.approved_receipt_sha256) and args.transition_id is None,'profile-host-approval-args')
    old_raw,old_m,old,host=_immutable_live()
    # Only a root-owned signed receipt with explicit owner-approved digest.
    ap_raw=read_exact(pathlib.Path(args.site_receipt),0,0o400,LIMIT)
    require(sha(ap_raw)==args.approved_receipt_sha256,'profile-host-owner-approval')
    ap=site_receipt(ap_raw,args.phase,old['siteSPKI'],old['siteKeySha256'],int(time.time()))
    require(ap['oldProfileSha256']==sha(old_raw) and ap['oldCodeManifestSha256']==sha(old_m),'profile-host-old-pins')
    require(local_idle(BASE,INBOX),'profile-host-executors-not-idle')
    j=Journal(BASE/'journal');bkey=_key('baseline-signing.der')
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    pub=bkey.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    from node_successor_v2 import NodeDocker
    docker=NodeDocker()
    callbacks=dict(observe=host.heartbeat,read_slot=docker.read_slot,verify_terminal=host.legacy_terminal,
      baseline_public=base64.b64encode(pub).decode('ascii'),baseline_pin=sha(pub),
      quiescent=lambda:local_idle(BASE,INBOX),authority=lambda:current_authority(host),api=host.github(),now=int(time.time()),clock=lambda:int(time.time()))
    stage=MIGRATIONS/ap['transitionId'];newpath=CODE.with_name(CODE.name+'-next-'+ap['transitionId'])
    if args.phase=='prepare':
        # Only the root-executor maintenance directory is created, after
        # approval and exact quiescence. Preserve existing stages on refusal.
        if not MIGRATIONS.exists():MIGRATIONS.mkdir(mode=0o700);sync(BASE)
        directory(MIGRATIONS,0,0o700)
        require(not os.path.lexists(stage) and not os.path.lexists(newpath),'profile-host-previous-attempt')
        new=canonical({**old,'builderTreeSha':ap['newBuilderTreeSha'],'workflowSha256':ap['newWorkflowSha256']})
        profile_pair(old_raw,new,ap)
        # The prepare engine will re-check exact Genesis/terminal/slot identity
        # before any root-signed packet, and activation repeats all of it.
        from canonical_lineage_v2 import genesis
        g=genesis(old['priorLegacyReceiptSha256'],sha(old_raw))
        new_m=_new_code(old_m,ap,callbacks['api'],newpath)
        data=prepare(stage,j,approval_raw=ap_raw,old_profile=old_raw,new_profile=new,old_manifest=old_m,new_manifest=new_m,
          old_baseline=read_exact(BASE/'public-baseline.json',0,0o400,LIMIT),genesis=g,baseline_sign=bkey.sign,**callbacks)
        route='release/profile-transition'
    else:
        data=activation(stage,j,ack_raw=ap_raw,base=BASE,code=CODE,config=CONFIG,new_code=newpath,**callbacks)
        route='release/profile-transition-complete'
    sender=_key('root-signing.der')
    raw=machine_message(route,data,sender.sign,int(time.time()),secrets.token_hex(24))
    # Public signed packet only. A separate unprivileged transport must
    # deliver within 25 s; no root Site token or network access is used here.
    print(raw.decode('ascii'),flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=('plan-public','prepare','activate','emit-prepare','emit-complete'),required=True)
    parser.add_argument('--site-receipt')
    parser.add_argument('--approved-receipt-sha256');parser.add_argument('--transition-id')
    parser.add_argument('--reviewed-source-sha');parser.add_argument('--builder-tree-sha');parser.add_argument('--workflow-sha256')
    args=parser.parse_args()
    try:run(args)
    except Exception as exc:
        print('PROFILE_TRANSITION_REFUSED_PRESERVED',type(exc).__name__,flush=True);raise SystemExit(2)
if __name__=='__main__':main()
