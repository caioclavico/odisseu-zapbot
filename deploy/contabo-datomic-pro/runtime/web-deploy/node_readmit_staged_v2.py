"""An inert, exact Node replacement from the incumbent stopped topology.

Does not remove old holders, rotate claims, publish pins, start containers or
give release authority. The separate reviewed claim rollover must consume the
receipt after independently validating the fresh native checkpoint.
"""
from pathlib import Path
import copy,os,re
from root_node_controls_v2 import roles,verify_source,DOCKER
from plan_contract import require,sha,canonical,matches,HEX64,IMAGE
from candidate_builder import exclusive,sync,same_runtime_config
from preparation_bridge import directory

ROOT='/opt/odisseu-contabo-production'
SECCOMP='/opt/odisseu-contabo-runtime-build-354/src/docker/chromium-seccomp.json'
PUBLIC_MOUNTS={ROOT+'/secrets/bridge_http_token':('/run/secrets/bridge_http_token',False),
 ROOT+'/witness-public':('/witness',False),ROOT+'/node-release':('/node-release',False),
 ROOT+'/node-data':('/app/data',True),ROOT+'/node-session':('/app/.wwebjs_auth_a6_cutover',True)}
PROVIDERS=('gemini_api_key','tmdb_api_key','spotify_client_id','spotify_client_secret','telemetry_hmac_key','dashboard_admin_token')
PUBLIC_MOUNTS.update({ROOT+'/secrets/'+x:('/run/secrets/'+x,False) for x in PROVIDERS})
def stopped(x):
    s=x['State']
    return s['Status'] in ('created','exited') and s['Running'] is False and s['Pid']==0 and s['OOMKilled'] is False and x['RestartCount']==0

def check_node(x,node_id,image):
    require(x['Id']==node_id and x['Image']==image and stopped(x),'readmit-node-not-stopped')
    h,c=x['HostConfig'],x['Config']
    require(h['ReadonlyRootfs'] is True and h['LogConfig']['Type']=='none' and h['RestartPolicy']['Name']=='no' and
      h['CapDrop']==['ALL'] and h.get('Privileged') is False and h['Memory']==2560*1024*1024 and
      h['NanoCpus']==2500000000 and h['PidsLimit']==512 and h['ShmSize']==256*1024*1024 and
      h.get('PortBindings') in (None,{}) and h.get('Devices') in (None,[]) and
      len(h['SecurityOpt'])==2 and 'no-new-privileges:true' in h['SecurityOpt'] and
      any(v.startswith('seccomp=') and 'unconfined' not in v for v in h['SecurityOpt']) and
      c['User']=='1000:1000' and c['Entrypoint']==['/usr/bin/tini'] and
      c['Cmd']==['--','node','/app/src/js/runtime/contabo-supervised-node.cjs'],'readmit-node-config')
    mounts={m['Source']:(m['Destination'],m['RW']) for m in x['Mounts'] if m['Type']=='bind'}
    require(len(mounts)==len(x['Mounts']) and mounts==PUBLIC_MOUNTS,'readmit-node-mount')
    require(type(c['Env']) is list and len({v.split('=',1)[0] for v in c['Env']})==len(c['Env']) and
       all(type(v) is str and '=' in v and '\x00' not in v and '\n' not in v for v in c['Env']),'readmit-env')
    return c['Env']

def stage_node(p,old_topology,root,observe,source_expected,docker,validate_prepared,verify_inverse,verify_seccomp,*,owner_uid=0,emergency=None):
    root=Path(root);directory(root,owner_uid,0o700)
    if emergency is not None:
        from emergency_frozen_authority_v1 import FrozenPromotion,OPERATION
        from emergency_oci_continuation_contract_v1 import ContinuationPromotion
        require(type(emergency) in (FrozenPromotion,ContinuationPromotion) and p['operation']==OPERATION and emergency.check(p),'readmit-emergency-authority')
    else:require(p['operation'] in ('publish','rollback'),'readmit-normal-operation')
    require(p['changedRoles']==['node'] and p['schemaChange'] is False and p['announcement']['mode']=='none' and
            p['current']['images']['writer']==p['candidate']['images']['writer'],'readmit-node-scope')
    require(sha(canonical(old_topology))==p['current']['topologySha256'],'readmit-topology-pin')
    old=roles(old_topology);n=old['node'];require(all(matches(HEX64,x) for x in old.values()),'readmit-node-ids')
    def safe():
        s=observe();verify_source(s['source'],source_expected)
        require(s['controllerInactive'] is True and s['frameAbsent'] is True and s.get('fenceVerified' if emergency is not None else 'drainVerified') is True and
               s['topologySha256']==p['current']['topologySha256'] and s['enrollmentSha256']==p['current']['enrollmentSha256'] and
               s['claimSha256']==p['current']['claimSha256'] and s['holdersStopped']==old,'readmit-incumbent-drift')
    safe()
    for cid in old.values():require(stopped(docker.inspect('container',cid)),'readmit-holder-running')
    old_node=docker.inspect('container',n)
    env=check_node(old_node,n,p['current']['images']['node'])
    require(verify_seccomp(SECCOMP,old_node['HostConfig']['SecurityOpt']) is True,'readmit-seccomp-pin')
    image=p['candidate']['images']['node'];require(matches(IMAGE,image),'readmit-image')
    parent=docker.inspect('image',p['current']['images']['node']);candidate=docker.inspect('image',image)
    require(candidate['Id']==image and parent['Id']==p['current']['images']['node'],'readmit-image-drift')
    if p['operation']=='publish' or emergency is not None:require(same_runtime_config(parent,candidate),'readmit-image-config')
    else:require(p['operation']=='rollback' and verify_inverse(p,parent,candidate) is True,'readmit-rollback-inverse')
    # No spec from remote input. Preserve the exact immutable incumbent topology.
    nets=old_topology['networks'];app,egress=nets['app'],nets['egress']
    require(matches(HEX64,app) and matches(HEX64,egress) and app!=egress,'readmit-networks')
    name='odisseu-production-node-'+sha(canonical(p))[:24]
    stage='release-'+sha(canonical(p))
    args=['create','--name',name,'--label','odisseu.production.stage='+stage,'--pull','never','--network',egress,'--restart','no','--log-driver','none',
      '--user','1000:1000','--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=512m,mode=1777','--cap-drop','ALL',
      '--security-opt','no-new-privileges:true','--security-opt','seccomp='+SECCOMP,'--memory','2560m','--cpus','2.5',
      '--pids-limit','512','--shm-size','256m','--stop-timeout','60']
    # The Docker API receives env only from the exact locally validated holder.
    # The raw environment is never written to receipts or logged.
    env_file=root/'node-build.env'
    args+=['--env-file',str(env_file)]
    for src,(dst,rw) in sorted(PUBLIC_MOUNTS.items()):args+=['--mount','type=bind,src='+src+',dst='+dst+('' if rw else ',readonly')]
    args+=['--entrypoint','/usr/bin/tini',image,'--','node','/app/src/js/runtime/contabo-supervised-node.cjs']
    exclusive(root/'node-create-intent.json',canonical({'planSha256':sha(canonical(p)),'oldNode':n,'newImage':image,'releaseAuthority':False}));sync(root)
    exclusive(env_file,('\n'.join(env)+'\n').encode(),0o600)
    try:
        safe();cid=docker.call(*args).decode().strip()
    finally:
        env_file.unlink();sync(root)
    require(matches(HEX64,cid) and cid not in old.values(),'readmit-created-id')
    if emergency is not None:require(emergency.check(p),'readmit-emergency-live-authority')
    docker.call('network','connect',app,cid)
    new=docker.inspect('container',cid);require(sorted(check_node(new,cid,image))==sorted(env) and
        new['HostConfig']['SecurityOpt']==old_node['HostConfig']['SecurityOpt'],'readmit-created-env')
    new_topology=copy.deepcopy(old_topology);new_topology['roles']['node']={**old_topology['roles']['node'],'id':cid,'image_id':image}
    safe();require(validate_prepared(new_topology,old_node=n) is True,'readmit-physical-topology')
    # No old holder is removed. Claim/witness are untouched. A staged inert
    # container is not a readmitted or runnable production candidate.
    receipt={'status':'EXACT_NODE_STAGED_NO_RELEASE','oldNode':n,'newNode':cid,'newImage':image,
             'oldTopologySha256':p['current']['topologySha256'],'candidateTopologySha256':sha(canonical(new_topology)),
             'releaseAuthority':False}
    exclusive(root/'candidate-topology.json',canonical(new_topology))
    return exclusive(root/'node-staged.json',canonical(receipt))
