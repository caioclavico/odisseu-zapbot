"""Runtime incidents are distinct from failed candidate publications. Root
signs only exact already-completed physical recovery evidence; never a grant
of release authority. Same boot and cold recovery have disjoint predicates."""
import uuid
from plan_contract import canonical,fields,matches,require,sha,HEX64
from lifecycle_v2 import _identity,checkpoint,covers
from prior_restore_reconciliation_v2 import signed
PROTOCOL='odisseu-contabo-runtime-incident-v1-evidence'
KIND='root-runtime-incident-recovered-no-release'
FIELDS={'protocol','kind','classification','oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','oldPriorIdentity','newPriorIdentity','oldBootSha256','newBootSha256','unchangedHolderSetSha256','intentReceiptSha256','nativeCheckpointReceiptSha256','readmitReceiptSha256','frozenReceiptSha256','releaseReceiptSha256','telemetryRepinReceiptSha256','storageReceiptSha256','checkpoint','sourceRetired','writerOpen','whatsappReady','releaseAuthority'}

def continuity(old,new,cold=False):
    _identity(old,True);_identity(new,True)
    changed={'claimSha256','enrollmentSha256'}|({'topologySha256'} if cold else set())
    require(all(old[k]!=new[k] for k in changed) and all(old[k]==new[k] for k in set(old)-changed),'incident-runtime-drift')
    require(len({v[k] for v in (old,new) for k in changed})==2*len(changed),'incident-authority-alias')
    return new

def topology(old,new,old_identity,new_identity,cold=False):
    continuity(old_identity,new_identity,cold)
    require(type(old) is dict and type(new) is dict and set(old)==set(new) and all(old[k]==new[k] for k in old if k!='host_boot_id') and (old['host_boot_id']!=new['host_boot_id'])==cold,'incident-topology-drift')
    require(sha(canonical(old))==old_identity['topologySha256'] and sha(canonical(new))==new_identity['topologySha256'],'incident-topology-pin')
    for t in (old,new):require(str(uuid.UUID(t['host_boot_id']))==t['host_boot_id'],'incident-boot-format')
    roles=old['roles'];require(type(roles) is dict and set(roles)=={'postgres','transactor','peer','peer-tunnel','writer','writer-tunnel','native-reader','node'} and len({v['id'] for v in roles.values()})==8 and all(matches(HEX64,v['id']) for v in roles.values()) and all(roles[k]['image_id']==old_identity['images'][k] for k in ('node','writer')),'incident-holder-set')
    return {'oldBootSha256':sha((old['host_boot_id']+'\n').encode()),'newBootSha256':sha((new['host_boot_id']+'\n').encode()),'unchangedHolderSetSha256':sha(canonical(roles))}

def validate(p):
    require(fields(p,FIELDS) and p['protocol']==PROTOCOL and p['kind']==KIND and p['classification'] in ('same-boot-fenced','cold-boot-fenced') and p['releaseAuthority'] is False and all(p[k] is True for k in ('sourceRetired','writerOpen','whatsappReady')),'incident-evidence-shape')
    cold=p['classification']=='cold-boot-fenced';require(all(matches(HEX64,p[k]) for k in FIELDS if k.endswith('Sha256') and k!='storageReceiptSha256') and (matches(HEX64,p['storageReceiptSha256']) if cold else p['storageReceiptSha256'] is None) and (p['oldBootSha256']!=p['newBootSha256'])==cold,'incident-evidence-pins')
    continuity(p['oldPriorIdentity'],p['newPriorIdentity'],cold);checkpoint(p['checkpoint']);require(all(v>0 for v in p['checkpoint']['basis'].values()),'incident-native-bases')
    return p

def verify(raw,verify_root,anchor,prior,new_identity,minimum_checkpoint):
    p=validate(signed(raw,PROTOCOL,verify_root))
    require((p['oldProfileSha256'],p['parentRootReceiptSha256'],p['parentActivationCompleteSha256'])==(anchor['profileSha256'],anchor['rootReceiptSha256'],anchor['activationCompleteSha256']) and p['oldPriorIdentity']==prior and p['newPriorIdentity']==new_identity and covers(p['checkpoint'],minimum_checkpoint),'incident-evidence-binding')
    return p
