"""Pure no-release evidence contract for a healthy bootstrap after a host reboot.

The durable old V3 receipt remains historical.  Only an independently verified
cold recovery with the exact same application/data holders and a new boot can
join the old and current identities. Neither a proof nor a signature here
creates runtime authority or describes a candidate release.
"""
import uuid
from plan_contract import canonical,fields,matches,require,sha,HEX64
from lifecycle_v2 import _identity
from prior_restore_reconciliation_v2 import signed

PROTOCOL='odisseu-contabo-recovery-bootstrap-v4-cold-evidence'
KIND='root-cold-host-recovered-no-release'
FIELDS={'protocol','kind','oldProfileSha256','parentRootReceiptSha256','parentActivationCompleteSha256','oldPriorIdentity','newPriorIdentity','oldBootSha256','newBootSha256','unchangedHolderSetSha256','storageReceiptSha256','nativeCheckpointReceiptSha256','readmitReceiptSha256','frozenReceiptSha256','releaseReceiptSha256','telemetryRepinReceiptSha256','checkpointBasis','sourceRetired','writerOpen','whatsappReady','releaseAuthority'}
MUTABLE_IDENTITY={'claimSha256','enrollmentSha256','topologySha256'}

def identity_transition(old,new):
    _identity(old,True);_identity(new,True)
    require(all(old[k]!=new[k] for k in MUTABLE_IDENTITY) and all(old[k]==new[k] for k in set(old)-MUTABLE_IDENTITY),'cold-bootstrap-same-prior')
    require(len(set(old[k] for k in MUTABLE_IDENTITY)|set(new[k] for k in MUTABLE_IDENTITY))==6,'cold-bootstrap-identity-alias')
    return new

def topology_transition(old,new,old_identity,new_identity):
    identity_transition(old_identity,new_identity)
    require(type(old) is dict and type(new) is dict and set(old)==set(new) and old['host_boot_id']!=new['host_boot_id'],'cold-bootstrap-new-boot')
    require(all(old[k]==new[k] for k in set(old)-{'host_boot_id'}) and sha(canonical(old))==old_identity['topologySha256'] and sha(canonical(new))==new_identity['topologySha256'],'cold-bootstrap-only-boot')
    require(str(uuid.UUID(old['host_boot_id']))==old['host_boot_id'] and str(uuid.UUID(new['host_boot_id']))==new['host_boot_id'],'cold-bootstrap-boot-format')
    roles=old['roles'];require(type(roles) is dict and set(roles)=={'postgres','transactor','peer','peer-tunnel','writer','writer-tunnel','native-reader','node'} and len({v['id'] for v in roles.values()})==8 and all(matches(HEX64,v['id']) for v in roles.values()),'cold-bootstrap-eight-holders')
    require(all(roles[k]['image_id']==old_identity['images'][k] for k in ('node','writer')),'cold-bootstrap-holder-image')
    return {'oldBootSha256':sha((old['host_boot_id']+'\n').encode('ascii')),'newBootSha256':sha((new['host_boot_id']+'\n').encode('ascii')),'unchangedHolderSetSha256':sha(canonical(roles))}

def validate(p):
    require(fields(p,FIELDS) and p['protocol']==PROTOCOL and p['kind']==KIND and p['releaseAuthority'] is False and all(p[k] is True for k in ('sourceRetired','writerOpen','whatsappReady')) and all(matches(HEX64,p[k]) for k in FIELDS if k.endswith('Sha256')) and p['oldBootSha256']!=p['newBootSha256'],'cold-bootstrap-evidence-shape')
    identity_transition(p['oldPriorIdentity'],p['newPriorIdentity'])
    require(fields(p['checkpointBasis'],{'pokemon','platform'}) and all(type(v) is int and 0<v<2**63 for v in p['checkpointBasis'].values()),'cold-bootstrap-evidence-basis')
    return p

def verify_envelope(raw,verify_root,parent,old_profile,new_identity):
    p=validate(signed(raw,PROTOCOL,verify_root))
    require(p['oldProfileSha256']==old_profile==parent['profileSha256'] and p['parentRootReceiptSha256']==parent['rootReceiptSha256'] and p['parentActivationCompleteSha256']==parent['activationCompleteSha256'] and p['oldPriorIdentity']==parent['current'] and p['newPriorIdentity']==new_identity,'cold-bootstrap-evidence-parent-current')
    return p
