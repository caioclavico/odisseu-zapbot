"""Both root executors refuse new coherent epoch until exact signed resume."""
from plan_contract import canonical,decode,require,sha,pinned_ed25519_verifier
from prior_restore_activation_v2 import exact
from coherent_frozen_repair_transition_v1 import ready,completion,resume
from prior_restore_host_v2 import TIMERS
from recovery_bootstrap_installer_v4 import UNIT_NAMES
def require_resumed(base,profile,vs,vr,independent,uid=0):
    g=decode(exact(base/'prior-recovery.json',uid,0o400))
    raw=g['rootReceiptEnvelope'].encode('ascii');body=decode(decode(raw)['payload'].encode('ascii'));t=base/('prior-recovery-stage-'+body['ticket'])
    owner=exact(t/'owner-approval.json',uid,0o400);e=exact(t/'frozen-evidence.json',uid,0o400);review=decode(exact(t/'review.json',uid,0o400));pr=exact(t/'prepared-receipt.json',uid,0o400);start=exact(t/'start-approval.json',uid,0o400)
    r=ready(raw,vr,pr,owner,vs,e,review,start);ack=exact(t/'site-activation-ack.json',uid,0o400);craw=exact(t/'activation.complete',uid,0o400);c=completion(craw,vr,ack,vs,raw,r)
    require(sha(canonical(profile))==c['newProfileSha256']==independent['profileSha256'] and sha(raw)==independent['parentRootReceiptSha256'] and c['newIndependentCodeManifestSha256']==independent['codeManifestSha256'],'coherent-resume-current-epoch')
    permission=exact(t/'site-resume.json',uid,0o400);intent=decode(exact(t/'resume.intent',uid,0o400));done=decode(exact(t/'resume.complete',uid,0o400))
    q=resume(permission,pinned_ed25519_verifier(independent['siteSPKI'],independent['sitePin']),craw,c,intent['claimedAt'])
    require(intent=={'permissionSha256':sha(permission),'claimedAt':intent['claimedAt'],'releaseAuthority':False} and done=={'permissionSha256':sha(permission),'timers':list((*TIMERS,*[n for n in UNIT_NAMES if n.endswith('.timer')])),'releaseAuthority':False},'coherent-resume-durable')
    return True
