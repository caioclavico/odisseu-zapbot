"""Fail closed until exact durable signed executor-code CAS resume.
No service, journal, or physical production mutation."""
import pathlib
from plan_contract import canonical,decode,require,sha,pinned_ed25519_verifier,matches,TICKET
from prior_restore_activation_v2 import exact,stage_files
from executor_code_runtime_reconcile_v1 import resume
from recovery_bootstrap_installer_v4 import UNIT_NAMES
from prior_restore_host_v2 import TIMERS
def require_resumed(base,profile,verify_site,verify_root,independent_enrollment,uid=0):
    require(profile.get('recoveryProtocol')=='executor-code-runtime-reconcile-v1','executor-code-resume-profile');base=pathlib.Path(base);g=decode(exact(base/'prior-recovery.json',uid,0o400));r=decode(decode(g['rootReceiptEnvelope'].encode())['payload'].encode());require(matches(TICKET,r.get('ticket')),'executor-code-resume-ticket');t=base/('prior-recovery-stage-'+r['ticket']);s=stage_files(t,uid);c=exact(t/'activation.complete',uid,0o400);ack=exact(t/'site-activation-ack.json',uid,0o400);perm=exact(t/'site-resume.json',uid,0o400);intent=decode(exact(t/'resume.intent',uid,0o400));done=decode(exact(t/'resume.complete',uid,0o400));ind=independent_enrollment
    verify_ind=pinned_ed25519_verifier(ind['siteSPKI'],ind['sitePin']);p=resume(perm,verify_ind,c,verify_root,ack,verify_site,s['root-receipt.json'],s['owner-approval.json'],intent['claimedAt'])
    require(intent=={'permissionSha256':sha(perm),'claimedAt':intent['claimedAt'],'releaseAuthority':False} and done=={'permissionSha256':sha(perm),'timers':list((*TIMERS,*[x for x in UNIT_NAMES if x.endswith('.timer')])),'releaseAuthority':False} and sha(canonical(profile))==p['newProfileSha256'] and g['rootReceiptEnvelope'].encode()==s['root-receipt.json'] and g['completionEnvelope'].encode()==c and ind['profileSha256']==p['newProfileSha256'] and ind['parentRootReceiptSha256']==p['rootReceiptSha256'] and ind['codeManifestSha256']==p['newIndependentCodeManifestSha256'] and ind['normalCodeManifestSha256']==p['newNormalCodeManifestSha256'],'executor-code-resume-durable');return True
