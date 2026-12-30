"""Per-authenticated-profile independent journal. No lifetime scans or deletes.
A prior journal is opened only for exact signed pending resume re-emission;
its original intents and receipts remain in place, never recycled.
"""
import os,pathlib
from plan_contract import canonical,decode,require,sha,fields,matches,HEX64,TICKET
from candidate_builder import exclusive,sync
from preparation_bridge import directory,read_exact
from phase_journal import Journal
ANCHOR={'profileSha256','parentRootReceiptSha256','activationCompleteSha256','codeManifestSha256','previousProfileSha256','releaseAuthority'}
def new_epoch(base,profile,parent,manifest,previous=None,activation=None,uid=0):
    require(all(matches(HEX64,x) for x in (profile,parent,manifest)) and ((previous is None and activation is None) or (matches(HEX64,previous) and matches(HEX64,activation) and profile!=previous)),'independent-epoch-pins')
    root=base/'journals';directory(base,uid,0o700)
    if not os.path.lexists(root):
        require(previous is None,'independent-epoch-missing-root');root.mkdir(mode=0o700);sync(base)
    directory(root,uid,0o700);d=root/profile;require(not os.path.lexists(d),'independent-epoch-existing')
    d.mkdir(mode=0o700);sync(root)
    exclusive(d/'epoch-anchor.json',canonical({'profileSha256':profile,'parentRootReceiptSha256':parent,'activationCompleteSha256':activation,'codeManifestSha256':manifest,'previousProfileSha256':previous,'releaseAuthority':False}));sync(d)
    return Journal(d,uid)
def open_epoch(base,profile,parent,manifest,uid=0,previous=None,activation=None):
    require(all(matches(HEX64,x) for x in (profile,parent,manifest)),'independent-epoch-open-pins')
    root=base/'journals';directory(root,uid,0o700);d=root/profile;directory(d,uid,0o700);a=decode(read_exact(d/'epoch-anchor.json',uid,0o400,4096))
    require(fields(a,ANCHOR) and a['releaseAuthority'] is False and a['profileSha256']==profile and a['parentRootReceiptSha256']==parent and a['codeManifestSha256']==manifest and a['previousProfileSha256']==previous and (a['activationCompleteSha256']==activation if activation is not None else a['activationCompleteSha256'] is None if previous is None else matches(HEX64,a['activationCompleteSha256'])),'independent-epoch-anchor')
    return Journal(d,uid)
def prior_for_resume(base,current,previous,manifest,current_root,old_parent,raw,verify_site,uid=0):
    """Authenticate exact old→current resume; never permit old job claims."""
    from independent_recovery_v1 import signed
    from independent_recovery_reconcile_v1 import RESUME_PROTOCOL,verify_resume_ticket
    from healthy_checkpoint_v5 import RESUME_PROTOCOL as CHECKPOINT,RESUME_FIELDS
    body=decode(decode(raw)['payload'].encode('ascii'))
    domain=body.get('protocol');require(domain in (RESUME_PROTOCOL,CHECKPOINT),'independent-epoch-old-domain')
    if domain==RESUME_PROTOCOL:p=verify_resume_ticket(raw,verify_site,previous,manifest);name='resume-'+p['ticket'];code=p['codeManifestSha256']
    else:
        p=signed(raw,CHECKPOINT,verify_site);require(fields(p,RESUME_FIELDS) and p['action']=='resume-healthy-checkpoint' and matches(TICKET,p['ticket']),'independent-epoch-checkpoint-resume');name='checkpoint-resume-'+p['ticket'];code=p['independentCodeManifestSha256']
    require(matches(HEX64,previous) and p['oldProfileSha256']==previous and p['newProfileSha256']==current and p['rootReceiptSha256']==current_root and code==manifest and p['releaseAuthority'] is False,'independent-epoch-old-pins')
    d=base/'journals'/previous;directory(d,uid,0o700);a=decode(read_exact(d/'epoch-anchor.json',uid,0o400,4096));j=open_epoch(base,previous,old_parent,manifest,uid,a['previousProfileSha256'],a['activationCompleteSha256'])
    with j.lock():
        i=j._checked(name+'-intent.json');require(i['approvalSha256']==sha(raw),'independent-epoch-old-claim')
        if os.path.lexists(j.path/(name+'-terminal.json')):require(j._checked(name+'-terminal.json')['approvalSha256']==sha(raw),'independent-epoch-old-terminal')
    return j
