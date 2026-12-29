"""One exact root-local baseline bootstrap lineage; no Site ticket fabrication.

The historical V1 journal remains immutable; local canonical publication
only qualifies as an enrollment baseline after exact full terminal, receipt,
master/artifact and live-holder verification. Not a generic release path.
"""
import pathlib,re,time
from plan_contract import require,matches,HEX64,HEX40,decode,sha
from preparation_bridge import read_exact,directory
from phase_journal import PHASES
ADMITTED=pathlib.Path('/opt/odisseu-contabo-sealed-release-v1/admitted')
CANONICAL=pathlib.Path('/opt/odisseu-contabo-production/cutover/canonical-0245-rehearsal-a600aa92/transition')
PREVIOUS='318e7fa32aff759508f06fe7530fa5c0df53929a56d77bd2ac400c3cd30d6e5c'
ORIGINAL_MASTER='5e280c0105ac6cc89217212f2e5810aeb79d0a7f'
ARTIFACT_SOURCE='a600aa92728857cc0f7a9b04bddc6e607ca7ece2'
TREE='09091367ac1f80f80d795b403b058cafb7f5194a'
ARTIFACT='46976827e575d6acc2e76007007a22b7a1d9b8f39e170cd9bc76af2b7f4b7fc4'
IMAGE='sha256:460a450f91108385c264def5b8552799abcc47d517b588a4c76a9a456c1ccc8e'

# Exact reviewed PR #394, and only its non-runtime change set. The
# corrected master commit/tree and workflow run IDs are independently
# owner-reviewed evidence, not hardcoded self-referential source hashes.
CORRECTION_HEAD='9831f7aeee33e0c4647511699b763679cef208e3'
CORRECTION_DIFF='ffd509f2c769906c1c00d54bdda4135e7ee47310cdd8901ef5241a2c73954ae2'
RUNTIME_PROJECTION='afda014a918ed855c16180bc95d61e1aca157dcc6b2e7c7063f2449ec493d013'
RUNTIME_ENTRIES=3400
MANIFEST='7caa47b2d76099cd6cb0eddc2b85eab29cfbaa9ca2e65fbedccaa63bddcd343b'
BUILDER_TREE='899806aaf51df5a833bc09a671c2b67e1813ce81'
CORRECTION_BLOBS={
 '.github/workflows/a6-image-build.yml':['537f71caf348a45beb03397f5e42b332983b8fed','27184e67a0e84f7508dca7bd70ed03c33cc6a2a3'],
 'scripts/a6_post_v3_backup.py':['2025278c013347588a559f5d05ea71f9f0612062','18b43417fe9708990da8cc4afad1775cfea76e5f'],
 'scripts/test-a6-post-v3-integration.py':['9ad3b37559f59dae4c59243edd19ab1b54e560c6','1034c4190f5fccdfcb60668e89ed79c5f3e6ac27']}
ORIGINAL_CI={'52567551958':'success','52567552000':'success','52567552110':'failure-legacy-a6-homologation','52567551988':'withheld-unenrolled-public-baseline'}
CI_OUTCOMES={'ci-cd':'success','a6-validation':'success','a6-images':'success','v2-artifact':'withheld-unenrolled-public-baseline'}

def verify_master_correction(m):
    """Verify receipt semantics; its digest is independently approved by
    the operator and bound into the root terminal/plan, never a Site input.
    No arbitrary path exception or relabeling of the original artifact."""
    require(set(m)=={'status','artifactSourceSha','artifactTreeSha','artifactSha256','artifactCi','artifactPublicManifestSha256',
      'originalMasterSha','originalMasterTreeSha','originalMasterCi','masterSourceSha','masterTreeSha','masterCi','correction','version','releaseAuthority'} and
      m['status']=='MASTER_CORRECTED_CI_AND_PUBLIC_SOURCE_VERIFIED_NO_RELEASE' and m['version']=='v0.24.5' and m['releaseAuthority'] is False and
      m['artifactSourceSha']==ARTIFACT_SOURCE and m['artifactTreeSha']==TREE and m['artifactSha256']==ARTIFACT and m['artifactPublicManifestSha256']==MANIFEST and
      m['artifactCi']=={'runId':52564886437,'artifactId':18164235185,'sha256':ARTIFACT} and
      m['originalMasterSha']==ORIGINAL_MASTER and m['originalMasterTreeSha']==TREE and m['originalMasterCi']==ORIGINAL_CI and
      matches(HEX40,m['masterSourceSha']) and m['masterSourceSha'] not in (ORIGINAL_MASTER,ARTIFACT_SOURCE,CORRECTION_HEAD) and
      matches(HEX40,m['masterTreeSha']) and m['masterTreeSha']!=TREE,'canonical-correction-identity')
    q=m['correction']
    require(q=={'pullRequest':394,'reviewedHeadSha':CORRECTION_HEAD,'parents':[ORIGINAL_MASTER,CORRECTION_HEAD],
      'diffSha256':CORRECTION_DIFF,'changedBlobs':CORRECTION_BLOBS,'originalProjectionSha256':RUNTIME_PROJECTION,
      'correctedProjectionSha256':RUNTIME_PROJECTION,'projectionEntryCount':RUNTIME_ENTRIES,'builderTreeSha':BUILDER_TREE},
      'canonical-correction-exact-diff')
    ci=m['masterCi'];require(type(ci) is dict and set(ci)==set(CI_OUTCOMES),'canonical-correction-ci-inventory')
    ids=[]
    for name,conclusion in CI_OUTCOMES.items():
        r=ci[name];require(type(r) is dict and set(r)=={'runId','headSha','conclusion'} and type(r['runId']) is int and r['runId']>0 and
          str(r['runId']) not in ORIGINAL_CI and r['headSha']==m['masterSourceSha'] and r['conclusion']==conclusion,'canonical-correction-ci')
        ids.append(r['runId'])
    require(len(set(ids))==len(ids),'canonical-correction-ci-unique')
    return m


def terminal_at(admitted,expected,owner_uid=0):
    require(matches(HEX64,expected) and not (admitted/'journal'/'active.json').exists(),'enroll-legacy-unresolved')
    rows=[]
    for f in (admitted/'journal').glob('*-complete.json'):
        raw=read_exact(f,owner_uid,0o600,65536)
        if sha(raw)==expected: rows.append(decode(raw,65536))
    require(len(rows)==1,'enroll-legacy-terminal');r=rows[0]
    require(r['state']=='complete' and r['phase']=='completed' and [x['phase'] for x in r['receipts']]==list(PHASES),'enroll-legacy-complete')
    for f in (admitted/'journal').iterdir():
        if re.fullmatch(r'[a-f0-9]{48}\.json',f.name):
            terminal=f.with_name(f.stem+'-complete.json')
            require(terminal.is_file() and not terminal.is_symlink(),'enroll-legacy-orphan')
            claim=decode(read_exact(f,owner_uid,0o600,65536),65536);term=decode(read_exact(terminal,owner_uid,0o600,65536),65536)
            require(claim['ticket']==term['ticket'] and claim['planSha256']==term['planSha256'] and term['state']=='complete' and term['phase']=='completed','enroll-legacy-orphan')
    return r

def lineage(expected,*,admitted=None,canonical=None,owner_uid=0):
    old=ADMITTED if admitted is None else pathlib.Path(admitted)
    new=CANONICAL if canonical is None else pathlib.Path(canonical)
    if not new.exists():
        require(not new.is_symlink(),'canonical-lineage-symlink')
        return terminal_at(old,expected,owner_uid),old,None
    directory(new,owner_uid,0o700)
    # A partially attempted canonical transition is never ignored in
    # favor of a previous terminal, even if the old bot remains alive.
    prior=terminal_at(old,PREVIOUS,owner_uid)
    require(prior['sourceSha']=='f85687b1d0325763acf900456900abac37c78ddc' and prior['version']=='v0.24.4','canonical-prior-version')
    wrap=decode(read_exact(new/'canonical-terminal.json',owner_uid,0o400,65536),65536)
    require(set(wrap)=={'status','sourceSha','artifactSourceSha','artifactSha256','masterReceiptSha256','previousLegacyReceiptSha256','terminalReceiptSha256','terminalAt','current','announcement','v2Authority'} and
      wrap['status']=='LOCAL_OWNER_AUTHORIZED_CANONICAL_RELEASE_COMPLETED' and matches(HEX40,wrap['sourceSha']) and wrap['artifactSourceSha']==ARTIFACT_SOURCE and
      wrap['artifactSha256']==ARTIFACT and wrap['previousLegacyReceiptSha256']==PREVIOUS and wrap['terminalReceiptSha256']==expected and wrap['announcement']=='none' and wrap['v2Authority'] is False,'canonical-wrapper')
    r=terminal_at(new,expected,owner_uid)
    require(r['sourceSha']==wrap['sourceSha'] and r['version']=='v0.24.5' and r['announcement']=='none' and type(wrap['terminalAt']) is int and type(r['claimedAt']) is int and r['claimedAt']<=wrap['terminalAt']<=int(time.time()),'canonical-terminal')
    raw=read_exact(new/'plan.json',owner_uid,0o400,65536);p=decode(raw,65536)
    require(sha(raw)==r['planSha256'] and p['sourceSha']==wrap['sourceSha'] and p['artifactSourceSha']==ARTIFACT_SOURCE and p['artifactTreeSha']==TREE and
       p['artifactSha256']==ARTIFACT and p['imageId']==IMAGE and p['version']=='v0.24.5' and p['announcement']=='none' and p['releaseAuthority'] is False and
       p['masterReceiptSha256']==wrap['masterReceiptSha256'],'canonical-plan')
    raw=read_exact(new/'master-evidence.json',owner_uid,0o400,65536);m=decode(raw,65536)
    require(sha(raw)==wrap['masterReceiptSha256'],'canonical-master-pin')
    verify_master_correction(m)
    require(m['masterSourceSha']==wrap['sourceSha'] and p['masterTreeSha']==m['masterTreeSha'],'canonical-corrected-master-binding')
    for ref in r['receipts']:
        phase=ref['phase'];raw=read_exact(new/'proofs'/(phase+'.json'),owner_uid,0o400,65536);v=decode(raw,65536)
        require(sha(raw)==ref['sha256'] and v['phase']==phase and v['planSha256']==r['planSha256'],'canonical-phase-receipt')
        if phase=='completed': require(v['result']==wrap['current'],'canonical-terminal-live')
    live=wrap['current']
    require(live['version']=='v0.24.5' and live['nodeImage']==IMAGE and live['writerImage']==p['current']['writerImage'] and
       all(matches(HEX64,live[k]) and live[k]!=p['current'][k] for k in ('claimSha256','enrollmentSha256','topologySha256')),'canonical-live')
    return r,new,wrap

def plan_images(root,p):
    if root==CANONICAL:
        return p['imageId'],p['current']['writerImage']
    return p['candidateNodeImage'],p['currentWriterImage']

def genesis(expected,profile):
    r,root,wrap=lineage(expected)
    if wrap is None:return None
    require(matches(HEX64,profile),'canonical-genesis-profile')
    master=decode(read_exact(root/'master-evidence.json',0,0o400,65536),65536)
    return {'kind':'root-genesis-v2','profileSha256':profile,'masterTreeSha':master['masterTreeSha'],'wrapper':wrap}
