"""One-time protected enrollment capture; writes only inactive staging output.

The operator supplies a root-approved exact legacy receipt/initial revision,
reviewed code/workflow/tree/slot pins and independently built public baseline.
Actual host state, native schema/IDs/bases, physical topology and GCP source
are observed through existing sealed readers. No credentials are copied,
no service started/stopped, no live writes except the explicitly requested
read-only observation process inside the existing observer namespace.
"""
import os,pathlib,ast,json,re,subprocess,base64
from plan_contract import canonical,decode,sha,require,matches,HEX64,HEX40
from candidate_builder import exclusive,sync,LocalDocker
from preparation_bridge import directory,read_exact
from admitted_host_v2 import Host,ROOT,CTRL,CUT,HOST_CODE,SCANNER,STAGE,code_bytes
from node_successor_v2 import NodePolicy,NodeDocker
from pack_node_successor_v2 import read_tree
from stage_service_v2 import stage as stage_service,CODE,UNITS,SETUP
from phase_journal import PHASES
LEGACY=pathlib.Path('/opt/odisseu-contabo-sealed-release-v1')
ADMITTED=LEGACY/'admitted'

def assignment(raw,name):
    tree=ast.parse(raw);a=[n for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id==name]
    require(len(a)==1,'enroll-template-assignment');return ast.literal_eval(a[0].value)

def find_legacy_terminal(expected):
    require(matches(HEX64,expected) and not (ADMITTED/'journal'/'active.json').exists(),'enroll-legacy-unresolved')
    rows=[]
    for f in (ADMITTED/'journal').glob('*-complete.json'):
        raw=read_exact(f,0,0o600,65536)
        if sha(raw)==expected:rows.append(decode(raw,65536))
    require(len(rows)==1,'enroll-legacy-terminal');r=rows[0]
    require(r['state']=='complete' and r['phase']=='completed' and [x['phase'] for x in r['receipts']]==list(PHASES),'enroll-legacy-complete')
    # Every legacy claim is terminal; no orphan could race new service.
    for f in (ADMITTED/'journal').iterdir():
        if re.fullmatch('[a-f0-9]{48}\\.json',f.name):
            claim=decode(read_exact(f,0,0o600,65536),65536);term=decode(read_exact(f.with_name(f.stem+'-complete.json'),0,0o600,65536),65536)
            require(claim['ticket']==term['ticket'] and claim['planSha256']==term['planSha256'] and term['state']=='complete' and term['phase']=='completed','enroll-legacy-orphan')
    return r

def prepare(source,target,review,baseline,fixture):
    require(os.geteuid()==0,'enroll-root')
    source=pathlib.Path(source).resolve(strict=True);target=pathlib.Path(target);directory(target.parent,0,0o700)
    require(not target.exists(),'enroll-already-attempted')
    required={'protocol','legacyReceiptSha256','initialRevision','initialVersion','currentEnrollmentSha256','currentClaimSha256',
              'currentTopologySha256','workflowSha256','builderTreeSha','fixtureSha256','slots','reviewedCode','nativeCode',
              'reviewedHostCode','baselineFileHashes','startTemplateSha256','probeSha256','seccompSha256','witnessPublicSha256','exporterSha256','telemetrySchemaSha256'}
    require(set(review)==required and review['protocol']=='odisseu-v2-host-enrollment-review' and
            matches(HEX40,review['initialRevision']) and matches(HEX40,review['builderTreeSha']) and
            set(review['reviewedHostCode'])==set(HOST_CODE) and set(review['nativeCode'])==set(SCANNER) and
            set(review['reviewedCode'])==set(CODE+UNITS+SETUP),'enroll-reviewed-input')
    terminal=find_legacy_terminal(review['legacyReceiptSha256'])
    require((terminal['sourceSha'],terminal['version'])==(review['initialRevision'],review['initialVersion']),'enroll-legacy-version')
    plan_raw=read_exact(ADMITTED/'plan.json',0,0o400,65536)
    require(sha(plan_raw)==terminal['planSha256'],'enroll-legacy-plan');plan=decode(plan_raw,65536)
    for n,pin in review['reviewedHostCode'].items():code_bytes(CTRL/n,pin)
    sys_path=str(CTRL)
    import sys;sys.path.insert(0,sys_path)
    import host_controller as h,physical_claim as c,physical_topology as t
    en=h._read(CUT/'enrollment.json',review['currentEnrollmentSha256']);claim=c.read_root_claim();pins=c.witness_pins(claim)
    require(claim['sha256']==en['claimSha256']==review['currentClaimSha256'] and en['topologySha256']==review['currentTopologySha256']==pins['topology-sha256'],'enroll-current-pins')
    top=h._read(ROOT/'topology.json',en['topologySha256'])
    require(top['roles']['node']['image_id']==plan['candidateNodeImage'] and top['roles']['writer']['image_id']==plan['currentWriterImage'],'enroll-legacy-image')
    found=[]
    for d in CUT.iterdir():
        if STAGE.fullmatch(d.name) and (d/'readmission.json').is_file():
            r=h._read(d/'readmission.json')
            if r['enrollmentSha256']==review['currentEnrollmentSha256']:found.append((d,r))
    require(len(found)==1,'enroll-current-stage')
    old,r=found[0];seal=h._read(old/'seal.json')
    require(seal['claimSha256']==claim['sha256'] and seal['controllerSha256']==r['controllerSha256'],'enroll-old-seal')
    controller=code_bytes(old/'controller.py',r['controllerSha256'])
    proof=code_bytes(old/'prove-release.py',r['releaseProofSha256'])
    require(assignment(controller,'HASHES')==review['reviewedHostCode'],'enroll-controller-code-pins')
    start_path=ADMITTED/'phase-code'/('start-'+old.name.removesuffix('-v1')+'-frozen.py')
    start=code_bytes(start_path,review['startTemplateSha256'])
    code_bytes(old/'probe-node-hydration.cjs',review['probeSha256'],128000)
    code_bytes(pathlib.Path('/opt/odisseu-contabo-runtime-build-354/src/docker/chromium-seccomp.json'),review['seccompSha256'])
    code_bytes(ROOT/'witness-public'/'public.der',review['witnessPublicSha256'],256)
    code_bytes(pathlib.Path('/opt/odisseu-site-telemetry-v1/exporter.py'),review['exporterSha256'])
    code_bytes(pathlib.Path('/opt/odisseu-site-telemetry-v1/schema.json'),review['telemetrySchemaSha256'])
    native_reader=top['roles']['native-reader'];docker=LocalDocker();nr=docker.inspect('container',native_reader['id'])
    require(nr['Id']==native_reader['id'] and nr['Image']==native_reader['image_id'] and nr['State']['Running'],'enroll-native-reader')
    cp=docker.call('exec','--user','10001:10001','--workdir','/opt/datomic',native_reader['id'],'/opt/datomic/bin/classpath').strip()
    require(0<len(cp)<65536 and b'\n' not in cp,'enroll-native-classpath')
    initial={'revision':terminal['sourceSha'],'version':terminal['version'],'images':{k:top['roles'][k]['image_id'] for k in ('node','writer')},
      'schemaSha256':'0'*64,'enrollmentSha256':review['currentEnrollmentSha256'],'claimSha256':claim['sha256'],'topologySha256':en['topologySha256']}
    native={n:code_bytes(source/n,review['nativeCode'][n],128000) for n in SCANNER}
    fixture_raw=pathlib.Path(fixture).read_bytes();require(sha(fixture_raw)==review['fixtureSha256'],'enroll-fixture')
    # Verify previous immutable public build against the exact currently
    # admitted public sources. No live compiled source leaves the host.
    policy=NodePolicy('0'*64,review['slots'],review['fixtureSha256'])
    public=read_tree(baseline,policy);nd=NodeDocker()
    hashes={k:sha(nd.read_slot(top['roles']['node']['id'],k,policy)) for k in policy.slots}
    require(hashes=={k:sha(v) for k,v in public.items()}==review['baselineFileHashes'],'enroll-public-baseline-not-reproducible')
    # Create inactive bundle and private staged working profile only.
    target.mkdir(mode=0o700);sync(target.parent)
    stage_service(source,target/'service',review['reviewedCode'],0)
    for n in ('templates','native-code','native-observations','journal','plans','terminal','candidates','transactions','baseline-rotations'):(target/n).mkdir(mode=0o700)
    template={'hashes':{'controller.py':sha(controller),'prove-release.py':sha(proof),'start-frozen.py':sha(start)},
      'priorClaim':assignment(controller,'OLD_CLAIM'),'priorBases':assignment(controller,'BASES'),'stage':old.name,
      'status':r['status'],'frozenMarker':'BAN_'+terminal['version'][1:].replace('.','').zfill(4)+'_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE'}
    for n,b in zip(('controller.py','prove-release.py','start-frozen.py'),(controller,proof,start)):exclusive(target/'templates'/n,b)
    for n,b in native.items():exclusive(target/'native-code'/n,b)
    node=docker.inspect('container',top['roles']['node']['id'])
    source_expected={'instance_id':assignment(controller,'SOURCE_ID'),'name':assignment(controller,'NAME'),'zone':assignment(controller,'ZONE')}
    cfg={'hostSha256':sha(os.uname().nodename.encode()),'hostCode':review['reviewedHostCode'],'nativeCode':review['nativeCode'],
       'postgresImage':top['roles']['postgres']['image_id'],'proImage':native_reader['image_id'],'nativeClasspathSha256':sha(cp),
       'initial':initial,'initialStage':old.name,'initialStatus':r['status'],'sourceExpected':source_expected,
       'telemetrySchemaSha256':review['telemetrySchemaSha256'],'initialExporterSha256':review['exporterSha256'],'legacyTicket':terminal['ticket'],
       'seccompSha256':review['seccompSha256'],'seccompOptionsSha256':sha(canonical(node['HostConfig']['SecurityOpt'])),
       'template':template,'probeSha256':review['probeSha256'],'witnessPublicSha256':review['witnessPublicSha256']}
    host=Host(target,{},cfg);x=host.context();require(host.live_light(x)['ready'] is True and host.live_light(x)['writerOpen'] is True,'enroll-ready')
    obs=host.scan(x,capture_schema=True);cfg['initial']['schemaSha256']=obs.pop('schemaSha256')
    require(matches(HEX64,cfg['initial']['schemaSha256']),'enroll-native-schema')
    # Re-observe full identity and exact schema; no capture override at runtime.
    actual=host.heartbeat();require(actual['identity']==cfg['initial'] and actual['ready'] is True and
      actual['writerOpen'] is True and actual['databases']==obs['checkpoint']['databases'],'enroll-post-scan-drift')
    host_sha=exclusive(target/'host-profile.json',canonical(cfg))
    adapter=code_bytes(source/'admitted_host_v2.py',review['reviewedCode']['admitted_host_v2.py'])
    evidence_sha=exclusive(target/'admitted_host_v2.py',adapter);exclusive(target/'fixture.cjs',fixture_raw)
    site=decode(read_exact(LEGACY/'identity'/'site-public.json',0,0o400,4096));require(set(site)=={'siteSPKI','siteKeySha256'},'enroll-site-public')
    profile={'protocol':'odisseu-contabo-local-node-service-v2','capabilities':['node'],'slots':review['slots'],'fixtureSha256':review['fixtureSha256'],
      'evidenceSha256':evidence_sha,'hostProfileSha256':host_sha,'priorLegacyReceiptSha256':review['legacyReceiptSha256'],**site,
      'workflowSha256':review['workflowSha256'],'builderTreeSha':review['builderTreeSha']}
    profile_sha=exclusive(target/'profile.json',canonical(profile))
    # Only public code hashes and public revision are included. Root key stays
    # in current host identity store; sign only these exact reviewed live bytes.
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key=Ed25519PrivateKey.generate()
    (target/'identity').mkdir(mode=0o700);exclusive(target/'identity'/'baseline-signing.der',key.private_bytes(Encoding.DER,PrivateFormat.PKCS8,NoEncryption()),0o600)
    payload=canonical({'protocol':'odisseu-contabo-public-baseline-v2','repository':'caioclavico/odisseu-zapbot','repositoryId':1317446134,
      'previousSourceSha':initial['revision'],'previousVersion':initial['version'],'profileSha256':profile_sha,'fixtureSha256':review['fixtureSha256'],
      'slots':review['slots'],'baselineFileHashes':hashes})
    envelope=canonical({'payload':payload.decode('ascii'),'signature':base64.b64encode(key.sign(b'odisseu-contabo-public-baseline-v2\n'+payload)).decode('ascii')})
    exclusive(target/'public-baseline.json',envelope)
    spki=key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    public_vars={'CONTABO_NODE_V2_PUBLIC_BASELINE':envelope.decode('ascii'),'CONTABO_NODE_V2_BASELINE_SIGNING_PUBLIC':base64.b64encode(spki).decode('ascii'),
       'CONTABO_NODE_V2_BASELINE_SIGNING_PIN':sha(spki),'CONTABO_NODE_V2_BUILDER_TREE':review['builderTreeSha']}
    exclusive(target/'public-github-vars.json',canonical(public_vars))
    service_receipt=decode(read_exact(target/'service'/'receipt.json',0,0o400,32768))
    exclusive(target/'transport-profile.json',canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':profile_sha,'codeManifestSha256':service_receipt['codeManifestSha256']}),0o444)
    receipt={'status':'CONCRETE_HOST_ENROLLMENT_CAPTURED_INERT_NO_RELEASE','profileSha256':profile_sha,'hostProfileSha256':host_sha,
       'nativeReceiptSha256':obs['receiptSha256'],'legacyReceiptSha256':review['legacyReceiptSha256'],'baselineSha256':sha(envelope),
       'serviceInstalled':False,'releaseAuthority':False}
    exclusive(target/'enrollment-receipt.json',canonical(receipt));sync(target);return receipt

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prepare-only',action='store_true',required=True)
    p.add_argument('--source',required=True);p.add_argument('--target',required=True)
    p.add_argument('--reviewed-enrollment',required=True);p.add_argument('--baseline',required=True);p.add_argument('--fixture',required=True)
    a=p.parse_args();require(os.geteuid()==0 and a.prepare_only,'enroll-prepare-only')
    review=decode(read_exact(pathlib.Path(a.reviewed_enrollment).resolve(),0,0o400,65536),65536)
    print(canonical(prepare(a.source,a.target,review,a.baseline,a.fixture)).decode(),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as exc:
        reason=str(exc) if re.fullmatch('[a-z0-9-]{1,96}',str(exc)) else type(exc).__name__
        print('V2_HOST_ENROLLMENT_REFUSED_PRESERVED',reason,flush=True);raise SystemExit(2)
