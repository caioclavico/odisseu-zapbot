import unittest,copy
from emergency_frozen_profile_v1 import *
from test_github_node_artifact_v2 import GitHubNodeArtifact
from test_emergency_frozen_authority_v1 import TestFrozenAuthority
from emergency_frozen_authority_v1 import FrozenPromotion,OWNER,PROTOCOL
from emergency_frozen_transition_v1 import IMAGE_DOMAIN
from test_emergency_frozen_authority_v1 import sign,verify
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import base64
class TestProfile(unittest.TestCase):
 def test_exact_identity_exporter_and_baseline_transition(self):
  g=GitHubNodeArtifact();g.setUp();f=TestFrozenAuthority();f.setUp();i=f.e['priorIdentity']
  old_top={'roles':{'node':{'id':f.e['nodeId'],'image_id':BASE_IMAGE},'writer':{'id':f.e['writerId'],'image_id':i['images']['writer']},'writer-tunnel':{'id':'9'*64,'image_id':'sha256:'+'a'*64}}};i['topologySha256']=sha(canonical(old_top));new_top=copy.deepcopy(old_top);new_top['roles']['node']={'id':'7'*64,'image_id':'sha256:'+'8'*64}
  oldpins={**{k:i[k] for k in ('claimSha256','enrollmentSha256','topologySha256')},'node':f.e['nodeId'],'nodeImage':BASE_IMAGE};exporter=('\n'.join(k+'='+repr(v) for k,v in oldpins.items())+'\n').encode();hc={'initial':i,'initialStage':f.e['stage'],'initialStatus':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','initialExporterSha256':sha(exporter),'template':{'hashes':{'x':'a'*64}},'hostCode':{'x':'b'*64}};hr=canonical(hc);ev=b'old exact evidence';wf=b'old workflow';normal=b'new normal manifest';ind=b'new independent manifest';profile={'recoveryProtocol':'coherent-frozen-repair-v1','hostProfileSha256':sha(hr),'evidenceSha256':sha(ev),'workflowSha256':sha(wf),'builderTreeSha':'a'*40,'frozenEvidenceSha256':'a'*64,'independentCodeManifestSha256':'b'*64};pr=canonical(profile)
  b={**g.enrollment,'profileSha256':sha(pr),'previousSourceSha':BASE_SOURCE,'previousVersion':'v0.24.5'};br=g.envelope(b);bp=base64.b64encode(g.public).decode();bpin=sha(g.public)
  f.e['profileSha256']=sha(pr);f.e['priorIdentity']=i;er=sign(f.root,PROTOCOL+'-evidence',f.e);p={**f.p,'profileSha256':sha(pr),'frozenEvidenceSha256':sha(er),'topologySha256':i['topologySha256'],'oldBaselineSha256':sha(br),'newNormalCodeManifestSha256':sha(normal),'newIndependentCodeManifestSha256':sha(ind)};oraw=sign(f.site,OWNER,p)
  im={'protocol':IMAGE_DOMAIN,'kind':'root-emergency-supervisor-only-image-verified','ticket':p['ticket'],'ownerApprovalSha256':sha(oraw),'frozenEvidenceSha256':sha(er),'artifactSha256':p['artifactSha256'],'status':'EMERGENCY_SUPERVISOR_ONLY_IMAGE_VERIFIED_NO_RELEASE','sourceSha':FIXED_SOURCE,'version':'v0.24.5','oldImage':BASE_IMAGE,'newImage':new_top['roles']['node']['image_id'],'oldSupervisorSha256':__import__('emergency_witness_image_v1').OLD,'newSupervisorSha256':__import__('emergency_witness_image_v1').NEW,'copyLayerSha256':'3'*64,'releaseAuthority':False};ir=sign(f.root,IMAGE_DOMAIN,im)
  cap=FrozenPromotion(oraw,verify(f.site),er,verify(f.root),lambda:100,ir,f.e['checkpointFloor']);r={'status':'NODE_SUCCESSOR_READMITTED_NO_RELEASE','newNode':new_top['roles']['node']['id'],'newWriter':new_top['roles']['writer']['id'],'newWriterTunnel':new_top['roles']['writer-tunnel']['id'],'nodeImage':im['newImage'],'writerImage':i['images']['writer'],'newClaimSha256':'1'*64,'enrollmentSha256':'2'*64}
  args=(pr,hr,br,exporter,old_top,new_top,r,cap.plan,p,f.e,im,normal,ind,ev,wf,g.key.sign,bp,bpin)
  cur,s=derive(*args);self.assertEqual(cur['revision'],FIXED_SOURCE);self.assertEqual(cur['version'],'v0.24.5');self.assertEqual(decode(s['new-host-profile.json'])['hostCode'],hc['hostCode']);nb,_=verify_enrollment(s['new-baseline.json'],bp,bpin);self.assertEqual(nb,{**b,'profileSha256':sha(s['new-profile.json']),'previousSourceSha':FIXED_SOURCE});self.assertNotEqual(s['exporter-next.py'],exporter)
  bad=copy.deepcopy(new_top);bad['roles']['writer']['id']='0'*64
  with self.assertRaises(Exception):derive(*args[:5],bad,*args[6:])
