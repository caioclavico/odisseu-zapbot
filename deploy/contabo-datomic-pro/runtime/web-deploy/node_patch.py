"""Apply a verified public-source-only ZIP artifact to the admitted Node tree.

The ticket signer supplies immutable artifact SHA and commit; the root verifier
checks exact prior function and files, builds fixed COPY-only inputs, never
executes artifact-supplied scripts, paths, Dockerfiles or shell.
"""
import base64,io,json,re,stat,zipfile
from plan_contract import canonical,decode,fields,matches,require,sha,HEX40,HEX64,VERSION,IMAGE
PREP_PROTOCOL='odisseu-contabo-preparation-v1'
ART_PROTOCOL='odisseu-contabo-node-patch-v1'
PREP_FIELDS={'protocol','ticket','action','sourceSha','version','artifactSha256','artifactId','artifactSize','issuedAt','expiresAt'}
PACK_FIELDS={'protocol','profile','sourceSha','baselineSourceSha','previousSourceSha','previousVersion','version','compiledFunction','files','sourceModerationSha256'}
FIXED_PATHS=('/app/target/main.js','/app/src/js/adapters/whatsapp/odisseu-group-admin.cjs','/app/package.json','/app/package-lock.json','/app/CHANGELOG.md')
START=b'zapbot.moderacao.banir=function('
END=b'zapbot.status={};'
MAX_ZIP=2*1024*1024
MAX_PACK=2*1024*1024
def verify_preparation(raw,now,verify_site):
 e=decode(raw,4096);require(fields(e,{'payload','signature'}) and type(e['payload']) is str and type(e['signature']) is str and re.fullmatch('[A-Za-z0-9_-]{86}',e['signature']),'prep-envelope')
 data=e['payload'].encode('ascii');sig=base64.urlsafe_b64decode(e['signature']+'==')
 require(len(sig)==64 and verify_site(PREP_PROTOCOL.encode()+b'\n'+data,sig) is True,'prep-signature')
 p=decode(data,2048);require(fields(p,PREP_FIELDS) and p['protocol']==PREP_PROTOCOL and p['action']=='prepare-node-only' and re.fullmatch('[a-f0-9]{48}',p['ticket']) and matches(HEX40,p['sourceSha']) and matches(VERSION,p['version']) and matches(HEX64,p['artifactSha256']),'prep-shape')
 require(type(p['artifactId']) is int and 0<p['artifactId']<2**63 and type(p['artifactSize']) is int and 0<p['artifactSize']<=MAX_ZIP,'artifact-size')
 require(type(p['issuedAt']) is int and type(p['expiresAt']) is int and p['issuedAt']<=now<p['expiresAt']<=p['issuedAt']+90,'prep-expired')
 return p
def get_pack(blob,p):
 require(type(blob) is bytes and len(blob)==p['artifactSize'] and len(blob)<=MAX_ZIP and sha(blob)==p['artifactSha256'],'artifact-pin')
 with zipfile.ZipFile(io.BytesIO(blob)) as z:
  entries=z.infolist();require(len(entries)==1 and entries[0].filename=='contabo-node-patch.json','artifact-file-set')
  e=entries[0];mode=e.external_attr>>16
  require(not e.is_dir() and not stat.S_ISLNK(mode) and not e.flag_bits&1 and 0<e.file_size<=MAX_PACK and e.compress_size<=MAX_ZIP,'artifact-entry')
  with z.open(e) as f:raw=f.read(MAX_PACK+1)
  require(len(raw)==e.file_size,'artifact-read')
 pack=decode(raw,MAX_PACK)
 require(fields(pack,PACK_FIELDS) and pack['protocol']==ART_PROTOCOL and pack['profile']=='moderation-0244' and pack['sourceSha']==p['sourceSha'] and pack['version']==p['version']=='v0.24.4' and pack['previousVersion']=='v0.24.3','patch-scope')
 require(all(matches(HEX40,pack[k]) for k in ('baselineSourceSha','previousSourceSha')) and matches(HEX64,pack['sourceModerationSha256']),'source-pins')
 return pack
def unpack(v,key,hash_key,max_size):
 require(type(v[key]) is str and len(v[key])<=max_size*2 and matches(HEX64,v[hash_key]),'patch-data')
 raw=base64.b64decode(v[key],validate=True);require(0<len(raw)<=max_size and sha(raw)==v[hash_key],'patch-file-hash');return raw
def patch(live,pack):
 require(type(live) is dict and set(live)==set(FIXED_PATHS) and all(type(b) is bytes and b for b in live.values()),'live-tree')
 f=pack['compiledFunction'];require(fields(f,{'oldSha256','newSha256','old','new'}),'function-shape')
 old=unpack(f,'old','oldSha256',65536);new=unpack(f,'new','newSha256',65536)
 for b in (old,new):require(b.startswith(START) and b.endswith(b'};') and b.count(START)==1 and END not in b,'function-boundary')
 require(b'checkBot:!0' in old and b'forRemoval:!0' in new and b'checkBot:!0' not in new,'function-scope')
 bundle=live[FIXED_PATHS[0]]
 require(bundle.count(START)==1 and bundle.count(old)==1 and bundle[bundle.index(old)+len(old):].startswith(END),'compiled-baseline-mismatch')
 out=bundle.replace(old,new,1);require(out.replace(new,old,1)==bundle,'bundle-other-bytes')
 files=pack['files'];require(fields(files,{'groupAdmin','changelog','fixture'}),'patch-files');dst={}
 for name,path,limit in (('groupAdmin',FIXED_PATHS[1],65536),('changelog',FIXED_PATHS[4],512000)):
  z=files[name];require(fields(z,{'oldSha256','sha256','data'}) and sha(live[path])==z['oldSha256'],'live-file-pin')
  dst[path]=unpack(z,'data','sha256',limit)
 for path,count in ((FIXED_PATHS[2],1),(FIXED_PATHS[3],2)):
  previous=b'"version": "0.24.3"';candidate=b'"version": "0.24.4"'
  raw=live[path];require(raw.count(previous)==count and json.loads(raw)['version']=='0.24.3','live-package-version')
  dst[path]=raw.replace(previous,candidate);require(dst[path].replace(candidate,previous)==raw and json.loads(dst[path])['version']=='0.24.4','package-only-version')
 dst[FIXED_PATHS[0]]=out
 fixture=files['fixture'];require(fields(fixture,{'sha256','data'}),'fixture-shape')
 return dst,unpack(fixture,'data','sha256',128000)
