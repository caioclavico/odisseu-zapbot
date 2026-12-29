"""Produce only repository-derived bytes, no live runtime/credentials.

The Contabo root installer verifies the expected old function in its actual
bundle and patches just that body; package scripts and dependencies stay as
installed. This profile admits the 0.24.4 moderation hotfix only.
"""
import base64,hashlib,json,pathlib,re,subprocess,sys
P=pathlib.Path
BASE='75ccd5664d8a4ef07329e58cc8c4cdc745e58ac4'
PREVIOUS='ae07503d4645664af2cd07cd99155e4b2f798296'
SOURCE_MOD='src/zapbot/moderacao.cljs'
START=b'zapbot.moderacao.banir=function('
END=b'zapbot.status={};'
def need(x,why):
 if not x:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def b64(b):return base64.b64encode(b).decode('ascii')
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def git(*a):return subprocess.check_output(['git',*a])
def extract(b):
 need(b.count(START)==1,'one-function');i=b.index(START);j=b.index(END,i);need(b[j-2:j]==b'};','function-boundary');return i,j,b[i:j]
def main():
 need(len(sys.argv)==4,'arguments');old,new,out=map(P,sys.argv[1:])
 src=git('rev-parse','HEAD').decode().strip();base=git('rev-parse',BASE).decode().strip()
 need(re.fullmatch('[a-f0-9]{40}',src) and re.fullmatch('[a-f0-9]{40}',base),'exact-source')
 a=old.read_bytes();b=new.read_bytes();i,j,prev=extract(a);x,y,nex=extract(b)
 need(a[:i]==b[:x] and a[j:]==b[y:] and prev!=nex and b'checkBot:!0' in prev and b'forRemoval:!0' in nex and b'checkBot:!0' not in nex,'only-compiled-ban-changed')
 need(b'cljs$cst$550$ambiguous' in prev and b'cljs$cst$550$ambiguous' in nex,'symbol-pin')
 p=json.loads(P('package.json').read_bytes());prior=json.loads(git('show',PREVIOUS+':package.json'));need(p['version']=='0.24.4' and prior['version']=='0.24.3','version')
 # Node-only hotfix: no other change to dependencies or package lock.
 oldlock=json.loads(git('show',PREVIOUS+':package-lock.json'));lock=json.loads(P('package-lock.json').read_bytes())
 oldlock['version']=lock['version'];oldlock['packages']['']['version']=lock['packages']['']['version'];need(oldlock==lock,'lock-version-only')
 prior['version']=p['version'];need(prior==p,'package-version-only')
 files={}
 for dst,name,old_name in (('groupAdmin','scripts/lib/odisseu-group-admin.cjs','scripts/lib/odisseu-group-admin.cjs'),('changelog','CHANGELOG.md','CHANGELOG.md')):
  v=P(name).read_bytes();prev_file=git('show',PREVIOUS+':'+old_name);files[dst]=dict(oldSha256=sha(prev_file),sha256=sha(v),data=b64(v))
 test=P('test/odisseu-group-admin.test.cjs').read_bytes().replace(b'../scripts/lib/odisseu-group-admin.cjs',b'../../src/js/adapters/whatsapp/odisseu-group-admin.cjs')
 files['fixture']=dict(sha256=sha(test),data=b64(test))
 # No arbitrary paths, Dockerfile, shell, credentials, or real bundle.
 pack={'protocol':'odisseu-contabo-node-patch-v1','profile':'moderation-0244','sourceSha':src,'baselineSourceSha':base,'previousSourceSha':PREVIOUS,'previousVersion':'v0.24.3','version':'v0.24.4','compiledFunction':{'oldSha256':sha(prev),'newSha256':sha(nex),'old':b64(prev),'new':b64(nex)},'files':files,'sourceModerationSha256':sha(P(SOURCE_MOD).read_bytes())}
 out.parent.mkdir(parents=True,exist_ok=True)
 with out.open('xb') as f:f.write(canon(pack))
 print('PUBLIC_SOURCE_ONLY_PATCH_ARTIFACT',sha(out.read_bytes()))
if __name__=='__main__':main()
