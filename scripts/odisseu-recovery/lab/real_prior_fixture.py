"""Actual disposable Linux Docker process/lock/HTTP integrated fixture.

No real data, credentials, production paths or Docker socket mounted in the
container. The host invokes only named disposable containers. This validates
the local transaction and reviewed generic sequential probe, not the production
eight-role controller or real Datomic/WhatsApp. Exit hooks clean only this fixture.
"""
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from recovery_transaction import execute,digest,exclusive,canonical
from sanitized_process import safe_process
from hydration_protocol import validate_hydration
import hashlib

SERVER=r"""
const http=require('node:http'),fs=require('node:fs');
let requests=0,active=0,peak=0,reminders=0;
http.createServer((q,s)=>{
 if(q.method!=='GET'){s.writeHead(405);s.end();return}
 if(q.url==='/fixture/health'){
   s.setHeader('Content-Type','application/json');s.end(JSON.stringify({ready:fs.existsSync('/fixture/state/release.json'),requests,peak,reminders}));return
 }
 if(!q.url.startsWith('/v1/platform/')){s.writeHead(404);s.end();return}
 requests++;active++;peak=Math.max(active,peak);
 if(q.url==='/v1/platform/reminders' && ++reminders===1){active--;q.socket.destroy();return}
 setTimeout(()=>{active--;s.setHeader('Content-Type','application/json');s.end('{"ok":true,"data":{}}')},10);
}).listen(18090,'127.0.0.1');
"""
HEALTH="""require('node:http').get('http://127.0.0.1:18090/fixture/health',r=>{let b='';r.on('data',x=>b+=x);r.on('end',()=>console.log(b))}).on('error',()=>process.exit(2))"""
class DockerAdapter:
    def __init__(self,d,js,fail):
        self.d=d;self.js=js;self.fail=fail;self.name='odisseu-recovery-lab-'+secrets.token_hex(8)
        self.bin=shutil.which('docker');self.state=d/'state';self.state.mkdir()
        self.server=d/'server.cjs';self.server.write_text(SERVER)
        self.token=d/'token';self.token.write_text('a'*64+'\n');self.token.chmod(0o444)
        self.attempt=self.state/'release-attempt.json';self.attempt.write_text('historical-consumed-attempt')
        self.before=self.state/'node-maintenance-before-release.json';self.before.write_text('quiescent')
        probe=(Path(__file__).resolve().parents[1]/'hydration.cjs').read_bytes()+b'\n'+(Path(__file__).resolve().parents[1]/'hydration-entry.cjs').read_bytes()+b'\n';self.payload={'probe':probe,'probeSha256':hashlib.sha256(probe).hexdigest()};self.plan={'protocol':'disposable-real-docker-fixture','candidateReleaseAuthority':False,'stageProbeSha256':self.payload['probeSha256'],'historicalAttempt':'historical-consumed-attempt'}
        self.calls=[]
    def docker(self,*args,**kwargs):
        return subprocess.run([self.bin,*args],capture_output=True,timeout=45,**kwargs)
    @contextlib.contextmanager
    def exclusive_authority(self):yield
    def observe_plan(self):
        assert self.attempt.read_text()=='historical-consumed-attempt';return self.plan
    def cleanup(self):
        q=self.docker('inspect','--type','container',self.name)
        if q.returncode==0:
            v=json.loads(q.stdout)[0]
            assert v['Name']=='/'+self.name and v['Config']['Labels'].get('odisseu.recovery.fixture')==self.name
            self.docker('rm','-f',self.name)
    def health(self):
        q=self.docker('exec',self.name,'node','-e',HEALTH)
        if q.returncode:return None
        return json.loads(q.stdout)
    def perform(self,phase,directory):
        self.calls.append(phase);result={'phase':phase,'verified':True,'candidateReleaseAuthority':False,'fixture':True}
        if phase=='checkpoint':
            assert self.attempt.is_file() and self.before.read_text()=='quiescent'
        elif phase=='archive-consumed-attempt':
            arc=directory/'old';arc.mkdir()
            for p in (self.attempt,self.before):os.rename(p,arc/p.name)
            assert (arc/'release-attempt.json').read_text()=='historical-consumed-attempt'
        elif phase=='start-frozen':
            assert not self.attempt.exists()
            q=self.docker('run','--pull','never','--detach','--name',self.name,'--label','odisseu.recovery.fixture='+self.name,'--network','none','--read-only','--tmpfs','/tmp:rw,nosuid,nodev','--add-host','odisseu-a6-jvm:127.0.0.1',
              '-v',str(self.js)+':/app/src/js:ro','-v',str(self.token)+':/run/secrets/bridge_http_token:ro','-v',str(self.server)+':/fixture/server.cjs:ro','-v',str(self.state)+':/fixture/state:rw',
              '-e','PLATFORM_JVM_URL=http://odisseu-a6-jvm:18090','-e','PLATFORM_JVM_ALLOW_PRIVATE_HOST=true','-e','PLATFORM_JVM_TIMEOUT_MS=1000','-e','PLATFORM_JVM_CONNECT_TIMEOUT_MS=500',
              'odisseu-recovery-lab:local','flock','-n','/fixture/state/writer.lock','node','/fixture/server.cjs');q.check_returncode()
            deadline=time.monotonic()+15
            while self.health() is None:
                assert time.monotonic()<deadline;time.sleep(.1)
            assert self.health()['ready'] is False
            # Real kernel lock: a second attempted writer must be refused.
            q=self.docker('exec',self.name,'flock','-n','/fixture/state/writer.lock','true')
            assert q.returncode!=0,'second writer lock accepted'
        elif phase=='release-prior':
            p=directory/'probe.cjs';exclusive(p,self.payload['probe'])
            # Real Docker exec and exact publicly reviewed platform client, GET only.
            # Failure scenario terminates the fixture writer before proof.
            if self.fail:self.docker('stop',self.name)
            code,events,raw=safe_process([self.bin,'exec','-i',self.name,'node','-e',self.payload['probe'].decode()],20,directory/'hydration-sanitized.jsonl')
            assert code==0
            rows=validate_hydration(raw)
            h=self.health();assert h['ready'] is False and h['requests']==9 and h['peak']==1 and h['reminders']==2
            assert len(rows)==9
            exclusive(self.state/'release.json',canonical({'fixture':True,'releaseAuthority':False}))
        elif phase=='verify-ready':
            h=self.health();assert h['ready'] is True and h['peak']==1
        elif phase=='telemetry':
            # Fixture only: verify measured health result (not live telemetry).
            result['actualFixtureHTTP']=self.health()
        else:raise AssertionError(phase)
        return result
    def fail_closed(self,phase,directory):
        self.cleanup()

def main():
    js=Path(os.environ['ODISSEU_EXACT_PLATFORM_JS']).resolve();assert js.is_dir()
    for fail in (False,True):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td).resolve();a=DockerAdapter(d,js,fail)
            try:
                try:out=execute(d,a.plan,digest(a.plan),a)
                except Exception:
                    assert fail and not (a.state/'release.json').exists() and a.calls[-1]=='release-prior',a.calls
                    print('ACTUAL_DOCKER_FAILED_HYDRATION_NO_MARKER_OR_READY_PASS',flush=True)
                else:
                    assert not fail and (a.state/'release.json').exists() and (out/'old'/'release-attempt.json').is_file()
                    print('ACTUAL_DOCKER_SEQUENTIAL_HTTP_SINGLE_WRITER_AND_PRESERVED_ATTEMPT_PASS',flush=True)
            finally:a.cleanup()
if __name__=='__main__':main()
