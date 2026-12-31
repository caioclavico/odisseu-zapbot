"""Fixed sanitized process recorder for disposable and reviewed local recovery."""
import os,json,re,selectors,signal,subprocess,time
from pathlib import Path
from recovery_transaction import canonical,must,sync
SAFE_PHASE_MARKERS={
 'EXACT_STEADY_PREPARED_READMISSION_PASS','ACTIVE_TOPOLOGY_AND_KERNEL_PASS',
 'FROZEN_HOLDER_STARTED','FIRST_SIGNED_FRAME_PASS_NO_NODE_RELEASE',
 'FROZEN_RUNTIME_SIGNED_FRAME_PASS_NO_NODE_RELEASE','CONCURRENT_RELEASE_GUARD_PROOF_PASS_NO_RELEASE',
 'FROZEN_RUNTIME_CYCLE_METRICS','FROZEN_WRITER_HEALTHY_NODE_CHILD_ABSENT',
 'NODE_SUCCESSOR_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE','FROZEN_START_REFUSED_PRESERVED',
 'JVM_OPEN_SINGLE_AUTHORITY_PASS','NODE_RELEASE_MARKER_PUBLISHED',
 'ODISSEU_CONTABO_WHATSAPP_READY','NODE_SESSION_NEEDS_ATTENTION',
 'NODE_RELEASED_READY_NOT_CONFIRMED','CUTOVER_RELEASE_REFUSED_PRESERVED',
}

def safe_process(argv,timeout,log):
    """Persist only known markers and typed hydration rows in real time.

    No stdout/stderr private message content is persisted; a crash or timeout
    preserves the log prefix and never permits automatic replay.
    """
    fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    events=[];hydration=[];tail=b'';total=0;proc=None
    def handle(line):
        if line.startswith(b'NODE_HYDRATION '):
            from journal import hydration_record
            try:v=hydration_record(json.loads(line[len(b'NODE_HYDRATION '):]))
            except (ValueError,RuntimeError):return
            record={'marker':'NODE_HYDRATION','diagnostic':v}
            hydration.append(b'NODE_HYDRATION '+canonical(v))
        elif line==b'NODE_SEQUENTIAL_HYDRATION_CLIENT_PASS':
            record={'marker':line.decode()};hydration.append(line)
        else:
            m=re.match(rb'^([A-Z_]{5,100})(?: |$)',line)
            if not m or m[1].decode() not in SAFE_PHASE_MARKERS:return
            record={'marker':m[1].decode()}
        events.append(record);raw=canonical(record)+b'\n'
        must(os.write(fd,raw)==len(raw),'sanitized-log-short-write');os.fsync(fd)
    try:
        proc=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        sel=selectors.DefaultSelector();sel.register(proc.stdout,selectors.EVENT_READ);deadline=time.monotonic()+timeout
        try:
            while True:
                left=deadline-time.monotonic();must(left>0,'sealed-process-timeout')
                if not sel.select(min(left,1)):
                    if proc.poll() is not None:break
                    continue
                b=os.read(proc.stdout.fileno(),65536)
                if not b:break
                total+=len(b);must(total<=2*1024*1024,'sealed-process-output-bound')
                tail+=b
                while b'\n' in tail:
                    line,tail=tail.split(b'\n',1);handle(line.rstrip(b'\r'))
                must(len(tail)<=32768,'sealed-process-line-bound')
            if tail:handle(tail)
            code=proc.wait(timeout=max(.1,deadline-time.monotonic()))
        finally:sel.close()
    except BaseException:
        # Only the exact child launched by this operation may be terminated.
        if proc is not None:
            # This PID is the session/process group created by this Popen.
            # Terminate all local descendant commands before physical fencing.
            try:os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait(timeout=5)
            deadline=time.monotonic()+5
            while True:
                try:os.killpg(proc.pid,0)
                except ProcessLookupError:break
                if time.monotonic()>deadline:
                    try:os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    break
                time.sleep(.1)
        raise
    finally:
        
        if proc is not None and proc.stdout is not None:proc.stdout.close()
        os.fsync(fd);os.close(fd);sync(Path(log).parent)
    return code,events, b'\n'.join(hydration)+b'\n'
