"""Root-side signed witness wire protocol and atomic delivery.
No CLI, no enrollment, no authority on its own. Only a future independently
verified host controller may invoke a cycle with actual source/target proof.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from concurrent.futures import ThreadPoolExecutor

from physical_claim import witness_pins

PIN_FIELDS = (
    "scope", "endpoint", "host-id", "host-boot-id", "storage-id",
    "topology-sha256", "source-fence-sha256", "import-proof-sha256",
    "claim-sha256", "instance-id", "lease-id", "generation",
    "writer-container-id", "peer-container-id", "pokemon-db-id", "platform-db-id",
)
VARIABLE_FIELDS = ("sequence", "issued-at-ms", "expires-at-ms", "pokemon-db-basis", "platform-db-basis")
MAGIC = "ODISSEU-PHYSICAL-WITNESS-V1"
SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")

def need(ok):
    if not ok:
        raise ValueError("witness_emission_refused")

def payload_bytes(pins, seq, issued, expires, bases):
    need(set(pins) == set(PIN_FIELDS) and pins["scope"] == "contabo-mtls"
         and pins["endpoint"] == "127.0.0.1:8998" and pins["generation"] == 1)
    need(type(seq) is int and 0 < seq < 2**63 and type(issued) is int
         and type(expires) is int and 0 < issued < expires < 2**63
         and expires-issued <= 20000)
    need(set(bases) == {"pokemon-db-id", "platform-db-id", "pokemon-db-basis", "platform-db-basis"})
    need(all(bases[k] == pins[k] for k in ("pokemon-db-id","platform-db-id")))
    values = dict(pins, sequence=seq, **{"issued-at-ms":issued,"expires-at-ms":expires,
        "pokemon-db-basis":bases["pokemon-db-basis"],"platform-db-basis":bases["platform-db-basis"]})
    for k in ("generation", *VARIABLE_FIELDS):
        need(type(values[k]) is int and 0 < values[k] < 2**63)
    for k in PIN_FIELDS:
        if k != "generation":
            need(isinstance(values[k],str) and SAFE.fullmatch(values[k]))
    raw = (MAGIC + "\n" + "".join(f"{k}={values[k]}\n" for k in (*PIN_FIELDS,*VARIABLE_FIELDS))).encode("ascii")
    need(len(raw) <= 4096)
    return raw

def frame_bytes(payload, signature):
    need(isinstance(signature,bytes) and len(signature)==64 and isinstance(payload,bytes) and 0<len(payload)<=4096)
    # Strict EDN frame; base64 alphabet safe as literal strings.
    raw = ('{:payload "'+base64.b64encode(payload).decode("ascii")+'" :signature "'+
           base64.b64encode(signature).decode("ascii")+'"}\n').encode("ascii")
    need(len(raw)<=8192)
    return raw

def _private_file(path,size):
    path=Path(path);need(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o400 and s.st_size==size)
        raw=f.read(size+1);need(len(raw)==size);return raw

def enroll_existing_key(private_path, public_path):
    """Read root-only 32-byte Ed25519 seed and independently enrolled public DER.
    Never generate, replace or print keys. No signer inside a runtime container.
    """
    need(os.geteuid()==0)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    key=Ed25519PrivateKey.from_private_bytes(_private_file(private_path,32))
    public=key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
    # The mounted public key is root-owned and readable inside the writer, but
    # the root controller pins it against the private key on each enrollment.
    path=Path(public_path);s=path.lstat()
    need(path.resolve(strict=True)==path and stat.S_ISREG(s.st_mode) and s.st_uid==0
         and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o444 and s.st_size==len(public))
    need(path.read_bytes()==public)
    return key.sign

def publish_frame(directory, raw):
    need(os.geteuid()==0 and isinstance(raw,bytes) and 0<len(raw)<=8192)
    directory=Path(directory);s=directory.lstat()
    need(directory.resolve(strict=True)==directory and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o755)
    path=directory/"frame.edn"
    if path.exists() or path.is_symlink():
        st=path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o444)
    tmp=directory/(".frame-"+secrets.token_hex(16))
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fchmod(f.fileno(),0o444);os.fsync(f.fileno())
    os.replace(tmp,path)

def revoke_frame(directory):
    """Remove only the controller's current root-owned frame. Loss is permanent
    for the receiver. This is not physical fencing, process termination or closure.
    """
    need(os.geteuid()==0)
    path=Path(directory)/"frame.edn"
    if path.exists() or path.is_symlink():
        st=path.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o444)
        path.unlink()

# Pure emission object; concrete independent host checks remain mandatory.
# Cannot substitute caller-supplied flags for physical fencing.
def build_emitter(receipt, sign, verify_source_and_import, verify_topology, observe_native, publish, revoke,
                  wall=lambda:int(time.time()*1000), mono=time.monotonic):
    pins=witness_pins(receipt);need(pins["scope"]=="contabo-mtls")
    state={"seq":0,"prior":None,"revoked":False,"last_issued":None}
    def cycle():
        if state["revoked"]:
            return False
        try:
            start=mono()
            # Concrete checks invoked twice around the nonce-bound independent
            # basis read. Callback composition is trusted root only; not exposed
            # as an entrypoint, config option, or CLI accepting JSON assertions.
            # The independent source status and local topology observations
            # overlap, but both must complete before the native nonce read.
            with ThreadPoolExecutor(max_workers=2) as pool:
                source_future=pool.submit(verify_source_and_import,pins)
                topology_future=pool.submit(verify_topology)
                first=source_future.result()
                topology_before=topology_future.result()
            need(first == {"status":"SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY",
                           "source_fence_sha256":pins["source-fence-sha256"],
                           "import_proof_sha256":pins["import-proof-sha256"]})
            need(topology_before["status"]=="TOPOLOGY_VERIFIED_NO_AUTHORITY"
                 and topology_before["topology_sha256"]==pins["topology-sha256"]
                 and topology_before["claim_sha256"]==pins["claim-sha256"]
                 and topology_before.get("observed_twice") is True)
            bases=observe_native(pins,state["prior"])
            prior=state["prior"]
            for k in ("pokemon-db-basis","platform-db-basis"):
                need(prior is None or bases[k]>=prior[k])
            # Both independent checks must also complete after the nonce.
            with ThreadPoolExecutor(max_workers=2) as pool:
                source_future=pool.submit(verify_source_and_import,pins)
                topology_future=pool.submit(verify_topology)
                need(first==source_future.result())
                after=topology_future.result()
            need(after==topology_before)
            # Local retirement uses 19s signed validity. Bound complete fresh
            # checks to 15.5s and fail closed if renewal cannot finish with
            # two seconds of margin before the prior frame expires.
            need(mono()-start<15.5)
            now=wall()
            need(state["last_issued"] is None or 0<=now-state["last_issued"]<17000)
            seq=state["seq"]+1
            raw=payload_bytes(pins,seq,now,now+19000,bases)
            publish(frame_bytes(raw,sign(raw)))
            state.update(seq=seq,prior=bases,last_issued=now)
            return True
        except BaseException:
            state["revoked"]=True
            revoke()
            return False
    return cycle
