"""Root-only operational witness loop for the mTLS topology, initially frozen.
It cannot stop/start the source VM, migrate data, create a holder, enroll a
key or resume gameplay. It refuses absent real final-cutover artifacts.
"""
import hashlib
import json
import os
import re
import stat
import time
import sys
from pathlib import Path

# Isolated Python omits the script directory. Only load siblings from the
# fixed root-owned installation, never from the working directory.
if __name__ == "__main__":
    installed=Path("/opt/odisseu-contabo-production/controller")
    if not (os.geteuid()==0 and sys.flags.isolated and sys.dont_write_bytecode
            and Path(__file__).resolve()==installed/"host_controller.py"
            and all(p.is_dir() and p.stat().st_uid==0 and not p.stat().st_mode&0o022
                    and p.resolve()==p for p in (installed,installed.parent))):
        raise SystemExit(2)
    for name in ("host_controller.py","physical_claim.py","physical_topology.py","mtls_material.py",
                 "native_observation.py","source_status.py","witness_emission.py"):
        p=installed/name;s=p.lstat()
        if not (stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022):
            raise SystemExit(2)
    sys.path.insert(0,str(installed))

import physical_claim as claim
import physical_topology as topology
from native_observation import observe
from source_status import SourceStatus
from witness_emission import build_emitter, enroll_existing_key, publish_frame, revoke_frame

ROOT=Path("/opt/odisseu-contabo-production")
STATUS_ROOT=Path("/opt/odisseu-source-status-v1")
SHA=re.compile(r"[0-9a-f]{64}")
DBS=("core","platform")

def need(ok):
    if not ok: raise ValueError("host_controller_refused")

def _canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def _digest(raw):return hashlib.sha256(raw).hexdigest()
def _unique(pairs):
    result={}
    for k,v in pairs:
        need(k not in result);result[k]=v
    return result
def _read(path,pin=None,limit=1024*1024):
    path=Path(path);need(path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==0o400 and 0<s.st_size<=limit)
        raw=f.read(limit+1);need(len(raw)==s.st_size and (pin is None or _digest(raw)==pin))
        x=json.loads(raw,object_pairs_hook=_unique);need(_canonical(x)==raw)
        return x

def validate_cutover_records(source,target,pins,source_state):
    # GCP's live instance status is independently authenticated; a serialized
    # "stopped" field alone is never accepted. Both records are root-private
    # final cutover receipts, not prior staging/synthetic proofs.
    need(set(source)=={"status","instanceId","instanceName","zone","sourceCutoffs","exportReceiptSha256","archiveSha256"}
         and source["status"]=="SOURCE_TERMINATED_AFTER_FINAL_EXPORT")
    need(source_state=={"instance_id":source["instanceId"],"name":source["instanceName"],
                       "zone":source["zone"],"status":"TERMINATED"})
    need(re.fullmatch(r"[1-9][0-9]{0,19}",source["instanceId"]))
    need(set(source["sourceCutoffs"])==set(DBS) and all(type(v)is int and v>0 for v in source["sourceCutoffs"].values()))
    need(all(SHA.fullmatch(source[k]) for k in ("exportReceiptSha256","archiveSha256")))
    need(set(target)=={"status","sourceFenceSha256","exportReceiptSha256","archiveSha256","sourceCutoffs",
                      "banks","nativeParityReceiptSha256","migrationReceiptSha256","releaseAuthority"})
    need(target["status"]=="FINAL_CUTOVER_PARITY_AND_SCHEMA_VERIFIED_NO_RELEASE" and target["releaseAuthority"] is False)
    need(target["sourceFenceSha256"]==pins["source-fence-sha256"])
    need(all(target[k]==source[k] for k in ("exportReceiptSha256","archiveSha256","sourceCutoffs")))
    need(all(SHA.fullmatch(target[k]) for k in ("nativeParityReceiptSha256","migrationReceiptSha256")))
    need(set(target["banks"])==set(DBS))
    for bank,key in (("core","pokemon-db-id"),("platform","platform-db-id")):
        b=target["banks"][bank]
        need(set(b)=={"id","basis","stateHistorySha256"} and b["id"]==pins[key]
             and type(b["basis"]) is int and b["basis"]>0 and SHA.fullmatch(b["stateHistorySha256"]))
    return {"status":"SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY",
            "source_fence_sha256":pins["source-fence-sha256"],"import_proof_sha256":pins["import-proof-sha256"]}

def _published_source_config():
    # Root-adopted certificate credentials from the dedicated, validated
    # federated identity. No environment application default credentials.
    path=STATUS_ROOT/"config.json"
    # Existing adoption writes canonical JSON but key order is fixed by its
    # JSON encoder rather than this controller; validate shape and trusted paths.
    s=path.lstat();need(path.resolve(strict=True)==path and stat.S_ISREG(s.st_mode)
                       and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o400 and s.st_size<=4096)
    c=json.loads(path.read_bytes(),object_pairs_hook=_unique)
    need(set(c)=={"project","zone","instance","instance_id","audience","cert","key"}
         and c["cert"]==str(STATUS_ROOT/"client.pem") and c["key"]==str(STATUS_ROOT/"client.key"))
    return SourceStatus(**c)

def _closure(pins,status_client):
    state=status_client.require_terminated() # fresh official GCE API; no cached status
    source=_read(ROOT/"cutover/source-fence.json",pins["source-fence-sha256"])
    target=_read(ROOT/"cutover/target-import.json",pins["import-proof-sha256"])
    # Independently check the exact verified receipts retained by the cutover
    # importer/schema migration. Do not let format-compatible placeholder JSON
    # serve as source parity proof.
    export=_read(ROOT/"cutover/source-export-receipt.json",source["exportReceiptSha256"])
    parity=_read(ROOT/"cutover/native-parity-receipt.json",target["nativeParityReceiptSha256"])
    migration=_read(ROOT/"cutover/migration-receipt.json",target["migrationReceiptSha256"])
    need(export.get("status")=="FINAL_SOURCE_EXPORT_VERIFIED_NO_RELEASE" and export.get("releaseAuthority") is False
         and export.get("sourceCutoffs")==source["sourceCutoffs"] and export.get("archiveSha256")==source["archiveSha256"])
    need(parity.get("status")=="FINAL_NATIVE_TARGET_PARITY_VERIFIED_NO_RELEASE" and parity.get("releaseAuthority") is False
         and parity.get("sourceCutoffs")==source["sourceCutoffs"] and parity.get("sourceExportReceiptSha256")==source["exportReceiptSha256"])
    need(migration.get("status")=="FINAL_SCHEMA_MIGRATION_VERIFIED_NO_RELEASE" and migration.get("releaseAuthority") is False
         and migration.get("nativeParityReceiptSha256")==target["nativeParityReceiptSha256"] and migration.get("banks")==target["banks"])
    return validate_cutover_records(source,target,pins,state),target

def _stop_exact(plan, role):
    """Failure path never restarts or releases a successor. Stop only exact
    pre-enrolled holders, preserve PG/transactor and all durable evidence.
    """
    item=plan["roles"][role]
    import subprocess
    cmd=["/usr/bin/docker","--host","unix:///var/run/docker.sock"]
    c=json.loads(subprocess.check_output([*cmd,"container","inspect",item["id"]],timeout=8))[0]
    need(c["Id"]==item["id"] and c["Image"]==item["image_id"])
    if c["State"]["Running"]:
        subprocess.run([*cmd,"container","stop","--time","10",item["id"]],check=True,timeout=20)

def run():
    need(os.geteuid()==0 and not any(k.startswith(("DOCKER_","COMPOSE_")) for k in os.environ))
    receipt=claim.read_root_claim();pins=claim.witness_pins(receipt);need(pins["scope"]=="contabo-mtls")
    plan=_read(ROOT/"topology.json",pins["topology-sha256"])
    need(plan["version"]==2 and plan["roles"]["writer"]["id"]==pins["writer-container-id"])
    need(stat.S_IMODE(ROOT.stat().st_mode)==0o700)
    source=_published_source_config()
    # Refuse before enrolling signer, publishing witness or touching processes.
    _,target=_closure(pins,source)
    sign=enroll_existing_key(ROOT/"controller-private/ed25519.key",ROOT/"witness-public/public.der")
    expected=target["banks"]
    def bases(p,prior):
        now=observe(ROOT/"native-requests",ROOT/"native-proof",p,prior,timeout=4)
        if prior is None:
            need(now["pokemon-db-basis"]==expected["core"]["basis"] and now["platform-db-basis"]==expected["platform"]["basis"])
        return now
    # Warm-up is never signed. Position the independent observer before the
    # first deadline-bounded cycle. Initial basis is checked again.
    # The first JVM/native SQL observations may pay for JIT and index
    # cache warm-up. None of these reads signs or opens an application gate.
    for timeout in (25, 8, 8):
        initial=observe(ROOT/"native-requests",ROOT/"native-proof",pins,timeout=timeout,warmup=True)
        need(initial["pokemon-db-basis"]==expected["core"]["basis"] and initial["platform-db-basis"]==expected["platform"]["basis"])
    cycle=build_emitter(receipt,sign,lambda p:_closure(p,source)[0],
                        lambda:topology.verify_local_preflight(plan,"active"),bases,
                        lambda raw:publish_frame(ROOT/"witness-public",raw),
                        lambda:revoke_frame(ROOT/"witness-public"))
    try:
        while cycle():time.sleep(0.25)
    finally:
        try: revoke_frame(ROOT/"witness-public")
        except BaseException: print("HOST_FRAME_REVOKE_UNCONFIRMED",flush=True)
        # Allow receiver's permanent revoke and drain; unknown in-flight
        # commits must be reconciled separately before source rollback.
        time.sleep(12)
        for role in (("node",) if "node" in plan["roles"] else ()) + ("writer","writer-tunnel","peer-tunnel","peer","native-reader"):
            try:_stop_exact(plan,role)
            except BaseException:print("HOST_FENCE_STOP_UNCONFIRMED",role,flush=True)
    print("HOST_CONTROLLER_FENCED_NO_RELEASE",flush=True)

if __name__=="__main__":
    # No plan/credential/endpoint argument. Do not ship an enabled service;
    # start only with separately authorized final cutover and real receipts.
    import sys
    try:
        need(len(sys.argv)==1 and sys.flags.isolated and sys.dont_write_bytecode)
        run()
    except BaseException:
        print("HOST_CONTROLLER_REFUSED_NO_RELEASE",flush=True);sys.exit(2)
