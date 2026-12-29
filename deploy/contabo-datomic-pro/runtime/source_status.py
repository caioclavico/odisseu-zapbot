"""Read-only source VM fence status through Google STS X.509 federation.
No service-account key, instance mutation, or fallback to user credentials.
Access tokens stay in memory. Exact project/zone/name/numeric ID are pinned.
"""
import base64
import http.client
import json
import re
import ssl
import stat
import os
import time
from pathlib import Path

STS_HOST = "sts.mtls.googleapis.com"
COMPUTE_HOST = "compute.googleapis.com"
MAX_RESPONSE = 64 * 1024

def need(ok):
    if not ok:
        raise ValueError("source_status_refused")

def _json_request(host, method, path, context, headers=None, body=None, timeout=4):
    need(host in {STS_HOST, COMPUTE_HOST} and path.startswith("/") and not path.startswith("//"))
    conn = http.client.HTTPSConnection(host, context=context, timeout=timeout)
    try:
        conn.request(method,path,body=body,headers=headers or {})
        r=conn.getresponse()
        raw=r.read(MAX_RESPONSE+1)
        need(len(raw)<=MAX_RESPONSE)
        if r.status!=200:
            # The response may contain identifiers, credential details or token
            # material; never return its body or raw exception.
            raise ValueError(f"source_status_http_{r.status}")
        data=json.loads(raw)
        need(isinstance(data,dict))
        return data
    finally:
        conn.close()

def _cert_file(path, owner, secret=False):
    path=Path(path);need(path.resolve(strict=True)==path)
    s=path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid==owner and s.st_nlink==1
         and 0<s.st_size<32768)
    if secret: need(stat.S_IMODE(s.st_mode) in (0o400,0o600))
    else: need(not s.st_mode&0o022)
    return path

class SourceStatus:
    def __init__(self, *, project, zone, instance, instance_id, audience, cert, key, owner=0):
        # Owner may be explicitly set only by the disposable/local credential
        # verification. The root production controller requires owner=0.
        need(re.fullmatch(r"[a-z][a-z0-9-]{4,62}",project)
             and re.fullmatch(r"[a-z][a-z0-9-]+",zone)
             and re.fullmatch(r"[a-z][a-z0-9-]+",instance)
             and re.fullmatch(r"[1-9][0-9]{0,19}",instance_id)
             and re.fullmatch(r"//iam\.googleapis\.com/projects/[1-9][0-9]+/locations/global/workloadIdentityPools/[a-z0-9-]+/providers/[a-z0-9-]+",audience))
        self.project=project;self.zone=zone;self.instance=instance;self.instance_id=instance_id;self.audience=audience
        self.cert=_cert_file(cert,owner);self.key=_cert_file(key,owner,True)
        self.compute_ctx=ssl.create_default_context()
        self.sts_ctx=ssl.create_default_context()
        self.sts_ctx.load_cert_chain(str(self.cert),str(self.key))
        self.token=None;self.expires=0
        self.path=f"/compute/v1/projects/{project}/zones/{zone}/instances/{instance}"
    def _token(self):
        if self.token is not None and time.monotonic()+60<self.expires:return self.token
        der=ssl.PEM_cert_to_DER_cert(self.cert.read_text(encoding="ascii"))
        payload={"subject_token_type":"urn:ietf:params:oauth:token-type:mtls",
                 "grant_type":"urn:ietf:params:oauth:grant-type:token-exchange",
                 "audience":self.audience,"requested_token_type":"urn:ietf:params:oauth:token-type:access_token",
                 "scope":"https://www.googleapis.com/auth/cloud-platform",
                 "subject_token":json.dumps([base64.b64encode(der).decode("ascii")],separators=(",",":"))}
        raw=_json_request(STS_HOST,"POST","/v1/token",self.sts_ctx,{"Content-Type":"application/json"},json.dumps(payload).encode(),timeout=10)
        token,ttl=raw.get("access_token"),raw.get("expires_in")
        need(isinstance(token,str) and 1<len(token)<16384 and not any(c.isspace() or ord(c)<32 for c in token)
             and type(ttl) is int and 120<=ttl<=3600 and str(raw.get("token_type","")).lower()=="bearer")
        self.token=token;self.expires=time.monotonic()+ttl
        return token
    def status(self):
        raw=_json_request(COMPUTE_HOST,"GET",self.path+"?fields=id,name,status,zone",self.compute_ctx,
                          {"Authorization":"Bearer "+self._token()})
        need(str(raw.get("id"))==self.instance_id and raw.get("name")==self.instance
             and raw.get("zone")==f"https://www.googleapis.com/compute/v1/projects/{self.project}/zones/{self.zone}"
             and raw.get("status") in {"PROVISIONING","STAGING","RUNNING","STOPPING","SUSPENDING","SUSPENDED","REPAIRING","TERMINATED"})
        return {"instance_id":self.instance_id,"name":self.instance,"zone":self.zone,"status":raw["status"]}
    def require_no_project_list(self):
        # Read-only negative probe; does not try any mutating API.
        path=f"/compute/v1/projects/{self.project}/zones/{self.zone}/instances?maxResults=1&fields=items(id)"
        try:
            _json_request(COMPUTE_HOST,"GET",path,self.compute_ctx,{"Authorization":"Bearer "+self._token()})
        except ValueError as e:
            need(str(e)=="source_status_http_403")
            return True
        raise ValueError("source_status_scope_too_broad")
    def require_terminated(self):
        state=self.status();need(state["status"]=="TERMINATED")
        return state
