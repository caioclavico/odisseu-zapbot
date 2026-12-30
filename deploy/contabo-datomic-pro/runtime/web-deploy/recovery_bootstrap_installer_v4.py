"""Fixed one-time independent identity provisioning and inert service install.
Only invoked by exact healthy bootstrap root activation, never a Site opcode.
No timers start here; no production bot, database, session access or secrets
returned. Tests use disposable local directories and mocked service install.
"""
import os,pathlib,base64,stat,re,subprocess,pwd
from plan_contract import canonical,decode,fields,require,sha
from candidate_builder import exclusive,sync
from preparation_bridge import read_exact,directory
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key,RSAPrivateKey
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding

BASE=pathlib.Path('/opt/odisseu-independent-recovery-v1');CODE=pathlib.Path('/opt/odisseu-independent-recovery-code-v1')
CONFIG=pathlib.Path('/etc/odisseu-independent-recovery-v1')
IN=pathlib.Path('/var/lib/odisseu-independent-recovery-transport');OUT=pathlib.Path('/run/odisseu-independent-recovery-public')
UNITS=pathlib.Path('/etc/systemd/system')
UNIT_NAMES=('odisseu-independent-recovery-v1-root.service','odisseu-independent-recovery-v1-transport.service','odisseu-independent-recovery-v1-root.timer','odisseu-independent-recovery-v1-transport.timer')

def private_bytes(k):return k.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
def public(k):
    b=k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo);return base64.b64encode(b).decode('ascii'),sha(b)

def prepare_identity(base=BASE,uid=0):
    """First owner-authorized, inert root-only identity setup. Existing files
    never overwritten; exactly public SPKI and digests are returned."""
    require(os.geteuid()==uid and not os.path.lexists(base) and base.resolve()==base,'bootstrap-identity-existing')
    base.mkdir(mode=0o700);sync(base.parent);d=base/'identity';d.mkdir(mode=0o700);sync(base)
    root=Ed25519PrivateKey.generate();transport=Ed25519PrivateKey.generate();envelope=generate_private_key(public_exponent=65537,key_size=3072)
    for n,k in (('root-signing.der',root),('transport-signing.der',transport),('token-envelope.der',envelope)):exclusive(d/n,private_bytes(k),0o600)
    r,rp=public(root);t,tp=public(transport);e,ep=public(envelope)
    result={'independentRootSPKI':r,'independentRootKeySha256':rp,'independentTransportSPKI':t,'independentTransportKeySha256':tp,'independentEnvelopePublicSPKI':e,'independentEnvelopeKeySha256':ep,'releaseAuthority':False}
    exclusive(base/'identity-public.json',canonical(result));return result

def checked_token(base,p,envelope_raw,uid=0):
    directory(base,uid,0o700);directory(base/'identity',uid,0o700)
    identity=decode(read_exact(base/'identity-public.json',uid,0o400,8192))
    require(identity['releaseAuthority'] is False and all(p[k]==identity[k] for k in identity if k!='releaseAuthority') and sha(envelope_raw)==p['independentTokenEnvelopeSha256'],'bootstrap-identity-pin')
    for file,role in (('root-signing.der','Root'),('transport-signing.der','Transport')):
        k=serialization.load_der_private_key(read_exact(base/'identity'/file,uid,0o600,256),None);require(isinstance(k,Ed25519PrivateKey) and public(k)==(p['independent'+role+'SPKI'],p['independent'+role+'KeySha256']),'bootstrap-independent-key')
    k=serialization.load_der_private_key(read_exact(base/'identity'/'token-envelope.der',uid,0o600,4096),None)
    require(isinstance(k,RSAPrivateKey) and public(k)==(p['independentEnvelopePublicSPKI'],p['independentEnvelopeKeySha256']) and len(envelope_raw)==k.key_size//8,'bootstrap-envelope-pin')
    token=k.decrypt(envelope_raw,padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),algorithm=hashes.SHA256(),label=b'odisseu-independent-recovery-v1-token'))
    require(re.fullmatch(rb'[A-Za-z0-9_-]{43}',token),'bootstrap-token-format')
    return token

def verify_bundle(code,manifest_sha,uid=0):
    directory(code,uid,0o755);raw=read_exact(code/'manifest.json',uid,0o444,65536);m=decode(raw)
    require(sha(raw)==manifest_sha and fields(m,{'protocol','files'}) and m['protocol']=='odisseu-independent-recovery-code-v1' and set(m['files'])|{'manifest.json'}=={x.name for x in code.iterdir()} and 'independent_recovery_entry_v1.py' in m['files'],'bootstrap-independent-bundle')
    for n,d in m['files'].items():
        require(re.fullmatch('[a-z][a-z0-9_]*\\.py',n) and sha(read_exact(code/n,uid,0o444,1024*1024))==d,'bootstrap-independent-source')
    return m

def install(p,r,*,base,staged_code,staged_units,token_envelope,normal_root_spki,normal_root_pin,unit_hashes,root_envelope_sha):
    """Actual fixed root callback. All paths root-owned and derived from
    reviewed bootstrap; no externally supplied executable or unit names."""
    require(os.geteuid()==0 and base==BASE and not any(os.path.lexists(x) for x in (CODE,CONFIG,IN,OUT,BASE/'journals',BASE/'enrollment.json')) and r['current']==p['priorIdentity'] and r['releaseAuthority'] is False and re.fullmatch('[a-f0-9]{64}',root_envelope_sha),'bootstrap-independent-install-state')
    verify_bundle(staged_code,p['independentCodeManifestSha256'])
    require(set(unit_hashes)==set(UNIT_NAMES),'bootstrap-unit-manifest')
    units={}
    for n in UNIT_NAMES:
        units[n]=read_exact(staged_units/n,0,0o444,16384)
        require(sha(units[n])==unit_hashes[n] and not os.path.lexists(UNITS/n),'bootstrap-unit-pin')
    token=checked_token(BASE,p,token_envelope)
    # One-time fixed account, no sudo/login or production group membership.
    try:pwd.getpwnam('odisseu-recovery-v1-transport')
    except KeyError:pass
    else:raise ValueError('bootstrap-transport-user-exists')
    exclusive(BASE/'install.intent',canonical({'profileSha256':p['newProfileSha256'],'independentCodeManifestSha256':p['independentCodeManifestSha256'],'releaseAuthority':False}))
    q=subprocess.run(['/usr/sbin/useradd','--system','--user-group','--no-create-home','--shell','/usr/sbin/nologin','odisseu-recovery-v1-transport'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    require(q.returncode==0,'bootstrap-transport-user');user=pwd.getpwnam('odisseu-recovery-v1-transport');require(user.pw_uid>0,'bootstrap-transport-uid')
    exclusive(BASE/'identity'/'site-token',token,0o600)
    os.rename(staged_code,CODE);sync(CODE.parent)
    CONFIG.mkdir(mode=0o755);sync(CONFIG.parent)
    IN.mkdir(mode=0o700);os.chown(IN,user.pw_uid,user.pw_gid);sync(IN.parent)
    OUT.mkdir(mode=0o755);sync(OUT.parent)
    from independent_epoch_journal_v1 import new_epoch
    new_epoch(BASE,p['newProfileSha256'],root_envelope_sha,p['independentCodeManifestSha256'])
    e={'protocol':'odisseu-contabo-independent-recovery-enrollment-v1','profileSha256':p['newProfileSha256'],'codeManifestSha256':p['independentCodeManifestSha256'],'parentRootReceiptSha256':root_envelope_sha,'normalCodeManifestSha256':p['newCodeManifestSha256'],'normalRootSPKI':normal_root_spki,'normalRootPin':normal_root_pin,'siteSPKI':p['independentSiteSPKI'],'sitePin':p['independentSiteKeySha256'],'mode':'full-recovery'}
    # Parent pointer is SHA of actual nested bootstrap ROOT ENVELOPE, not
    # canonical body. Caller must pass exact precomputed envelope digest.
    exclusive(BASE/'enrollment.json',canonical(e))
    exclusive(CONFIG/'transport-profile.json',canonical({'protocol':'odisseu-contabo-independent-recovery-service-v1','profileSha256':p['newProfileSha256'],'codeManifestSha256':p['independentCodeManifestSha256'],'mode':'full-recovery'}),0o444)
    for n,b in units.items():exclusive(UNITS/n,b,0o644)
    q=subprocess.run(['/usr/bin/systemctl','daemon-reload'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30);require(q.returncode==0,'bootstrap-unit-reload')
    exclusive(BASE/'install.complete',canonical({'profileSha256':p['newProfileSha256'],'independentCodeManifestSha256':p['independentCodeManifestSha256'],'releaseAuthority':False}));return True
