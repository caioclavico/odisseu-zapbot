"""Independent external *data-only* archive verification, no release authority.

The source operator acquires its exact KVS dump and brackets it with the
native scanner. A separate custodian restores in a disposable local engine,
then signs observations. This module authenticates both receipts; it never
calls GCP, starts runtime, signs a release or installs a retirement pin.
"""
from dataclasses import dataclass
import base64, re
from pathlib import Path
import stat

from plan_contract import canonical, decode, sha, require, fields, matches, HEX64, pinned_ed25519_verifier
from native_checkpoint_v2 import observation_checkpoint, DBS
from proof_operations import file_sha, MAX_DUMP, MAX_RELATION
from source_retirement import _source, ARCHIVE

SOURCE_PROTOCOL = 'odisseu-external-data-archive-source-v1'
RESTORE_PROTOCOL = 'odisseu-external-data-archive-restore-v1'
SOURCE_FIELDS = {'protocol','source','inventorySha256','sourceFenceSha256','importProofSha256',
                 'createdAt','storageProvider','storageTargetSha256','cipherSha256',
                 'cipherBytes','recipientPublicSha256','cipherFormat','snapshot',
                 'before','after','releaseAuthority','dataOnly'}
RESTORE_FIELDS = {'protocol','archiveManifestSha256','storageTargetSha256',
                  'recipientPublicSha256','cipherSha256','verifiedAt','snapshot',
                  'observations','pgImage','proImage','scannerHashes','restoreIsolation',
                  'keyCustodySeparate','releaseAuthority'}
SNAPSHOT_FIELDS = {'rows','rowSha256','dumpBytes','dumpSha256','relationBytes'}
MAX_RECEIPT = 32768
CIPHER_FORMAT = 'aes-256-gcm-rsa-oaep-sha256-v1'
SIG = re.compile(r'[A-Za-z0-9_-]{86}')
IMAGE = re.compile(r'sha256:[a-f0-9]{64}')
NAME = re.compile(r'[a-z][a-z0-9-]{0,126}')
SCANNERS = {'native_checkpoint_kernel.clj','native_checkpoint_observer.clj'}


@dataclass(frozen=True)
class Trust:
    """Independent pins, not values supplied by the archive or remote Site."""
    source: dict
    inventory_sha: str
    source_fence_sha: str
    import_proof_sha: str
    native_ids: dict
    minimum_basis: dict
    storage_provider: str
    storage_target_sha: str
    recipient_public_sha: str
    source_signer_spki: str
    source_signer_sha: str
    restore_signer_spki: str
    restore_signer_sha: str
    pg_image: str
    pro_image: str
    scanner_hashes: dict


def integer(v):
    return type(v) is int and 0 < v < 2**63


def _open_envelope(raw, protocol, spki, pin):
    envelope = decode(raw, MAX_RECEIPT)
    require(fields(envelope, {'payload','signature'}) and type(envelope['payload']) is str
            and matches(SIG,envelope['signature']), 'external-archive-envelope')
    payload=envelope['payload'].encode('ascii')
    signature=base64.urlsafe_b64decode(envelope['signature']+'==')
    require(base64.urlsafe_b64encode(signature).rstrip(b'=').decode()==envelope['signature']
            and pinned_ed25519_verifier(spki,pin)(protocol.encode()+b'\n'+payload,signature)
            is True, 'external-archive-signature')
    return decode(payload,MAX_RECEIPT)


def _validate_snapshot(v):
    require(fields(v,SNAPSHOT_FIELDS) and type(v['rows']) is int and 0<v['rows']<=10000000
            and type(v['dumpBytes']) is int and 128<v['dumpBytes']<=MAX_DUMP
            and type(v['relationBytes']) is int and 0<v['relationBytes']<=MAX_RELATION
            and v['dumpBytes']<=v['relationBytes']+MAX_DUMP
            and matches(HEX64,v['rowSha256']) and matches(HEX64,v['dumpSha256']),
            'external-archive-snapshot')


def _trust(t):
    _source(t.source)
    require(type(t) is Trust and all(matches(HEX64,x) for x in (
        t.inventory_sha,t.source_fence_sha,t.import_proof_sha,t.storage_target_sha,
        t.recipient_public_sha,t.source_signer_sha,t.restore_signer_sha))
        and t.source_signer_sha!=t.restore_signer_sha, 'external-archive-key-separation')
    require(fields(t.native_ids,set(DBS)) and all(matches(HEX64,v) for v in t.native_ids.values())
            and fields(t.minimum_basis,set(DBS)) and all(integer(v) for v in t.minimum_basis.values()),
            'external-archive-native-pins')
    require(matches(NAME,t.storage_provider) and t.storage_provider not in
            ('gcp','google','google-cloud','google-cloud-platform','contabo-production')
            and matches(IMAGE,t.pg_image) and matches(IMAGE,t.pro_image) and t.pg_image!=t.pro_image
            and fields(t.scanner_hashes,SCANNERS) and all(matches(HEX64,v) for v in t.scanner_hashes.values()),
            'external-archive-independent-target')


def verify_source(raw, *, trusted, now, cipher):
    """Check independently enrolled signed source manifest and exact bytes.
    Caller holds source/restore locks and explicitly authorized export/copy.
    """
    _trust(trusted)
    x=_open_envelope(raw,SOURCE_PROTOCOL,trusted.source_signer_spki,trusted.source_signer_sha)
    require(fields(x,SOURCE_FIELDS) and x['protocol']==SOURCE_PROTOCOL
            and x['releaseAuthority'] is False and x['dataOnly'] is True
            and x['cipherFormat']==CIPHER_FORMAT, 'external-archive-source-shape')
    require(x['source']==trusted.source and x['inventorySha256']==trusted.inventory_sha
            and x['sourceFenceSha256']==trusted.source_fence_sha and x['importProofSha256']==trusted.import_proof_sha
            and x['storageProvider']==trusted.storage_provider and x['storageTargetSha256']==trusted.storage_target_sha
            and x['recipientPublicSha256']==trusted.recipient_public_sha, 'external-archive-source-binding')
    require(integer(now) and integer(x['createdAt']) and x['createdAt']<=now,
            'external-archive-time')
    _validate_snapshot(x['snapshot'])
    p=observation_checkpoint(x['before']); q=observation_checkpoint(x['after'])
    require(p==q and x['before']==x['after'] and p['databases']==trusted.native_ids
            and all(p['basis'][k]>=trusted.minimum_basis[k] for k in DBS),
            'external-archive-native-bracket')
    # Envelope bytes include authenticated header/wrapped key overhead but not
    # arbitrary extra archives. Check real ciphertext rather than a claim.
    require(matches(HEX64,x['cipherSha256']) and type(x['cipherBytes']) is int
            and x['snapshot']['dumpBytes'] < x['cipherBytes'] <= x['snapshot']['dumpBytes']+8192,
            'external-archive-cipher-shape')
    cipher=Path(cipher); s=cipher.lstat()
    require(cipher.is_absolute() and cipher.resolve(strict=True)==cipher
            and stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not s.st_mode&0o077
            and s.st_size==x['cipherBytes'] and file_sha(cipher)==x['cipherSha256'],
            'external-archive-cipher-integrity')
    return x


def verify_archive(source_raw, restore_raw, *, trusted, now, cipher):
    """Produce the strict #382 ARCHIVE shape, not a retirement receipt.

    The separate restore signer is enrolled only after authenticating a
    custodian operating offsite. Its signed observation must come from actual
    decryption, KVS restore + #387 scanner under no-network local execution.
    A signature is not a substitute for the custodian's verified process.
    """
    x=verify_source(source_raw,trusted=trusted,now=now,cipher=cipher)
    y=_open_envelope(restore_raw,RESTORE_PROTOCOL,trusted.restore_signer_spki,trusted.restore_signer_sha)
    require(fields(y,RESTORE_FIELDS) and y['protocol']==RESTORE_PROTOCOL and y['releaseAuthority'] is False
            and y['restoreIsolation']=='DISPOSABLE_NETWORK_NONE_READ_ONLY_NATIVE_CLONE'
            and y['keyCustodySeparate'] is True, 'external-archive-restore-shape')
    require(y['archiveManifestSha256']==sha(source_raw) and y['storageTargetSha256']==trusted.storage_target_sha
            and y['recipientPublicSha256']==trusted.recipient_public_sha and y['cipherSha256']==x['cipherSha256']
            and y['snapshot']==x['snapshot'] and y['pgImage']==trusted.pg_image and y['proImage']==trusted.pro_image
            and y['scannerHashes']==trusted.scanner_hashes, 'external-archive-restore-binding')
    require(integer(y['verifiedAt']) and x['createdAt']<=y['verifiedAt']<=now,
            'external-archive-restore-time')
    p=observation_checkpoint(y['observations'])
    require(y['observations']==x['before'] and p==observation_checkpoint(x['before']),
            'external-archive-restore-native-parity')
    archive={'source':trusted.source,'inventorySha256':trusted.inventory_sha,
             'sourceFenceSha256':trusted.source_fence_sha,'importProofSha256':trusted.import_proof_sha,
             'createdAt':x['createdAt'],'verifiedAt':y['verifiedAt'],
             'storageProvider':trusted.storage_provider,'storageTargetSha256':trusted.storage_target_sha,
             'separateFaultDomain':True,'encrypted':True,'restoreVerified':True,'dataOnly':True,
             'archiveManifestSha256':sha(source_raw),'restoreReceiptSha256':sha(restore_raw),
             'bases':{'pokemon-db-basis':p['basis']['pokemon'],'platform-db-basis':p['basis']['platform']}}
    require(fields(archive,ARCHIVE),'external-archive-contract')
    return canonical(archive)

# Transfer format: authenticated fixed magic, 2-byte RSA wrapper length,
# RSA OAEP(SHA256) wrapped random AES key, 12-byte random nonce, ciphertext,
# 16-byte GCM tag. No private signing/decryption key goes into this artifact.
MAGIC=b'ODISSEU-EXTERNAL-DATA-GCM-V1\n'


def _private_dir(path):
    import os
    d=Path(path)
    s=d.lstat()
    require(d.is_absolute() and d.resolve(strict=True)==d and stat.S_ISDIR(s.st_mode)
            and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,
            'external-archive-private-directory')
    return d


def seal_dump(raw, destination, recipient_der, expected):
    """Encrypt previously generated data-only dump to separately held RSA key.

    No file is copied, no private key required, no source data removed.
    The fixed source snapshot/observation acquisition remains separately guarded.
    """
    import os, hashlib
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding,rsa
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
    _validate_snapshot(expected)
    raw=Path(raw); dest=Path(destination)
    _private_dir(raw.parent); _private_dir(dest.parent)
    s=raw.lstat()
    require(raw.resolve(strict=True)==raw and stat.S_ISREG(s.st_mode) and s.st_nlink==1
            and s.st_uid==os.geteuid() and not s.st_mode&0o077 and
            s.st_size==expected['dumpBytes'] and file_sha(raw)==expected['dumpSha256'],
            'external-archive-raw-pin')
    require(type(recipient_der) is bytes and 0<len(recipient_der)<8192,'external-archive-recipient-key')
    pub=load_der_public_key(recipient_der)
    require(isinstance(pub,rsa.RSAPublicKey) and 3072<=pub.key_size<=4096,'external-archive-recipient-key')
    key=os.urandom(32); nonce=os.urandom(12)
    wrapped=pub.encrypt(key,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                        algorithm=hashes.SHA256(),label=MAGIC))
    header=MAGIC+len(wrapped).to_bytes(2,'big')+wrapped+nonce
    encryptor=Cipher(algorithms.AES(key),modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(header)
    digest=hashlib.sha256()
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    complete=False
    try:
        with os.fdopen(fd,'wb') as out,raw.open('rb') as src:
            require(src.read(5)==b'PGDMP','external-archive-dump-format'); src.seek(0)
            out.write(header)
            while chunk:=src.read(65536):
                digest.update(chunk); out.write(encryptor.update(chunk))
            require(digest.hexdigest()==expected['dumpSha256'],'external-archive-input-drift')
            out.write(encryptor.finalize()); out.write(encryptor.tag)
            out.flush(); os.fchmod(out.fileno(),0o400); os.fsync(out.fileno())
        complete=True
    finally:
        if not complete: dest.unlink()
    return {'cipherSha256':file_sha(dest),'cipherBytes':dest.stat().st_size,
            'recipientPublicSha256':sha(recipient_der),'cipherFormat':CIPHER_FORMAT}


def recover_dump(cipher, destination, private_key, manifest):
    """Recover only into an exclusive private, locally encrypted scratch area.

    Requires authenticated source manifest first; deletes own incomplete output
    on refusal. Never restore or touch an existing production database.
    """
    import os, hashlib
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding,rsa
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
    cipher=Path(cipher); dest=Path(destination)
    _private_dir(dest.parent)
    require(isinstance(private_key,rsa.RSAPrivateKey) and 3072<=private_key.key_size<=4096
            and sha(private_key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
            ==manifest['recipientPublicSha256'],'external-archive-recipient-key')
    snapshot=manifest['snapshot']; _validate_snapshot(snapshot)
    require(cipher.is_absolute() and cipher.resolve(strict=True)==cipher and
            stat.S_ISREG(cipher.lstat().st_mode) and cipher.lstat().st_nlink==1
            and not cipher.lstat().st_mode&0o077 and cipher.stat().st_size==manifest['cipherBytes']
            and file_sha(cipher)==manifest['cipherSha256'],'external-archive-cipher-integrity')
    with cipher.open('rb') as src:
        require(src.read(len(MAGIC))==MAGIC,'external-archive-header')
        n=src.read(2); length=int.from_bytes(n,'big')
        require(len(n)==2 and length==private_key.key_size//8,'external-archive-header')
        wrapped=src.read(length);nonce=src.read(12)
        require(len(wrapped)==length and len(nonce)==12,'external-archive-header')
        header=MAGIC+n+wrapped+nonce
        require(cipher.stat().st_size==len(header)+snapshot['dumpBytes']+16,'external-archive-size')
        key=private_key.decrypt(wrapped,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                    algorithm=hashes.SHA256(),label=MAGIC))
        require(len(key)==32,'external-archive-wrapped-key')
        src.seek(-16,2); tag=src.read(16); src.seek(len(header))
        decryptor=Cipher(algorithms.AES(key),modes.GCM(nonce,tag)).decryptor()
        decryptor.authenticate_additional_data(header);digest=hashlib.sha256()
        fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        complete=False
        try:
            remaining=snapshot['dumpBytes']
            with os.fdopen(fd,'wb') as out:
                while remaining:
                    c=src.read(min(65536,remaining)); require(bool(c),'external-archive-cipher-eof')
                    remaining-=len(c); raw=decryptor.update(c); digest.update(raw);out.write(raw)
                tail=decryptor.finalize(); digest.update(tail);out.write(tail)
                require(digest.hexdigest()==snapshot['dumpSha256'],'external-archive-plaintext-integrity')
                out.flush();os.fsync(out.fileno())
            with dest.open('rb') as f:require(f.read(5)==b'PGDMP','external-archive-dump-format')
            complete=True
        finally:
            if not complete: dest.unlink()
    return dest
