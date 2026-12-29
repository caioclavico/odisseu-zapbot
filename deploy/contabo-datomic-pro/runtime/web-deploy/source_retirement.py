"""Offline irreversible source-retirement evidence verification (NO RELEASE).

This deliberately does NOT create/sign receipts, query or change GCP, revoke
credentials, delete anything, or authorize deployment. The root installer is
responsible for independent evidence acquisition/authentication, a durable
anti-rollback enrollment pin, and the normal live topology/writer guards.
"""
from dataclasses import dataclass
import base64
import re
from typing import Callable

from plan_contract import canonical, decode, sha, require, fields, matches, HEX64, Refused, pinned_ed25519_verifier

PROTOCOL = 'odisseu-contabo-irreversible-source-retirement-v1'
SOURCE = frozenset(('project','zone','instance','instanceId','originalDiskId'))
DESTINATION = frozenset(('enrollmentSha256','topologySha256','claimSha256','sourceFenceSha256','importProofSha256','basesMinimum'))
DBS = frozenset(('pokemon-db-basis','platform-db-basis'))
RECEIPT = frozenset(('protocol','state','epoch','previousReceiptSha256','source','destination','inventorySha256','archiveSha256','authorizationSha256','absenceSha256','revocationSha256','verifiedAt','releaseAuthority'))
INVENTORY = frozenset(('source','capturedAt','assets','complete'))
ASSET = frozenset(('kind','id','name'))
ABSENCE = frozenset(('source','inventorySha256','authorizationSha256','observedAt','assets','authenticatedCompleteEnumeration'))
ABSENT = ASSET | {'state','operationReceiptSha256'}
ARCHIVE = frozenset(('source','inventorySha256','sourceFenceSha256','importProofSha256','createdAt','verifiedAt','storageProvider','storageTargetSha256','separateFaultDomain','encrypted','restoreVerified','dataOnly','archiveManifestSha256','restoreReceiptSha256','bases'))
AUTH = frozenset(('source','inventorySha256','archiveSha256','approvedAt','decision','releaseAuthority'))
REVOCATION = frozenset(('source','authorizationSha256','observedAt','state','legacyExecutionDisabled','legacyWriteAuthorityRevoked','recreationForbidden','evidenceSha256'))
KINDS = frozenset(('instance','disk','snapshot','image','machine-image','instant-snapshot'))
NUMERIC_ID = re.compile(r'[1-9][0-9]{0,19}')
NAME = re.compile(r'[a-z][a-z0-9-]{0,126}')
SIG = re.compile(r'[A-Za-z0-9_-]{86}')
MAX_ARTIFACT = 256 * 1024
MAX_ASSETS = 512


@dataclass(frozen=True)
class TrustedRetirement:
    """Supplied only from independent, durable root enrollment, never the request.

    A successor must be separately enrolled with its exact receipt, higher epoch
    and verified predecessor. The installer must persist pins atomically and
    prevent retreat to an older enrollment across process/host restart.
    """
    source: dict
    destination: dict
    epoch: int
    previous_receipt_sha256: str
    receipt_sha256: str
    inventory_sha256: str
    archive_storage_target_sha256: str
    signer_spki_b64: str
    signer_spki_sha256: str


@dataclass(frozen=True)
class RetirementEvidence:
    """A verified historical closure; explicitly not deployment authority."""
    receipt_sha256: str
    epoch: int
    source_fence_sha256: str
    import_proof_sha256: str
    release_authority: bool = False


def _integer(value):
    return type(value) is int and 0 < value < 2**63


def _hash(value):
    return matches(HEX64,value)


def _source(value):
    require(fields(value,SOURCE),'source-shape')
    require(all(matches(NAME,value[k]) for k in ('project','zone','instance')),'source-name')
    require(all(matches(NUMERIC_ID,value[k]) for k in ('instanceId','originalDiskId')),'source-id')
    require(value['instanceId']!=value['originalDiskId'],'source-id-conflict')


def _bases(value):
    require(fields(value,DBS) and all(_integer(v) for v in value.values()),'retirement-bases')


def _destination(value):
    require(fields(value,DESTINATION),'destination-shape')
    require(all(_hash(value[k]) for k in DESTINATION-{'basesMinimum'}),'destination-pin')
    _bases(value['basesMinimum'])


def _assets(rows,shape):
    require(type(rows) is list and 2<=len(rows)<=MAX_ASSETS,'retirement-assets-size')
    for row in rows:
        require(fields(row,shape) and type(row['kind']) is str and row['kind'] in KINDS and matches(NUMERIC_ID,row['id']) and matches(NAME,row['name']),'retirement-asset-shape')
    identity=[(x['kind'],x['id'],x['name']) for x in rows]
    require(identity==sorted(identity) and len({(k,i) for k,i,_ in identity})==len(identity) and len({(k,n) for k,_,n in identity})==len(identity),'retirement-asset-duplicate-or-order')
    return tuple(identity)


def _signed_payload(raw,verify):
    e=decode(raw,MAX_ARTIFACT)
    require(fields(e,{'payload','signature'}) and type(e['payload']) is str and matches(SIG,e['signature']),'retirement-envelope')
    try:
        payload=e['payload'].encode('ascii'); signature=base64.urlsafe_b64decode(e['signature']+'==')
    except (ValueError,UnicodeError):
        raise Refused('retirement-envelope') from None
    require(len(signature)==64 and base64.urlsafe_b64encode(signature).rstrip(b'=').decode()==e['signature'],'retirement-signature-encoding')
    require(verify(PROTOCOL.encode()+b'\n'+payload,signature) is True,'retirement-signature')
    return decode(payload,MAX_ARTIFACT)


def verify_retirement(raw: bytes, *, trusted: TrustedRetirement, now: int,
                      read_evidence: Callable[[str,str], bytes],
                      authenticate_evidence: Callable[[str,bytes], bool]) -> RetirementEvidence:
    """Verify exact root-pinned receipt + independently authenticated evidence.

    `read_evidence` reads only root-owned artifacts by allowed kind and digest;
    `authenticate_evidence` MUST verify independent observer and owner approval
    records, external backup/restore evidence, and authenticated enumeration +
    successful operations for all retired assets. Mere JSON/hash, access denied,
    API disabled, timeout or a lone 404 is not evidence. No live operation may
    rely on this verifier until those actual adapters and root enrollment are
    reviewed, installed and tested. Current disconnected-disk state is not
    irreversible retirement and MUST NOT produce a successful receipt.
    """
    _source(trusted.source); _destination(trusted.destination)
    require(_integer(now) and _integer(trusted.epoch),'retirement-epoch-or-time')
    require(all(_hash(x) for x in (trusted.previous_receipt_sha256,trusted.receipt_sha256,trusted.inventory_sha256,trusted.archive_storage_target_sha256)) and trusted.previous_receipt_sha256!=trusted.receipt_sha256,'retirement-enrollment-pin')
    require(type(raw) is bytes and sha(raw)==trusted.receipt_sha256,'retirement-receipt-pin')
    verify=pinned_ed25519_verifier(trusted.signer_spki_b64,trusted.signer_spki_sha256)
    r=_signed_payload(raw,verify)
    require(fields(r,RECEIPT) and r['protocol']==PROTOCOL and r['state']=='IRREVERSIBLE_SOURCE_RETIRED_NO_RELEASE' and r['releaseAuthority'] is False,'retirement-receipt-shape')
    require(type(r['epoch']) is int and r['epoch']==trusted.epoch and r['previousReceiptSha256']==trusted.previous_receipt_sha256,'retirement-rollback-or-lineage')
    _source(r['source']); _destination(r['destination'])
    require(r['source']==trusted.source and r['destination']==trusted.destination and r['inventorySha256']==trusted.inventory_sha256,'retirement-binding')
    require(_integer(r['verifiedAt']) and r['verifiedAt']<=now,'retirement-future')

    def artifact(kind,key,shape):
        pin=r[key]; require(_hash(pin),'retirement-artifact-pin')
        data=read_evidence(kind,pin)
        require(type(data) is bytes and 0<len(data)<=MAX_ARTIFACT and sha(data)==pin,'retirement-artifact-integrity')
        value=decode(data,MAX_ARTIFACT)
        require(fields(value,shape) and value['source']==trusted.source,'retirement-artifact-binding')
        require(authenticate_evidence(kind,data) is True,'retirement-evidence-unverified')
        return value

    inventory=artifact('inventory','inventorySha256',INVENTORY)
    require(inventory['complete'] is True and _integer(inventory['capturedAt']),'retirement-inventory-incomplete')
    assets=_assets(inventory['assets'],ASSET)
    require(('instance',trusted.source['instanceId'],trusted.source['instance']) in assets and any(k=='disk' and i==trusted.source['originalDiskId'] for k,i,n in assets),'retirement-original-assets-missing')

    archive=artifact('archive','archiveSha256',ARCHIVE)
    require(archive['inventorySha256']==r['inventorySha256'] and archive['sourceFenceSha256']==trusted.destination['sourceFenceSha256'] and archive['importProofSha256']==trusted.destination['importProofSha256'],'retirement-archive-binding')
    require(archive['storageTargetSha256']==trusted.archive_storage_target_sha256 and matches(NAME,archive['storageProvider']) and archive['storageProvider'] not in ('gcp','google','google-cloud','google-cloud-platform','contabo-production') and archive['separateFaultDomain'] is True and archive['encrypted'] is True and archive['restoreVerified'] is True and archive['dataOnly'] is True,'retirement-archive-not-independent')
    require(_hash(archive['archiveManifestSha256']) and _hash(archive['restoreReceiptSha256']) and _integer(archive['createdAt']) and _integer(archive['verifiedAt']) and inventory['capturedAt']<=archive['createdAt']<=archive['verifiedAt'],'retirement-archive-proof')
    _bases(archive['bases']); require(all(archive['bases'][k]>=trusted.destination['basesMinimum'][k] for k in DBS),'retirement-archive-stale')

    authorization=artifact('authorization','authorizationSha256',AUTH)
    require(authorization['inventorySha256']==r['inventorySha256'] and authorization['archiveSha256']==r['archiveSha256'] and authorization['decision']=='RETIRE_EXACT_SOURCE_ASSETS_PRESERVE_EXTERNAL_DATA_ARCHIVE' and authorization['releaseAuthority'] is False and _integer(authorization['approvedAt']) and archive['verifiedAt']<=authorization['approvedAt'],'retirement-authorization')

    absence=artifact('absence','absenceSha256',ABSENCE)
    require(absence['inventorySha256']==r['inventorySha256'] and absence['authorizationSha256']==r['authorizationSha256'] and absence['authenticatedCompleteEnumeration'] is True and _integer(absence['observedAt']) and authorization['approvedAt']<=absence['observedAt']<=r['verifiedAt'],'retirement-absence-unverified')
    require(_assets(absence['assets'],ABSENT)==assets,'retirement-absence-incomplete')
    require(all(x['state']=='ABSENT_CONFIRMED_BY_AUTHENTICATED_ADMIN' and _hash(x['operationReceiptSha256']) for x in absence['assets']),'retirement-asset-not-absent')

    revoked=artifact('revocation','revocationSha256',REVOCATION)
    require(revoked['authorizationSha256']==r['authorizationSha256'] and revoked['state']=='LEGACY_SOURCE_AUTHORITY_REVOKED' and revoked['legacyExecutionDisabled'] is True and revoked['legacyWriteAuthorityRevoked'] is True and revoked['recreationForbidden'] is True and _hash(revoked['evidenceSha256']) and _integer(revoked['observedAt']) and authorization['approvedAt']<=revoked['observedAt']<=r['verifiedAt'],'retirement-authority-not-revoked')

    return RetirementEvidence(trusted.receipt_sha256,trusted.epoch,trusted.destination['sourceFenceSha256'],trusted.destination['importProofSha256'])
