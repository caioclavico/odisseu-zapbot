"""Private post-READY announcement scope. Pure gate, never sends or retries.

The actual WhatsApp runtime remains the authority for current membership, valid
command activity, opt-out, and durable idempotency. Only the local privileged
bridge may invoke the trusted Node intent ingress after official release success.
"""
import hashlib
import json
import re
from plan_contract import require, fields, matches, HEX64, TICKET, sha, canonical
from lifecycle_v2 import covers
from phase_journal import PHASES

GROUP = re.compile(r'[0-9]{5,24}(?:-[0-9]{5,24})?@g\.us')
AUDIENCE = 'confirmed-active-groups-168h'
WINDOW_SECONDS = 168*3600


def preview_sha(version,text):
    require(type(text) is str and bool(text.strip()) and len(text.encode('utf-8'))<=4096 and
            re.search(r'[\x00-\x09\x0b-\x1f\x7f]',text) is None,'announcement-text')
    content=hashlib.sha256(text.encode('utf-8')).hexdigest()
    preview=json.dumps(['all-active-groups',version,content,text],ensure_ascii=False,separators=(',',':')).encode('utf-8')
    return sha(preview),content


def private_scope(plan,plan_sha,terminal,state,approved,activity,membership,opt_out,now):
    """All arguments except approved text are local verified data, not Site lists.
    Root only: group addresses are returned to the trusted local Node ingress,
    never exported to telemetry, Site, logs or release progress.
    """
    require(plan['announcement']['mode']=='active-7d' and
            plan['announcement']['audience']==AUDIENCE and plan['operation']=='publish',
            'announcement-not-authorized')
    require(matches(TICKET,terminal.get('ticket')) and matches(HEX64,plan_sha) and sha(canonical(plan))==plan_sha and
            terminal['planSha256']==plan_sha and terminal['sourceSha']==plan['sourceSha'] and
            terminal['version']==plan['version'] and terminal['announcement']=='active-7d' and
            terminal['state']=='complete' and terminal['phase']=='completed' and
            [x['phase'] for x in terminal['receipts']]==list(PHASES) and
            all(matches(HEX64,x['sha256']) for x in terminal['receipts']),
            'announcement-terminal')
    require(fields(state,{'identity','checkpoint','ready','sourceRetired','writerOpen'}) and
            state['ready'] is True and state['writerOpen'] is True and state['sourceRetired'] is True and
            all(state['identity'].get(k)==plan['candidate'][k] for k in plan['candidate']) and
            covers(state['checkpoint'],plan['checkpoint']),'announcement-live')
    require(fields(approved,{'version','text','approvalMessageId'}) and
            approved['version']==plan['version'].removeprefix('v') and
            type(approved['approvalMessageId']) is str and
            0<len(approved['approvalMessageId'].strip())<=200,'announcement-approval')
    digest,content=preview_sha(approved['version'],approved['text'])
    require(digest==plan['announcement']['previewSha256'],'announcement-preview')
    # A member with a positive authenticated valid-command observation inside
    # the window qualifies. Unknown coverage never authorizes a recipient.
    require(type(now) is int and type(activity) is dict and len(activity)<=10000 and
            type(membership) is list and len(membership)<=10000 and
            type(opt_out) is set and all(matches(GROUP,g) for g in opt_out),
            'announcement-audience-unavailable')
    require(all(matches(GROUP,g) for g in membership),'announcement-membership-id')
    require(all(matches(GROUP,g) and type(at) is int for g,at in activity.items()),
            'announcement-activity')
    targets=sorted(g for g in set(membership)-opt_out
                   if g in activity and now-WINDOW_SECONDS<=activity[g]<=now)
    require(len(targets)<=300,'announcement-batch-limit')
    # Empty positive audience is a valid no-send result.
    if not targets:return None
    body={'chatId':'all-active-groups','release':{'version':approved['version'],
          'approvedText':approved['text'],'contentHash':content}}
    confirmation={'status':'confirmed','deployedVersion':approved['version'],
                  'confirmedVersion':approved['version'],'rollbackComplete':True,
                  **body,'approval':{'messageId':approved['approvalMessageId'],'previewDigest':digest}}
    return {'mode':'resolve-active-groups-v1','windowId':terminal['ticket'],
            'imageSha':plan['sourceSha'],'approvedGroupIds':targets,'confirmation':confirmation,
            'fingerprint':sha(canonical([terminal['ticket'],plan['sourceSha'],digest,targets]))}


def queue_after_ready(journal,plan,terminal,approved,observe,private_audience,enqueue,clock):
    """Single at-most-once local enqueue; no direct WhatsApp action.

    enqueue is a reviewed installed adapter writing the exact immutable scope
    to Node's local validated-release queue; it may not transmit to Site.
    A failure after the claim requires reconciliation and is never retried.
    """
    from plan_contract import TICKET
    import os
    require(matches(TICKET,terminal.get('ticket')),'announcement-ticket')
    name='announcement-'+terminal['ticket']+'.json'
    with journal.lock() as j:
        require(not os.path.lexists(j.path/'active.json'),'announcement-release-busy')
        require(terminal==j._checked(terminal['ticket']+'-complete.json'),'announcement-terminal-proof')
        # No delayed notice for an old release after a subsequent publication
        # or rollback. Equal-time terminal evidence is ambiguous and refuses.
        for path in j.path.iterdir():
            if re.fullmatch(r'[a-f0-9]{48}-complete\.json',path.name):
                other=j._checked(path.name)
                if other['ticket']!=terminal['ticket']:
                    require(other['claimedAt']<terminal['claimedAt'],'announcement-not-latest-release')
        require(not os.path.lexists(j.path/name),'announcement-already-attempted')
        # Fresh, positive local observations only; absent evidence refuses.
        audience=private_audience()
        require(fields(audience,{'activity','membership','optOut'}),'announcement-audience')
        plan_sha=sha(canonical(plan))
        scope=private_scope(plan,plan_sha,terminal,observe(),approved,audience['activity'],
                            audience['membership'],audience['optOut'],clock())
        # Never include actual group IDs or text in the display journal.
        intent={'ticket':terminal['ticket'],'planSha256':plan_sha,'state':'in-progress',
                'scopeSha256':None if scope is None else sha(canonical(scope))}
        j._write(name,intent,exclusive=True)
        try:
            if scope is None:
                result='no-eligible-groups'
            else:
                # Recheck exact live state immediately pre-enqueue.
                fresh=observe()
                require(fresh['ready'] is True and fresh['writerOpen'] is True and fresh['sourceRetired'] is True and
                        all(fresh['identity'].get(k)==plan['candidate'][k] for k in plan['candidate']),
                        'announcement-live-drift')
                result=enqueue(scope)
                require(result in ('announcement-queued','announcement-already-queued'),
                        'announcement-queue-refused')
            receipt={**intent,'state':'complete','result':result}
            j._write(name,receipt);return result
        except BaseException:
            j._write(name,{**intent,'state':'failed-preserved'});raise
