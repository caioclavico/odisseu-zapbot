"""Pure bounded hydration evidence protocol for disposable CI."""
import json
METHODS = ('getBlocks', 'getAdmins', 'getPolls', 'getQuizHistories',
           'getRank', 'getReminders', 'getBugs', 'getParticipants')
TRANSIENT = frozenset({'NETWORK', 'TIMEOUT', 'BUSY', 'UNAVAILABLE', 'SERVICE_UNAVAILABLE'})

def validate_hydration(raw):
    """Parse the exact sequential diagnostic protocol, never arbitrary stdout."""
    if type(raw) is not bytes or len(raw) > 32768:
        raise ValueError('hydration-size')
    method_index = 0
    attempt = 1
    records = []
    terminal = False
    for line in raw.splitlines():
        if line == b'NODE_SEQUENTIAL_HYDRATION_CLIENT_PASS':
            if terminal or method_index != len(METHODS):
                raise ValueError('hydration-premature-pass')
            terminal = True
            continue
        if terminal or not line.startswith(b'NODE_HYDRATION '):
            raise ValueError('hydration-protocol')
        record = json.loads(line[len(b'NODE_HYDRATION '):])
        if (type(record) is not dict or method_index >= len(METHODS)
            or record.get('method') != METHODS[method_index]
            or type(record.get('attempt')) is not int or record['attempt'] != attempt
            or attempt > 3):
            raise ValueError('hydration-sequence')
        if record.get('result') == 'pass' and set(record) == {'method','attempt','result'}:
            method_index += 1
            attempt = 1
        elif (record.get('result') == 'refused' and set(record) == {'method','attempt','result','code'}
              and record['code'] in TRANSIENT and attempt < 3):
            attempt += 1
        else:
            raise ValueError('hydration-refusal')
        records.append(record)
    if not terminal or method_index != len(METHODS):
        raise ValueError('hydration-incomplete')
    return records
