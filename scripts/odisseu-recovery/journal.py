"""Local experiment: durable, exclusive journal; no production authority."""
import fcntl
import json
import os
import stat
from pathlib import Path


class JournalError(RuntimeError):
    pass


EVENTS = {'intent', 'complete', 'refused', 'observed'}
PHASES = {'preflight', 'start', 'writer', 'hydrate', 'release', 'ready', 'rollback'}
METHODS = {'getBlocks', 'getAdmins', 'getPolls', 'getQuizHistories', 'getRank',
           'getReminders', 'getBugs', 'getParticipants'}
CODES = {'NETWORK', 'TIMEOUT', 'BUSY', 'UNAVAILABLE', 'SERVICE_UNAVAILABLE', 'PERMANENT'}


def hydration_record(value):
    if (not isinstance(value, dict) or value.get('method') not in METHODS or
            type(value.get('attempt')) is not int or not 1 <= value['attempt'] <= 5):
        raise JournalError('invalid hydration diagnostic')
    if value.get('result') == 'pass' and set(value) == {'method', 'attempt', 'result'}:
        return dict(value)
    if (value.get('result') == 'refused' and set(value) == {'method', 'attempt', 'result', 'code'}
            and value['code'] in CODES):
        return dict(value)
    raise JournalError('invalid hydration diagnostic')


class Journal:
    """A single operation owns the lock; ambiguous or torn records fail closed."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_mode & 0o077 or self.directory.resolve() != self.directory.absolute()):
            raise JournalError('unsafe journal directory')
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
        self.lock = os.open(self.directory / 'lock', flags, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.fd = os.open(self.directory / 'journal.jsonl', flags | os.O_APPEND, 0o600)
            for fd in (self.lock, self.fd):
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                        info.st_nlink != 1 or info.st_mode & 0o077):
                    raise JournalError('unsafe journal file')
            dirfd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
            self.records = self._read()
        except BaseException:
            if hasattr(self, 'fd'):
                os.close(self.fd)
            os.close(self.lock)
            raise

    def _read(self):
        os.lseek(self.fd, 0, os.SEEK_SET)
        chunks = []
        while True:
            part = os.read(self.fd, 65536)
            if not part:
                break
            chunks.append(part)
            if sum(map(len, chunks)) > 16 * 1024 * 1024:
                raise JournalError('journal too large')
        data = b''.join(chunks)
        if data and not data.endswith(b'\n'):
            raise JournalError('incomplete record')
        records = []
        for index, line in enumerate(data.splitlines(), 1):
            try:
                record = json.loads(line)
            except (ValueError, UnicodeError) as error:
                raise JournalError('invalid record') from error
            if (not isinstance(record, dict) or type(record.get('seq')) is not int or
                    record['seq'] != index):
                raise JournalError('invalid sequence')
            if record.get('event') == 'hydration' and record.get('phase') == 'hydrate':
                if set(record) != {'seq', 'event', 'phase', 'diagnostic'}:
                    raise JournalError('invalid hydration record')
                hydration_record(record['diagnostic'])
            elif (set(record) != {'seq', 'event', 'phase'} or record.get('event') not in EVENTS
                  or record.get('phase') not in PHASES):
                raise JournalError('invalid record')
            records.append(record)
        return records

    def append(self, event, phase):
        # Never accept external payloads, exception text, tokens, or data.
        if event not in EVENTS or phase not in PHASES:
            raise JournalError('invalid event')
        self._append({'seq': len(self.records) + 1, 'event': event, 'phase': phase})

    def append_hydration(self, diagnostic):
        self._append({'seq': len(self.records) + 1, 'event': 'hydration', 'phase': 'hydrate',
                      'diagnostic': hydration_record(diagnostic)})

    def _append(self, record):
        data = (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()
        if os.write(self.fd, data) != len(data):
            raise JournalError('short write')
        os.fsync(self.fd)
        self.records.append(record)

    def close(self):
        os.close(self.fd)
        os.close(self.lock)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
