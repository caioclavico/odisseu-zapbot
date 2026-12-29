"""Root-side request/response contract for independent native basis readings.
No signing, startup, source-fence authority, or database mutations.
"""
import os
import re
import secrets
import stat
import time
from pathlib import Path

def need(ok):
    if not ok:
        raise ValueError("native_observation_refused")

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")
NONCE = re.compile(r"[0-9a-f]{64}")
ROW_KEYS = ("nonce", "pokemon-db-id", "pokemon-db-basis", "platform-db-id", "platform-db-basis")

def parse_response(raw, nonce, pins, prior=None):
    need(isinstance(raw, bytes) and 0 < len(raw) <= 1024 and NONCE.fullmatch(nonce))
    try:
        lines = raw.decode("ascii").splitlines(keepends=True)
        need(len(lines) == len(ROW_KEYS))
        values = {}
        for k, line in zip(ROW_KEYS, lines):
            need(line.startswith(k + "=") and line.endswith("\n") and "\r" not in line)
            values[k] = line[len(k)+1:-1]
        need(values["nonce"] == nonce)
        for k in ("pokemon-db-id", "platform-db-id"):
            need(ID.fullmatch(values[k]) and values[k] == pins[k])
        need(values["pokemon-db-id"] != values["platform-db-id"])
        for k in ("pokemon-db-basis", "platform-db-basis"):
            need(re.fullmatch(r"[1-9][0-9]{0,18}", values[k]))
            values[k] = int(values[k])
            need(values[k] <= 2**63-1 and (prior is None or values[k] >= prior[k]))
        return {k: values[k] for k in ROW_KEYS[1:]}
    except (UnicodeError, KeyError, AttributeError, TypeError):
        raise ValueError("native_observation_refused") from None

def _directory(path, owner, mode):
    need(path.resolve(strict=True) == path)
    s = path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid == owner and stat.S_IMODE(s.st_mode) == mode)

def _read(path, owner):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == owner and s.st_nlink == 1
             and stat.S_IMODE(s.st_mode) == 0o600 and 0 < s.st_size <= 1024)
        raw = f.read(1025)
        need(len(raw) == s.st_size)
        return raw

def observe(input_dir, output_dir, pins, prior=None, timeout=4.0, warmup=False):
    need(os.geteuid() == 0 and 0 < timeout <= (30 if warmup and prior is None else 8))
    input_dir, output_dir = Path(input_dir), Path(output_dir)
    _directory(input_dir, 0, 0o755)
    _directory(output_dir, 10001, 0o700)
    nonce = secrets.token_hex(32)
    request = input_dir / "request.txt"
    tmp = input_dir / (".request-" + nonce)
    response = output_dir / (nonce + ".txt")
    need(not response.exists() and not response.is_symlink())
    deadline = time.monotonic() + timeout
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
    with os.fdopen(fd, "wb") as f:
        f.write(("nonce=" + nonce + "\n").encode("ascii"))
        f.flush(); os.fchmod(f.fileno(), 0o444); os.fsync(f.fileno())
    os.replace(tmp, request)
    while time.monotonic() < deadline:
        try:
            raw = _read(response, 10001)
        except FileNotFoundError:
            time.sleep(.05); continue
        result = parse_response(raw, nonce, pins, prior)
        need(time.monotonic() < deadline)
        # Only remove this exact one-use nonce response after parsing it.
        response.unlink()
        return result
    raise ValueError("native_observation_timeout")
