"""Append-only, hash-chained JSON-lines log.

Each entry's hash covers its own content and the previous hash. Editing or
removing an entry in the middle breaks the chain. Truncating the end, or
rewriting the whole file, is only detectable if you recorded the head hash
elsewhere (see `verify --expect-head`).

Optionally an entry is also sealed with an HMAC-SHA256 of its hash under a
secret key (`--key-file`). Someone who rewrites the whole file but does not
hold the key cannot produce valid seals. The key is symmetric: whoever can
verify can also forge, so a seal is not proof of who wrote an entry.

For that, an entry can be signed with the writer's own SSH key (`--sign-key`,
see `sign.py`). Only the holder of the private key can sign, and checking needs
the public key alone.

Writers take a lock on the log, so several may append at once: `flock` where it
exists, and on Windows a lock on one byte far beyond the end of the file.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import secrets
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from . import sign

GENESIS = "0" * 64
UNHASHED = ("hash", "mac", "sig")
try:
    import fcntl
except ImportError:          # Windows
    fcntl = None
    import msvcrt

# Windows locks are enforced on the bytes they cover, so the byte locked is one no log
# reaches: readers are never blocked, and only writers that ask for the same byte wait.
LOCK_BYTE = 0x7FFFFFFE


@contextmanager
def locked(path):
    """Hold the writers' lock on the log at `path`, creating the file if needed."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if fcntl:
            fcntl.flock(fd, fcntl.LOCK_EX)          # released when fd is closed
        else:
            while True:
                os.lseek(fd, LOCK_BYTE, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError as e:
                    if e.errno not in (errno.EACCES, errno.EDEADLOCK):
                        raise
                    time.sleep(0.02)
        try:
            yield
        finally:
            if not fcntl:
                os.lseek(fd, LOCK_BYTE, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def entry_hash(entry):
    body = {k: v for k, v in entry.items() if k not in UNHASHED}
    return hashlib.sha256(canonical(body).encode("ascii")).hexdigest()


MIN_KEY_BYTES = 16


def load_key(path):
    """Read a key file (surrounding whitespace is ignored). Raises ValueError if unusable."""
    try:
        with open(path, "rb") as fh:
            key = fh.read().strip()
    except OSError as e:
        raise ValueError(f"key file {path}: {e.strerror}") from e
    if len(key) < MIN_KEY_BYTES:
        raise ValueError(f"key file {path}: key is shorter than {MIN_KEY_BYTES} bytes; create one with `scopekeeper keygen`")
    return key


def generate_key(path):
    """Write 32 random bytes as hex to a new file readable only by the owner."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(secrets.token_hex(32) + "\n")


def seal(key, entry_hash_hex):
    return hmac.new(key, entry_hash_hex.encode("ascii"), hashlib.sha256).hexdigest()


def read_entries(path):
    entries = []
    with open(path, "r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"line {n}: not valid JSON ({e.msg})") from e
    return entries


def verify(path, expect_head=None, key=None, allowed_signers=None):
    """Returns {"ok", "entries", "head", "error", "sealed", "seals_verified",
    "signed", "signatures_verified", "signers"}.

    `sealed` and `signed` count the entries that carry a seal or a signature.
    With `key`, every entry must carry a valid seal. With `allowed_signers` (an
    OpenSSH allowed signers file), every entry must be signed by a key listed for
    its actor, and `signers` names those actors. Without them the marks are
    counted but not checked.
    """
    result = {"ok": False, "entries": 0, "head": None, "error": None, "sealed": 0, "seals_verified": False,
              "signed": 0, "signatures_verified": False, "signers": []}
    try:
        entries = read_entries(path)
        if allowed_signers is not None and not os.path.isfile(allowed_signers):
            raise ValueError(f"allowed signers file {allowed_signers}: no such file")
    except (OSError, ValueError) as e:
        return dict(result, error=str(e))
    result.update(entries=len(entries),
                  sealed=sum(1 for e in entries if isinstance(e, dict) and "mac" in e),
                  signed=sum(1 for e in entries if isinstance(e, dict) and "sig" in e))

    def fail(msg, head=None):
        return dict(result, error=msg, head=head)
    prev = GENESIS
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or e.get("seq") != i + 1:
            return fail(f"entry {i + 1}: sequence number is not {i + 1}")
        if e.get("prev") != prev:
            return fail(f"entry {i + 1}: previous-hash link is broken")
        if e.get("hash") != entry_hash(e):
            return fail(f"entry {i + 1}: content does not match its hash")
        if key is not None:
            mac = e.get("mac")
            if not isinstance(mac, str) or not hmac.compare_digest(mac, seal(key, e["hash"])):
                return fail(f"entry {i + 1}: seal is missing or does not match the key")
        prev = e["hash"]
    if expect_head and expect_head != prev:
        return fail("head hash differs from the one you recorded: entries were added, removed or rewritten", prev)
    signers = set()
    if allowed_signers is not None:
        for i, e in enumerate(entries):
            if "sig" not in e:
                return fail(f"entry {i + 1}: signature is missing")
            try:
                problem = sign.check(allowed_signers, e.get("actor"), e["sig"], e["hash"].encode("ascii"))
            except (OSError, ValueError) as err:
                problem = str(err)
            if problem:
                return fail(f"entry {i + 1}: {problem}")
            signers.add(e["actor"])
    return dict(result, ok=True, head=prev, seals_verified=key is not None and bool(entries),
                signatures_verified=allowed_signers is not None and bool(entries), signers=sorted(signers))


def append(path, kind, data, actor, now=None, key=None, sign_key=None):
    """Append one entry and return it. Refuses to extend a broken chain.

    With `key` the entry is sealed, and with `sign_key` it is signed. A log is
    either sealed (signed) throughout or not at all: a sealed log refuses an
    unsealed append, a signed log refuses an unsigned one, and neither marking
    can be started on a log that already has entries without it. Signatures made
    by others are not checked here; `verify` does that.
    """
    now = now or datetime.now(timezone.utc)
    if sign_key is not None:
        sign.check_actor(actor)
    with locked(path):
        lines = []
        if os.path.getsize(path):
            v = verify(path, key=key)
            if not v["ok"]:
                raise ValueError(f"log is not intact, refusing to append: {v['error']}")
            if key is None and v["sealed"]:
                raise ValueError("log is sealed; pass --key-file so the new entry is sealed too")
            if sign_key is None and v["signed"]:
                raise ValueError("log is signed; pass --sign-key so the new entry is signed too")
            if sign_key is not None and v["signed"] != v["entries"]:
                raise ValueError("log has unsigned entries; start a new log to sign every entry")
            lines = read_entries(path)
        if lines:
            prev, seq = lines[-1]["hash"], lines[-1]["seq"] + 1
        else:
            prev, seq = GENESIS, 1
        entry = {"seq": seq, "ts": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "actor": actor, "kind": kind, "data": data, "prev": prev}
        entry["hash"] = entry_hash(entry)
        if key is not None:
            entry["mac"] = seal(key, entry["hash"])
        if sign_key is not None:
            entry["sig"] = sign.sign(sign_key, entry["hash"].encode("ascii"))
        record = (canonical(entry) + "\n").encode("ascii")
        if not _ends_with_newline(path):         # never glue an entry onto an unfinished line
            record = b"\n" + record
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "wb") as fh:
            fh.write(record)
            fh.flush()
            os.fsync(fh.fileno())
        return entry


def _ends_with_newline(path):
    with open(path, "rb") as fh:
        if not fh.seek(0, os.SEEK_END):
            return True
        fh.seek(-1, os.SEEK_END)
        return fh.read(1) == b"\n"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
