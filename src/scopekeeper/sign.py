"""Per-person signatures on log entries, made and checked by OpenSSH.

scopekeeper calls `ssh-keygen -Y sign` and `ssh-keygen -Y verify`, so it needs no
cryptography package of its own. What is signed is the entry's hash, written as
64 hexadecimal characters with no newline, in the namespace `scopekeeper`. The
hash covers the entry and the hash before it, so a signature also commits to the
history up to that entry.

The reviewer keeps an OpenSSH "allowed signers" file that says which public key
belongs to which name. An entry passes only if it was signed by a key listed for
the name recorded as its actor.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile

NAMESPACE = "scopekeeper"
# Names that can be looked up in an allowed signers file without ambiguity: no spaces,
# commas, quotes or the wildcard characters that file treats as patterns.
ACTOR_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._@+-]{0,127}")


def _ssh_keygen():
    path = shutil.which("ssh-keygen")
    if not path:
        raise ValueError("ssh-keygen was not found; signing and signature checks need the OpenSSH client tools (8.2 or newer)")
    return path


def check_actor(actor):
    if not isinstance(actor, str) or not ACTOR_RE.fullmatch(actor):
        raise ValueError(f"actor {actor!r} cannot be used with signatures: use letters, digits and . _ @ + - only (--actor)")


def sign(key_path, message):
    """The armoured OpenSSH signature of `message` (bytes).

    `key_path` is a private key, or a public key whose private half is held by
    ssh-agent. An encrypted key with no agent asks for its passphrase on the
    terminal and fails when there is none.
    """
    if not os.path.isfile(key_path):
        raise ValueError(f"signing key {key_path}: no such file")
    exe = _ssh_keygen()
    with tempfile.TemporaryDirectory(prefix="scopekeeper-") as tmp:
        data = os.path.join(tmp, "entry")
        with open(data, "wb") as fh:
            fh.write(message)
        # stdin is closed so that a command's piped input is never read as a passphrase
        done = subprocess.run([exe, "-Y", "sign", "-f", os.path.abspath(key_path), "-n", NAMESPACE, data],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with open(data + ".sig", "r", encoding="ascii") as fh:
                signature = fh.read()
        except OSError:
            signature = ""
        if done.returncode != 0 or not signature:
            raise ValueError(f"signing with {key_path} failed: {_last_line(done.stderr)} "
                             "(an encrypted key needs ssh-agent or a terminal to ask for its passphrase)")
        return signature


def check(allowed_signers, actor, signature, message):
    """None if `signature` over `message` was made by a key listed for `actor`, else why not."""
    try:
        check_actor(actor)
    except ValueError as e:
        return str(e)
    if not isinstance(signature, str) or not signature.isascii():
        return "signature is not text in the OpenSSH format"
    exe = _ssh_keygen()
    with tempfile.TemporaryDirectory(prefix="scopekeeper-") as tmp:
        sig = os.path.join(tmp, "entry.sig")
        with open(sig, "w", encoding="ascii", newline="\n") as fh:
            fh.write(signature)
        done = subprocess.run([exe, "-Y", "verify", "-f", os.path.abspath(allowed_signers), "-I", actor,
                               "-n", NAMESPACE, "-s", sig], input=message,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if done.returncode == 0:
        return None
    return f"signature does not match a key listed for {actor!r} ({_last_line(done.stderr.strip() or done.stdout)})"


def _last_line(raw):
    lines = [ln.strip() for ln in raw.decode("utf-8", "replace").splitlines() if ln.strip()]
    text = lines[-1] if lines else "no message from ssh-keygen"
    return "".join(c if c.isprintable() else "?" for c in text)[:200]
