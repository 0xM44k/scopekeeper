"""Find the targets in a command line and say which parts cannot be checked.

Only the arguments, and the target list and settings files they name, are read;
`tools.py` adds rules for common network tools. Text that looks
like it names a machine but cannot be turned into one address, network or
hostname is reported as a problem, so the command is refused rather than run
with that part unchecked. A single word with no dot is not recognised.
"""
from __future__ import annotations

import hashlib
import re

from . import settings
from .scope import NOT_TLD_EXT, normalise_target
from .tools import tool_checks

# These always name a file of targets.
LIST_FLAGS = {"-il", "--target-file", "--targets-file", "--input-list"}
# These often do, but also mean "listen", "login name" or curl's -L.
MAYBE_LIST_FLAGS = {"-l", "-list", "--list"}
CIDR = re.compile(r"[0-9a-fA-F:.\[\]]+/\d{1,3}")
IP_LIKE = re.compile(r"^[0-9a-f:.\[\]]+(/\d{1,3})?(:\d+)?$", re.I)
OCTETS = re.compile(r"^[\d*\-]+(\.[\d*\-]+){3}(/\d+)?(:\d+)?$")
OCTET_LIST = re.compile(r"^[\d*\-,]+(\.[\d*\-,]+){3}(/\d+)?$")
IPV6_LIKE = re.compile(r"^(?=.*(::|(:.*){5}))[0-9a-f:.*\-\[\]%/]+$", re.I)
MAC = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "cmd", "powershell", "pwsh"}
SHELL_STRING = re.compile(r"^(-[a-z]*c|/c|/k|-command|-encodedcommand|-enc)$", re.I)
NUMBER = re.compile(r"0x[0-9a-f]+|\d+", re.I)
# Flags whose value is usually a number, so `--timeout 10.5` is not read as an address.
NUMERIC_FLAG = re.compile(r"time|rate|delay|wait|sleep|interval|version|retr|tls|ssl|http|ratio|threshold|score|jitter", re.I)


def _short_address(s):
    """True for the shortened and hexadecimal IPv4 forms that C resolvers accept,
    such as `10.1` (10.0.0.1), `192.168.257` (192.168.1.1) or `0x08.8.8.8`.
    A first part of zero names no remote machine, so `0.5` is left alone."""
    if s.count(":") == 1:
        s = s.split(":")[0]
    parts = s.split(".")
    if not 2 <= len(parts) <= 4 or not all(NUMBER.fullmatch(p) for p in parts):
        return False
    try:
        nums = [int(p, 16) if p[:2].lower() == "0x" else int(p, 8) if p.startswith("0") else int(p) for p in parts]
    except ValueError:                                 # e.g. 09: not octal, but still ambiguous
        nums = [int(p, 10) for p in parts]
    hexed = any(p[:2].lower() == "0x" for p in parts)
    if len(parts) == 4 and not hexed:
        return False                                   # full dotted quads are checked as addresses
    last_limit = 256 ** (5 - len(parts))
    return nums[0] != 0 and all(n < 256 for n in nums[:-1]) and nums[-1] < last_limit


def _looks_like_address(s):
    """True for text that probably names a machine but could not be parsed."""
    if MAC.match(s):
        return False
    if OCTETS.match(s) or (IPV6_LIKE.match(s) and re.search(r"[0-9a-f]", s, re.I)):
        return True
    if s.isascii() and s.isdigit():
        return 2 ** 24 <= int(s) < 2 ** 32          # an IPv4 address written as one number
    return bool(re.fullmatch(r"0x[0-9a-f]{7,8}", s, re.I)) or s.lower() == "localhost"


def _classify(text):
    """('target', text), ('problem', text) or None for one candidate string."""
    if "://" in text:
        authority = re.split(r"[/?#]", text.split("://", 1)[1], maxsplit=1)[0]
        if "\\" in authority:                           # programs disagree on which host this names
            return "problem", text
        return "target", text
    if text.startswith(("//", "\\\\")):               # //host/share
        host = re.split(r"[\\/]", text[2:])[0]
        return ("target", host) if host else None
    if text.startswith(("/", "./", "../", "~", ".\\", "..\\")):
        return None
    if "/" in text:
        if CIDR.fullmatch(text):
            try:
                normalise_target(text)
                return "target", text
            except ValueError:
                pass                                   # e.g. bad.de/1 is a host and a path
        # host/path without a scheme; write local paths as ./dir/file
        head = text.split("/", 1)[0]
        if head.endswith(":") and head.count(":") == 1:      # host:/path, as scp and rsync write it
            head = head[:-1]
        got = _classify(head) if head else None
        if got:
            return got
        return ("problem", text) if OCTETS.match(text) else None
    base = text
    if base.count(":") == 1 and IP_LIKE.match(base) is None:
        base = base.split(":")[0]
    try:
        kind, _ = normalise_target(base)
    except ValueError:
        return ("problem", text) if _looks_like_address(base) else None
    if kind == "host" and base.rstrip(".").rsplit(".", 1)[-1].lower() in NOT_TLD_EXT:
        return None
    return "target", text


def _values(tok):
    """The parts of one argv token that could hold a target."""
    if not tok.startswith("-"):
        key, sep, value = tok.partition("=")
        if sep and re.fullmatch(r"[A-Za-z_][\w.-]*", key):   # KEY=value, e.g. ProxyJump=host
            return [value]
        return [tok]
    if "=" in tok:
        return [tok.split("=", 1)[1]]
    if not tok.startswith("--") and len(tok) > 2:     # attached value, e.g. -hdb.example.com
        rest = tok[2:]
        got = _classify(rest)
        return [rest] if got and got[0] == "target" else []
    return []


def _scan(value):
    """(targets, unparsed) found in one value."""
    if "@" in value and "://" not in value:
        value = value.rsplit("@", 1)[1]
    if OCTET_LIST.match(value) and "," in value:
        return [], [value]
    targets, unparsed = [], []
    for piece in value.split(","):
        for part in _split_mapping(piece):
            got = _classify(part) if part else None
            if got:
                (targets if got[0] == "target" else unparsed).append(got[1])
    return targets, unparsed


def _split_mapping(piece):
    """The hosts in `host:port:address` forms such as curl's --resolve and
    --connect-to. Anything else is returned whole."""
    if piece.count(":") < 2 or "/" in piece or MAC.match(piece) or IPV6_LIKE.match(piece):
        return [piece]
    try:
        normalise_target(piece)                        # a real IPv6 address or [v6]:port
        return [piece]
    except ValueError:
        pass
    parts = re.findall(r"\[[^\]]*\]|[^:\[\]]+", piece.lstrip("+-"))
    return [p for p in parts if not p.isdigit() or int(p) >= 2 ** 24]


def _runs_shell_string(argv):
    """True when a shell is given a command as text, e.g. `sudo bash -c "..."`."""
    for i, tok in enumerate(argv):
        name = re.split(r"[\\/]", tok)[-1].lower().removesuffix(".exe")
        if name in SHELLS and any(SHELL_STRING.match(a) for a in argv[i + 1:]):
            return True
    return False


def _in_quoted(value):
    """URLs and addresses inside an argument that contains spaces. Bare hostnames
    are not picked out, because code and header text are full of dotted words."""
    found = []
    for part in re.split(r"[\s'\";|&()<>]+", value):
        targets, unparsed = _scan(part)
        found.extend(unparsed)
        for t in targets:
            if "://" in t or IP_LIKE.match(t) or "@" in part:
                found.append(t)
    return found


def extract_targets(argv, read_file=None, files=None, nested=False):
    """Returns (targets, problems). `problems` are reasons the command cannot be verified.

    Each file that is read is added to `files` as {"path", "sha256"}, so the caller
    can record it and check that it has not changed. `nested` is used for the
    arguments a settings file adds: those may not name further settings files.
    """
    targets, problems = [], []
    files = [] if files is None else files
    injected, read_file = read_file, read_file or (lambda path: _read_lines(path, files))
    extra = tool_checks(argv, read_settings=not nested)
    files.extend(extra["files"])
    pending = None                                    # list flag waiting for its file name
    previous = ""                                     # the argument before the current one
    if _runs_shell_string(argv):
        problems.append("a command passed to a shell as text cannot be checked; run the program directly")

    def load(path, required):
        try:
            targets.extend(read_file(path))
            return True
        except settings.Refused as e:
            problems.append(f"target list {path!r} {e}")
            return True
        except (OSError, UnicodeDecodeError) as e:
            if required:
                problems.append(f"cannot read target list {path!r}: {getattr(e, 'strerror', None) or 'not a text file'}")
            return False

    for position, tok in enumerate(argv[1:], 1):
        if position in extra["consumed"]:             # the name of a settings file that was read
            previous, pending = tok, None
            continue
        low = tok.lower()
        flag_name = tok.split("=", 1)[0] if tok.startswith("-") else previous if previous.startswith("-") else ""
        previous = "" if "=" in tok else tok
        if re.fullmatch(r"--?ir(=.*|\d+)?", low):
            problems.append("random target selection (-iR) cannot be checked against a scope")
            pending = None
            continue
        if pending:
            required, pending = pending == "required", None
            if load(tok, required) or required:
                continue
        if low in LIST_FLAGS or low in MAYBE_LIST_FLAGS:
            pending = "required" if low in LIST_FLAGS else "maybe"
            continue
        flag, sep, value = tok.partition("=")
        if sep and (flag.lower() in LIST_FLAGS or flag.lower() in MAYBE_LIST_FLAGS):
            required = flag.lower() in LIST_FLAGS
            if load(value, required) or required:
                continue
        if tok.startswith("-iL") and len(tok) > 3:
            load(tok[3:], True)
            continue
        for value in _values(tok):
            if re.search(r"\s", value.strip()):
                found = _in_quoted(value)
                if found:
                    problems.append(f"cannot check {', '.join(found)} inside the quoted argument {value!r}; pass each target as its own argument")
                continue
            found, unparsed = _scan(value.strip())
            targets.extend(found)
            problems.extend(f"cannot check {u!r}: use one address, CIDR or hostname per target" for u in unparsed)
            if not NUMERIC_FLAG.search(flag_name):
                for part in value.rsplit("@", 1)[-1].split(","):
                    head = part.strip().split("/", 1)[0]
                    if _short_address(head) and part.strip() not in found + unparsed:
                        problems.append(f"cannot check {part.strip()!r}: it can be read as a shortened IPv4 address; write all four numbers")
    if pending == "required":
        problems.append("a target list flag has no file name")
    problems.extend(extra["problems"])
    for path in extra["lists"]:
        load(path, True)
    for label, text in extra["machines"]:
        found, unparsed = _scan(text)
        targets.extend(found)
        problems.extend(f"cannot check {u!r}: use one address, CIDR or hostname per target" for u in unparsed)
        if not found and not unparsed:
            problems.append(f"cannot check the machine {text!r} given to {label}: write a full hostname or an IP address")
    problems.extend(f"cannot check {word!r}: the scan would cover the whole network around that name; give the network as a CIDR"
                    for word in extra["networks"])
    for label, words in extra["commands"]:
        found, trouble = extract_targets(words, injected, files, nested=True)
        targets.extend(found)
        problems.extend(f"{label}: {t}" for t in trouble)
    return list(dict.fromkeys(targets)), list(dict.fromkeys(problems))


def _read_lines(path, files):
    data = settings.read_bytes(path)
    record = {"path": path, "sha256": hashlib.sha256(data).hexdigest()}
    if record not in files:
        files.append(record)
    return [word for line in data.decode("utf-8-sig").splitlines() for word in line.split("#", 1)[0].split()]
