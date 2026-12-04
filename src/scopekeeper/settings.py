"""Read a tool's own settings file, but only when every line of it is understood.

A settings file can add targets or send a connection through another machine.
Each reader here accepts a narrow form of one tool's format and says what the
file makes the tool contact. Anything else in the file, however harmless it may
be, raises `Refused` and the command is not run: guessing how a tool would read
an unfamiliar line is how an unchecked machine gets through.
"""
from __future__ import annotations

import os
import re
import stat

MAX_BYTES = 1 << 20


class Refused(Exception):
    """The file cannot be relied on; the message says why."""


def read_bytes(path):
    """The content of an ordinary file. Pipes and device files are refused: reading one
    consumes it, so the tool would not see what was checked."""
    if path != os.devnull:
        if os.path.abspath(path).startswith(("/dev/stdin", "/dev/fd/", "/proc/")):
            raise Refused("is a stream of the running process, so what the tool reads cannot be known")
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise Refused("is not an ordinary file")
    with open(path, "rb") as fh:
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise Refused("is larger than 1 MiB")
    return data


def _lines(data):
    """(number, text) for each line, refusing bytes that tools may split or decode differently."""
    for number, raw in enumerate(data.split(b"\n"), 1):
        raw = raw[:-1] if raw.endswith(b"\r") else raw
        if any(b != 9 and not 32 <= b <= 126 for b in raw):
            raise Refused(f"line {number} holds a character other than plain printable ASCII")
        yield number, raw.decode("ascii")


# --- nmap --resume -------------------------------------------------------------------------------

_NMAP_ENTITIES = {"&lt;": "<", "&gt;": ">", "&amp;": "&", "&quot;": '"', "&apos;": "'", "&#45;": "-"}
_NMAP_ENTITY = re.compile("|".join(map(re.escape, _NMAP_ENTITIES)))
_C_SPACE = " \t\n\v\f\r"
NMAP_LINE_LIMIT = 4096 - 32


def nmap_resume_words(data):
    """The arguments nmap itself reads back from a saved scan when run as `nmap --resume FILE`.

    This follows nmap's gather_logfile_resumption_state: the file loses its last byte and
    ends at the first NUL, the command is what follows the first " as: " and the program
    name, it must end with a newline, and a trailing "-->" (an XML comment) is cut off
    after the XML entities are decoded. The words are split the way nmap's arg_parse does.
    Whatever nmap would stop on, or read differently from here, raises `Refused`."""
    if len(data) < 20:
        raise Refused("is too short for nmap to resume from")
    data = data[:-1].split(b"\0", 1)[0]
    start = data.find(b" as: ")
    head = data[start:data.find(b"\n", start)] if start >= 0 else b""
    if any(b not in (9, 13) and not 32 <= b <= 126 for b in head):
        raise Refused("holds a character other than plain printable ASCII in its command line")
    text = data.decode("ascii", "replace")
    at = text.find(" as: ")
    if at < 0:
        raise Refused("is not an nmap output file (no ' as: ' line)")
    p = at + 5
    while p < len(text) and text[p] not in _C_SPACE:
        if text[p] in "\"'":
            p = text.find(text[p], p + 1)
            if p < 0:
                raise Refused("has an unclosed quote in the program name")
        elif text[p:p + 6].lower() == "&quot;":
            p = text.find("&quot;", p + 1)
            while p >= 0 and text[p:p + 6].lower() != "&quot;":
                p = text.find("&", p + 1)
            if p < 0:
                raise Refused("has an unclosed quote in the program name")
            p += 5
        p += 1
    if p >= len(text):
        raise Refused("has no command after the program name")
    p += 1
    if p >= len(text) or text[p] == "\n":
        raise Refused("has no command after the program name")
    q = text.find("\n", p)
    if q < 0 or q - p >= NMAP_LINE_LIMIT:
        raise Refused("has no complete command line that fits nmap's limit")
    line = "nmap --append-output " + text[p:q]
    cut = line.find("-->")
    if cut >= 0:
        line = line[:cut]
        line = _nmap_unescape(line)
    return _nmap_arg_parse(line)


def _nmap_unescape(text):
    """Decode the entities nmap itself writes into the saved command: the five named ones and
    `&#45;` (the second hyphen of "--", which a comment may not hold). nmap decodes any other
    or unfinished entity in ways that depend on what stands before it, so a stray `&` is refused."""
    if "&" in _NMAP_ENTITY.sub("", text):
        raise Refused("holds an XML entity that nmap does not decode in a way that can be relied on")
    return _NMAP_ENTITY.sub(lambda m: _NMAP_ENTITIES[m.group(0)], text)


def _nmap_arg_parse(line, limit=254):
    """nmap's arg_parse: split on white space, with "..." and '...' quoting and no escapes."""
    words, i = [], 0
    while i < len(line):
        while i < len(line) and line[i] in _C_SPACE:
            i += 1
        if i >= len(line):
            break
        if line[i] in "\"'":
            i += 1
            j = line.find(line[i - 1], i)
            if j < 0:
                raise Refused("has an unclosed quote in the saved command")
        else:
            j = i + 1
            while j < len(line) and line[j] not in _C_SPACE:
                j += 1
        if len(words) >= limit:
            raise Refused("saves more arguments than nmap reads back")
        words.append(line[i:j])
        i = j + 1
    return words


# --- curl ----------------------------------------------------------------------------------------

CURL_FLAGS = frozenset("""anyauth basic compressed digest fail fail-with-body get globoff head http1.1 http2 include
insecure ipv4 ipv6 location no-keepalive no-progress-meter path-as-is remote-name show-error silent tlsv1.2 tlsv1.3
verbose""".split())
# options that take a value; those naming a machine are checked by the same rules as on the command line
CURL_VALUES = frozenset("""cacert cert connect-timeout connect-to cookie cookie-jar data data-binary data-raw
data-urlencode dns-servers doh-url dump-header form header key limit-rate max-redirs max-time output preproxy proxy
proxy1.0 range referer request resolve retry retry-delay socks4 socks4a socks5 socks5-hostname url user user-agent
write-out""".split())


def curl_words(data):
    """The command-line words that say the same as a curl `--config` file."""
    words = []
    for number, line in _lines(data):
        text = line.strip(" \t")
        if not text or text.startswith("#"):
            continue
        m = re.fullmatch(r"(--)?([a-z0-9][a-z0-9.-]*)(.*)", text)
        if not m:
            raise Refused(f"line {number}: write each setting with its long option name")
        dashed, name, rest = m.group(1), m.group(2), m.group(3)
        if name in CURL_FLAGS:
            if rest:
                raise Refused(f"line {number}: `{name}` takes no value")
            words.append("--" + name)
            continue
        if name not in CURL_VALUES:
            raise Refused(f"line {number}: `{name}` is not a setting scopekeeper understands")
        # without dashes the name may be followed by = or :, with dashes only by white space
        sep = r"[ \t]+" if dashed else r"(?:[ \t]*[=:][ \t]*|[ \t]+)"
        v = re.fullmatch(sep + r'(?:"([^"\\]*)"|([^ \t"\'#\\=:-][^ \t"\'#\\]*))', rest)
        if not v:
            raise Refused(f"line {number}: give `{name}` one value, in double quotes if it holds spaces, with no backslashes")
        value = v.group(1) if v.group(1) is not None else v.group(2)
        if not value:
            raise Refused(f"line {number}: `{name}` has an empty value")
        words.extend(["--" + name, value])
    return words


# --- wget ----------------------------------------------------------------------------------------

# Start-up file commands that cannot add an address or a proxy.
WGET_SAFE = frozenset("""adjustextension checkcertificate connecttimeout contentdisposition continue cookies
dirprefix dnstimeout httpsonly inet4only inet6only keepsessioncookies limitrate logfile maxredirect noclobber
outputdocument quiet quota randomwait readtimeout retryconnrefused robots secureprotocol serverresponse showprogress
timeout timestamping tries useragent verbose wait waitretry""".split())


def wget_setting(text, where="this setting"):
    """Accept one `name=value` start-up command, as given to -e or written in a wgetrc file."""
    m = re.fullmatch(r"[ \t]*([A-Za-z0-9_-]+)[ \t]*=[ \t]*(.*?)[ \t]*", text)
    if not m:
        raise Refused(f"{where}: not in the form name = value")
    if m.group(1).lower().replace("_", "").replace("-", "") not in WGET_SAFE:
        raise Refused(f"{where}: `{m.group(1)}` is not a setting known to leave the targets unchanged")


def wget_file(data):
    for number, line in _lines(data):
        text = line.strip(" \t")
        if text and not text.startswith("#"):
            wget_setting(text, f"line {number}")


# --- masscan -------------------------------------------------------------------------------------

MASSCAN_TARGETS = frozenset(("range", "ranges", "ip"))
MASSCAN_SAFE = frozenset("""banners exclude openonly outputfilename outputformat port ports rate retries seed
wait""".split())


def masscan_targets(data):
    """The addresses a masscan `-c` file asks to scan."""
    targets = []
    for number, line in _lines(data):
        text = line.strip(" \t")
        if not text or text.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9_-]+)[ \t]*=[ \t]*([^#]*?)", text)
        if not m:
            raise Refused(f"line {number}: not in the form name = value")
        key = m.group(1).lower().replace("_", "").replace("-", "")
        if key in MASSCAN_TARGETS:
            parts = [p.strip() for p in m.group(2).split(",")]
            if not all(parts) or any(" " in p or "\t" in p for p in parts):
                raise Refused(f"line {number}: separate addresses with single commas")
            targets.extend(parts)
        elif key not in MASSCAN_SAFE:
            raise Refused(f"line {number}: `{m.group(1)}` is not a setting scopekeeper understands")
    return targets


# --- dig -----------------------------------------------------------------------------------------

def dig_lines(data):
    """The arguments of each query in a dig `-f` batch file.

    dig skips empty lines and lines starting with # or ; only before its first
    query. After that a comment line is run like any other (dig 9.18 looks up its
    words), so it is read as one here too.
    """
    queries = []
    for number, line in _lines(data):
        if not queries and (not line or line.startswith(("#", ";"))):
            continue
        words = line.split()
        if len(line) > 500 or len(words) > 30:
            raise Refused(f"line {number} is too long to be sure how dig splits it")
        if words:
            queries.append(words)
    return queries


# --- OpenSSH ---------------------------------------------------------------------------------------

# Keywords that do not change which machine is contacted and run nothing.
SSH_SAFE = frozenset("""addkeystoagent addressfamily batchmode checkhostip ciphers compression connectionattempts
connecttimeout forwardagent forwardx11 globalknownhostsfile hashknownhosts hostkeyalgorithms hostkeyalias
identitiesonly identityfile kbdinteractiveauthentication kexalgorithms loglevel macs numberofpasswordprompts
passwordauthentication port preferredauthentications pubkeyacceptedalgorithms pubkeyacceptedkeytypes
pubkeyauthentication requesttty serveralivecountmax serveraliveinterval stricthostkeychecking tcpkeepalive
updatehostkeys user userknownhostsfile visualhostkey""".split())


class SshConfig:
    """The `HostName` and `ProxyJump` an ssh `-F` file gives each destination."""

    def __init__(self, data):
        self.blocks = [(None, {})]                      # (Host patterns, settings); None applies to all
        for number, line in _lines(data):
            text = line.strip(" \t")
            if not text or text.startswith("#"):
                continue
            m = re.fullmatch(r"([A-Za-z0-9]+)(?:[ \t]*=[ \t]*|[ \t]+)(.+)", text)
            if not m:
                raise Refused(f"line {number}: not in the form Keyword value")
            keyword, value = m.group(1).lower(), m.group(2)
            if len(value) > 1 and value[0] == value[-1] == '"' and '"' not in value[1:-1]:
                value = value[1:-1]
            if '"' in value or "'" in value or "#" in value:
                raise Refused(f"line {number}: quoting or a trailing comment that may be read differently")
            if keyword == "host":
                patterns = value.split()
                if not patterns or not all(re.fullmatch(r"!?[A-Za-z0-9*?._:-]+", p) for p in patterns):
                    raise Refused(f"line {number}: a Host pattern scopekeeper does not understand")
                self.blocks.append((patterns, {}))
            elif keyword in ("hostname", "proxyjump"):
                if not re.fullmatch(r"[A-Za-z0-9._:@,/\[\]-]+", value):
                    raise Refused(f"line {number}: `{m.group(1)}` holds a space, a %-token or another character "
                                  "scopekeeper does not expand")
                self.blocks[-1][1].setdefault(keyword, value)
            elif keyword not in SSH_SAFE:
                raise Refused(f"line {number}: `{m.group(1)}` is not a keyword scopekeeper understands")

    def get(self, host, keyword):
        """The first value obtained for `host`, which is the one ssh uses."""
        for patterns, settings in self.blocks:
            if keyword in settings and (patterns is None or self._applies(patterns, host)):
                return settings[keyword]
        return None

    @staticmethod
    def _applies(patterns, host):
        def decide(fold):
            wanted = False
            for pattern in patterns:
                negated = pattern.startswith("!")
                body = fold(pattern[1:] if negated else pattern)
                regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in body)
                if re.fullmatch(regex, fold(host)):
                    if negated:
                        return False
                    wanted = True
            return wanted

        exact = decide(str)
        if exact != decide(str.lower):
            raise Refused(f"whether a Host line applies to {host!r} depends on letter case; write both in lower case")
        return exact


def ssh_host(text, port_allowed):
    """The host in `[user@]host`, `[user@]host:port` or `ssh://[user@]host[:port]`."""
    if text.lower().startswith("ssh://"):
        text, port_allowed = text[6:].split("/", 1)[0], True
    text = text.rsplit("@", 1)[-1]
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")]
    if port_allowed and text.count(":") == 1:
        return text.split(":", 1)[0]
    return text
