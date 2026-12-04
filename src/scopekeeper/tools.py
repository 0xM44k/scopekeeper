"""Argument rules for common network tools.

Reading a command line word by word misses what some tools do with it: options
that fetch more targets from a file or a start-up setting, options whose value is
always a machine (even a one-word name), and scanners that turn `name/24` into
256 addresses. The rules here cover the tools in `TOOLS` and nothing else. An
option that is not listed is treated as before.

Some settings files can be followed (see `settings.py`): curl -K, wget --config
and -e, masscan -c, dig -f and the -F file of ssh, scp and sftp.
"""
from __future__ import annotations

import hashlib
import os
import re
import shlex
from dataclasses import dataclass, field

from . import settings

# Programs that run another program named later on the same line.
WRAPPERS = {"sudo", "doas", "env", "timeout", "nice", "ionice", "nohup", "time", "stdbuf", "setsid", "unbuffer",
            "flock", "watch", "xargs", "strace", "ltrace", "proxychains", "proxychains4", "torsocks",
            "firejail", "unshare", "nsenter", "runuser", "chroot", "ip"}


@dataclass
class Tool:
    value_short: str = ""        # one-letter options that take a value
    flag_short: str = ""         # one-letter options that do not
    flag_long: str = ""          # long options that do not take a value
    bundles: bool = True         # `-ab` means `-a -b`
    refuse: dict = field(default_factory=dict)     # option -> why the command cannot be checked
    lists: tuple = ()            # options whose value is a file of targets
    hosts: tuple = ()            # options whose value is always a machine
    positional: str = ""         # plain words that must name machines: "all", "first" or "remote" (host:path)
    expands: bool = False        # `name/24` scans the whole network around the name
    commands: tuple = ()         # long options whose value is itself a command
    value_long: str = ""         # long options that take a value and also begin a flag's name


_CONFIG = "reads further settings or targets from a file"
_SSH_CONFIG = "reads a configuration file that can send the connection elsewhere"

_CURL_LONG = """anyauth append basic ca-native cert-status compressed compressed-ssh create-dirs crlf digest disable
disable-eprt disable-epsv disallow-username-in-url doh-cert-status doh-insecure fail fail-early fail-with-body
false-start form-escape ftp-create-dirs ftp-pasv ftp-pret ftp-skip-pasv-ip ftp-ssl-ccc ftp-ssl-control
ftp-ssl-reqd get globoff haproxy-protocol head help http0.9 http1.0 http1.1 http2 http2-prior-knowledge http3
http3-only ignore-content-length include insecure ipv4 ipv6 junk-session-cookies list-only location
location-trusted mail-rcpt-allowfails manual metalink negotiate netrc netrc-optional next no-alpn no-buffer
no-clobber no-keepalive no-npn no-progress-meter no-sessionid ntlm ntlm-wb parallel parallel-immediate
path-as-is post301 post302 post303 progress-bar proxy-anyauth proxy-basic proxy-ca-native proxy-digest
proxy-http2 proxy-insecure proxy-negotiate proxy-ntlm proxy-ssl-allow-beast proxy-ssl-auto-client-cert
proxy-tlsv1 proxytunnel raw remote-header-name remote-name remote-name-all remote-time remove-on-error
retry-all-errors retry-connrefused sasl-ir show-error silent socks5-basic socks5-gssapi-nec ssl ssl-allow-beast
ssl-auto-client-cert ssl-no-revoke ssl-reqd ssl-revoke-best-effort sslv2 sslv3 styled-output
suppress-connect-headers tcp-fastopen tcp-nodelay test-event tftp-no-options tlsv1 tlsv1.0 tlsv1.1 tlsv1.2
tlsv1.3 tr-encoding trace-ids trace-time use-ascii verbose version xattr"""

_WGET_LONG = """adjust-extension ask-password auth-no-challenge background backup-converted backups cache check-certificate
clobber content-disposition content-on-error continue convert-file-only convert-links cookies debug delete-after
directories dns-cache dont-remove-listing follow-ftp force-directories force-html ftps-clear-data-connection
ftps-fallback-to-ftp ftps-implicit ftps-resume-ssl glob help host-directories hsts html-extension htmlify
http-keep-alive https-only if-modified-since ignore-case ignore-length inet4-only inet6-only iri keep-badhash
keep-session-cookies mirror netrc no-cache no-check-certificate no-clobber no-config no-cookies no-directories
no-dns-cache no-glob no-host-directories no-hsts no-http-keep-alive no-if-modified-since no-iri no-netrc
no-parent no-passive-ftp no-proxy no-remove-listing no-use-server-timestamps no-verbose no-warc-compression
no-warc-digests no-warc-keep-log page-requisites parent passive-ftp preserve-permissions protocol-directories
proxy quiet random-wait recursive relative remove-listing retr-symlinks retry-connrefused retry-on-host-error
save-headers server-response show-progress span-hosts spider strict-comments timestamping trust-server-names
unlink use-server-timestamps verbose version warc-cdx warc-compression warc-digests warc-keep-log xattr"""

_NMAP_LONG = """4 I P adler32 allports append-output badsum debug defeat-icmp-ratelimit defeat-rst-ratelimit
deprecated-xml-osclass disable-arp-ping discovery-ignore-rst f ff fuzzy help iflist l log-errors no-stylesheet
nogcc noninteractive open osscan-guess osscan-limit packet-trace privileged q randomize-hosts reason
release-memory resolve-all s script-trace script-updatedb send-eth send-ip system-dns thc traceroute unique
unprivileged verbose version-all version-light version-trace vv w webxml y yoloscan"""

_SSH = Tool(value_short="BbcDEeFIiJLlmOoPpQRSWw", flag_short="46AaCfGgKkMNnqsTtVvXxYy",
            refuse={"-F": _SSH_CONFIG}, hosts=("-J", "-W"), positional="first")

TOOLS = {
    "curl": Tool(value_short="AbcCdDeEFhHKmoPQrtTuUwxXyYz", flag_short="012346aBfgGiIjJklLMnNOpqRsSvVZ#:",
                 flag_long=_CURL_LONG, positional="all",
                 value_long="cert form mail-rcpt no proxy retry socks5 trace",
                 refuse={"-K": _CONFIG, "--config": _CONFIG,
                         "--expand-url": "builds the address from a variable or a file"},
                 hosts=("-x", "--proxy", "--preproxy", "--proxy1.0", "--socks4", "--socks4a", "--socks5",
                        "--socks5-hostname", "--url", "--doh-url", "--dns-servers")),
    "wget": Tool(value_short="aABDeiIloOPQRtTUwX", flag_short="46cdEFhHkKLmNpqrSvVxb", flag_long=_WGET_LONG,
                 positional="all", lists=("-i", "--input-file"), value_long="no",
                 refuse={"--config": _CONFIG, "--input-metalink": _CONFIG,
                         "-e": "sets start-up file commands, which can add targets or a proxy",
                         "--execute": "sets start-up file commands, which can add targets or a proxy"}),
    "nmap": Tool(bundles=False, flag_long=_NMAP_LONG, positional="all", expands=True, lists=("-iL", "-i"), value_long="script",
                 refuse={"--resume": "resumes a saved scan, which is only read as the whole command `nmap --resume FILE`"},
                 hosts=("-b", "-sI", "--dns-servers", "--proxies")),
    "masscan": Tool(bundles=False, expands=True, lists=("-iL", "--includefile"),
                    flag_long="banners echo offline open open-only ping randomize-hosts",
                    refuse={"-c": _CONFIG, "--conf": _CONFIG, "--resume": _CONFIG}),
    "zmap": Tool(value_short="Cw", expands=True, lists=("-w", "--whitelist-file", "--allowlist-file"),
                 refuse={"-C": _CONFIG, "--config": _CONFIG}),
    "fping": Tool(value_short="bBcCfHiIkOpQrStx", flag_short="46aAdDeghlmMnNoqRsuv", positional="all",
                  expands=True, lists=("-f", "--file"),
                  flag_long="ipv4 ipv6 alive addr generate all dontfrag random rdns timestamp elapsed name "
                            "netdata outage quiet stats unreach loop version"),
    "ping": Tool(value_short="ceiIlmMpQsStwWFNT", flag_short="46aAbBCdDfhHLnOqRrUvV", positional="all"),
    "traceroute": Tool(value_short="fgimNptlwqsz", flag_short="46dFITnreAUDV", positional="first",
                       flag_long="as-path-lookups back dccp debug dont-fragment extensions help icmp mtu tcp udp "
                                 "version",
                       hosts=("-g", "--gateway")),
    "nc": Tool(value_short="IiMmOPpqsTVWwXx", flag_short="46bCDdFhklNnrStUuvZz", hosts=("-x",), positional="first"),
    "ncat": Tool(value_short="ipswxmgGqecX", flag_short="46ChklnutUvz", hosts=("--proxy",), positional="first",
                 flag_long="append-output broker chat crlf help keep-open listen no-shutdown nodns recv-only "
                           "sctp send-only ssl-verify talk telnet test udp unixsock verbose version vsock"),
    "ssh": _SSH,
    "scp": Tool(value_short="cDFiJlMoPSX", flag_short="346ABCOpqRrsTv", refuse={"-F": _SSH_CONFIG}, hosts=("-J",),
                positional="remote"),
    "sftp": Tool(value_short="BbcDFiJloPRSsX", flag_short="46AaCfNpqrv", refuse={"-F": _SSH_CONFIG}, hosts=("-J",),
                 positional="first"),
    "rsync": Tool(value_short="eBfMT", flag_short="046abcCdDEghHiIJkKlLmnNOopPqrRStuUvWxXyz", positional="remote",
                  commands=("--rsh",)),
    "telnet": Tool(value_short="beklnSX", flag_short="468EFKLVacdfrx", positional="first",
                   flag_long="binary-output debug encrypt help ipv4 ipv6 login no-escape no-rc rlogin usage "
                             "version"),
    "dig": Tool(value_short="bcfkpqtxy", flag_short="46dhimnruv", bundles=True, positional="all", hosts=("-q",),
                refuse={"-f": "reads queries from a batch file"}),
    "hydra": Tool(value_short="lLpPCeMotTmwWsxIcb", flag_short="46dFfKOqRSuVv", lists=("-M",)),
    "nikto": Tool(refuse={"-config": _CONFIG}),
    "sqlmap": Tool(value_short="mcrlgxdup", flag_short="hv", lists=("-m",), refuse={"-c": _CONFIG, "-r": "reads the request, and its host, from a file",
                                          "-l": "reads targets from a proxy log", "-g": "takes targets from a search engine",
                                          "-x": "reads targets from a sitemap"}),
    "whatweb": Tool(value_short="iaU", flag_short="qv", lists=("-i", "--input-file")),
    "testssl": Tool(refuse={"--file": "reads whole test command lines from a file",
                            "-iL": "reads whole test command lines from a file"}),
    # only the options that name a machine; everything else is read as before
    "openssl": Tool(bundles=False, hosts=("-connect", "-proxy", "-host")),
    "hping3": Tool(value_short="a", hosts=("-a", "--spoof")),
    "subfinder": Tool(lists=("-dL",)),
    "amass": Tool(lists=("-df",), refuse={"-config": _CONFIG}),
}
TOOLS["testssl.sh"] = TOOLS["testssl"]

# Other names the same programs are installed under. They get the same rules. A copy or link under
# any further name is only read word by word.
ALIASES = {
    "netcat": "nc", "nc.openbsd": "nc", "netcat.openbsd": "nc", "nc.traditional": "nc", "netcat.traditional": "nc",
    "slogin": "ssh",
    "traceroute6": "traceroute", "traceroute.db": "traceroute", "traceroute6.db": "traceroute",
    "inetutils-traceroute": "traceroute",
    "ping4": "ping", "ping6": "ping", "inetutils-ping": "ping",
    "fping6": "fping",
    "inetutils-telnet": "telnet", "telnet.netkit": "telnet",
}

# Programs in front of a tool that leave its working directory and view of the files unchanged,
# and the options of theirs that do too. A settings file is only read behind these.
SAME_VIEW = {"sudo", "timeout", "nice", "nohup", "time", "stdbuf"}
SAME_VIEW_OPTIONS = {"-E", "-H", "-n", "-oL", "-eL", "-o0", "-e0"}
SSH_FAMILY = ("ssh", "scp", "sftp")
# (tool, option) pairs whose file or value `_read_setting` understands
READABLE = {("curl", "-K"), ("curl", "--config"), ("wget", "--config"), ("wget", "-e"), ("wget", "--execute"),
            ("masscan", "-c"), ("masscan", "--conf"), ("nmap", "--resume"), ("dig", "-f"), ("ssh", "-F"), ("scp", "-F"), ("sftp", "-F")}

# ssh -o keys whose value is a machine, and keys that start another program.
SSH_HOST_KEYS = {"hostname", "proxyjump"}
SSH_RUN_KEYS = {"proxycommand", "localcommand", "knownhostscommand", "include", "match"}
SSH_FORWARD_KEYS = {"localforward", "remoteforward"}

_DNS_WORDS = set("a aaaa afsdb any axfr caa cdnskey cds cert cname csync dname dnskey ds hinfo https ixfr key loc mx "
                 "naptr ns nsec nsec3 nsec3param openpgpkey ptr rp rrsig soa spf srv sshfp svcb tlsa txt uri zonemd "
                 "in ch hs".split())
_NMAP_FLAG = re.compile(r"-(s[ACFLMNOPSTUVWXYZn]+|P[nEPMR]|P[SAUYO][\d,TU:-]*|A|O|v+\d?|d+\d?|n|R|F|r|6|V|T[0-5]|h)")
_NMAP_ATTACHED = re.compile(r"-(p[\d,\-TUS:]+|o[NXSGA].+)")
_NUMBERS = re.compile(r"[\d,\-]+")


def program_name(token):
    name = re.split(r"[\\/]", token)[-1].lower().removesuffix(".exe")
    return ALIASES.get(name, name)


def find_tool(argv):
    """(position, name) of the known tool this command runs, or None."""
    if not argv:
        return None
    first = program_name(argv[0])
    if first in TOOLS:
        return 0, first
    if first in WRAPPERS:
        for i, tok in enumerate(argv[1:], 1):
            if program_name(tok) in TOOLS:
                return i, program_name(tok)
    return None


def _matches(name, option, tool_name):
    """Is `name`, as typed, the listed `option`?  Long options may be shortened."""
    if tool_name == "masscan":                      # masscan ignores dashes and underscores inside names
        return re.sub(r"[-_]", "", name).lower() == re.sub(r"[-_]", "", option).lower()
    if tool_name in ("nmap", "nikto", "sqlmap", "testssl", "testssl.sh", "amass", "subfinder", "openssl"):
        a, b = name.lstrip("-"), option.lstrip("-")
        # nmap also accepts a long option cut short
        return a == b or (tool_name == "nmap" and len(a) >= 4 and b.startswith(a))
    if not option.startswith("--"):
        return name == option
    return name == option or (name.startswith("--") and len(name) >= 4 and option.startswith(name))


def _is_flag(option, tool):
    """Is this long option known to take no value?  A shortened name and a `no-` form count, as the
    programs accept both.  Saying yes too often only means one more word is checked as a target."""
    typed = option.lstrip("-")
    flags = tool.flag_long.split()
    if typed in flags:
        return True
    if len(typed) < 2 or typed in tool.value_long.split():
        return False
    names = [typed, typed[3:]] if typed.startswith("no-") else [typed]
    return any(n and flag.startswith(n) for n in names for flag in flags)


def _options(args, tool, name):
    """Yields ("option", name, value, at) and ("word", text, plain, at) for a tool's arguments.
    `at` is the position in `args` of the argument holding the value or word, and
    `plain` says the word cannot be the value of the option before it."""
    i, plain, rest_are_words = 0, True, False
    while i < len(args):
        tok = args[i]
        i += 1
        if rest_are_words or tok == "-" or not tok.startswith("-"):
            yield "word", tok, plain, i - 1
            plain = True
            continue
        if tok == "--":
            rest_are_words, plain = True, True
            continue
        following = args[i] if i < len(args) else None
        if name == "masscan":
            # real masscan ignores case, dashes and underscores in long names, accepts = or :
            # before the value, and takes the value of -c written against it
            m = re.fullmatch(r"-{2,}([^=:]+)(?:([=:])(.*))?", tok, re.S)
            key = re.sub(r"[-_]", "", m.group(1)).lower() if m else ""
            long_name = {"conf": "--conf", "config": "--conf", "resume": "--resume", "includefile": "--includefile"}.get(key)
            if long_name:
                if m.group(2):
                    yield "option", long_name, m.group(3), i - 1
                else:
                    yield "option", long_name, following, i
                    i += 1
                plain = True
                continue
            if tok.startswith("-c") and len(tok) > 2:
                yield "option", "-c", tok[2:], i - 1
                plain = True
                continue
        if name in ("nmap", "masscan"):
            if name == "nmap" and (_NMAP_FLAG.fullmatch(tok) or _NMAP_ATTACHED.fullmatch(tok)):
                plain = True
                continue
            m = re.fullmatch(r"(--?iL)=?(.+)", tok)
            if m:
                yield "option", "-iL", m.group(2), i - 1
                plain = True
                continue
            if name == "nmap":
                # `-i FILE` is an old spelling of `-iL FILE`
                m = re.fullmatch(r"--?i(?![LR])=?(.+)", tok)
                if m and not _is_flag(tok, tool):
                    yield "option", "-iL", m.group(1), i - 1
                    plain = True
                    continue
                # the value may be written against the letter: -bserver, -Ddecoy,decoy
                if tok in ("-D", "--D"):
                    yield "option", "-D", following, i
                    i += 1
                    plain = True
                    continue
                m = re.fullmatch(r"--?([bD])=?(.+)", tok)
                if m and not _is_flag(tok, tool):
                    yield "option", "-" + m.group(1), m.group(2), i - 1
                    plain = True
                    continue
        typed = tok.split("=", 1)[0]
        known = [o for o in [*tool.lists, *tool.refuse, *tool.hosts, *tool.commands] if _matches(typed, o, name)]
        known.sort(key=lambda o: o != typed)         # an exact name wins over a shortened one
        if tok.startswith("--") or not tool.bundles or (known and len(typed) > 2):
            opt, sep, value = tok.partition("=")
            canonical = known[0] if known else opt
            if sep:
                yield "option", canonical, value, i - 1
                plain = True
            elif known:
                yield "option", canonical, following, i
                i += 1
                plain = True
            elif _is_flag(opt, tool):
                plain = True
            else:
                plain = False                        # unknown option: the next word may be its value
            continue
        # a bundle of one-letter options
        plain = True
        j = 1
        while j < len(tok):
            ch = tok[j]
            if name == "wget" and ch == "n" and j + 1 < len(tok):      # -nv, -nc, -nd, -nH, -np
                j += 2
                continue
            if ch in tool.value_short:
                value, at = tok[j + 1:], i - 1
                if not value:
                    value, at = following, i
                    i += 1
                yield "option", "-" + ch, value, at
                break
            if ch not in tool.flag_short:
                plain = False
                break
            j += 1


def _direct(prefix):
    """True when what stands before the tool leaves it reading the same files this process does."""
    return all(program_name(t) in SAME_VIEW or t in SAME_VIEW_OPTIONS or (not t.startswith("-") and "=" not in t)
               for t in prefix) and (not prefix or program_name(prefix[0]) in SAME_VIEW)


class _Settings:
    """What the settings files named on one command line add to it."""

    def __init__(self, name, tool, args, out, readable):
        self.name, self.tool, self.args, self.out, self.readable = name, tool, args, out, readable
        self.ssh = None                               # SshConfig once an -F file is accepted
        self.host_name = self.jump = False            # whether the command line sets them itself
        self.reported = False
        if name not in SSH_FAMILY:
            return
        # Only what stands before the first plain word is certain to be read by ssh itself;
        # later arguments may belong to the command run on the far side.
        files, early = [], True
        for kind, first, second, at in _options(args, tool, name):
            if kind != "option":
                early = False
            elif first == "-F":
                files.append((second, at, early))
            elif early and first == "-J":
                self.jump = True
            elif early and first == "-o" and second:
                key = re.match(r"\s*([A-Za-z]*)", second).group(1).lower()
                self.host_name |= key == "hostname"
                self.jump |= key == "proxyjump"
        if len(files) == 1 and readable and files[0][0] is not None and files[0][2]:
            value, at, _ = files[0]
            if self._doubtful(value, at):
                return
            data = self._load("-F", value, at)
            self.reported = data is None
            if data is not None:
                try:
                    self.ssh = settings.SshConfig(data)
                except settings.Refused as e:
                    self._problem("-F", value, e)
                    self.reported = True

    def _doubtful(self, value, at):
        """True when the option naming a file may really be the value of the option before it."""
        option_at = at if self.args[at] != value else at - 1
        before = self.args[option_at - 1] if option_at > 0 else ""
        return before.startswith("--") and len(before) > 2 and "=" not in before and not _is_flag(before, self.tool)

    def _problem(self, option, value, why):
        self.out["problems"].append(f"{self.name} {option} {value!r}: {why}; the command cannot be checked")

    def _load(self, option, path, at):
        try:
            data = settings.read_bytes(path)
        except settings.Refused as e:
            self._problem(option, path, e)
        except OSError as e:
            self._problem(option, path, f"cannot be read ({e.strerror})")
        else:
            self.out["files"].append({"path": path, "sha256": hashlib.sha256(data).hexdigest()})
            self.out["consumed"].add(at)
            return data
        return None

    def take(self, option, value, at):
        """Handle one settings option. False means it was not dealt with here."""
        name = self.name
        if not self.readable or (name, option) not in READABLE or value is None or at >= len(self.args):
            return False
        if name in SSH_FAMILY:
            # read before the other options; more than one -F file is left as unreadable
            return self.ssh is not None or self.reported
        if self._doubtful(value, at):
            return False
        if name == "nmap" and self.args != ["--resume", value]:
            # nmap only resumes when that is the whole command; with anything else it stops
            return False
        if name == "wget" and option in ("-e", "--execute"):
            try:
                settings.wget_setting(value, f"wget {option} {value!r}")
            except settings.Refused as e:
                self.out["problems"].append(f"{e}; the command cannot be checked")
            return True
        data = self._load(option, value, at)
        if data is None:
            return True
        try:
            if name == "curl":
                self.out["commands"].append((f"curl {option} {value}", ["curl", *settings.curl_words(data)]))
            elif name == "nmap":
                self.out["commands"].append((f"nmap --resume {value}", settings.nmap_resume_words(data)))
            elif name == "wget":
                settings.wget_file(data)
            elif name == "masscan":
                self.out["machines"].extend((f"masscan {option} {value}", t) for t in settings.masscan_targets(data))
            else:
                self.out["commands"].extend((f"dig -f {value} query {n}", ["dig", *words])
                                            for n, words in enumerate(settings.dig_lines(data), 1))
        except settings.Refused as e:
            self._problem(option, value, e)
        return True

    def machine(self, label, text, port_allowed=False, destination=False, depth=0):
        """Add what ssh contacts for a machine typed as `text`, following the -F file."""
        if self.ssh is None:
            self.out["machines"].append((label, text))
            return
        host = settings.ssh_host(text, port_allowed)
        try:
            name = None if destination and self.host_name else self.ssh.get(host, "hostname") or host
            jump = None if destination and self.jump else self.ssh.get(host, "proxyjump")
        except settings.Refused as e:
            self.out["problems"].append(f"{self.name} -F: {e}; the command cannot be checked")
            return
        if name is not None:
            self.out["machines"].append((label, name))
        if jump and jump.lower() != "none":
            if depth >= 5:
                self.out["problems"].append(f"{self.name} -F: ProxyJump entries lead to each other; the command cannot be checked")
                return
            for hop in jump.split(","):
                self.machine(f"{self.name} -F ProxyJump", hop, port_allowed=True, depth=depth + 1)


def tool_checks(argv, read_settings=True):
    """What the generic reading misses for this command, as a dict:
    problems, lists (target files to read), machines ((label, text) that must each
    be checkable), networks (words a scanner would expand), commands ((label, argv)
    that a settings file adds), files (settings files read, with their SHA-256)
    and consumed (positions in `argv` that name those files)."""
    out = {"problems": [], "lists": [], "machines": [], "networks": [], "commands": [], "files": [], "consumed": set()}
    found = find_tool(argv)
    if not found:
        return out
    at, name = found
    tool, args = TOOLS[name], list(argv[at + 1:])
    listening = name in ("nc", "ncat") and any(a == "--listen" or re.fullmatch(r"-[a-zA-Z0-9]*[lU][a-zA-Z0-9]*", a) for a in args)
    words, dig_closed = 0, False
    extra = _Settings(name, tool, args, out, read_settings and _direct(argv[:at]))
    for kind, first, second, index in _options(args, tool, name):
        if kind == "option":
            option, value = first, second
            dig_closed |= name == "dig" and option in ("-t", "-c")
            if option in tool.refuse:
                if extra.take(option, value, index):
                    continue
                out["problems"].append(f"{name} {option} {tool.refuse[option]}, which cannot be checked")
            elif value is None:
                continue
            elif name == "nmap" and option == "-D":
                for part in value.split(","):
                    if part and not re.fullmatch(r"ME|RND(:\d+)?|[\d.]+|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+", part):
                        out["problems"].append(f"nmap -D {part!r}: a decoy given by name is looked up and cannot be checked")
            elif option in tool.lists:
                if "://" in value or value == "-":
                    out["problems"].append(f"{name} {option} {value!r}: a target list from standard input or a web address cannot be checked")
                else:
                    out["lists"].append(value)
            elif option in tool.hosts and value not in ("", "none"):
                if value.startswith("@"):
                    out["problems"].append(f"{name} {option} {value!r} reads the address from a file, which cannot be checked")
                else:
                    for part in value.split(","):
                        if not part:
                            continue
                        if name in SSH_FAMILY and option == "-J":
                            extra.machine(f"{name} {option}", part, port_allowed=True)
                        else:
                            out["machines"].append((f"{name} {option}", part))
            if name == "rsync" and option in ("-e", "--rsh"):
                _remote_shell(value, out)
            if name in SSH_FAMILY and option == "-o" and value:
                _ssh_setting(name, value, out, extra)
        elif tool.positional and not listening:
            word, plain = first, second
            words += 1
            if tool.positional == "first" and words > 1:
                continue
            if tool.positional == "remote":
                if ":" in word and not word.startswith((".", "/", "~")) and not re.match(r"[A-Za-z]:[\\/]", word):
                    if "://" in word or "[" in word:
                        extra.machine(name, word, destination=True)
                    else:
                        extra.machine(name, word.split(":", 1)[0], destination=True)
                continue
            if not plain or _NUMBERS.fullmatch(word):
                continue
            # after -t or -c, dig looks up a further type or class word as a name
            if name == "dig" and (word.startswith(("+", "@")) or word.lower() in _DNS_WORDS and not dig_closed):
                if word.startswith("@"):
                    out["machines"].append(("dig server", word[1:]))
                continue
            if name == "sftp" and extra.ssh is not None and "://" not in word and "[" not in word:
                word = word.split(":", 1)[0]
            if name in SSH_FAMILY:
                extra.machine(name, word, destination=True)
            else:
                out["machines"].append((name, word))
    if name == "curl":
        _curl_mappings(args, out)
    if name == "traceroute" and any(re.fullmatch(r"-[46dFITnreUDV]*A[46dFITnreAUDV]*", x)
                                    or len(x) >= 4 and "--as-path-lookups".startswith(x) for x in args):
        out["problems"].append("traceroute -A looks up each hop at an outside registry server, which cannot be checked")
    if name == "nikto":                              # -h takes a host or a file of hosts
        out["lists"].extend(v for a, v in zip(args, args[1:]) if a in ("-h", "-host") and os.path.isfile(v))
    if tool.expands:
        out["networks"] = [a for a in args if re.fullmatch(r"[A-Za-z0-9_.-]*[A-Za-z][A-Za-z0-9_.-]*/\d{1,2}", a)
                           and int(a.rsplit("/", 1)[1]) <= 32 and "." in a.split("/")[0]]
    out["consumed"] = {at + 1 + n for n in out["consumed"]}
    return out


def _remote_shell(text, out):
    """rsync -e takes a whole command, whose own options can redirect the connection."""
    try:
        words = shlex.split(text)
    except ValueError:
        out["problems"].append(f"rsync -e {text!r} cannot be read")
        return
    inner = tool_checks(words, read_settings=False)       # a file named inside the quoted text is not followed
    for key in ("problems", "lists", "machines", "networks"):
        out[key].extend(inner[key])


def _ssh_setting(name, text, out, extra):
    m = re.match(r"\s*([A-Za-z]+)(?:\s*=\s*|\s+)(.*)", text, re.S)
    if not m:
        return
    key, value = m.group(1).lower(), m.group(2).strip().strip('"')
    if value.lower() == "none":
        return
    if key in SSH_RUN_KEYS:
        out["problems"].append(f"{name} -o {m.group(1)} runs a command or reads a file, which cannot be checked")
    elif key in SSH_HOST_KEYS:
        for part in (p.strip() for p in value.split(",")):
            if not part:
                continue
            if key == "proxyjump":
                extra.machine(f"{name} -o {m.group(1)}", part, port_allowed=True)
            else:
                out["machines"].append((f"{name} -o {m.group(1)}", part))
    elif key in SSH_FORWARD_KEYS and value.split():
        out["machines"].append((f"{name} -o {m.group(1)}", value.split()[-1]))


def _curl_mappings(args, out):
    """--connect-to HOST1:PORT1:HOST2:PORT2 sends traffic to HOST2."""
    for i, a in enumerate(args):
        opt, sep, value = a.partition("=")
        if opt != "--connect-to":
            continue
        value = value if sep else args[i + 1] if i + 1 < len(args) else ""
        parts = re.findall(r"(\[[^\]]*\]|[^:\[\]]*)(?::|$)", value)
        if len(parts) >= 3 and parts[2]:
            out["machines"].append(("curl --connect-to", parts[2]))
