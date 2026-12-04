import json, os, subprocess, sys, tempfile, unittest
from datetime import datetime, timezone

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from scopekeeper import chain
from scopekeeper.extract import extract_targets
from scopekeeper.scope import ScopeError, check_target, load_scope, normalise_target

NOW = datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc)
BASE = {"engagement": "t", "authorized_by": "x", "window": {"start": "2026-11-01T09:00:00Z", "end": "2026-11-05T17:00:00Z"},
        "in_scope": {"domains": ["app.example.com", "*.test.example.com"], "cidrs": ["10.10.0.0/24", "fd00::/64"]},
        "out_of_scope": {"domains": ["x.test.example.com"], "ips": ["10.10.0.1"]}}


def mk(obj=None):
    p = os.path.join(tempfile.mkdtemp(), "s.json")
    json.dump(obj or BASE, open(p, "w"))
    return p


def open_scope():
    """A scope whose window contains the real current time, for commands that run."""
    return mk(dict(BASE, window={"start": "2000-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"}))


def closed_scope():
    return mk(dict(BASE, window={"start": "2000-01-01T00:00:00Z", "end": "2000-01-02T00:00:00Z"}))


def verdict(t, now=NOW, obj=None):
    return check_target(load_scope(mk(obj)), t, now)["verdict"]


class Scope(unittest.TestCase):
    def test_matching(self):
        cases = {"app.example.com": "in", "APP.Example.com.": "in", "a.b.test.example.com": "in", "test.example.com": "out",
                 "example.com": "out", "evilapp.example.com": "out", "x.test.example.com": "out",
                 "10.10.0.5": "in", "10.10.0.1": "out", "10.10.1.5": "out", "10.10.0.128/25": "in", "10.10.0.0/25": "out", "10.10.0.0/24": "out", "10.10.0.0/16": "out",
                 "fd00::5": "in", "fd01::5": "out", "https://app.example.com:8443/path": "in", "10.10.0.5:22": "in",
                 "[fd00::5]": "in", "not a target": "out", "": "out"}
        for t, v in cases.items():
            self.assertEqual(verdict(t), v, t)

    def test_window_enforced_both_ends(self):
        self.assertEqual(verdict("10.10.0.5", datetime(2026, 10, 31, tzinfo=timezone.utc)), "out")
        self.assertEqual(verdict("10.10.0.5", datetime(2026, 11, 6, tzinfo=timezone.utc)), "out")

    def test_exclusion_overrides_inclusion(self):
        self.assertEqual(verdict("10.10.0.1"), "out")

    def test_validation_errors(self):
        bad = [dict(BASE, window={"start": "2026-11-01T09:00:00", "end": "2026-11-05T17:00:00Z"}),
               dict(BASE, window={"start": "2026-11-05T09:00:00Z", "end": "2026-11-01T17:00:00Z"}),
               dict(BASE, in_scope={"domains": ["not_a_domain"]}), dict(BASE, in_scope={"cidrs": ["999.1.1.1/8"]}),
               dict(BASE, in_scope={}), {k: v for k, v in BASE.items() if k != "authorized_by"}]
        for obj in bad:
            with self.assertRaises(ScopeError):
                load_scope(mk(obj))

    def test_no_dns(self):
        import socket
        orig = socket.getaddrinfo
        socket.getaddrinfo = lambda *a, **k: (_ for _ in ()).throw(AssertionError("DNS lookup attempted"))
        try:
            verdict("app.example.com")
        finally:
            socket.getaddrinfo = orig


class Extract(unittest.TestCase):
    def t(self, *argv, **kw):
        return extract_targets(["tool", *argv], **kw)

    def test_shapes(self):
        t, p = self.t("-sV", "-p", "80,443", "10.10.0.5", "https://app.example.com/x", "admin@host.test.example.com", "--url=http://10.10.0.9:8080", "-oN", "out.txt", "./local.sh", "10.10.0.0/28")
        self.assertEqual(sorted(t), sorted(["10.10.0.5", "https://app.example.com/x", "host.test.example.com", "http://10.10.0.9:8080", "10.10.0.0/28"]))
        self.assertEqual(p, [])

    def test_random_targets_refused(self):
        self.assertTrue(self.t("-iR", "100")[1])

    def test_target_list_file(self):
        t, p = self.t("-iL", "list.txt", read_file=lambda f: ["10.10.0.7", "evil.example.org"])
        self.assertEqual(t, ["10.10.0.7", "evil.example.org"])
        t, p = self.t("-iL", "missing.txt")
        self.assertTrue(p)

    def test_version_numbers_not_targets(self):
        self.assertEqual(self.t("--version", "1.2")[0], [])


class FailOpen(unittest.TestCase):
    """Each of these ran in 0.3.0 although one target was never checked."""

    def check(self, *argv, files=None):
        def read(path):
            if files and path in files:
                return files[path]
            raise OSError(2, "No such file or directory")
        targets, problems = extract_targets(["tool", *argv], read_file=read)
        scope = load_scope(mk())
        return problems + [t for t in targets if check_target(scope, t, NOW)["verdict"] != "in"]

    def test_unchecked_forms_are_now_refused(self):
        cases = [["evil.example.org/x"], ["evil.example.org/FUZZ?q=1"], ["192.168.1.1-254"], ["192.168.1.*"], ["10.10.0.5,2,3"],
                 ["010.1.1.1"], ["999.1.1.1"], ["3232235777"], ["0xc0a80001"], ["fd01::1-5"], ["localhost"],
                 ["a_b.evil.com"], ["evil.xn--p1ai"], ["m\u00fcnchen.de"], ["//10.99.0.9/share"], ["\\\\10.99.0.9\\share"],
                 ["-hdb.evil.com"], ["user@10.99.0.9"], ["--host=evil.com/path"], ["-e", "ssh admin@evil.com"], ["-o", "ProxyJump=evil.com"], ["RHOSTS=10.99.0.9"],
                 ["--url=http://10.10.0.5 http://evil.com"], ["-iL"], ["-iRx"] ]
        for argv in cases[:-1]:
            with self.subTest(argv):
                self.assertTrue(self.check("10.10.0.5", *argv))

    def test_shell_command_strings_are_refused(self):
        for argv in (["sh", "-c", "curl evil.com", "10.10.0.5"], ["sudo", "/bin/bash", "-lc", "x", "10.10.0.5"],
                     ["cmd.exe", "/c", "ping evil.com"], ["pwsh", "-Command", "ping 10.10.0.5"]):
            with self.subTest(argv):
                self.assertTrue(extract_targets(argv)[1])
        self.assertEqual(extract_targets(["bash", "./scan.sh", "10.10.0.5"])[1], [])

    def test_attached_and_assigned_list_files_are_read(self):
        files = {"t.txt": ["8.8.8.8"]}
        for argv in (["-iLt.txt"], ["--list=t.txt"], ["-l", "t.txt"], ["-list", "t.txt"], ["--target-file=t.txt"]):
            with self.subTest(argv):
                self.assertEqual(self.check("10.10.0.5", *argv, files=files), ["8.8.8.8"])

    def test_list_lines_may_hold_several_targets_and_comments(self):
        d = tempfile.mkdtemp(); f = os.path.join(d, "t.txt")
        with open(f, "w") as fh:
            fh.write("10.10.0.5 8.8.8.8  # lab\n\n# 9.9.9.9\n")
        self.assertEqual(extract_targets(["nmap", "-iL", f])[0], ["10.10.0.5", "8.8.8.8"])

    def test_common_arguments_are_not_refused(self):
        cases = [["-sV", "-sC", "-T4", "-p", "1-65535", "--max-rate", "1000", "-oA", "./scans/run1"],
                 ["-L", "https://app.example.com/"], ["-l", "root", "10.10.0.5"], ["-H", "Accept: application/json"],
                 ["-A", "Mozilla/5.0 (X11; Linux x86_64)"], ["-c", "import sys; sys.exit(0)"],
                 ["--spoof-mac", "00:11:22:33:44:55"], ["-p", "T:80,U:53"], ["-u", "admin:hunter2"], ["-w", "wordlists/common.txt", "-u", "https://app.example.com/FUZZ"],
                 ["--script", "ssl-cert.nse", "--script-args", "a=1,b=2"], ["--timeout", "10.5", "--date", "2026/11/27"],
                 ["-oN", "out.txt", "/usr/share/nmap/scripts", "-iflist"]]
        for argv in cases:
            with self.subTest(argv):
                self.assertEqual(self.check("10.10.0.5", *argv), [])

    def test_shortened_and_hex_addresses_are_refused(self):
        for argv in (["10.1"], ["192.168.257"], ["0x08.8.8.8"], ["8.0x8.0x8.8"], ["user@10.1"], ["10.1:22"], ["10.1/24"], ["-sV", "172.16.1"]):
            with self.subTest(argv):
                self.assertTrue(self.check("10.10.0.5", *argv))

    def test_numbers_for_numeric_flags_are_not_addresses(self):
        for argv in (["--timeout", "10.5"], ["--tls-max", "1.2"], ["--http-version=1.1"], ["--version-id", "2.4.1"], ["-w", "0.5"]):
            with self.subTest(argv):
                self.assertEqual(self.check("10.10.0.5", *argv), [])

    def test_hex_letter_domain_before_a_slash_is_checked(self):
        for argv in (["bad.de/1"], ["cafe.be/24"]):
            with self.subTest(argv):
                self.assertTrue(self.check("10.10.0.5", *argv))

    def test_curl_address_mappings_are_checked(self):
        for argv in (["--resolve", "app.example.com:443:6.6.6.6"], ["--resolve=+app.example.com:443:6.6.6.6"],
                     ["--connect-to", "app.example.com:443:evil.net:443"], ["--connect-to", "::evil.net:"],
                     ["--resolve", "app.example.com:443:10.10.0.5,8.8.8.8"], ["--resolve", "app.example.com:443:[2001:db8::1]"]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv))
        self.assertEqual(self.check("--resolve", "app.example.com:443:10.10.0.5"), [])

    def test_backslash_in_url_authority_is_refused(self):
        self.assertTrue(self.check("http://evil.com\\@app.example.com/"))

    def test_refusals_do_not_send_control_characters_to_the_terminal(self):
        r = subprocess.run([sys.executable, "-m", "scopekeeper", "check", open_scope(), "evil\x1b[2J.example.org"],
                           capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src")))
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("\x1b", r.stdout)

    def test_excluded_address_inside_a_range_is_refused(self):
        self.assertEqual(verdict("10.10.0.0/30"), "out")
        self.assertIn("excluded", check_target(load_scope(mk()), "10.10.0.0/24", NOW)["reason"])


class ToolRules(unittest.TestCase):
    """Command lines that reached unchecked machines in real runs of these tools."""
    OK = "10.10.0.5"

    def check(self, *argv, files=None):
        def read(path):
            if files and path in files:
                return files[path]
            raise OSError(2, "No such file or directory")
        targets, problems = extract_targets(list(argv), read_file=read)
        scope = load_scope(mk())
        return problems + [t for t in targets if check_target(scope, t, NOW)["verdict"] != "in"]

    def test_list_files_are_read_however_the_option_is_written(self):
        files = {"u": ["http://evil.example.org/"]}
        for argv in (["wget", "-i", "u"], ["wget", "-qiu"], ["wget", "--input-file=u"], ["wget", "--inp", "u"],
                     ["fping", "-f", "u"], ["masscan", "--includefile", "u"], ["masscan", "--include-file=u"],
                     ["nmap", "--iL", "u"], ["nmap", "--iL=u"], ["sudo", "nmap", "-iL=u"], ["hydra", "-M", "u"],
                     ["whatweb", "-i", "u"], ["sqlmap", "-m", "u"], ["subfinder", "-dL", "u"]):
            with self.subTest(argv):
                self.assertIn("http://evil.example.org/", self.check(*argv, self.OK, files=files))

    def test_settings_files_and_startup_commands_are_refused(self):
        for argv in (["curl", "-K", "f"], ["curl", "-sKf"], ["curl", "-vK", "f"], ["curl", "--conf", "f"],
                     ["curl", "--expand-url", "{{x}}"], ["curl", "--url", "@f"], ["wget", "--config=f"],
                     ["wget", "-e", "input=f"], ["wget", "-einput=f"], ["wget", "--execute=http_proxy=x"],
                     ["wget", "-i", "http://10.10.0.5/list"], ["masscan", "-c", "f"], ["masscan", "--conf", "f"],
                     ["masscan", "--resume", "f"], ["nmap", "--resume", "f"], ["ssh", "-F", "f"], ["ssh", "-qFf"],
                     ["scp", "-F", "f"], ["dig", "-f", "f"], ["sqlmap", "-r", "f"], ["timeout", "9", "ssh", "-F", "f"]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv, self.OK, files={"f": []}))

    def test_ssh_settings_that_redirect_the_connection(self):
        for setting in ("ProxyJump evil.example.org", "HostName evil.example.org", "hostname = jumpbox",
                        "ProxyJump=u@jumpbox:22", "ProxyCommand=nc jumpbox 22", "ProxyCommand ./go.sh",
                        "LocalCommand=./go.sh", "LocalForward 8080 jumpbox:80"):
            for argv in (["ssh", "-o", setting], ["ssh", f"-o{setting}"]):
                with self.subTest(argv):
                    self.assertTrue(self.check(*argv, self.OK))
        self.assertEqual(self.check("ssh", "-o", "ProxyJump=none", "-o", "ProxyCommand none", self.OK), [])

    def test_one_word_machine_names_are_refused_where_the_syntax_names_a_machine(self):
        for argv in (["curl", "-x", "proxybox"], ["curl", "--proxy=proxybox:8080"], ["curl", "--socks5-hostname", "proxybox"],
                     ["curl", "--url", "intranet"], ["curl", "-s", "intranet"], ["curl", "--connect-to", "::intranet:80"],
                     ["wget", "-q", "intranet"], ["nmap", "dc01"], ["nmap", "-sS", "dc01"], ["nmap", "-p80", "dc01"],
                     ["nmap", "-sI", "zombie"], ["fping", "-a", "dc01"], ["ping", "-c", "1", "dc01"], ["dig", "dc01"],
                     ["dig", "@resolver"], ["nc", "-x", "proxybox:1080"], ["nc", "-v", "dc01", "80"], ["ssh", "dc01"],
                     ["ssh", "-J", "jumpbox"], ["traceroute", "-g", "gw1"], ["scp", "a", "dc01:/tmp"],
                     ["rsync", "dc01::module/x", "."], ["rsync", "-e", "ssh -J jumpbox", "."]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv, self.OK))

    def test_a_network_around_a_name_is_refused_for_scanners(self):
        for argv in (["nmap", "app.example.com/24"], ["fping", "-g", "app.example.com/30"],
                     ["masscan", "app.example.com/28"], ["sudo", "nmap", "-sS", "app.example.com/16"]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv))
        self.assertEqual(self.check("curl", "app.example.com/24"), [])

    def test_everyday_commands_still_pass(self):
        for argv in (["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "https://app.example.com/"],
                     ["curl", "-X", "POST", "-d", "name=a", "--max-time", "5", "https://app.example.com/"],
                     ["curl", "-x", "http://10.10.0.8:8080", "https://app.example.com/"],
                     ["curl", "--connect-to", "app.example.com:443:10.10.0.5:443", "https://app.example.com/"],
                     ["wget", "-qO-", "-np", "-nH", "https://app.example.com/"], ["wget", "-e", "robots=off", "https://app.example.com/"],
                     ["nmap", "-sV", "-sC", "-p-", "-T4", "--open", "-oA", "./scans/a", "10.10.0.5"],
                     ["nmap", "--top-ports", "20", "10.10.0.128/25"], ["ping", "-I", "eth0", "-c", "4", "app.example.com"],
                     ["fping", "-a", "-g", "10.10.0.2", "10.10.0.9"], ["traceroute", "-m", "5", "10.10.0.5", "60"],
                     ["nc", "-zv", "app.example.com", "20-25"], ["nc", "-w", "3", "10.10.0.5", "http"], ["nc", "-l", "4444", "10.10.0.5"],
                     ["ssh", "-i", "key.pem", "-p", "2222", "admin@10.10.0.5", "uname", "-a"],
                     ["ssh", "-N", "-L", "8080:app.example.com:80", "admin@10.10.0.5"],
                     ["scp", "-r", "-P", "22", "./loot", "admin@10.10.0.5:/tmp/x"],
                     ["rsync", "-avz", "-e", "ssh -p 2222", "./d/", "admin@10.10.0.5:/srv/"],
                     ["telnet", "app.example.com", "smtp"], ["dig", "+short", "app.example.com", "A"],
                     ["dig", "@10.10.0.5", "app.example.com", "MX", "+tcp"], ["dig", "-x", "10.10.0.5"],
                     ["hydra", "-l", "admin", "-P", "words.txt", "10.10.0.5", "ssh"]):
            with self.subTest(argv):
                self.assertEqual(self.check(*argv), [])

    def test_an_option_that_takes_no_value_does_not_hide_the_next_word(self):
        # each of these made the real program treat the following word as a machine
        for argv in (["wget", "--backups", "t.txt"], ["wget", "--backu", "list"], ["wget", "--no-backups", "./u.txt"],
                     ["curl", "--ba", "t.txt"], ["curl", "--no-sessionid", "t.txt"], ["curl", "--progress-bar", "t.txt"],
                     ["nmap", "--log-errors", "t.txt"], ["nmap", "-f", "dc01"], ["fping", "-o", "t.txt"],
                     ["dig", "-i", "t.txt"], ["ncat", "--crlf", "dc01"], ["telnet", "--debug", "dc01"]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv, self.OK))
        for argv in (["curl", "--retry", "3", "--cert", "client.pem", "--trace", "t.log", "https://app.example.com/"],
                     ["nmap", "-p", "80", "-e", "eth0", "--script", "default", "10.10.0.5"],
                     ["wget", "--user-agent", "x", "--tries", "2", "https://app.example.com/"]):
            with self.subTest(argv):
                self.assertEqual(self.check(*argv), [])

    def test_nmap_options_that_reach_other_machines(self):
        for argv in (["nmap", "--iR=1"], ["nmap", "--iR", "1"], ["nmap", "-iR=1"], ["nmap", "-iR", "1"],
                     ["nmap", "-bftp.example.org"], ["nmap", "-bdc01"], ["nmap", "-Ddc01"], ["nmap", "-D", "ME,dc01"], ["nmap", "--D", "dc01"], ["nmap", "--D=dc01"]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv, self.OK))
        for argv in (["nmap", "-i", "u"], ["nmap", "-iu"], ["nmap", "--dns-serv", "dc01"],
                     ["nmap", "-b", "a:b@dc01:21"], ["nmap", "-sI", "dc01:80"], ["nmap", "--dns-servers", "dc01"]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv, self.OK, files={"u": ["evil.example.org"]}))
        for argv in (["nmap", "--iflist"], ["nmap", "--exclude", "10.10.0.6", "10.10.0.5"],
                     ["nmap", "-D", "RND:3,ME", "10.10.0.5"], ["nmap", "--badsum", "10.10.0.5"], ["nmap", "-badsum", "10.10.0.5"]):
            with self.subTest(argv):
                self.assertEqual(self.check(*argv), [])

    def test_machine_options_of_openssl_and_hping3(self):
        for argv in (["openssl", "s_client", "-connect", "dc01:443"], ["openssl", "s_client", "--connect=dc01:443"],
                     ["openssl", "s_client", "-proxy", "dc01:8080", "-connect", "10.10.0.5:443"],
                     ["openssl", "s_client", "-host", "dc01"], ["hping3", "-a", "dc01"], ["hping3", "-adc01"],
                     ["hping3", "--spoof", "dc01"]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv, self.OK))
        for argv in (["openssl", "s_client", "-connect", "10.10.0.5:443", "-servername", "x"],
                     ["openssl", "x509", "-in", "cert.pem", "-noout"], ["hping3", "-S", "-p", "80", "-c", "1", "10.10.0.5"]):
            with self.subTest(argv):
                self.assertEqual(self.check(*argv), [])

    def test_traceroute_registry_lookups_are_refused(self):
        for option in ("-A", "-nA", "--as-path-lookups", "--as-p"):
            with self.subTest(option):
                self.assertTrue(self.check("traceroute", option, self.OK))
        self.assertEqual(self.check("traceroute", "-n", self.OK), [])

    def test_other_names_of_a_program_get_the_same_rules(self):
        for argv in (["netcat", "-x", "proxybox:3128"], ["nc.openbsd", "-x", "proxybox:3128"],
                     ["nc.traditional", "dc01"], ["/usr/bin/netcat.openbsd", "dc01"], ["slogin", "-J", "jumpbox"],
                     ["slogin", "-F", "ssh.cfg"], ["traceroute6", "-A"], ["traceroute.db", "-A"],
                     ["traceroute6.db", "-g", "gwbox"], ["inetutils-traceroute", "-g", "gwbox"], ["ping4", "-c", "1", "dc01"],
                     ["ping6", "dc01"], ["inetutils-ping", "dc01"], ["fping6", "dc01"], ["inetutils-telnet", "dc01"],
                     ["telnet.netkit", "dc01"], ["sudo", "netcat", "-x", "proxybox:3128"]):
            with self.subTest(argv):
                self.assertTrue(self.check(*argv, self.OK))
        for argv in (["netcat", "-z", self.OK, "22"], ["traceroute6", "-n", self.OK], ["ping4", "-c", "1", self.OK],
                     ["slogin", "admin@" + self.OK]):
            with self.subTest(argv):
                self.assertEqual(self.check(*argv), [])

    def test_run_does_not_start_a_refused_tool_command(self):
        d = tempfile.mkdtemp(); marker = os.path.join(d, "ran"); fake = os.path.join(d, "curl")
        with open(fake, "w") as fh:
            fh.write(f"#!/bin/sh\ntouch {marker}\n")
        os.chmod(fake, 0o755)
        r = subprocess.run([sys.executable, "-m", "scopekeeper", "run", open_scope(), "--log", os.path.join(d, "l"), "--",
                            fake, "-x", "proxybox", "https://app.example.com/"],
                           capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src")))
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertFalse(os.path.exists(marker))


class Chain(unittest.TestCase):
    def log(self, n=4):
        p = os.path.join(tempfile.mkdtemp(), "l.jsonl")
        for i in range(n):
            chain.append(p, "note", {"note": f"n{i}"}, "me", NOW)
        return p

    def test_intact(self):
        v = chain.verify(self.log())
        self.assertTrue(v["ok"])
        self.assertEqual(v["entries"], 4)

    def test_edit_middle_detected(self):
        p = self.log()
        lines = open(p).read().splitlines()
        lines[1] = lines[1].replace("n1", "nX")
        open(p, "w").write("\n".join(lines) + "\n")
        v = chain.verify(p)
        self.assertFalse(v["ok"])
        self.assertIn("entry 2", v["error"])

    def test_delete_middle_detected(self):
        p = self.log()
        lines = open(p).read().splitlines()
        open(p, "w").write("\n".join(lines[:1] + lines[2:]) + "\n")
        self.assertFalse(chain.verify(p)["ok"])

    def test_truncation_only_detected_with_recorded_head(self):
        p = self.log()
        head = chain.verify(p)["head"]
        lines = open(p).read().splitlines()
        open(p, "w").write("\n".join(lines[:-1]) + "\n")
        self.assertTrue(chain.verify(p)["ok"])                       # documented limitation
        self.assertFalse(chain.verify(p, expect_head=head)["ok"])    # caught when head was recorded

    def test_refuses_to_extend_broken_chain(self):
        p = self.log()
        lines = open(p).read().splitlines()
        open(p, "w").write("\n".join(lines[1:]) + "\n")
        with self.assertRaises(ValueError):
            chain.append(p, "note", {"note": "late"}, "me")


KEY = b"0123456789abcdef0123456789abcdef"
OTHER = b"fedcba9876543210fedcba9876543210"


class Seal(unittest.TestCase):
    """Optional HMAC seals: defeat a whole-file rewrite by someone without the key."""

    def sealed(self, n=3, key=KEY):
        p = os.path.join(tempfile.mkdtemp(), "l.jsonl")
        for i in range(n):
            chain.append(p, "note", {"note": f"n{i}"}, "me", NOW, key=key)
        return p

    def rewrite_without_key(self, p):
        """Attacker rebuilds a self-consistent chain with different content and no key."""
        entries = chain.read_entries(p)
        prev, out = chain.GENESIS, []
        for e in entries:
            e = {k: v for k, v in e.items() if k != "mac"}
            e["data"] = {"note": "forged"}
            e["prev"] = prev
            e["hash"] = chain.entry_hash(e)
            prev = e["hash"]
            out.append(chain.canonical(e))
        open(p, "w").write("\n".join(out) + "\n")

    def test_sealed_log_verifies_with_key(self):
        v = chain.verify(self.sealed(), key=KEY)
        self.assertTrue(v["ok"])
        self.assertEqual((v["sealed"], v["seals_verified"]), (3, True))

    def test_wrong_key_fails(self):
        v = chain.verify(self.sealed(), key=OTHER)
        self.assertFalse(v["ok"])
        self.assertIn("entry 1", v["error"])

    def test_without_key_chain_passes_but_seals_are_not_claimed_as_checked(self):
        v = chain.verify(self.sealed())
        self.assertTrue(v["ok"])
        self.assertEqual((v["sealed"], v["seals_verified"]), (3, False))

    def test_whole_file_rewrite_is_caught_only_by_the_key(self):
        p = self.sealed()
        self.rewrite_without_key(p)
        self.assertTrue(chain.verify(p)["ok"])                       # hash chain alone is fooled
        v = chain.verify(p, key=KEY)
        self.assertFalse(v["ok"])
        self.assertIn("seal", v["error"])

    def test_unsealed_log_fails_key_verification(self):
        p = os.path.join(tempfile.mkdtemp(), "l.jsonl")
        chain.append(p, "note", {"note": "x"}, "me", NOW)
        self.assertFalse(chain.verify(p, key=KEY)["ok"])

    def test_sealed_log_refuses_unsealed_append_and_wrong_key_append(self):
        p = self.sealed(2)
        with self.assertRaises(ValueError):
            chain.append(p, "note", {"note": "x"}, "me")
        with self.assertRaises(ValueError):
            chain.append(p, "note", {"note": "x"}, "me", key=OTHER)
        chain.append(p, "note", {"note": "ok"}, "me", key=KEY)
        self.assertEqual(chain.verify(p, key=KEY)["entries"], 3)

    def test_seal_edit_detected(self):
        p = self.sealed()
        lines = open(p).read().splitlines()
        e = json.loads(lines[1]); e["mac"] = "0" * 64
        lines[1] = chain.canonical(e)
        open(p, "w").write("\n".join(lines) + "\n")
        self.assertIn("entry 2", chain.verify(p, key=KEY)["error"])

    def test_key_file_rules(self):
        d = tempfile.mkdtemp(); kf = os.path.join(d, "k")
        chain.generate_key(kf)
        if os.name != "nt":  # Windows has no POSIX modes; the file takes its folder's permissions
            self.assertEqual(oct(os.stat(kf).st_mode & 0o777), "0o600")
        self.assertGreaterEqual(len(chain.load_key(kf)), 32)
        with self.assertRaises(FileExistsError):
            chain.generate_key(kf)
        short = os.path.join(d, "s"); open(short, "w").write("abc\n")
        with self.assertRaises(ValueError):
            chain.load_key(short)
        with self.assertRaises(ValueError):
            chain.load_key(os.path.join(d, "missing"))

    def test_cli_end_to_end(self):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        run = lambda *a: subprocess.run([sys.executable, "-m", "scopekeeper", *a], capture_output=True, text=True, env=env)
        d = tempfile.mkdtemp(); kf = os.path.join(d, "k"); log = os.path.join(d, "l.jsonl")
        self.assertEqual(run("keygen", kf).returncode, 0)
        self.assertEqual(run("keygen", kf).returncode, 2)            # never overwrites a key
        self.assertEqual(run("note", log, "first", "--key-file", kf).returncode, 0)
        self.assertEqual(run("note", log, "second", "--key-file", kf).returncode, 0)
        ok = run("verify", log, "--key-file", kf)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("seals verified", ok.stdout)
        self.assertIn("not checked", run("verify", log).stdout)
        self.assertEqual(run("note", log, "unsealed").returncode, 2)  # sealed log refuses an unsealed entry
        other = os.path.join(d, "k2"); run("keygen", other)
        bad = run("verify", log, "--key-file", other)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("FAILED", bad.stderr)
        self.assertEqual(run("report", log, "--key-file", kf).returncode, 0)
        self.assertEqual(run("report", log, "--key-file", other).returncode, 1)
        env2 = dict(env, SCOPEKEEPER_KEY_FILE=kf)
        self.assertEqual(subprocess.run([sys.executable, "-m", "scopekeeper", "verify", log], capture_output=True, text=True, env=env2).returncode, 0)


class Cli(unittest.TestCase):
    def run_cli(self, *a):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        return subprocess.run([sys.executable, "-m", "scopekeeper", *a], capture_output=True, text=True, env=env)

    def test_run_in_scope_executes_and_logs_exit_code(self):
        d = tempfile.mkdtemp(); log = os.path.join(d, "l.jsonl"); sc = open_scope()
        p = self.run_cli("run", sc, "--log", log, "--actor", "me", "--target", "10.10.0.5", "--", sys.executable, "-c", "import sys; sys.exit(7)")
        # python executable path is not a target; extra --target is checked
        self.assertEqual(p.returncode, 7, p.stderr)
        kinds = [e["kind"] for e in chain.read_entries(log)]
        self.assertEqual(kinds, ["run", "exit"])
        self.assertTrue(chain.verify(log)["ok"])

    def test_run_out_of_scope_refuses_without_executing(self):
        d = tempfile.mkdtemp(); log = os.path.join(d, "l.jsonl"); marker = os.path.join(d, "ran")
        p = self.run_cli("run", open_scope(), "--log", log, "--target", "198.51.100.7", "--", sys.executable, "-c", f"open({marker!r},'w')")
        self.assertEqual(p.returncode, 3)
        self.assertFalse(os.path.exists(marker))
        self.assertEqual([e["kind"] for e in chain.read_entries(log)], ["refused"])

    def test_run_outside_window_refuses(self):
        p = self.run_cli("run", closed_scope(), "--log", os.path.join(tempfile.mkdtemp(), "l"), "--", "echo", "10.10.0.5")
        self.assertEqual(p.returncode, 3)

    def test_no_target_refused_unless_allowed(self):
        d = tempfile.mkdtemp()
        p = self.run_cli("run", open_scope(), "--log", os.path.join(d, "l"), "--", sys.executable, "-c", "pass")
        self.assertEqual(p.returncode, 3)
        p = self.run_cli("run", open_scope(), "--log", os.path.join(d, "l"), "--allow-no-target", "--", sys.executable, "-c", "pass")
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_no_shell_interpretation(self):
        d = tempfile.mkdtemp(); marker = os.path.join(d, "pwned")
        payload = f"x; echo y > {marker}"             # a shell would create the file
        p = self.run_cli("run", open_scope(), "--log", os.path.join(d, "l"), "--allow-no-target", "--",
                         sys.executable, "-c", "pass", payload)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(os.path.exists(marker))

    def test_note_with_evidence_hash_and_report_and_verify(self):
        d = tempfile.mkdtemp(); log = os.path.join(d, "l"); ev = os.path.join(d, "shot.txt"); open(ev, "w").write("proof")
        self.assertEqual(self.run_cli("note", log, "found X", "--evidence", ev, "--actor", "me").returncode, 0)
        v = self.run_cli("verify", log)
        self.assertEqual(v.returncode, 0)
        head = v.stdout.split()[-1]
        self.assertEqual(self.run_cli("verify", log, "--expect-head", head).returncode, 0)
        self.assertEqual(self.run_cli("verify", log, "--expect-head", "0" * 64).returncode, 1)
        self.assertIn("found X", self.run_cli("report", log).stdout)

    def test_window_applies_even_without_a_target(self):
        log = os.path.join(tempfile.mkdtemp(), "l")
        p = self.run_cli("run", closed_scope(), "--log", log, "--allow-no-target", "--", "echo", "hello")
        self.assertEqual((p.returncode, p.stdout), (3, ""))
        self.assertIn("window", self.run_cli("report", log).stdout)

    def test_replayed_time_cannot_run_or_write_a_log(self):
        d = tempfile.mkdtemp(); log = os.path.join(d, "l"); at = ["--at", "2000-01-01T12:00:00Z"]
        p = self.run_cli("run", closed_scope(), "--log", log, *at, "--", "echo", "10.10.0.5")
        self.assertEqual((p.returncode, p.stdout), (2, ""))
        self.assertEqual(self.run_cli("check", closed_scope(), "10.10.0.5", "--log", log, *at).returncode, 2)
        self.assertFalse(os.path.exists(log))
        self.assertEqual(self.run_cli("run", closed_scope(), "--log", log, "--dry-run", *at, "--", "echo", "10.10.0.5").returncode, 0)

    def test_report_gives_refusal_reasons_on_one_line(self):
        log = os.path.join(tempfile.mkdtemp(), "l")
        self.run_cli("run", open_scope(), "--log", log, "--", "echo", "10.10.0.5", "192.168.1.*")
        self.run_cli("note", log, "line one\nline two")
        out = self.run_cli("report", log).stdout
        self.assertIn("cannot check '192.168.1.*'", out)
        self.assertNotIn("matches in-scope", out)
        self.assertIn("line one line two", out)

    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_run_reports_a_signal_the_way_a_shell_does(self):
        log = os.path.join(tempfile.mkdtemp(), "l")
        p = self.run_cli("run", open_scope(), "--log", log, "--allow-no-target", "--",
                         sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
        self.assertEqual(p.returncode, 128 + 15, p.stderr)
        self.assertEqual(chain.read_entries(log)[-1]["data"]["code"], -15)

    @unittest.skipIf(os.name == "nt", "Windows reports a closed pipe differently")
    def test_check_logs_even_when_nobody_reads_the_output(self):
        log = os.path.join(tempfile.mkdtemp(), "l")
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        p = subprocess.Popen([sys.executable, "-m", "scopekeeper", "check", open_scope(), *["10.10.0.5"] * 400, "--log", log],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()
        err = p.stderr.read().decode(errors="replace")
        p.stderr.close()
        p.wait(timeout=60)
        self.assertNotIn("Traceback", err)
        self.assertEqual([e["kind"] for e in chain.read_entries(log)], ["check"])

    def test_init_refuses_overwrite(self):
        f = os.path.join(tempfile.mkdtemp(), "e.json")
        self.assertEqual(self.run_cli("init", f).returncode, 0)
        self.assertEqual(self.run_cli("init", f).returncode, 2)
        load_scope(f)  # template itself is valid

    def test_check_json_output(self):
        p = self.run_cli("check", mk(), "10.10.0.5", "198.51.100.7", "--json", "--at", "2026-11-02T10:00:00Z")
        self.assertEqual(p.returncode, 1)  # one target out of scope
        data = json.loads(p.stdout)
        self.assertEqual(len(data["results"]), 2)
        self.assertEqual(data["results"][0]["verdict"], "in")
        self.assertEqual(data["results"][1]["verdict"], "out")
        self.assertIn("scope_sha256", data)

    def test_verify_json_output(self):
        d = tempfile.mkdtemp(); log = os.path.join(d, "l")
        self.run_cli("note", log, "hello", "--actor", "me")
        p = self.run_cli("verify", log, "--json")
        data = json.loads(p.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["entries"], 1)
        bad = self.run_cli("verify", log, "--expect-head", "0" * 64, "--json")
        self.assertEqual(bad.returncode, 1)
        self.assertFalse(json.loads(bad.stdout)["ok"])

    def test_report_json_output(self):
        d = tempfile.mkdtemp(); log = os.path.join(d, "l")
        self.run_cli("note", log, "found X", "--actor", "me")
        p = self.run_cli("report", log, "--format", "json")
        data = json.loads(p.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["entries_count"], 1)
        self.assertEqual(data["entries"][0]["data"]["note"], "found X")


if __name__ == "__main__":
    unittest.main()
