"""Settings files that name targets: followed when understood, refused otherwise."""
import json, os, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from scopekeeper import settings
from scopekeeper.extract import extract_targets
from scopekeeper.scope import check_target, load_scope
from datetime import datetime, timezone

NOW = datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc)
OK, BAD = "10.10.0.5", "evil.example.org"
SCOPE = {"engagement": "t", "authorized_by": "x", "window": {"start": "2000-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"},
         "in_scope": {"domains": ["app.example.com"], "cidrs": ["10.10.0.0/24"]}}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        with open(os.path.join(self.dir, "scope.json"), "w", encoding="utf-8") as fh:
            json.dump(SCOPE, fh)
        self.scope = load_scope(os.path.join(self.dir, "scope.json"))

    def file(self, text, name="settings.txt"):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(text if isinstance(text, bytes) else text.encode())
        return path

    def blocked(self, *argv):
        """The problems and out-of-scope targets for a command; empty means it would run."""
        targets, problems = extract_targets(list(argv))
        return problems + [t for t in targets if check_target(self.scope, t, NOW)["verdict"] != "in"]

    def targets(self, *argv):
        return extract_targets(list(argv))[0]


class Curl(Base):
    def test_a_file_of_in_scope_targets_runs_and_its_targets_are_checked(self):
        f = self.file(f'# lab\nsilent\nurl = "https://app.example.com/a"\n--proxy http://{OK}:8080\nuser-agent: "x y"\n')
        for form in (["-K", f], [f"-K{f}"], ["--config", f], [f"--config={f}"], ["-sK", f]):
            with self.subTest(form):
                self.assertEqual(self.blocked("curl", *form), [])
        self.assertIn(f"http://{OK}:8080", self.targets("curl", "-K", f))

    def test_targets_and_proxies_in_the_file_are_checked(self):
        for line in (f"url = {BAD}", f'url="http://{BAD}/"', f"proxy {BAD}:80", f"resolve = app.example.com:443:8.8.8.8",
                     f"connect-to = ::{BAD}:", "url = intranet", f"doh-url = https://{BAD}/q"):
            with self.subTest(line):
                self.assertTrue(self.blocked("curl", "-K", self.file(line + "\n"), f"https://app.example.com/"))

    def test_lines_that_are_not_fully_understood_are_refused(self):
        for line in ("config = more", "next", "-x proxy", "x = proxy", "variable = a=b", "url = a b", 'url = "a" b',
                     "url = 'https://app.example.com/'", 'url = "https:\\/\\/app.example.com"', "--url=https://app.example.com/",
                     "url ==https://app.example.com/", "silent = yes", "url =", 'url = ""', "URL = https://app.example.com/",
                     "﻿silent"):
            with self.subTest(line):
                self.assertTrue(self.blocked("curl", "-K", self.file(line + "\n"), "https://app.example.com/"))

    def test_a_file_that_may_be_another_options_value_is_not_followed(self):
        f = self.file("silent\n")
        self.assertTrue(self.blocked("curl", "--data", "-K", f, "https://app.example.com/"))

    def test_the_files_name_is_not_read_as_a_host(self):
        f = self.file("silent\n", "my.curlrc.example")
        self.assertEqual(self.blocked("curl", "-K", f, "https://app.example.com/"), [])


class Wget(Base):
    URL = "https://app.example.com/"

    def test_settings_that_cannot_change_targets_are_accepted(self):
        f = self.file("# quiet\ntries = 2\nuser_agent = Test 1.0\nrobots=off\n")
        for argv in (["--config", f], [f"--config={f}"], ["-e", "tries=2"], ["-edns_timeout=3"], ["--execute=Time-Out=5"]):
            with self.subTest(argv):
                self.assertEqual(self.blocked("wget", *argv, self.URL), [])

    def test_settings_that_can_add_targets_or_proxies_are_refused(self):
        for line in ("input = urls", "In_Put = urls", "i-n-p-u-t=urls", f"http_proxy = {BAD}", "use_proxy = on", "base = x",
                     "post_file = x", "something", "recursive = on"):
            with self.subTest(line):
                self.assertTrue(self.blocked("wget", "--config", self.file(line + "\n"), self.URL))
                self.assertTrue(self.blocked("wget", "-e", line, self.URL))


class Masscan(Base):
    def test_ranges_in_the_file_are_checked(self):
        good = self.file("range = 10.10.0.0/28, 10.10.0.99\nrate = 100\nports = 80\n")
        for form in (["-c", good], [f"-c{good}"], ["--conf", good], ["--config", good], [f"--config={good}"], [f"--Con_Fig:{good}"]):
            with self.subTest(form):
                self.assertEqual(self.blocked("masscan", *form), [])
        for line in ("range = 8.8.8.8", "RANGE=10.10.0.5,8.8.8.8", "ra-nge = 8.8.8.8", "ip = scanbox", "range = 10.10.0.1-10.10.0.9"):
            with self.subTest(line):
                path = self.file(line + "\n", "m.conf")
                for form in (["-c", path], ["--config", path], [f"-c{path}"], [f"--include=x", "-c", path]):
                    self.assertTrue(self.blocked("masscan", *form, OK))

    def test_spellings_that_0_5_0_let_through_are_now_followed(self):
        path = self.file("range = 8.8.8.8\n", "evil.conf")
        for form in (["--config", path], [f"--config={path}"], [f"-c{path}"], [f"--CONFIG:{path}"], [f"---con-f={path}"],
                     [f"--includefile:{path}"], [f"--include_file={path}"]):
            with self.subTest(form):
                self.assertTrue(self.blocked("masscan", *form, OK))

    def test_unknown_or_nested_settings_are_refused(self):
        for line in ("include-file = list", "conf = other", "resume = other", "range 10.10.0.5", "[section]",
                     "range = 10.10.0.5 # 8.8.8.8", "adapter = eth0"):
            with self.subTest(line):
                self.assertTrue(self.blocked("masscan", "-c", self.file(line + "\n"), OK))


class Dig(Base):
    def test_queries_in_a_batch_file_are_checked(self):
        good = self.file(f"# before the first query\n\napp.example.com A +short\n-x {OK}\n@{OK} app.example.com MX\n")
        for form in (["-f", good], [f"-f{good}"]):
            self.assertEqual(self.blocked("dig", *form), [])
        for line in (BAD, f"@{BAD} app.example.com", "intranet", "-x 8.8.8.8", f"-q {BAD}", "-f more", "-t A app.example.com mx"):
            with self.subTest(line):
                self.assertTrue(self.blocked("dig", "-f", self.file(line + "\n"), "app.example.com"))

    def test_comment_lines_after_the_first_query_are_run_by_dig_so_they_are_checked(self):
        for text in ("app.example.com\n# internalbox\n", "app.example.com\n; evil.example.org\n"):
            with self.subTest(text):
                self.assertTrue(self.blocked("dig", "-f", self.file(text)))

    def test_type_words_after_t_or_c_are_names_to_dig(self):
        self.assertTrue(self.blocked("dig", "-t", "A", "app.example.com", "mx"))
        self.assertTrue(self.blocked("dig", "-c", "IN", "app.example.com", "in"))
        self.assertEqual(self.blocked("dig", "app.example.com", "mx", "-t", "A"), [])
        self.assertEqual(self.blocked("dig", "-t", "MX", "app.example.com"), [])


class Ssh(Base):
    CONFIG = """Host web
  HostName 10.10.0.5
  User admin
Host via
  HostName 10.10.0.6
  ProxyJump jump
Host jump
  HostName 10.10.0.7
Host outside
  HostName 8.8.8.8
Host sneaky
  HostName 10.10.0.8
  ProxyJump u@outside:22
Host *.lab
  HostName 10.10.0.9
"""

    def test_aliases_resolve_to_the_addresses_ssh_would_use(self):
        f = self.file(self.CONFIG)
        for argv in (["ssh", "-F", f, "web"], ["ssh", f"-F{f}", "admin@web", "uptime"], ["scp", "-F", f, "a", "web:/tmp/a"],
                     ["sftp", "-F", f, "web"], ["ssh", "-F", f, "-J", "jump", "web"]):
            with self.subTest(argv):
                self.assertEqual(self.blocked(*argv), [])
        self.assertEqual(self.targets("ssh", "-F", f, "via"), ["10.10.0.6", "10.10.0.7"])

    def test_out_of_scope_hosts_and_jumps_are_refused(self):
        f = self.file(self.CONFIG)
        for argv in (["ssh", "-F", f, "outside"], ["ssh", "-F", f, "sneaky"], ["ssh", "-F", f, "-J", "outside", "web"],
                     ["ssh", "-F", f, "-o", "ProxyJump=outside", "web"], ["ssh", "-F", f, "-o", "HostName=8.8.8.8", "web"],
                     ["ssh", "-F", f, "unlisted"], ["scp", "-F", f, "outside:/etc/hosts", "."]):
            with self.subTest(argv):
                self.assertTrue(self.blocked(*argv))

    def test_options_after_the_destination_do_not_replace_what_the_file_says(self):
        f = self.file(self.CONFIG)
        self.assertTrue(self.blocked("ssh", "-F", f, "outside", "ls", "-o", f"HostName={OK}"))
        self.assertTrue(self.blocked("ssh", "8.8.8.8", "ls", "-F", self.file(f"Host *\n HostName {OK}\n", "c")))
        self.assertTrue(self.blocked("ssh", "-F", f, "web", "ls", "-F", f))

    def test_first_value_wins_and_command_line_overrides(self):
        f = self.file("Host a\n HostName 8.8.8.8\nHost a\n HostName 10.10.0.5\n")
        self.assertTrue(self.blocked("ssh", "-F", f, "a"))
        self.assertEqual(self.blocked("ssh", "-F", f, "-o", f"HostName={OK}", "a"), [])

    def test_keywords_that_run_or_include_are_refused(self):
        for line in ("ProxyCommand nc x 22", "Include other", "Match all", "LocalForward 1 x:2", "LocalCommand x",
                     "CanonicalDomains x", "HostName %h.example.com", 'HostName "10.10.0.5', "Host [ab]", "HostName 10.10.0.5 # x"):
            with self.subTest(line):
                self.assertTrue(self.blocked("ssh", "-F", self.file(line + "\n"), OK))

    def test_jump_loops_are_refused(self):
        f = self.file("Host a\n HostName 10.10.0.5\n ProxyJump b\nHost b\n HostName 10.10.0.6\n ProxyJump a\n")
        self.assertTrue(any("lead to each other" in p for p in extract_targets(["ssh", "-F", f, "a"])[1]))

    def test_the_null_device_means_no_settings(self):
        self.assertEqual(self.blocked("ssh", "-F", os.devnull, OK), [])


class NmapResume(Base):
    HEAD = "# Nmap 7.94 scan initiated Mon Jan  1 00:00:00 2026 as: "

    def saved(self, command, tail="Host: 10.10.0.5 ()\n"):
        return self.file(self.HEAD + command + "\n" + tail, "scan.txt")

    def test_the_saved_command_is_checked_like_a_typed_one(self):
        self.assertEqual(self.blocked("nmap", "--resume", self.saved(f"nmap -p 22 {OK}")), [])
        self.assertTrue(self.blocked("nmap", "--resume", self.saved(f"nmap -p 22 {BAD}")))
        self.assertIn(OK, self.targets("nmap", "--resume", self.saved(f"nmap -p 22 {OK}")))

    def test_a_target_list_named_in_the_saved_command_is_read(self):
        good, bad = self.file(f"{OK}\n", "good.txt"), self.file(f"{OK}\n{BAD}\n", "bad.txt")
        self.assertEqual(self.blocked("nmap", "--resume", self.saved(f"nmap -iL {good}")), [])
        self.assertTrue(self.blocked("nmap", "--resume", self.saved(f"nmap -iL {bad}")))

    def test_xml_files_are_decoded_the_way_nmap_does(self):
        xml = (f'<!-- Nmap 7.94 scan initiated Mon Jan  1 00:00:00 2026 as: nmap -&#45;reason -p 22 &quot;a b&quot; {BAD} -->\n'
               '<address addr="10.10.0.5" addrtype="ipv4"/>\n<x/>\n')
        words = settings.nmap_resume_words(xml.encode())
        self.assertEqual(words, ["nmap", "--append-output", "--reason", "-p", "22", "a b", BAD])
        self.assertTrue(self.blocked("nmap", "--resume", self.file(xml, "scan.xml")))

    def test_quoting_follows_nmaps_own_splitting(self):
        cases = {'nmap "a b" \'c d\' x': ["a b", "c d", "x"], 'nmap "a"b\'c\'d x': ["a", "b'c'd", "x"],
                 'nmap "" x': ["", "x"], 'nmap  -p   22\tx  ': ["-p", "22", "x"], '"/opt/my nmap/nmap" x': ["x"],
                 "'/usr/bin/nmap' x": ["x"]}
        for command, rest in cases.items():
            with self.subTest(command):
                data = (self.HEAD + command + "\nHost: 10.10.0.5 ()\n").encode()
                self.assertEqual(settings.nmap_resume_words(data), ["nmap", "--append-output", *rest])

    def test_what_nmap_stops_on_or_decodes_unreliably_is_refused(self):
        h = self.HEAD
        for data in (h + 'nmap "unclosed x\nHost: x ()\n', h + "nmap x", "no marker here\n" * 3, h + "nmap\n\n\n", "short as: x\n",
                     h + "nmap " + "-d " * 260 + "x\nHost: x ()\n", h + "nmap x" + "y" * 4100 + "\nHost: x ()\n",
                     "<!-- " + h[2:] + "nmap &#49;27.0.0.1 -->\n<x/>\n<x/>\n", "<!-- " + h[2:] + "nmap &bogus; x -->\n<x/>\n<x/>\n",
                     "<!-- " + h[2:] + "nmap &#256; x -->\n<x/>\n<x/>\n", h + "nmap caf\u00e9 x\nHost: x ()\n"):
            with self.subTest(data[:60]):
                with self.assertRaises(settings.Refused):
                    settings.nmap_resume_words(data.encode("utf-8"))

    def test_the_file_ends_at_its_first_nul_and_loses_its_last_byte(self):
        data = (self.HEAD + "nmap x\nHost: x ()\n\0nmap as: y\n").encode()
        self.assertEqual(settings.nmap_resume_words(data), ["nmap", "--append-output", "x"])
        with self.assertRaises(settings.Refused):
            settings.nmap_resume_words((self.HEAD + "nmap x").encode())  # the newline would be the byte nmap drops

    def test_only_the_bare_form_is_followed(self):
        f = self.saved(f"nmap {OK}")
        for argv in (["nmap", "--resume", f, "-p", "22"], ["nmap", "-sT", "--resume", f], ["nmap", "--resume", f, OK],
                     ["nmap", f"--resume={f}"], ["nmap", "--resume", os.path.join(self.dir, "none")],
                     ["nmap", "--resume", self.saved(f"nmap --resume {self.dir}/scan.txt")]):
            with self.subTest(argv):
                self.assertTrue(self.blocked(*argv))

    def test_the_file_is_recorded_with_its_hash(self):
        f = self.saved(f"nmap {OK}")
        seen = []
        extract_targets(["nmap", "--resume", f], files=seen)
        self.assertEqual([x["path"] for x in seen], [f])


class Files(Base):
    def test_every_file_read_is_recorded_with_its_hash(self):
        listing = self.file(f"{OK}\n", "t.txt")
        config = self.file("silent\n", "c.cfg")
        seen = []
        extract_targets(["nmap", "-iL", listing], files=seen)
        extract_targets(["curl", "-K", config, "https://app.example.com/"], files=seen)
        self.assertEqual([f["path"] for f in seen], [listing, config])
        self.assertTrue(all(len(f["sha256"]) == 64 for f in seen))

    def test_settings_are_only_followed_where_the_tool_sees_the_same_files(self):
        f = self.file("silent\n")
        url = "https://app.example.com/"
        for prefix in ([], ["sudo"], ["sudo", "-n"], ["timeout", "30"], ["nice", "nohup"]):
            with self.subTest(prefix):
                self.assertEqual(self.blocked(*prefix, "curl", "-K", f, url), [])
        for prefix in (["chroot", "/x"], ["sudo", "-i"], ["sudo", "-D", "/x"], ["env", "-C", "/x"], ["nsenter", "-m"]):
            with self.subTest(prefix):
                self.assertTrue(self.blocked(*prefix, "curl", "-K", f, url))

    def test_large_missing_and_binary_files_are_refused(self):
        url = "https://app.example.com/"
        for path in (os.path.join(self.dir, "none"), self.file(b"#" * (settings.MAX_BYTES + 1), "big"), self.file(b"silent\0\n", "nul"),
                     self.dir):
            with self.subTest(path):
                self.assertTrue(self.blocked("curl", "-K", path, url))

    @unittest.skipIf(os.name == "nt", "POSIX streams")
    def test_streams_are_never_consumed(self):
        pipe = os.path.join(self.dir, "pipe")
        os.mkfifo(pipe)
        for path in (pipe, "/dev/stdin", "/proc/self/environ"):
            with self.subTest(path):
                self.assertTrue(self.blocked("curl", "-K", path, "https://app.example.com/"))
                self.assertTrue(self.blocked("nmap", "-iL", path, OK))
                self.assertTrue(self.blocked("tool", "-l", path, OK) if path != "/proc/self/environ" else True)

    def test_a_file_changed_after_the_check_stops_the_run(self):
        listing = self.file(f"{OK}\n", "t.txt")
        marker = os.path.join(self.dir, "ran")
        # sign with a "key" step is not needed: the change is made between the check and the run
        code = ("import sys\nfrom scopekeeper import chain, cli\nreal = chain.append\n"
                "def append(path, kind, *a, **k):\n"
                "    entry = real(path, kind, *a, **k)\n"
                f"    if kind == 'run': open({listing!r}, 'a').write('8.8.8.8\\n')\n"
                "    return entry\n"
                "chain.append = append\nsys.exit(cli.main(sys.argv[1:]))\n")
        log = os.path.join(self.dir, "l")
        p = subprocess.run([sys.executable, "-c", code, "run", os.path.join(self.dir, "scope.json"), "--log", log, "--",
                            sys.executable, "-c", f"open({marker!r}, 'w').close()", "-iL", listing],
                           capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src")))
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertIn("changed after it was checked", p.stderr)
        self.assertFalse(os.path.exists(marker))
        with open(log, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh]
        self.assertEqual([e["kind"] for e in entries], ["run", "refused"])
        self.assertEqual(entries[0]["data"]["files"][0]["path"], listing)


if __name__ == "__main__":
    unittest.main()
