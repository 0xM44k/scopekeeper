"""Signatures made with real OpenSSH keys, and many writers on one log."""
import json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
from scopekeeper import chain

ENV = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
ENV.pop("SCOPEKEEPER_SIGN_KEY", None)
ENV.pop("SCOPEKEEPER_KEY_FILE", None)


def run_cli(*args, **kw):
    return subprocess.run([sys.executable, "-m", "scopekeeper", *args], capture_output=True, text=True, env=ENV, **kw)


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs the OpenSSH client tools")
class Signatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.keys, lines = {}, []
        for who in ("alice", "bob"):
            path = os.path.join(cls.dir, who)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", who, "-f", path], check=True)
            with open(path + ".pub", encoding="utf-8") as fh:
                lines.append(f"{who} {' '.join(fh.read().split()[:2])}\n")
            cls.keys[who] = path
        cls.signers = os.path.join(cls.dir, "allowed_signers")
        with open(cls.signers, "w", encoding="utf-8") as fh:
            fh.writelines(lines)

    def log(self, *writers):
        path = os.path.join(tempfile.mkdtemp(), "l.jsonl")
        for n, who in enumerate(writers):
            chain.append(path, "note", {"note": f"n{n}"}, who, sign_key=self.keys[who])
        return path

    def rewrite(self, path, change):
        """Rebuild a self-consistent chain after `change`, keeping whatever signatures remain."""
        entries = chain.read_entries(path)
        change(entries)
        prev = chain.GENESIS
        with open(path, "w", encoding="utf-8") as fh:
            for n, entry in enumerate(entries, 1):
                entry["seq"], entry["prev"] = n, prev
                entry["hash"] = prev = chain.entry_hash(entry)
                fh.write(chain.canonical(entry) + "\n")

    def test_each_person_signs_their_own_entries(self):
        v = chain.verify(self.log("alice", "bob", "alice"), allowed_signers=self.signers)
        self.assertTrue(v["ok"], v["error"])
        self.assertEqual((v["signed"], v["signatures_verified"], v["signers"]), (3, True, ["alice", "bob"]))

    def test_without_the_signers_file_signatures_are_counted_not_claimed(self):
        v = chain.verify(self.log("alice"))
        self.assertEqual((v["ok"], v["signed"], v["signatures_verified"]), (True, 1, False))

    def test_one_person_cannot_sign_as_another(self):
        path = self.log("alice")
        chain.append(path, "note", {"note": "forged"}, "bob", sign_key=self.keys["alice"])
        v = chain.verify(path, allowed_signers=self.signers)
        self.assertFalse(v["ok"])
        self.assertIn("entry 2", v["error"])
        self.assertIn("'bob'", v["error"])

    def test_rewriting_another_persons_entry_is_caught(self):
        path = self.log("bob", "alice")
        self.rewrite(path, lambda e: e[0]["data"].update(note="changed"))
        self.assertTrue(chain.verify(path)["ok"])                     # the chain alone cannot tell
        self.assertIn("entry 1", chain.verify(path, allowed_signers=self.signers)["error"])

    def test_a_signature_commits_to_the_earlier_history(self):
        path = self.log("alice", "bob")
        self.rewrite(path, lambda e: e[0]["data"].update(note="changed"))
        with open(path, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh]
        # alice re-signs her own changed entry, but bob's signature no longer fits
        entries[0]["sig"] = chain.sign.sign(self.keys["alice"], entries[0]["hash"].encode())
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(chain.canonical(e) + "\n" for e in entries)
        self.assertIn("entry 2", chain.verify(path, allowed_signers=self.signers)["error"])

    def test_removed_signature_and_removed_entry_are_caught(self):
        path = self.log("alice", "bob")
        self.rewrite(path, lambda e: e[1].pop("sig"))
        self.assertIn("signature is missing", chain.verify(path, allowed_signers=self.signers)["error"])
        path = self.log("alice", "bob", "alice")
        self.rewrite(path, lambda e: e.pop(0))
        self.assertFalse(chain.verify(path, allowed_signers=self.signers)["ok"])

    def test_damaged_signatures_and_actor_names_fail_cleanly(self):
        for change in (lambda e: e[0].update(sig=7), lambda e: e[0].update(sig="nonsense"), lambda e: e[0].update(sig="é"),
                       lambda e: e[0].update(actor="*"), lambda e: e[0].update(actor="-Oprint-pubkey"), lambda e: e[0].update(actor=None)):
            path = self.log("alice")
            self.rewrite(path, change)
            self.assertFalse(chain.verify(path, allowed_signers=self.signers)["ok"])

    def test_missing_signers_file_fails(self):
        v = chain.verify(self.log("alice"), allowed_signers=os.path.join(self.dir, "nothing"))
        self.assertFalse(v["ok"])

    def test_a_log_is_signed_throughout_or_not_at_all(self):
        path = self.log("alice")
        with self.assertRaises(ValueError):
            chain.append(path, "note", {"note": "x"}, "bob")
        plain = os.path.join(tempfile.mkdtemp(), "p")
        chain.append(plain, "note", {"note": "x"}, "bob")
        with self.assertRaises(ValueError):
            chain.append(plain, "note", {"note": "y"}, "bob", sign_key=self.keys["bob"])

    def test_unusable_actor_or_key_writes_nothing(self):
        path = os.path.join(tempfile.mkdtemp(), "l")
        for actor, key in (("Jane Doe", self.keys["alice"]), ("a,b", self.keys["alice"]), ("alice", os.path.join(self.dir, "none")),
                           ("alice", self.signers)):
            with self.subTest(actor=actor, key=key), self.assertRaises(ValueError):
                chain.append(path, "note", {"note": "x"}, actor, sign_key=key)
        self.assertTrue(not os.path.exists(path) or os.path.getsize(path) == 0)

    def test_cli_signs_verifies_and_reports(self):
        d = tempfile.mkdtemp(); log = os.path.join(d, "l")
        scope = os.path.join(d, "s.json")
        with open(scope, "w", encoding="utf-8") as fh:
            json.dump({"engagement": "e", "authorized_by": "a", "window": {"start": "2000-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"},
                       "in_scope": {"ips": ["10.10.0.5"]}}, fh)
        p = run_cli("run", scope, "--log", log, "--actor", "alice", "--sign-key", self.keys["alice"], "--target", "10.10.0.5",
                    "--", sys.executable, "-c", "pass")
        self.assertEqual(p.returncode, 0, p.stderr)
        v = run_cli("verify", log, "--allowed-signers", self.signers)
        self.assertEqual(v.returncode, 0, v.stderr)
        self.assertIn("every signature verified (signed by alice)", v.stdout)
        self.assertIn("not checked", run_cli("verify", log).stdout)
        data = json.loads(run_cli("report", log, "--format", "json", "--allowed-signers", self.signers).stdout)
        self.assertEqual((data["signatures_verified"], data["signers"]), (True, ["alice"]))

    def test_cli_does_not_run_a_command_it_cannot_sign_for(self):
        d = tempfile.mkdtemp(); marker = os.path.join(d, "ran"); scope = os.path.join(d, "s.json")
        with open(scope, "w", encoding="utf-8") as fh:
            json.dump({"engagement": "e", "authorized_by": "a", "window": {"start": "2000-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"},
                       "in_scope": {"ips": ["10.10.0.5"]}}, fh)
        p = run_cli("run", scope, "--log", os.path.join(d, "l"), "--actor", "alice", "--sign-key", os.path.join(d, "none"),
                    "--target", "10.10.0.5", "--", sys.executable, "-c", f"open({marker!r}, 'w').close()")
        self.assertEqual(p.returncode, 2)
        self.assertFalse(os.path.exists(marker))


WRITER = """
import sys
from scopekeeper import chain
for n in range(int(sys.argv[3])):
    chain.append(sys.argv[1], "note", {"note": sys.argv[2] + ":" + str(n)}, sys.argv[2])
"""


class ManyWriters(unittest.TestCase):
    def test_concurrent_appends_keep_one_unbroken_chain(self):
        path = os.path.join(tempfile.mkdtemp(), "l")
        writers, each = 8, 30
        procs = [subprocess.Popen([sys.executable, "-c", WRITER, path, f"w{i}", str(each)], env=ENV,
                                  stderr=subprocess.PIPE, text=True) for i in range(writers)]
        errors = [p.communicate(timeout=180)[1] for p in procs]
        self.assertEqual([p.returncode for p in procs], [0] * writers, "\n".join(errors))
        v = chain.verify(path)
        self.assertTrue(v["ok"], v["error"])
        self.assertEqual(v["entries"], writers * each)
        notes = [e["data"]["note"] for e in chain.read_entries(path)]
        self.assertEqual(len(set(notes)), writers * each)

    def test_reading_is_not_blocked_while_a_writer_holds_the_lock(self):
        path = os.path.join(tempfile.mkdtemp(), "l")
        chain.append(path, "note", {"note": "x"}, "me")
        with chain.locked(path):
            self.assertTrue(chain.verify(path)["ok"])
            self.assertEqual(run_cli("verify", path).returncode, 0)

    def test_an_unfinished_last_line_is_not_glued_to_the_next_entry(self):
        path = os.path.join(tempfile.mkdtemp(), "l")
        chain.append(path, "note", {"note": "x"}, "me")
        with open(path, "rb+") as fh:
            fh.seek(-1, os.SEEK_END)
            fh.truncate()                                   # a complete entry without its newline
        chain.append(path, "note", {"note": "y"}, "me")
        self.assertEqual(chain.verify(path)["entries"], 2)
        self.assertTrue(chain.verify(path)["ok"])


if __name__ == "__main__":
    unittest.main()
