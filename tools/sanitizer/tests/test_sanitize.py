"""Tests for the sanitizer. Run: python3 -m unittest discover -s tools/sanitizer/tests

Every value in fixtures/ is fake. The tests use a temporary SOC_AGENTS_HOME,
so they never touch the real ~/.soc-agents mapping.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / "sanitize.py"
FIX = HERE / "fixtures"

# Every fake "real" value in the fixtures that must not survive sanitizing.
SECRETS = [
    "172.31.", "WIN-FAKEDC0001", "FAKE-WS-ONE", "fakesocbox", "fakelab", "FAKELAB",
    "jdoe", "opsadmin", "FAKE-FILESRV", "Zebulon", "zq@gmail.com", "198.51.100.77",
    "203.0.113.9", "00:50:56:00:00:01", "1111111111-2222222222-3333333333",
    "AAF4C61DDCC5E8A2DABEDE0F3B482CD9AEA9434D", "5D41402ABC4B2A76B9719D911017C592",
]


def run(*args, home, stdin=None, check=True):
    env = dict(os.environ, SOC_AGENTS_HOME=str(home))
    return subprocess.run([sys.executable, str(TOOL), *args], input=stdin, capture_output=True,
                          text=True, env=env, check=check)


class SanitizerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()
        (self.home / "assets.json").write_text((FIX / "assets.fixture.json").read_text())

    def tearDown(self):
        self.tmp.cleanup()

    def sanitize(self, *extra):
        r = run("sanitize", str(FIX / "alerts.fixture.jsonl"), *extra, home=self.home)
        return r.stdout, r.stderr

    def test_no_fake_secret_survives(self):
        out, err = self.sanitize()
        for s in SECRETS:
            self.assertNotIn(s.lower(), out.lower(), f"leaked: {s}")
            self.assertNotIn(s.lower(), err.lower(), f"leaked to stderr: {s}")

    def test_output_is_valid_jsonl_and_keeps_context(self):
        out, _ = self.sanitize()
        docs = [json.loads(l) for l in out.splitlines() if l.strip()]
        self.assertEqual(len(docs), 4)
        spray = docs[0]
        ed = spray["data"]["win"]["eventdata"]
        self.assertEqual(spray["agent"]["name"], "DC01")
        self.assertEqual(spray["agent"]["ip"], "IP_DC01")
        self.assertTrue(ed["ipAddress"].startswith("IP_TRUSTED_"))
        self.assertEqual(ed["targetDomainName"], "CORP")
        self.assertTrue(ed["targetUserSid"].endswith("-1105"))
        # Context an analyst needs is untouched
        self.assertEqual(ed["logonType"], "3")
        self.assertEqual(ed["authenticationPackageName"], "NTLM")
        self.assertEqual(spray["rule"]["id"], "100301")
        self.assertIn("T1110.003", spray["rule"]["mitre"]["id"])
        # Same user gets the same placeholder in every record and field
        user = ed["targetUserName"]
        self.assertIn(user, spray["rule"]["description"])
        self.assertIn(user, docs[1]["data"]["win"]["eventdata"]["image"])
        self.assertIn(user, docs[1]["full_log"])
        # Builtins are kept
        self.assertEqual(docs[3]["data"]["dstuser"], "root")
        # MAC keeps its vendor prefix
        self.assertTrue(docs[2]["data"]["UNIFIclientMac"].startswith("MAC_005056_"))

    def test_mapping_is_stable_across_runs(self):
        first, _ = self.sanitize()
        second, _ = self.sanitize()
        self.assertEqual(first, second)

    def test_keep_flags(self):
        out, _ = self.sanitize("--keep-hashes", "--keep-public-ips")
        self.assertIn("AAF4C61DDCC5E8A2DABEDE0F3B482CD9AEA9434D", out)
        self.assertIn("203.0.113.9", out)
        self.assertNotIn("198.51.100.77", out)  # never_reveal wins over --keep-public-ips

    def test_restore_round_trip(self):
        out, _ = self.sanitize()
        sanitized = Path(self.tmp.name) / "s.jsonl"
        sanitized.write_text(out)
        restored = Path(self.tmp.name) / "r.jsonl"
        run("restore", str(sanitized), "-o", str(restored), home=self.home)
        original = [json.loads(l) for l in (FIX / "alerts.fixture.jsonl").read_text().splitlines() if l]
        back = [json.loads(l) for l in restored.read_text().splitlines() if l]
        self.assertEqual(back[0]["data"]["win"]["eventdata"], original[0]["data"]["win"]["eventdata"])
        self.assertEqual(back[3]["full_log"], original[3]["full_log"])

    def test_restore_refuses_a_pipe(self):
        out, _ = self.sanitize()
        r = run("restore", "-", home=self.home, stdin=out, check=False)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, "")

    def test_check_finds_leaks_without_printing_them(self):
        self.sanitize()  # builds the mapping
        leaky = Path(self.tmp.name) / "notes.md"
        leaky.write_text("The spray came from 172.31.2.84 as jdoe on WIN-FAKEDC0001.\n")
        r = run("check", str(leaky), home=self.home, check=False)
        self.assertEqual(r.returncode, 1)
        for s in ("172.31.2.84", "jdoe", "WIN-FAKEDC0001"):
            self.assertNotIn(s, r.stdout + r.stderr)
        clean = Path(self.tmp.name) / "clean.md"
        clean.write_text("The spray came from IP_TRUSTED_01 as USER_01 on DC01.\n")
        self.assertEqual(run("check", str(clean), home=self.home, check=False).returncode, 0)

    def test_opensearch_export_and_plain_text(self):
        hit = {"hits": {"hits": [{"_source": {"agent": {"name": "FAKE-WS-ONE", "ip": "172.31.4.21"}}}]}}
        r = run("sanitize", "-", home=self.home, stdin=json.dumps(hit))
        self.assertEqual(json.loads(r.stdout)["agent"]["name"], "WS01")
        r = run("sanitize", "-", home=self.home, stdin="ssh from 172.31.2.9 to fakesocbox\n")
        self.assertNotIn("172.31.2.9", r.stdout)
        self.assertIn("SOC-SRV", r.stdout)


if __name__ == "__main__":
    unittest.main()
