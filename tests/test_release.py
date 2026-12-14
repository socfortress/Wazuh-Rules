#!/usr/bin/env python3
"""Tests of tools/release.py and tools/publish_release.sh: the manifest built from a throwaway git history, the
signature, and publishing to a local repository.

    pip install pyyaml && python3 -I -B -m unittest discover -s tests -p test_release.py -v

Signing needs an OpenSSL 3 binary (WAZUH_RULES_OPENSSL, else "openssl"). Without one those tests are skipped, unless
WAZUH_RULES_REQUIRE_OPENSSL=1 (CI) makes that a failure.
"""
import base64
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import release  # noqa: E402

A_V1 = b"""<group name="a_group,">
  <rule id="100001" level="3">
    <if_sid>5000, 5001</if_sid>
    <if_group>syslog|sshd</if_group>
    <list field="srcip" lookup="address_match_key">etc/lists/bad-ips</list>
    <description>A</description>
  </rule>
  <rule id="100002" level="0">
    <if_sid>100001</if_sid>
    <description>quiet</description>
  </rule>
  <rule id="5710" level="5" overwrite="yes">
    <if_group>a_group</if_group>
    <description>a stock rule, replaced</description>
  </rule>
  <!-- <rule id="100009" level="3"><if_sid>1</if_sid></rule> -->
</group>
"""
A_V2 = A_V1.replace(b"<description>A</description>", b"<description>A, version 2</description>")
A_BRANCH = A_V1.replace(b"<description>A</description>", b"<description>A, on a branch</description>")
A_V4 = A_V1.replace(b"<description>A</description>", b"<description>A, merged</description>")
B_V1 = b"""<group name="b_group,">
  <rule id="200001" level="7" frequency="4" timeframe="60">
    <if_matched_sid>200002</if_matched_sid>
    <description>B, counted</description>
  </rule>
  <rule id="200002" level="5">
    <if_matched_group>authentication_failed</if_matched_group>
    <decoded_as>json</decoded_as>
    <description>B</description>
  </rule>
</group>
"""
DECODER = b"""<decoder name="b-decoder">
  <prematch>^b: </prematch>
</decoder>
"""
OLD = b"""<group name="old,">
  <rule id="100050" level="3"><if_sid>1</if_sid><description>gone</description></rule>
</group>
"""
PACK_A = """id: pack-a
title: Pack A
summary: The first pack
ranges: ["100000-100099"]
files: ["100-a.xml"]
prerequisites:
  - kind: cdb_list
    rules: [100001]
    text: The bad-ips list
review_by:
  - group: a_group
    date: 2027-06-01
"""
PACK_B = """id: pack-b
title: Pack B
summary: The second pack
ranges: [200000-200099]
files: ["{rules}"]
decoders: ["b_decoders.xml"]
"""
HARNESS = 'DEFAULT_IMAGE="wazuh/wazuh-manager:4.14.7"\n'


def lf_hash(data):
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


class Repo:
    """A throwaway git repository."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.autocrlf", "false")
        self.when = 1_700_000_000

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True).stdout.decode()

    def write(self, path, data):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
        self.git("add", path)

    def commit(self, message, *extra):
        self.when += 60
        stamp = "@%d +0000" % self.when
        env = dict(os.environ, GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)
        subprocess.run(["git", "-C", str(self.root), "commit", "-q", "-m", message, *extra], check=True,
                       capture_output=True, env=env)
        return self.head()

    def merge(self, branch, message):
        self.when += 60
        stamp = "@%d +0000" % self.when
        env = dict(os.environ, GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)
        subprocess.run(["git", "-C", str(self.root), "merge", "-q", "--no-ff", "-m", message, branch], check=True,
                       capture_output=True, env=env)
        return self.head()

    def head(self):
        return self.git("rev-parse", "HEAD").strip()

    def count(self, commit):
        return int(self.git("rev-list", "--count", commit))


def history_repo(root):
    """Pack A's file is edited on main, then twice on a branch merged once; pack B's file gets CRLF line endings,
    then a new name; a third file comes and goes."""
    r = Repo(root)
    r.write("tests/run_tests.sh", HARNESS)
    r.write("Pack A/pack.yml", PACK_A)
    r.write("Pack A/100-a.xml", A_V1)
    r.write("Pack A/README.md", "# Pack A\n")
    r.write("Pack B/pack.yml", PACK_B.format(rules="200-b.xml"))
    r.write("Pack B/200-b.xml", B_V1)
    r.write("Pack B/b_decoders.xml", DECODER)
    r.commits = {"first": r.commit("first")}
    r.write("Pack A/100-a.xml", A_V2)
    r.commits["a2"] = r.commit("pack A, version 2")
    r.write("Pack B/200-b.xml", B_V1.replace(b"\n", b"\r\n"))
    r.commits["crlf"] = r.commit("pack B, CRLF")
    r.git("mv", "Pack B/200-b.xml", "Pack B/210-b.xml")
    r.write("Pack B/pack.yml", PACK_B.format(rules="210-b.xml"))
    r.commits["rename"] = r.commit("pack B, new name")
    r.write("Pack A/old.xml", OLD)
    r.write("Pack A/pack.yml", PACK_A.replace('files: ["100-a.xml"]', 'files: ["100-a.xml", "old.xml"]'))
    r.commits["old"] = r.commit("an old file")
    r.git("rm", "-q", "Pack A/old.xml")
    r.write("Pack A/pack.yml", PACK_A)
    r.commits["gone"] = r.commit("the old file goes")
    r.git("checkout", "-q", "-b", "feature")
    r.write("Pack A/100-a.xml", A_BRANCH)
    r.commit("on a branch")
    r.write("Pack A/100-a.xml", A_V4)
    r.commit("on a branch, again")
    r.git("checkout", "-q", "main")
    r.commits["merge"] = r.merge("feature", "Merge the branch")
    return r


def make_keys(openssl, directory, key_id="test-key", not_after=None):
    pem = Path(directory) / ("%s.pem" % key_id)
    raw = openssl.keygen(pem)
    entry = {"key_id": key_id, "public_key": base64.b64encode(raw).decode()}
    if not_after:
        entry["not_after"] = not_after
    return pem, entry


def openssl_or_skip(test):
    openssl = release.OpenSSL()
    try:
        openssl.check()
    except release.ReleaseError as e:
        if os.environ.get("WAZUH_RULES_REQUIRE_OPENSSL") == "1":
            raise
        test.skipTest("no OpenSSL 3: %s" % e)
    return openssl


class CoPilotLimits(unittest.TestCase):
    """What every CoPilot accepts (its schema/manifest.py): a release past it is refused by the build, not by CoPilots."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = history_repo(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def manifest(self):
        return json.loads(json.dumps(release.build_manifest(self.repo.root, self.repo.head(), key_id="test-key").manifest))

    def refused(self, change, words):
        m = self.manifest()
        change(m)
        with self.assertRaises(release.ReleaseError) as e:
            release.check_limits(m)
        self.assertIn(words, str(e.exception))

    def test_the_history_repo_is_within_them(self):
        release.check_limits(self.manifest())

    def test_a_long_title(self):
        self.refused(lambda m: m["packs"][0].update(title="x" * 256), "title must be text of 1 to 255 characters")

    def test_an_empty_summary(self):
        self.refused(lambda m: m["packs"][0].update(summary=""), "summary must be text of 1 to 4096 characters")

    def test_a_huge_sample_event(self):
        def change(m):
            m["samples"].append({"name": "big", "pack": "pack-a", "rule": 1, "level": 3, "location": "x",
                                 "log_format": "syslog", "event": "e" * 65537})
        self.refused(change, "event must be text of 1 to 65536 characters")

    def test_a_range_that_isnt_one(self):
        self.refused(lambda m: m["packs"][0].update(ranges=["100000-100999", "100k"]), "ranges must be a rule id")

    def test_a_tested_version_that_isnt_one(self):
        self.refused(lambda m: m.update(wazuh_tested=["4.x"]), "wazuh_tested[0] must be a version")


class ManifestFromHistory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = history_repo(cls.tmp.name)
        cls.build = release.build_manifest(cls.repo.root, cls.repo.head(), key_id="test-key")
        cls.m = cls.build.manifest
        cls.files = {f["name"]: f for f in cls.m["files"]}
        cls.packs = {p["id"]: p for p in cls.m["packs"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_the_header(self):
        r = self.repo
        self.assertEqual(self.m["format"], "socfortress-wazuh-rules/1")
        self.assertEqual(self.m["channel"], "stable")
        self.assertEqual(self.m["key_id"], "test-key")
        self.assertEqual(self.m["commit"], r.head())
        self.assertEqual(self.m["sequence"], r.count("HEAD"))
        merged = datetime.datetime.fromtimestamp(r.when, datetime.timezone.utc)  # the merge's time, not the build's
        self.assertEqual(self.m["created_at"], merged.strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertEqual(self.m["wazuh_tested"], ["4.14.7"])

    def test_every_installed_file_and_its_bytes(self):
        self.assertEqual(sorted(self.files), ["100-a.xml", "210-b.xml", "b_decoders.xml"])
        self.assertEqual(self.build.files["100-a.xml"], A_V4)
        crlf = B_V1.replace(b"\n", b"\r\n")
        b = self.files["210-b.xml"]
        self.assertEqual((b["path"], b["dir"], b["pack"], b["size"]),
                         ("Pack B/210-b.xml", "etc/rules", "pack-b", len(crlf)))
        self.assertEqual(b["sha256"], hashlib.sha256(crlf).hexdigest())
        self.assertEqual(b["sha256_lf"], lf_hash(B_V1))
        self.assertEqual(self.files["b_decoders.xml"]["dir"], "etc/decoders")
        self.assertEqual(self.files["b_decoders.xml"]["rule_ids"], [])

    def test_what_a_rule_file_defines_and_needs(self):
        a = self.files["100-a.xml"]
        self.assertEqual(a["rule_ids"], [5710, 100001, 100002])  # the commented-out 100009 isn't one
        self.assertEqual(a["overwrites"], [5710])
        self.assertEqual(a["level0"], [100002])
        self.assertEqual(a["parents"], {"rules": [5000, 5001], "groups": ["sshd", "syslog"]})  # a_group is its own
        self.assertEqual(a["lists"], ["etc/lists/bad-ips"])
        b = self.files["210-b.xml"]
        self.assertEqual(b["parents"], {"rules": [], "groups": ["authentication_failed"]})

    def test_previous_holds_every_earlier_content_main_had_but_not_a_branch_s(self):
        self.assertEqual(self.files["100-a.xml"]["previous"], sorted([lf_hash(A_V1), lf_hash(A_V2)]))
        self.assertNotIn(lf_hash(A_BRANCH), self.files["100-a.xml"]["previous"])
        self.assertEqual(self.files["100-a.xml"]["sha256_lf"], lf_hash(A_V4))

    def test_a_renamed_file_replaces_its_earlier_name(self):
        b = self.files["210-b.xml"]
        self.assertEqual(b["previous"], [])  # the CRLF copy has the same LF hash
        self.assertEqual(b["replaces"], [{"name": "200-b.xml", "sha256_lf": [lf_hash(B_V1)]}])
        self.assertNotIn("200-b.xml", [x["name"] for x in self.m["removed"]])

    def test_a_deleted_file_is_listed_as_removed(self):
        self.assertEqual(self.m["removed"], [{"name": "old.xml", "sha256_lf": [lf_hash(OLD)]}])

    def test_changed_in_is_the_last_main_commit_that_changed_the_pack_s_files(self):
        r = self.repo
        self.assertEqual(self.packs["pack-a"]["changed_in"], r.count(r.commits["merge"]))
        # The CRLF-only commit changed no content; the rename did.
        self.assertEqual(self.packs["pack-b"]["changed_in"], r.count(r.commits["rename"]))

    def test_packs_come_from_pack_yml(self):
        a = self.packs["pack-a"]
        self.assertEqual((a["title"], a["summary"], a["folder"], a["readme"]), ("Pack A", "The first pack", "Pack A",
                                                                               "Pack A/README.md"))
        self.assertEqual(a["ranges"], ["100000-100099"])
        self.assertEqual(a["prerequisites"], [{"kind": "cdb_list", "rules": ["100001"], "text": "The bad-ips list"}])
        self.assertEqual(a["review_by"], [{"group": "a_group", "date": "2027-06-01"}])
        b = self.packs["pack-b"]
        self.assertEqual((b["ranges"], b["files"], b["decoders"]), (["200000-200099"], ["210-b.xml"],
                                                                    ["b_decoders.xml"]))
        self.assertNotIn("readme", b)

    def test_the_manifest_passes_its_own_check(self):
        release.check_manifest(json.loads(release.canonical(self.m)), self.build.files)

    def test_the_same_commit_builds_the_same_bytes(self):
        again = release.build_manifest(self.repo.root, self.repo.head(), key_id="test-key")
        self.assertEqual(release.canonical(again.manifest), release.canonical(self.m))

    def test_an_older_commit_s_manifest_describes_that_commit(self):
        r = self.repo
        older = release.build_manifest(r.root, r.commits["crlf"], key_id="k").manifest
        self.assertEqual(older["sequence"], r.count(r.commits["crlf"]))
        self.assertEqual(sorted(f["name"] for f in older["files"]), ["100-a.xml", "200-b.xml", "b_decoders.xml"])
        self.assertEqual(older["removed"], [])


class Samples(unittest.TestCase):
    def test_only_standalone_log_lines_for_this_repository_s_rules(self):
        phases = [("one", [
            ("a Windows event", {"kind": "winevt", "location": "EventChannel", "system": {}, "eventdata": {}},
             "100001", 3),
            ("a JSON line", {"kind": "text", "location": "Wazuh-AWS", "event": '{"a":1}'}, "100001", 3),
            ("a near miss", {"kind": "text", "location": "Wazuh-AWS", "event": '{"a":2}'}, "none", None),
            ("not that one", {"kind": "text", "location": "x", "event": "y"}, "not 1000", None),
            ("a stock control", {"kind": "text", "location": "x", "event": "y"}, "60602", 9),
            ("a counted rule", {"kind": "text", "location": "x", "event": "y"}, "200001", 7),
        ]), ("two", [
            ("a syslog line", {"kind": "text", "location": "/var/log/audit/audit.log", "event": "type=EXECVE a"},
             "100001", 3),
        ])]
        self.assertEqual(release.samples(phases, {100001: "pack-a", 200001: "pack-b"}, {200001}), [
            {"name": "a JSON line", "pack": "pack-a", "rule": 100001, "level": 3, "location": "Wazuh-AWS",
             "log_format": "json", "event": '{"a":1}'},
            {"name": "a syslog line", "pack": "pack-a", "rule": 100001, "level": 3,
             "location": "/var/log/audit/audit.log", "log_format": "syslog", "event": "type=EXECVE a"},
        ])

    def test_rules_that_fire_only_after_earlier_events(self):
        stock = release.parse_rules("""
          <group name="syslog,auth,">
            <rule id="10" level="5"><decoded_as>json</decoded_as><description>a failure</description></rule>
            <rule id="11" level="10" frequency="6" timeframe="360">
              <if_matched_sid>10</if_matched_sid><description>six failures</description>
            </rule>
            <rule id="12" level="3"><decoded_as>json</decoded_as><group>logins,</group><description/></rule>
          </group>""")
        ours = release.parse_rules("""
          <group name="ours,">
            <rule id="100" level="12"><if_sid>11</if_sid><description>under a count</description></rule>
            <rule id="101" level="12"><if_sid>11, 10</if_sid><description>10 fires alone</description></rule>
            <rule id="102" level="12"><if_sid>100</if_sid><description>under 100</description></rule>
            <rule id="103" level="12"><if_group>logins</if_group><description>under a group</description></rule>
            <rule id="104" level="12"><if_matched_group>auth</if_matched_group><description>counts</description></rule>
            <rule id="105" level="12"><if_sid>999</if_sid><description>a parent nobody has</description></rule>
            <rule id="10" level="7" overwrite="yes"><if_sid>11</if_sid><description>stays</description></rule>
          </group>""")
        self.assertEqual(release.needs_earlier_events(stock + ours), {11, 100, 102, 104})

    def test_the_repository_s_samples_name_their_pack_s_rules(self):
        sys.path.insert(0, str(HERE))
        try:
            import cases
        finally:
            sys.path.pop(0)
        built = release.build_manifest(release.REPO, release.resolve(release.REPO, "HEAD"), key_id="k",
                                       phases=cases.phases())
        m = built.manifest
        by_pack = {}
        for f in m["files"]:
            by_pack.setdefault(f["pack"], set()).update(f["rule_ids"])
        self.assertGreater(len(m["samples"]), 100)
        for s in m["samples"]:
            self.assertIn(s["rule"], by_pack[s["pack"]], s["name"])
            self.assertNotEqual(s["location"], "EventChannel", s["name"])
        release.check_manifest(json.loads(release.canonical(m)), built.files)


class Signatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = history_repo(Path(cls.tmp.name) / "repo")
        cls.build = release.build_manifest(cls.repo.root, cls.repo.head(), key_id="test-key")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.openssl = openssl_or_skip(self)
        if not hasattr(type(self), "pem"):
            keys = Path(self.tmp.name) / "keys"
            keys.mkdir()
            type(self).pem, entry = make_keys(self.openssl, keys)
            type(self).other_pem, other = make_keys(self.openssl, keys, "other-key")
            type(self).entry, type(self).other = entry, other
        self.keys = release.parse_keys({"keys": [self.entry]}, "test")

    def signed(self, manifest=None, files=None, pem=None):
        manifest_bytes = release.canonical(manifest or self.build.manifest)
        return release.make_bundle(manifest_bytes, self.openssl.sign(str(pem or self.pem), manifest_bytes),
                                   self.build.files if files is None else files)

    def test_a_signed_bundle_verifies(self):
        verified = release.verify_bundle(self.signed(), self.keys, self.openssl)
        self.assertEqual(verified.key.key_id, "test-key")
        self.assertEqual(verified.files, self.build.files)

    def test_signing_is_reproducible(self):
        self.assertEqual(self.signed(), self.signed())

    def refused(self, raw, message, keys=None, now=None):
        with self.assertRaises(release.ReleaseError) as caught:
            release.verify_bundle(raw, keys or self.keys, self.openssl, now=now)
        self.assertIn(message, str(caught.exception))

    def test_a_changed_manifest_is_refused(self):
        bundle = json.loads(self.signed())
        manifest = json.loads(base64.b64decode(bundle["manifest"]))
        manifest["files"][0]["sha256"] = "0" * 64
        bundle["manifest"] = base64.b64encode(release.canonical(manifest)).decode()
        self.refused(json.dumps(bundle).encode(), "does not verify with any trusted key")

    def test_a_changed_file_is_refused(self):
        files = dict(self.build.files, **{"100-a.xml": A_V4.replace(b"merged", b"MERGED")})  # the same size
        self.refused(self.signed(files=files), "sha256 mismatch")

    def test_a_file_the_manifest_does_not_list_is_refused(self):
        self.refused(self.signed(files=dict(self.build.files, **{"extra.xml": b"<x/>"})), "doesn't list: extra.xml")

    def test_a_missing_file_is_refused(self):
        files = {k: v for k, v in self.build.files.items() if k != "b_decoders.xml"}
        self.refused(self.signed(files=files), "the bundle has no such file")

    def test_a_key_that_is_not_trusted_is_refused(self):
        self.refused(self.signed(pem=self.other_pem), "does not verify with any trusted key (test-key)")

    def test_an_expired_key_is_refused(self):
        keys = release.parse_keys({"keys": [dict(self.entry, not_after="2020-01-01T00:00:00Z")]}, "test")
        self.refused(self.signed(), "no longer trusted", keys=keys)

    def test_the_manifest_must_name_the_key_that_signed_it(self):
        both = release.parse_keys({"keys": [self.entry, self.other]}, "test")
        manifest = dict(self.build.manifest, key_id="test-key")
        self.refused(self.signed(manifest=manifest, pem=self.other_pem), "names key_id 'test-key', but it was signed "
                     "by trusted key 'other-key'", keys=both)

    def test_an_unknown_bundle_format_is_refused(self):
        bundle = json.loads(self.signed())
        bundle["bundle_format"] = "socfortress-wazuh-rules-bundle/2"
        self.refused(json.dumps(bundle).encode(), "unknown bundle_format")

    def test_an_unknown_manifest_format_is_refused_after_the_signature(self):
        self.refused(self.signed(manifest=dict(self.build.manifest, format="socfortress-wazuh-rules/2")),
                     "unknown manifest format")

    def test_no_trusted_key_is_not_configured(self):
        with self.assertRaises(release.ReleaseError) as caught:
            release.verify_bundle(self.signed(), [], self.openssl)
        self.assertIn("no trusted release keys", str(caught.exception))

    def test_an_encrypted_or_wrong_key_says_so_without_its_path(self):
        bad = Path(self.tmp.name) / "not-a-key.pem"
        bad.write_text("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
        with self.assertRaises(release.ReleaseError) as caught:
            self.openssl.sign(str(bad), b"x")
        self.assertNotIn(str(bad), str(caught.exception))

    def test_keygen_refuses_to_overwrite(self):
        with self.assertRaises(release.ReleaseError):
            self.openssl.keygen(self.pem)


class Publishing(unittest.TestCase):
    @staticmethod
    def bundle(sequence, salt=""):
        manifest = {"sequence": sequence, "commit": "a" * 40, "salt": salt}
        return json.dumps({"manifest": base64.b64encode(json.dumps(manifest).encode()).decode()}).encode()

    def test_what_publishing_does(self):
        self.assertEqual(release.compare(self.bundle(5), None), "publish")
        self.assertEqual(release.compare(self.bundle(5), self.bundle(4)), "publish")
        self.assertEqual(release.compare(self.bundle(5), self.bundle(5)), "unchanged")
        self.assertEqual(release.compare(self.bundle(5), self.bundle(6)), "stale")
        self.assertEqual(release.compare(self.bundle(5), self.bundle(5, "other")), "conflict")
        self.assertEqual(release.compare(self.bundle(5), b"not a bundle"), "publish")

    def test_a_conflict_fails_the_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            new, old = Path(tmp) / "new.json", Path(tmp) / "old.json"
            new.write_bytes(self.bundle(5))
            old.write_bytes(self.bundle(5, "other"))
            with open(os.devnull, "w") as quiet:
                stdout, stderr = sys.stdout, sys.stderr
                sys.stdout = sys.stderr = quiet
                try:
                    self.assertEqual(release.main(["compare", str(new), str(old)]), 1)
                    self.assertEqual(release.main(["compare", str(new)]), 0)
                finally:
                    sys.stdout, sys.stderr = stdout, stderr

    def test_the_notes_list_the_packs_changed_since_the_last_release(self):
        manifest = {"sequence": 9, "commit": "b" * 40, "wazuh_tested": ["4.14.7"],
                    "files": [{"rule_ids": [1, 2]}, {"rule_ids": [3]}],
                    "packs": [{"title": "A", "ranges": ["1-2"], "summary": "first", "changed_in": 9},
                              {"title": "B", "ranges": ["3"], "summary": "second", "changed_in": 4}]}
        text = release.notes(manifest, 8)
        self.assertIn("Packs changed since release 8:\n- **A** (1-2): first\n", text)
        self.assertNotIn("**B**", text)
        self.assertIn("2 packs, 2 files, 3 rules, tested on Wazuh 4.14.7", text)
        self.assertIn("No rule or decoder file changed since release 9.", release.notes(manifest, 9))
        self.assertIn("**B**", release.notes(manifest, None))


FAKE_GH = r"""#!/usr/bin/env bash
# gh, for tests: a GitHub Release is a directory under $FAKE_GH_DIR/releases, and every call is logged.
set -eu
echo "$*" >> "$FAKE_GH_DIR/calls.log"
cmd="$1 $2" tag="$3"
shift 3
case "$cmd" in
  "release view")
    [ -d "$FAKE_GH_DIR/releases/$tag" ] || { echo "release not found" >&2; exit 1; } ;;
  "release create")
    asset="$1"
    shift
    mkdir -p "$FAKE_GH_DIR/releases/$tag"
    cp "$asset" "$FAKE_GH_DIR/releases/$tag/bundle.json"
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --notes-file) cp "$2" "$FAKE_GH_DIR/releases/$tag/notes.md"; shift 2 ;;
        --target) echo "$2" > "$FAKE_GH_DIR/releases/$tag/target"; shift 2 ;;
        *) shift ;;
      esac
    done
    # Another run publishing meanwhile: the release branch moves before this run pushes.
    if [ -n "${FAKE_GH_MOVE:-}" ]; then
      git --git-dir="$FAKE_GH_REMOTE" update-ref refs/heads/release "$FAKE_GH_MOVE"
    fi ;;
  *) echo "unexpected gh call: $cmd" >&2; exit 3 ;;
esac
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "needs bash and git")
class PublishScript(unittest.TestCase):
    """tools/publish_release.sh against a local repository and a fake gh."""
    SCRIPT = HERE.parent / "tools" / "publish_release.sh"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.remote = self.root / "remote.git"
        self.git("init", "-q", "--bare", str(self.remote))
        (self.root / "bin").mkdir()
        gh = self.root / "bin" / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)
        self.gh = self.root / "gh"
        (self.gh / "releases").mkdir(parents=True)
        self.summary = self.root / "summary.md"
        self.count = 0

    def tearDown(self):
        self.tmp.cleanup()

    def env(self, **extra):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("GIT_", "GITHUB_", "GH_", "RELEASE_", "FAKE_GH_"))}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", HOME=str(self.root))
        env.update(extra)
        return env

    def git(self, *args, cwd=None) -> bytes:
        return subprocess.run(["git", *args], cwd=cwd, env=self.env(), check=True, capture_output=True).stdout

    @staticmethod
    def bundle(sequence, salt=""):
        manifest = {"sequence": sequence, "commit": "%040x" % sequence, "salt": salt, "wazuh_tested": ["4.14.7"],
                    "files": [{"rule_ids": [1]}],
                    "packs": [{"title": "A", "ranges": ["1"], "summary": "first", "changed_in": sequence}]}
        return release.make_bundle(release.canonical(manifest), bytes(64), {})

    def publish(self, raw, expect=0, **extra):
        self.count += 1
        path = self.root / ("bundle-%d.json" % self.count)
        path.write_bytes(raw)
        env = self.env(PATH=str(self.root / "bin") + os.pathsep + os.environ["PATH"],
                       GITHUB_REPOSITORY="socfortress/Wazuh-Rules", RELEASE_REMOTE=str(self.remote),
                       RUNNER_TEMP=str(self.root), GITHUB_STEP_SUMMARY=str(self.summary),
                       FAKE_GH_DIR=str(self.gh), FAKE_GH_REMOTE=str(self.remote), PYTHON=sys.executable, **extra)
        proc = subprocess.run(["bash", str(self.SCRIPT), str(path)], env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, expect, proc.stdout + proc.stderr)
        self.assertEqual(sorted(p.name for p in self.root.glob("publish-release.*")), [])  # its temp files are gone
        return proc

    def branch(self):
        refs = self.git("for-each-ref", "--format=%(objectname)", "refs/heads/release", cwd=self.remote).split()
        return refs[0].decode() if refs else None

    def commit_files(self, sha):
        names = self.git("ls-tree", "--name-only", "-z", sha, cwd=self.remote).decode().split("\0")
        return {n: self.git("show", "%s:%s" % (sha, n), cwd=self.remote) for n in names if n}

    def parents(self, sha):
        return self.git("rev-list", "--parents", "-n", "1", sha, cwd=self.remote).decode().split()[1:]

    def other_commit(self):
        """A commit in the remote that is no release: someone's hand edit, or another run's."""
        work = self.root / "manual"
        self.git("init", "-q", str(work))
        (work / "README.md").write_text("not a release\n")
        self.git("add", "README.md", cwd=work)
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x", cwd=work)
        self.git("push", "-q", str(self.remote), "HEAD:refs/heads/other", cwd=work)
        return self.git("rev-parse", "HEAD", cwd=work).decode().strip()

    def calls(self):
        log = self.gh / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_the_first_release_makes_the_branch_and_the_github_release(self):
        raw = self.bundle(10)
        self.publish(raw)
        sha = self.branch()
        self.assertEqual(self.commit_files(sha), {"bundle.json": raw})
        self.assertEqual(self.parents(sha), [])
        made = self.gh / "releases" / "rules-10"
        self.assertEqual((made / "bundle.json").read_bytes(), raw)
        self.assertEqual((made / "target").read_text().strip(), "%040x" % 10)
        self.assertIn("Packs:\n- **A** (1): first", (made / "notes.md").read_text())
        self.assertIn("Release 10 (%040x): publish" % 10, self.summary.read_text())

    def test_publishing_the_same_bundle_again_changes_nothing(self):
        raw = self.bundle(10)
        self.publish(raw)
        sha, calls = self.branch(), len(self.calls())
        self.publish(raw)
        self.assertEqual(self.branch(), sha)
        self.assertEqual([c.split()[:2] for c in self.calls()[calls:]], [["release", "view"]])
        self.assertIn("unchanged (release 10 is published)", self.summary.read_text())

    def test_a_missing_github_release_is_made_again(self):
        raw = self.bundle(10)
        self.publish(raw)
        sha = self.branch()
        shutil.rmtree(self.gh / "releases" / "rules-10")
        self.publish(raw)
        self.assertEqual(self.branch(), sha)
        self.assertEqual((self.gh / "releases" / "rules-10" / "bundle.json").read_bytes(), raw)

    def test_a_later_release_replaces_the_branch_with_one_new_commit(self):
        self.publish(self.bundle(10))
        first = self.branch()
        raw = self.bundle(12)
        self.publish(raw)
        sha = self.branch()
        self.assertNotEqual(sha, first)
        self.assertEqual(self.commit_files(sha), {"bundle.json": raw})
        self.assertEqual(self.parents(sha), [])
        self.assertIn("Packs changed since release 10:", (self.gh / "releases" / "rules-12" / "notes.md").read_text())

    def test_an_earlier_release_is_left_out(self):
        self.publish(self.bundle(12))
        sha = self.branch()
        self.publish(self.bundle(11))
        self.assertEqual(self.branch(), sha)
        self.assertFalse((self.gh / "releases" / "rules-11").exists())

    def test_the_same_sequence_with_other_bytes_fails(self):
        self.publish(self.bundle(12))
        sha = self.branch()
        proc = self.publish(self.bundle(12, "other"), expect=1)
        self.assertIn("CoPilots refuse it", proc.stderr)
        self.assertEqual(self.branch(), sha)

    def test_a_branch_without_a_bundle_is_replaced(self):
        self.git("update-ref", "refs/heads/release", self.other_commit(), cwd=self.remote)
        raw = self.bundle(10)
        self.publish(raw)
        self.assertEqual(self.commit_files(self.branch()), {"bundle.json": raw})
        self.assertEqual(self.parents(self.branch()), [])

    def test_a_branch_that_moved_meanwhile_is_not_overwritten(self):
        self.publish(self.bundle(10))
        moved = self.other_commit()
        self.publish(self.bundle(12), expect=1, FAKE_GH_MOVE=moved)
        self.assertEqual(self.branch(), moved)

    def test_a_branch_made_meanwhile_is_not_overwritten(self):
        moved = self.other_commit()
        self.publish(self.bundle(10), expect=1, FAKE_GH_MOVE=moved)
        self.assertEqual(self.branch(), moved)


class TrustedKeys(unittest.TestCase):
    KEY = base64.b64encode(bytes(32)).decode()

    def refused(self, data, message):
        with self.assertRaises(release.ReleaseError) as caught:
            release.parse_keys(data, "keys.json")
        self.assertIn(message, str(caught.exception))

    def test_the_shape(self):
        self.assertEqual(release.parse_keys({"keys": []}, "k"), [])
        key = release.parse_keys({"keys": [{"key_id": "a", "public_key": self.KEY,
                                            "not_after": "2028-12-31T23:59:59Z"}]}, "k")[0]
        self.assertEqual((key.key_id, key.public_key), ("a", bytes(32)))
        self.assertTrue(key.expired(datetime.datetime(2029, 1, 1, tzinfo=datetime.timezone.utc)))
        self.refused({"keys": [{"key_id": "a", "public_key": base64.b64encode(bytes(44)).decode()}]}, "raw 32-byte")
        self.refused({"keys": [{"key_id": "a", "public_key": self.KEY}] * 2}, "duplicate key_id a")
        self.refused({"keys": [{"key_id": "a", "public_key": self.KEY, "x": 1}]}, "unknown key(s) x")
        self.refused({"keys": [{"key_id": "unsigned", "public_key": self.KEY}]}, "key_id must match")
        self.refused({"keys": [{"key_id": "a", "public_key": self.KEY, "not_after": "2028-12-31"}]}, "UTC time")

    def test_the_repository_s_trust_list_parses(self):
        release.load_keys(release.KEYS_FILE)


class CleanTree(unittest.TestCase):
    def test_a_change_is_refused_and_bytecode_is_not_a_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = Repo(tmp)
            r.write("a.txt", "a\n")
            r.commit("first")
            (r.root / "__pycache__").mkdir()
            (r.root / "__pycache__" / "x.cpython-312.pyc").write_bytes(b"")
            release.check_clean(r.root)
            (r.root / "a.txt").write_text("b\n")
            with self.assertRaises(release.ReleaseError) as caught:
                release.check_clean(r.root)
            self.assertIn("a.txt", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
