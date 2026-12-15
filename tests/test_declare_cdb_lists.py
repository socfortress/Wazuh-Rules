#!/usr/bin/env python3
"""Tests of tools/declare_cdb_lists.py, which wazuh_socfortress_rules.sh runs to name its CDB lists in ossec.conf.
tests/run_tests.sh also runs the installer's install_lists, twice, on a real manager's ossec.conf.

    python3 -I -B -m unittest discover -s tests -p test_declare_cdb_lists.py -v
"""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import declare_cdb_lists as dcl  # noqa: E402

LISTS = ["etc/lists/bash_profile", "etc/lists/malicious-powershell", "etc/lists/common-ports"]

# The <ruleset> of wazuh/wazuh-manager:4.14.11's ossec.conf (4.14.7's is the same), with what comes before and after it
STOCK = """<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/active-responses.log</location>
  </localfile>

  <ruleset>
    <!-- Default ruleset -->
    <decoder_dir>ruleset/decoders</decoder_dir>
    <rule_dir>ruleset/rules</rule_dir>
    <rule_exclude>0215-policy_rules.xml</rule_exclude>
    <list>etc/lists/audit-keys</list>
    <list>etc/lists/amazon/aws-eventnames</list>
    <list>etc/lists/security-eventchannel</list>
    <list>etc/lists/malicious-ioc/malware-hashes</list>
    <list>etc/lists/malicious-ioc/malicious-ip</list>
    <list>etc/lists/malicious-ioc/malicious-domains</list>

    <!-- User-defined ruleset -->
    <decoder_dir>etc/decoders</decoder_dir>
    <rule_dir>etc/rules</rule_dir>
  </ruleset>

  <rule_test>
    <enabled>yes</enabled>
  </rule_test>
</ossec_config>
"""


class AddLists(unittest.TestCase):
    def test_adds_each_list_before_the_closing_tag_indented_like_the_block(self):
        text, added = dcl.add_lists(STOCK, LISTS)
        self.assertEqual(added, LISTS)
        self.assertIn("    <rule_dir>etc/rules</rule_dir>\n"
                      "    <list>etc/lists/bash_profile</list>\n"
                      "    <list>etc/lists/malicious-powershell</list>\n"
                      "    <list>etc/lists/common-ports</list>\n"
                      "  </ruleset>\n", text)
        # Nothing else changes
        self.assertEqual(text.replace("".join("    <list>%s</list>\n" % p for p in LISTS), ""), STOCK)

    def test_a_second_run_changes_nothing(self):
        once, _ = dcl.add_lists(STOCK, LISTS)
        twice, added = dcl.add_lists(once, LISTS)
        self.assertEqual((twice, added), (once, []))

    def test_adds_only_the_lists_not_named_yet(self):
        conf = STOCK.replace("  </ruleset>", "    <list>etc/lists/common-ports</list>\n  </ruleset>")
        text, added = dcl.add_lists(conf, LISTS)
        self.assertEqual(added, LISTS[:2])
        self.assertEqual(text.count("<list>etc/lists/common-ports</list>"), 1)

    def test_a_list_named_in_a_comment_is_not_named(self):
        conf = STOCK.replace("<!-- Default ruleset -->", "<!-- <list>etc/lists/bash_profile</list> -->")
        conf = conf.replace("  </ruleset>", "    <!--\n    <list>etc/lists/common-ports</list>\n    -->\n  </ruleset>")
        _, added = dcl.add_lists(conf, LISTS)
        self.assertEqual(added, LISTS)

    def test_a_list_named_with_its_cdb_file_is_named(self):
        conf = STOCK.replace("  </ruleset>", "    <list>etc/lists/bash_profile.cdb</list>\n  </ruleset>")
        _, added = dcl.add_lists(conf, LISTS)
        self.assertEqual(added, LISTS[1:])

    def test_a_list_named_in_another_ruleset_block_counts_and_lines_go_into_the_first(self):
        conf = STOCK.replace("</ossec_config>\n", "</ossec_config>\n<ossec_config>\n  <ruleset>\n"
                             "    <list>etc/lists/malicious-powershell</list>\n  </ruleset>\n</ossec_config>\n")
        text, added = dcl.add_lists(conf, LISTS)
        self.assertEqual(added, [LISTS[0], LISTS[2]])
        self.assertLess(text.index("<list>etc/lists/bash_profile</list>"), text.index("<rule_test>"))

    def test_a_ruleset_inside_a_comment_is_not_the_ruleset(self):
        conf = "<!-- <ruleset>\n  </ruleset> -->\n" + STOCK
        text, _ = dcl.add_lists(conf, LISTS)
        self.assertTrue(text.startswith("<!-- <ruleset>\n  </ruleset> -->\n"))
        self.assertIn("<list>etc/lists/common-ports</list>\n  </ruleset>\n\n  <rule_test>", text)

    def test_no_ruleset_block(self):
        self.assertEqual(dcl.add_lists("<ossec_config>\n</ossec_config>\n", LISTS), (None, []))

    def test_keeps_crlf_line_endings(self):
        text, _ = dcl.add_lists(STOCK.replace("\n", "\r\n"), LISTS[:1])
        self.assertIn("    <rule_dir>etc/rules</rule_dir>\r\n    <list>etc/lists/bash_profile</list>\r\n  </ruleset>", text)
        self.assertNotIn("\r\r", text)
        self.assertEqual(text.count("\n"), text.count("\r\n"))

    def test_a_closing_tag_on_a_line_of_its_own_content(self):
        conf = "<ossec_config><ruleset><rule_dir>etc/rules</rule_dir></ruleset></ossec_config>\n"
        text, _ = dcl.add_lists(conf, LISTS[:1])
        self.assertEqual(text, "<ossec_config><ruleset><rule_dir>etc/rules</rule_dir>"
                               "<list>etc/lists/bash_profile</list></ruleset></ossec_config>\n")

    def test_names_each_list_once_however_it_is_given(self):
        _, added = dcl.add_lists(STOCK, [LISTS[0], LISTS[0], LISTS[0] + ".cdb"])
        self.assertEqual(added, [LISTS[0]])

    def test_list_names_as_wazuh_reads_them(self):
        self.assertEqual(dcl.list_name("etc/lists/x.cdb"), "etc/lists/x")
        self.assertEqual(dcl.list_name("x"), "ruleset/rules/x")
        self.assertEqual(dcl.list_name("etc/lists/x"), "etc/lists/x")


class Main(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.conf = os.path.join(self.dir.name, "ossec.conf")
        with open(self.conf, "w") as fh:
            fh.write(STOCK)

    def tearDown(self):
        self.dir.cleanup()

    def run_main(self, *paths):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = dcl.main(["declare_cdb_lists.py", self.conf] + list(paths))
        return code, out.getvalue(), err.getvalue()

    def read(self):
        with open(self.conf) as fh:
            return fh.read()

    def test_prints_the_lists_it_adds_then_nothing(self):
        self.assertEqual(self.run_main(*LISTS), (0, "".join(p + "\n" for p in LISTS), ""))
        self.assertEqual(self.read(), dcl.add_lists(STOCK, LISTS)[0])
        self.assertEqual(self.run_main(*LISTS), (0, "", ""))

    def test_refuses_a_path_outside_etc_lists_or_one_that_needs_escaping(self):
        for path in ("etc/rules/x", "/var/ossec/etc/lists/x", "etc/lists/x<y", "etc/lists/x&y", "etc/lists/../x", "etc/lists/"):
            with self.subTest(path=path):
                code, out, err = self.run_main(path)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("not a list path", err)
        self.assertEqual(self.read(), STOCK)

    def test_no_ruleset_block_changes_nothing(self):
        with open(self.conf, "w") as fh:
            fh.write("<ossec_config>\n</ossec_config>\n")
        code, out, err = self.run_main(*LISTS)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("<list>etc/lists/bash_profile</list>", err)
        self.assertEqual(self.read(), "<ossec_config>\n</ossec_config>\n")

    def test_usage(self):
        code, _, err = self.run_main()
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)


if __name__ == "__main__":
    unittest.main()
