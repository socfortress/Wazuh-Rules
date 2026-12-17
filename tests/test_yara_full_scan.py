#!/usr/bin/env python3
"""Tests of Yara/yara_full_scan.sh: the script runs as root's crontab runs it, in a throwaway ubuntu:24.04 container
with Ubuntu's YARA, and must write the lines of tests/cases.py's YARA_LINES, which its yara phase sends to a real
manager:

- a scan that finds a rule with metadata on a path with spaces, a rule without metadata, a rule whose string matches
  too often (YARA warns), a file it can't read, a file too large for the script's memory limit and a file found by
  its extension: one line each;
- without the compiled ruleset, with a source ruleset in its place, and without YARA: one error, and nothing scanned.

    python3 -I -B -m unittest discover -s tests -p test_yara_full_scan.py -v

Needs Docker, and network access for apt to install YARA in the container.
"""
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cases  # noqa: E402  (YARA_LINES: what the scans must write)

SCRIPT = HERE.parent / "Yara" / "yara_full_scan.sh"
IMAGE = "ubuntu:24.04"
NAME = "wazuh-rules-yara-test-%d" % os.getpid()
LOG = "/var/ossec/logs/active-responses.log"
RULESET = cases.YARA_RULESET

# Installs YARA, compiles the test rules and writes the files the scan finds. The markers are in no other file the
# script scans: /tmp/yara-test's paths have none of its extensions.
SETUP = r"""set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends yara >/dev/null
mkdir -p /var/ossec/logs /usr/share/yara /home/alice /opt/app /srv/tools /tmp/yara-test
cat > /tmp/yara-test/rules.yar <<'EOF'
rule With_Meta
{
    meta:
        description = "matches a test marker"
        author = "SOCFortress"
    strings:
        $a = "YARA-TEST-WITH-META"
    condition:
        $a
}

rule No_Meta
{
    strings:
        $a = "YARA-TEST-NO-META"
    condition:
        $a
}

rule Many_Matches
{
    meta:
        description = "matches a string too often"
    strings:
        $a = "Q7Z!"
    condition:
        #a > 10
}
EOF
yarac /tmp/yara-test/rules.yar /tmp/yara-test/compiled.yarc
printf 'x YARA-TEST-WITH-META y\n' > '/home/alice/report with meta.txt'
printf 'x YARA-TEST-NO-META y\n' > /opt/app/no-meta.dat
printf 'x YARA-TEST-NO-META y\n' > /home/alice/locked.txt
chmod 000 /home/alice/locked.txt
# 200 MB: more than the script's ulimit -v (128000 KB) lets YARA map
head -c 200000000 /dev/zero > /opt/app/large.dat
printf '#!/bin/sh\n# YARA-TEST-NO-META\n' > /srv/tools/dropper.sh
# 1,100,000 matches: YARA stops counting at 1,000,000 and warns
yes 'Q7Z!' | head -n 1100000 | tr -d '\n' > /root/many.dat
"""

# Runs the script as root without the capabilities that let root read any file, so it can't read locked.txt.
RUN = ("setpriv --bounding-set -dac_override,-dac_read_search --inh-caps -dac_override,-dac_read_search "
       "-- bash /usr/local/sbin/yara_full_scan.sh")


def docker(*args, check=True, timeout=600, stdin=None):
    return subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, timeout=timeout,
                          check=check)


def sh(command, check=True):
    return docker("exec", NAME, "bash", "-c", command, check=check)


class YaraFullScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("docker") is None:
            if os.environ.get("CI"):
                raise RuntimeError("docker is required")
            raise unittest.SkipTest("docker is required")
        docker("run", "-d", "--name", NAME, IMAGE, "sleep", "infinity")
        cls.addClassCleanup(docker, "rm", "-fv", NAME, check=False)
        setup = docker("exec", "-i", NAME, "bash", "-s", stdin=SETUP, check=False)
        if setup.returncode != 0:
            raise RuntimeError("setting up the container failed: %s" % setup.stderr[-2000:])
        docker("cp", str(SCRIPT), "%s:/usr/local/sbin/yara_full_scan.sh" % NAME)
        sh("chown root:root /usr/local/sbin/yara_full_scan.sh && chmod 750 /usr/local/sbin/yara_full_scan.sh")

    def scan(self):
        """Runs the script on an empty log: its exit status and the lines it wrote."""
        sh(": > %s" % LOG)
        run = sh(RUN, check=False)
        lines = sh("cat %s" % LOG).stdout.splitlines()
        return run.returncode, lines

    def test_a_scan_writes_a_line_per_match_error_and_warning(self):
        sh("cp /tmp/yara-test/compiled.yarc %s" % RULESET)
        status, lines = self.scan()
        line = cases.YARA_LINES
        self.assertEqual(sorted(lines), sorted([line["with meta"], line["without meta"], line["many matches"],
                                                line["warning"], line["unreadable"], line["too large"],
                                                line["by extension"]]))
        self.assertEqual(status, 0)

    def test_no_compiled_ruleset_is_one_error_and_no_scan(self):
        sh("rm -f %s" % RULESET)
        self.assertEqual(self.scan(), (1, [cases.YARA_LINES["no ruleset"]]))

    def test_a_source_ruleset_is_one_error_and_no_scan(self):
        sh("cp /tmp/yara-test/rules.yar %s" % RULESET)
        self.assertEqual(self.scan(), (1, [cases.YARA_LINES["source ruleset"]]))

    def test_no_yara_is_one_error_and_no_scan(self):
        sh("cp /tmp/yara-test/compiled.yarc %s && mv /usr/bin/yara /usr/bin/yara.off" % RULESET)
        self.addCleanup(sh, "mv /usr/bin/yara.off /usr/bin/yara")
        self.assertEqual(self.scan(), (1, [cases.YARA_LINES["no yara"]]))


if __name__ == "__main__":
    unittest.main()
