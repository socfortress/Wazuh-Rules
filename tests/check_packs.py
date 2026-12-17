#!/usr/bin/env python3
"""Checks every rule pack's pack.yml against the files of the repository.

A rule pack is a top-level folder holding Wazuh rule or decoder files, described by the pack.yml in that folder
(see "Rule packs" in the README). wazuh_socfortress_rules.sh copies every file of the repository whose name ends
in "xml" into etc/rules, flattened, then moves its decoder files to etc/decoders. This script fails when:

- a file ending in "xml" is not directly inside a pack folder, or not listed exactly once in its pack.yml;
- two such files share a name (the second one copied replaces the first in etc/rules);
- the decoder files the packs list are not exactly the ones the installer and tests/run_tests.sh move;
- a rule reads a CDB list that neither its pack's folder nor another pack ships, that the installer's install_lists
  doesn't install, or that no cdb_list prerequisite names with the rule (one that names another pack's list names its
  file too); the installer installs a list no rule reads; or a list has a line that Wazuh would drop (no ':') or
  read as another key (spaces around the key, quotes), or a key twice;
- a pack.yml has an unknown, missing or misshapen key;
- a rule ID is defined twice (Wazuh 4.5 and later keep the first one loaded and drop the other: warning 7612);
- a rule names a MITRE technique that analysisd doesn't load from Wazuh's MITRE database (revoked, deprecated, or
  newer than the database; MITRE_LIST lists the ones it loads): it logs a warning for every alert of the rule and
  leaves the technique out of the alert;
- a rule's ID is outside its pack's ranges, or two packs' ranges overlap;
- an overwrite="yes" rule replaces a rule of this repository rather than a stock one, or two replace the same;
- a prerequisite or review date names a rule or group the pack doesn't have.

With --stock (Wazuh's own rules, copied from the manager image as tests/rule_parents.py explains), it also fails
when a pack's range holds a stock rule ID, a rule reuses one, or an overwrite="yes" rule has no stock rule to
replace (warning 7613).

    python3 -I tests/check_packs.py                           # needs PyYAML: pip install pyyaml
    python3 -I tests/check_packs.py --stock /tmp/stock-rules  # also against the stock ruleset
    python3 -I tests/check_packs.py --ranges                  # every pack's ranges in ID order, to pick a free one
"""
import argparse
import datetime
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("check_packs.py needs PyYAML: pip install pyyaml")

REPO = Path(__file__).resolve().parent.parent
INSTALLER = "wazuh_socfortress_rules.sh"
HARNESS = "tests/run_tests.sh"

KEYS = {"id", "title", "summary", "ranges", "files", "decoders", "prerequisites", "review_by"}
REQUIRED = ("id", "title", "summary", "ranges")
PREREQUISITE_KEYS = {"kind", "text", "rules", "snippet"}
REVIEW_KEYS = {"group", "date"}
KINDS = {
    "sysmon", "agent_localfile", "agent_query", "windows_audit", "endpoint_script", "wazuh_module",
    "integration", "active_response", "ossec_ruleset", "cdb_list", "other",
}
PACK_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.xml")
RANGE = re.compile(r"([0-9]+)(?:-([0-9]+))?")
MAX_RULE_ID = 999999
LIMITS = {"id": 64, "title": 80, "summary": 200, "text": 300}
SNIPPET_LIMIT = 4000
LINE_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
BLOCK_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")  # tab and newline allowed

COMMENT = re.compile(r"<!--.*?-->", re.S)
RULE_TAG = re.compile(r"<rule\b([^>]*)>")
RULE_BLOCK = re.compile(r"<rule\b([^>]*)>(.*?)</rule>", re.S)
LIST_ELEMENT = re.compile(r"<list\b[^>]*>([^<]*)</list>")
LIST_IN_ETC = re.compile(r"etc/lists/([A-Za-z0-9][A-Za-z0-9._-]*)")
DECODER_TAG = re.compile(r"<decoder\b")
GROUP_NAME = re.compile(r"<group\s+name\s*=\s*(?:\"([^\"]*)\"|'([^']*)')\s*>")
GROUP_ELEMENT = re.compile(r"<group>([^<]*)</group>")
MITRE_BLOCK = re.compile(r"<mitre>(.*?)</mitre>", re.S)
MITRE_ID = re.compile(r"<id>([^<]*)</id>")
# The technique IDs analysisd loads from the MITRE database of the tested Wazuh (not revoked, not deprecated)
MITRE_LIST = "Agentic AI Attacks/tools/wazuh_mitre_techniques.txt"


class Loader(yaml.SafeLoader):
    """A safe loader that refuses a key given twice in one mapping (PyYAML keeps the last one, silently)."""


def _mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, "duplicate key %r" % (key,), key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


class Pack:
    def __init__(self, folder, data):
        self.folder, self.data = folder, data
        self.ranges = []      # [(low, high)]
        self.rules = {}       # rule ID -> file name, overwrite="yes" rules left out
        self.overwrites = {}  # rule ID -> file name
        self.groups = set()
        self.list_reads = []  # (rule ID, the <list> path, file name)


def attr(tag, name):
    m = re.search(r"\b%s\s*=\s*(?:\"([^\"]*)\"|'([^']*)')" % name, tag)
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else m.group(2)


def repository_files():
    """Paths (relative, "/"-separated) of the files a clone has, plus untracked ones git doesn't ignore."""
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            check=True, capture_output=True,
        ).stdout
        return sorted({p for p in out.decode("utf-8").split("\0") if p and (REPO / p).is_file()})
    except (OSError, subprocess.CalledProcessError):
        return sorted(p.relative_to(REPO).as_posix() for p in REPO.rglob("*")
                      if p.is_file() and ".git" not in p.relative_to(REPO).parts)


def moved_decoders(errors):
    """The decoder files wazuh_socfortress_rules.sh and tests/run_tests.sh move to etc/decoders."""
    found = {}
    installer = (REPO / INSTALLER).read_text(encoding="utf-8")
    m = re.search(r"\bdecoders=\(\s*(.*?)\)", installer, re.S)
    if m:
        found[INSTALLER] = set(re.findall(r"\"([^\"]+)\"", m.group(1)))
    harness = (REPO / HARNESS).read_text(encoding="utf-8")
    for m in re.finditer(r"\bfor d in ([^;\n]+); do", harness):
        names = m.group(1).split()
        if names and all(n.endswith(".xml") for n in names):
            found[HARNESS] = set(names)
    for source in (INSTALLER, HARNESS):
        if source not in found:
            errors.append("%s: can't find its list of decoder files" % source)
    return found


def range_value(value):
    """(low, high) for 204050, "204050" or "204000-204099"; None if it isn't one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        value = str(value)
    if not isinstance(value, str):
        return None
    m = RANGE.fullmatch(value)
    if not m:
        return None
    low = int(m.group(1))
    high = int(m.group(2)) if m.group(2) else low
    if not (1 <= low <= high <= MAX_RULE_ID) or value != (str(low) if low == high else "%d-%d" % (low, high)):
        return None
    return low, high


def text_problem(value, limit, multiline=False):
    if not isinstance(value, str) or not value.strip():
        return "must be text"
    if not multiline and value != value.strip():
        return "has leading or trailing spaces"
    if not multiline and ("\n" in value or "\r" in value):
        return "must be one line"
    if (BLOCK_CONTROL if multiline else LINE_CONTROL).search(value):
        return "has control characters"
    if any(unicodedata.category(c) == "Cf" for c in value):
        return "has invisible formatting characters"
    if len(value) > limit:
        return "is longer than %d characters" % limit
    return None


def file_list(pack, key, errors, where):
    names = pack.data.get(key)
    if names is None:
        return []
    if not isinstance(names, list) or not names:
        errors.append("%s: %s must be a non-empty list of file names" % (where, key))
        return []
    good = []
    for name in names:
        if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
            errors.append("%s: %s: %r is not a file name (letters, digits, '.', '_', '-', ending in .xml)"
                          % (where, key, name))
        elif name in good:
            errors.append("%s: %s lists %s twice" % (where, key, name))
        else:
            good.append(name)
    return good


def read_xml(path, errors):
    try:
        return COMMENT.sub("", path.read_text(encoding="utf-8"))
    except UnicodeDecodeError:
        errors.append("%s: not UTF-8" % path.relative_to(REPO).as_posix())
        return ""


_TECHNIQUES = {}


def known_techniques(errors):
    """MITRE_LIST's technique IDs, read once; None (and an error) when it can't be read."""
    if "ids" not in _TECHNIQUES:
        try:
            lines = (REPO / MITRE_LIST).read_text(encoding="utf-8").splitlines()
            _TECHNIQUES["ids"] = {ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")}
        except (OSError, UnicodeDecodeError) as e:
            errors.append("%s: can't be read (%s), so MITRE IDs aren't checked" % (MITRE_LIST, e))
            _TECHNIQUES["ids"] = None
    return _TECHNIQUES["ids"]


def check_rule_file(pack, name, errors):
    rel = "%s/%s" % (pack.folder, name)
    text = read_xml(REPO / rel, errors)
    if DECODER_TAG.search(text):
        errors.append("%s: holds decoders: list it under decoders, or move the decoders to a decoder file" % rel)
    tags = RULE_TAG.findall(text)
    if not tags:
        errors.append("%s: defines no rule" % rel)
    for tag in tags:
        rid, level = attr(tag, "id"), attr(tag, "level")
        if rid is None or not rid.isdigit() or not 1 <= int(rid) <= MAX_RULE_ID:
            errors.append("%s: rule with id %r: IDs are 1 to %d" % (rel, rid, MAX_RULE_ID))
            continue
        if level is None or not level.isdigit() or int(level) > 16:
            errors.append("%s: rule %s: level %r is not 0 to 16" % (rel, rid, level))
        rid = int(rid)
        table = pack.overwrites if attr(tag, "overwrite") == "yes" else pack.rules
        if rid in table:
            errors.append("%s: rule %s is defined twice in this pack (also in %s)" % (rel, rid, table[rid]))
        else:
            table[rid] = name
    names = [a or b for a, b in GROUP_NAME.findall(text)] + GROUP_ELEMENT.findall(text)
    for value in names:
        pack.groups.update(g.strip() for g in value.split(",") if g.strip())
    techniques = known_techniques(errors)
    for tag, body in RULE_BLOCK.findall(text):
        rid = attr(tag, "id")
        if rid and rid.isdigit():
            pack.list_reads += [(int(rid), path, name) for path in LIST_ELEMENT.findall(body)]
        if techniques is None:
            continue
        for block in MITRE_BLOCK.findall(body):
            for tid in MITRE_ID.findall(block):
                if tid.strip() not in techniques:
                    errors.append("%s: rule %s: MITRE ID %r isn't one analysisd loads from Wazuh's MITRE database (see "
                                  "%s): it logs a warning for every alert of the rule and leaves the ID out"
                                  % (rel, rid, tid.strip(), MITRE_LIST))


def check_decoder_file(pack, name, errors):
    rel = "%s/%s" % (pack.folder, name)
    text = read_xml(REPO / rel, errors)
    if not DECODER_TAG.search(text):
        errors.append("%s: listed under decoders but defines no decoder" % rel)
    if RULE_TAG.search(text):
        errors.append("%s: listed under decoders but defines rules" % rel)


def check_ranges(pack, errors, where):
    values = pack.data.get("ranges")
    if not isinstance(values, list) or not values:
        errors.append("%s: ranges must be a non-empty list such as [\"204000-204099\"]" % where)
        return
    for value in values:
        parsed = range_value(value)
        if parsed is None:
            errors.append("%s: ranges: %r is not a rule ID or an ID range such as \"204000-204099\"" % (where, value))
        else:
            pack.ranges.append(parsed)
    pack.ranges.sort()
    for (low_a, high_a), (low_b, high_b) in zip(pack.ranges, pack.ranges[1:]):
        if low_b <= high_a:
            errors.append("%s: ranges %d-%d and %d-%d overlap" % (where, low_a, high_a, low_b, high_b))


def in_ranges(rid, ranges):
    return any(low <= rid <= high for low, high in ranges)


def check_rule_refs(pack, values, errors, where):
    if not isinstance(values, list) or not values:
        errors.append("%s: rules must be a non-empty list of rule IDs or ranges of this pack" % where)
        return
    for value in values:
        parsed = range_value(value)
        if parsed is None:
            errors.append("%s: rules: %r is not a rule ID or an ID range" % (where, value))
            continue
        low, high = parsed
        if low == high and low not in pack.rules:
            errors.append("%s: rules: %d is not a rule of this pack" % (where, low))
        elif not any(low <= rid <= high for rid in pack.rules):
            errors.append("%s: rules: %s holds no rule of this pack" % (where, value))


def check_prerequisites(pack, errors, where):
    items = pack.data.get("prerequisites")
    if items is None:
        return
    if not isinstance(items, list):
        errors.append("%s: prerequisites must be a list" % where)
        return
    for n, item in enumerate(items, 1):
        at = "%s: prerequisites[%d]" % (where, n)
        if not isinstance(item, dict):
            errors.append("%s: must be a mapping with kind and text" % at)
            continue
        for key in sorted(set(item) - PREREQUISITE_KEYS, key=str):
            errors.append("%s: unknown key %r" % (at, key))
        if item.get("kind") not in KINDS:
            errors.append("%s: kind %r is not one of %s" % (at, item.get("kind"), ", ".join(sorted(KINDS))))
        problem = text_problem(item.get("text"), LIMITS["text"])
        if problem:
            errors.append("%s: text %s" % (at, problem))
        if "rules" in item:
            check_rule_refs(pack, item["rules"], errors, at)
        if "snippet" in item:
            problem = text_problem(item["snippet"], SNIPPET_LIMIT, multiline=True)
            if problem:
                errors.append("%s: snippet %s" % (at, problem))


def check_review_by(pack, errors, where):
    items = pack.data.get("review_by")
    if items is None:
        return
    if not isinstance(items, list):
        errors.append("%s: review_by must be a list" % where)
        return
    for n, item in enumerate(items, 1):
        at = "%s: review_by[%d]" % (where, n)
        if not isinstance(item, dict) or set(item) != REVIEW_KEYS:
            errors.append("%s: must be a mapping with exactly group and date" % at)
            continue
        if item["group"] not in pack.groups:
            errors.append("%s: no rule of this pack is in group %r" % (at, item["group"]))
        date = item["date"]
        if isinstance(date, str):
            try:
                date = datetime.date.fromisoformat(date)
            except ValueError:
                pass
        if type(date) is not datetime.date:
            errors.append("%s: date %r is not a date such as 2027-06-01" % (at, item["date"]))


def load(errors):
    """Every pack, keyed by folder, after checking its pack.yml and its files."""
    files = repository_files()
    xml = [p for p in files if p.rsplit("/", 1)[-1].endswith("xml")]
    folders = {}
    for path in xml:
        parts = path.split("/")
        if len(parts) != 2:
            errors.append("%s: the installer copies every file ending in \"xml\" into etc/rules; keep rule and "
                          "decoder files directly inside a pack folder, and other XML out of the repository" % path)
            continue
        folders.setdefault(parts[0], []).append(parts[1])
    for path in files:
        if path.rsplit("/", 1)[-1] == "pack.yml" and (path.count("/") != 1 or path.split("/")[0] not in folders):
            errors.append("%s: a pack.yml belongs in a top-level folder that holds rule or decoder files" % path)

    names = {}
    for path in xml:
        names.setdefault(path.rsplit("/", 1)[-1], []).append(path)
    for name, paths in sorted(names.items()):
        if len(paths) > 1:
            errors.append("%s: the installer flattens every file into etc/rules, so only one would remain: %s"
                          % (name, ", ".join(paths)))

    packs = {}
    for folder in sorted(folders):
        where = "%s/pack.yml" % folder
        if not (REPO / where).is_file():
            errors.append("%s: missing (the folder holds %s)" % (where, ", ".join(sorted(folders[folder]))))
            continue
        try:
            # Loader is yaml.SafeLoader plus a duplicate-key check: it builds only plain data, never objects.
            data = yaml.load((REPO / where).read_text(encoding="utf-8"), Loader=Loader)  # noqa: S506
        except (yaml.YAMLError, ValueError, TypeError) as e:  # an impossible date is a ValueError
            errors.append("%s: not valid YAML: %s" % (where, str(e).replace("\n", " ")))
            continue
        if not isinstance(data, dict):
            errors.append("%s: must be a mapping" % where)
            continue
        pack = packs[folder] = Pack(folder, data)
        for key in sorted(set(data) - KEYS, key=str):
            errors.append("%s: unknown key %r" % (where, key))
        for key in REQUIRED:
            if key not in data:
                errors.append("%s: %s is missing" % (where, key))
        pid = data.get("id")
        if not isinstance(pid, str) or not PACK_ID.fullmatch(pid) or len(pid) > LIMITS["id"]:
            errors.append("%s: id %r must be lowercase letters and digits joined by '-'" % (where, pid))
        for key in ("title", "summary"):
            if key in data:
                problem = text_problem(data[key], LIMITS[key])
                if problem:
                    errors.append("%s: %s %s" % (where, key, problem))
        rule_files = file_list(pack, "files", errors, where)
        decoder_files = file_list(pack, "decoders", errors, where)
        if not rule_files and not decoder_files:
            errors.append("%s: lists no files (files: rule files, decoders: decoder files)" % where)
        listed = rule_files + decoder_files
        for name in sorted(set(rule_files) & set(decoder_files)):
            errors.append("%s: %s is listed under both files and decoders" % (where, name))
        for name in sorted(set(folders[folder]) - set(listed)):
            errors.append("%s: %s/%s is not listed (the installer installs it all the same)" % (where, folder, name))
        for name in sorted(set(listed) - set(folders[folder])):
            errors.append("%s: lists %s, which is not in the folder" % (where, name))
        for name in rule_files:
            if name in folders[folder]:
                check_rule_file(pack, name, errors)
        for name in decoder_files:
            if name in folders[folder] and name not in rule_files:
                check_decoder_file(pack, name, errors)
        check_ranges(pack, errors, where)
        check_prerequisites(pack, errors, where)
        check_review_by(pack, errors, where)
    return packs


def check_repository(packs, errors):
    ids = {}
    for folder, pack in packs.items():
        pid = pack.data.get("id")
        if isinstance(pid, str):
            ids.setdefault(pid, []).append(folder)
    for pid, owners in sorted(ids.items()):
        if len(owners) > 1:
            errors.append("pack id %r is used by %s" % (pid, ", ".join(owners)))
    titles = {}
    for folder, pack in packs.items():
        title = pack.data.get("title")
        if isinstance(title, str):
            titles.setdefault(title.casefold(), []).append(folder)
    for owners in titles.values():
        if len(owners) > 1:
            errors.append("title %r is used by %s" % (packs[owners[0]].data["title"], ", ".join(owners)))

    owner = {}
    for folder, pack in sorted(packs.items()):
        for rid, name in sorted(pack.rules.items()):
            if rid in owner:
                first, second = sorted([owner[rid], "%s/%s" % (folder, name)], key=lambda p: p.rsplit("/", 1)[-1])
                errors.append("rule %d is defined in %s and %s: Wazuh 4.5 and later load only %s's (warning 7612)"
                              % (rid, first, second, first))
            else:
                owner[rid] = "%s/%s" % (folder, name)
            if not in_ranges(rid, pack.ranges):
                errors.append("%s/%s: rule %d is outside the pack's ranges %s"
                              % (folder, name, rid, ", ".join(fmt(r) for r in pack.ranges)))
    replaced = {}
    for folder, pack in sorted(packs.items()):
        for rid, name in sorted(pack.overwrites.items()):
            here = "%s/%s" % (folder, name)
            if rid in owner:
                errors.append("%s: rule %d has overwrite=\"yes\" but replaces %s, a rule of this repository: "
                              "change that rule instead" % (here, rid, owner[rid]))
            if rid in replaced:
                errors.append("rule %d is overwritten by both %s and %s" % (rid, replaced[rid], here))
            else:
                replaced[rid] = here

    spans = sorted((low, high, folder) for folder, pack in packs.items() for low, high in pack.ranges)
    for (low_a, high_a, a), (low_b, high_b, b) in zip(spans, spans[1:]):
        if low_b <= high_a and a != b:
            errors.append("ranges overlap: %s %s and %s %s" % (a, fmt((low_a, high_a)), b, fmt((low_b, high_b))))


def check_decoders(packs, errors):
    listed = {name for pack in packs.values() for name in (pack.data.get("decoders") or []) if isinstance(name, str)}
    for source, moved in moved_decoders(errors).items():
        for name in sorted(listed - moved):
            errors.append("%s: doesn't move %s, which a pack lists under decoders" % (source, name))
        for name in sorted(moved - listed):
            errors.append("%s: moves %s, which no pack lists under decoders" % (source, name))


def installed_lists(errors):
    """The CDB list files wazuh_socfortress_rules.sh's install_lists installs, as "folder/file"."""
    installer = (REPO / INSTALLER).read_text(encoding="utf-8")
    m = re.search(r"\blists=\(\s*(.*?)\)", installer, re.S)
    if not m:
        errors.append("%s: can't find install_lists' list of CDB list files" % INSTALLER)
        return []
    return re.findall(r"\"([^\"]+)\"", m.group(1))


def covers(rules, rid):
    """Whether a prerequisite's rules (absent: the whole pack) include rule RID."""
    if rules is None:
        return True
    spans = [range_value(v) for v in rules] if isinstance(rules, list) else []
    return any(span and span[0] <= rid <= span[1] for span in spans)


def check_list_file(entry, errors):
    """A CDB list as Wazuh compiles it (src/analysisd/lists_make.c): a key and a value per line, split at the first
    ':'. Wazuh drops a line without one, keeps spaces as part of the key, and reads quotes as quoting."""
    try:
        text = (REPO / entry).read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        errors.append("%s: not UTF-8" % entry)
        return
    if not text.endswith("\n"):
        errors.append("%s: doesn't end with a newline" % entry)
    seen = {}
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        where = "%s:%d" % (entry, n)
        if BLOCK_CONTROL.search(line) or "\t" in line:
            errors.append("%s: has control characters" % where)
        elif '"' in line:
            errors.append("%s: has a quote, which Wazuh reads as quoting the key or value" % where)
        elif ":" not in line:
            errors.append("%s: %r has no ':', so Wazuh drops it" % (where, line))
        else:
            key = line.split(":", 1)[0]
            if not key or key != key.strip():
                errors.append("%s: the key %r is empty or has spaces around it, which stay part of it" % (where, key))
            elif key in seen:
                errors.append("%s: the key %r is also on line %d" % (where, key, seen[key]))
            else:
                seen[key] = n


def check_lists(packs, errors):
    installed = installed_lists(errors)
    targets = {}
    for entry in installed:
        targets.setdefault(entry.rsplit("/", 1)[-1], []).append(entry)
        if (REPO / entry).is_file():
            check_list_file(entry, errors)
        else:
            errors.append("%s: install_lists installs %s, which is not a file of this repository" % (INSTALLER, entry))
    for name, entries in sorted(targets.items()):
        if len(entries) > 1:
            errors.append("%s: install_lists installs %s, all as etc/lists/%s" % (INSTALLER, " and ".join(entries), name))
    read = set()
    for folder, pack in sorted(packs.items()):
        prerequisites = [p for p in pack.data.get("prerequisites") or [] if isinstance(p, dict) and p.get("kind") == "cdb_list"]
        for rid, path, name in pack.list_reads:
            rel = "%s/%s" % (folder, name)
            m = LIST_IN_ETC.fullmatch(path)
            if not m:
                errors.append("%s: rule %d reads the list %r: one this repository ships is etc/lists/<file>" % (rel, rid, path))
                continue
            own = "%s/%s" % (folder, m.group(1))
            shipped = targets.get(m.group(1), [])
            # A list another pack ships: the installer installs one file per name, the one every pack's rules read.
            entry = own if (REPO / own).is_file() or len(shipped) != 1 else shipped[0]
            read.add(entry)
            if not (REPO / entry).is_file():
                errors.append("%s: rule %d reads %s, but neither %s nor another pack has a file %s for the installer to install"
                              % (rel, rid, path, folder, m.group(1)))
            elif entry not in installed:
                errors.append("%s: install_lists doesn't install %s, which rule %d of %s reads" % (INSTALLER, entry, rid, rel))
            snippet = "<list>%s</list>" % path
            named = [p for p in prerequisites if snippet in (p.get("snippet") or "") and covers(p.get("rules"), rid)]
            if not named:
                errors.append("%s/pack.yml: no cdb_list prerequisite names rule %d with the snippet %s" % (folder, rid, snippet))
            elif entry != own and not any(entry in (p.get("text") or "") for p in named):
                errors.append("%s/pack.yml: the cdb_list prerequisite of rule %d doesn't name %s, the other pack's file it reads"
                              % (folder, rid, entry))
    for entry in installed:
        if entry not in read and (REPO / entry).is_file():
            errors.append("%s: install_lists installs %s, which no rule reads" % (INSTALLER, entry))


def check_stock(packs, directory, errors):
    stock = set()
    for path in sorted(Path(directory).glob("*.xml")):
        text = COMMENT.sub("", path.read_text(encoding="utf-8", errors="replace"))
        stock.update(int(rid) for rid in (attr(tag, "id") for tag in RULE_TAG.findall(text)) if rid and rid.isdigit())
    if not stock:
        errors.append("--stock %s: no stock rule file found" % directory)
        return
    for folder, pack in sorted(packs.items()):
        for low, high in pack.ranges:
            inside = sorted(rid for rid in stock if low <= rid <= high)
            if inside:
                errors.append("%s/pack.yml: range %s holds Wazuh's own rule IDs %s"
                              % (folder, fmt((low, high)), ", ".join(fmt(r) for r in runs(inside))))
        for rid, name in sorted(pack.rules.items()):
            if rid in stock:
                errors.append("%s/%s: rule %d is also a stock rule: Wazuh 4.5 and later drop this one (warning 7612); "
                              "add overwrite=\"yes\" to replace the stock rule on purpose" % (folder, name, rid))
        for rid, name in sorted(pack.overwrites.items()):
            if rid not in stock:
                errors.append("%s/%s: rule %d has overwrite=\"yes\" but there is no stock rule %d (warning 7613)"
                              % (folder, name, rid, rid))


def runs(ids):
    """[(low, high)] for sorted IDs, consecutive ones joined."""
    out = []
    for rid in ids:
        if out and out[-1][1] == rid - 1:
            out[-1] = (out[-1][0], rid)
        else:
            out.append((rid, rid))
    return out


def fmt(span):
    low, high = span
    return str(low) if low == high else "%d-%d" % (low, high)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--ranges", action="store_true", help="print every pack's ranges in ID order")
    parser.add_argument("--stock", metavar="DIR", help="Wazuh's stock rules (ruleset/rules), to check against")
    args = parser.parse_args()
    errors = []
    packs = load(errors)
    check_repository(packs, errors)
    check_decoders(packs, errors)
    check_lists(packs, errors)
    if args.stock:
        check_stock(packs, args.stock, errors)
    if args.ranges:
        for low, high, folder in sorted((lo, hi, f) for f, p in packs.items() for lo, hi in p.ranges):
            used = sum(1 for rid in packs[folder].rules if low <= rid <= high)
            print("%-13s %4d rules  %s" % (fmt((low, high)), used, folder))
    for error in errors:
        print("ERROR: %s" % error, file=sys.stderr)
    if errors:
        print("%d problem(s)" % len(errors), file=sys.stderr)
        return 1
    rules = sum(len(p.rules) for p in packs.values())
    files = sum(len(p.data.get("files") or []) + len(p.data.get("decoders") or []) for p in packs.values())
    print("%d packs, %d files, %d rules: OK" % (len(packs), files, rules))
    return 0


if __name__ == "__main__":
    sys.exit(main())
