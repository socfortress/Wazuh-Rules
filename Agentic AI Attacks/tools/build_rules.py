#!/usr/bin/env python3
"""Generate Wazuh rules from the ThreatDefence agentic-attack-detections Sigma rules.

    python3 -I "Agentic AI Attacks/tools/build_rules.py" --upstream /path/to/agentic-attack-detections

Reads the Sigma rules in frameworks/*/sigma, behaviors/sigma and general/sigma of an upstream clone and
converts the ones whose log source this repository already decodes:

    Sysmon for Windows   Event 1 (process_creation), 11 (file_event), 13 (registry_set), 22 (dns_query)
    Sysmon for Linux     Event 1 (process_creation), 11 (file_event)
    Web access logs      Apache and Nginx lines decoded by the stock web-accesslog decoder (webserver)

Outputs, all in the "Agentic AI Attacks" folder:

    211000-agentic_ai_windows.xml   212000-agentic_ai_linux.xml   213000-agentic_ai_web.xml
    COVERAGE.md                     what each upstream rule became, or why it was not converted
    tools/id_map.json               rule ID allocation; IDs never change once given

Do not edit the generated XML by hand. Change this script, re-run it, and re-run the tests.

Requires PyYAML and pySigma (tools/requirements.txt). The upstream clone is only read, never executed.
"""
import argparse
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml
from sigma import conditions as C
from sigma import types as T
from sigma.rule import SigmaRule

HERE = Path(__file__).resolve().parent
OUT_DIR = HERE.parent
ID_MAP = HERE / "id_map.json"
UPSTREAM_URL = "https://github.com/ThreatDefence/agentic-attack-detections"

# Sigma level -> Wazuh level. "low" is 7, one above the generic stock Sysmon rules at 6 (for example 92200,
# scripts written under Users): on a tie the stock rule, loaded first, would win and hide the agentic context.
LEVELS = {"informational": 3, "low": 7, "medium": 10, "high": 12, "critical": 14}
PATH_FIELDS = {"Image", "ParentImage", "TargetFilename", "CurrentDirectory"}
MAX_TERMS = 24

# A target is one Wazuh event type. "parents" are the rules the generated rules hang under; see README.md
# ("Precedence") for why each one is there.
TARGETS = {
    "win_proc": {
        "file": "windows", "platform": "win", "label": "Sysmon Event 1",
        "parents": "61603, 92025, 92028, 92042, 92069, 100100",
        "fields": {"Image": "win.eventdata.image", "CommandLine": "win.eventdata.commandLine",
                   "ParentImage": "win.eventdata.parentImage",
                   "ParentCommandLine": "win.eventdata.parentCommandLine",
                   "OriginalFileName": "win.eventdata.originalFileName", "User": "win.eventdata.user",
                   "CurrentDirectory": "win.eventdata.currentDirectory"},
        "suffix": " - $(win.eventdata.image)",
    },
    "win_file": {
        "file": "windows", "platform": "win", "label": "Sysmon Event 11",
        "parents": "61613, 92216",
        "fields": {"TargetFilename": "win.eventdata.targetFilename", "Image": "win.eventdata.image"},
        "suffix": " - $(win.eventdata.targetFilename)",
    },
    "win_reg": {
        "file": "windows", "platform": "win", "label": "Sysmon Event 13",
        "parents": "61615, 92300",
        "fields": {"TargetObject": "win.eventdata.targetObject", "Details": "win.eventdata.details",
                   "Image": "win.eventdata.image"},
        "suffix": " - $(win.eventdata.targetObject)",
    },
    "win_dns": {
        "file": "windows", "platform": "win", "label": "Sysmon Event 22",
        "parents": "61650, 61644, 121101",
        "fields": {"QueryName": "win.eventdata.queryName", "Image": "win.eventdata.image"},
        "suffix": " - $(win.eventdata.queryName)",
    },
    "lin_proc": {
        "file": "linux", "platform": "lin", "label": "Sysmon for Linux Event 1",
        "parents": "200151",
        "fields": {"Image": "eventdata.image", "CommandLine": "eventdata.commandLine",
                   "ParentImage": "eventdata.parentImage", "ParentCommandLine": "eventdata.parentCommandLine",
                   "User": "eventdata.user", "CurrentDirectory": "eventdata.currentDirectory"},
        "suffix": " - $(eventdata.image)",
    },
    "lin_file": {
        "file": "linux", "platform": "lin", "label": "Sysmon for Linux Event 11",
        "parents": "200155",
        "fields": {"TargetFilename": "eventdata.targetFilename", "Image": "eventdata.image"},
        "suffix": " - $(eventdata.targetFilename)",
    },
    "web": {
        "file": "web", "platform": "web", "label": "Web access log",
        "parents": "31100, 31108",
        # Not Wazuh fields: each maps to a part of the url, or of the full log line (see render_web_alt).
        "fields": {"cs-uri-stem": "url", "cs-uri-query": "url", "cs-user-agent": "log", "cs-method": "log"},
        "suffix": " from $(srcip)",
    },
}

FILES = {
    "windows": {"name": "211000-agentic_ai_windows.xml", "first": 211000, "last": 211999,
                "groups": "windows,sysmon,agentic_ai,", "title": "Sysmon for Windows (Events 1, 11, 13, 22)",
                "no_full_log": True},
    "linux": {"name": "212000-agentic_ai_linux.xml", "first": 212000, "last": 212999,
              "groups": "linux,sysmon,agentic_ai,", "title": "Sysmon for Linux (Events 1, 11)",
              "no_full_log": True},
    "web": {"name": "213000-agentic_ai_web.xml", "first": 213000, "last": 213999,
            "groups": "web,accesslog,agentic_ai,", "title": "Web access logs (Apache and Nginx)",
            "no_full_log": False},
}

SKIP_LOGSOURCE = {
    "proxy": "proxy logs: no stock Wazuh decoder extracts the user agent and host these rules need. The "
             "same HTTP signatures run on the network in the ThreatDefence Suricata rules (210000)",
    "aws": "AWS CloudTrail: written by hand in 210100-agentic_ai_aws.xml",
    "azure": "Azure: depends on how Azure logs are collected (azure-logs, ms-graph or Graylog); not converted",
    "okta": "Okta: no Okta decoder in this repository; not converted",
    "macos": "macOS: Wazuh has no macOS process or file creation telemetry with these fields",
}


class Unsupported(Exception):
    pass


# ---------------------------------------------------------------------------------------------------
# Sigma condition tree -> disjunctive normal form
#
# An atom is (field, alternatives, negated); alternatives are abstract values rendered per platform later:
#   ("str", parts, cased)   parts: tuple of str and the wildcard markers ("*",) and ("?",)
#   ("re", regexp, flags)   flags: sorted tuple of "i", "m", "s"
# A term is a tuple of atoms (all must hold); the DNF is a list of terms (any may hold).
# ---------------------------------------------------------------------------------------------------

def value_alts(value):
    if isinstance(value, T.SigmaExpansion):
        out = []
        for v in value.values:
            out.extend(value_alts(v))
        return out
    if isinstance(value, T.SigmaString):
        parts = []
        for p in value.s:
            if isinstance(p, str):
                parts.append(p)
            elif p == T.SpecialChars.WILDCARD_MULTI:
                parts.append(("*",))
            elif p == T.SpecialChars.WILDCARD_SINGLE:
                parts.append(("?",))
            else:
                raise Unsupported("string part %r" % (p,))
        return [("str", tuple(parts), isinstance(value, T.SigmaCasedString))]
    if isinstance(value, T.SigmaRegularExpression):
        names = {"IGNORECASE": "i", "MULTILINE": "m", "DOTALL": "s"}
        flags = tuple(sorted(names[f.name] for f in value.flags))
        return [("re", str(value.regexp), flags)]
    if isinstance(value, T.SigmaNumber):
        return [("str", (str(value.number),), False)]
    raise Unsupported("value type %s" % type(value).__name__)


def merge_term(atoms):
    """AND of atoms: negated atoms on one field merge (not A and not B = not (A or B)); duplicates go."""
    out, neg = [], {}
    for a in atoms:
        if a[2]:
            neg.setdefault(a[0], [])
            for alt in a[1]:
                if alt not in neg[a[0]]:
                    neg[a[0]].append(alt)
        elif a not in out:
            out.append(a)
    out.extend((f, tuple(alts), True) for f, alts in neg.items())
    return tuple(out)


def or_terms(dnfs):
    terms = []
    for d in dnfs:
        for t in d:
            if t not in terms:
                terms.append(t)
    # One field, positive, one atom per term: fold into a single alternation (A or B on one field).
    single = {}
    rest = []
    for t in terms:
        if len(t) == 1 and not t[0][2]:
            single.setdefault(t[0][0], []).append(t[0])
        else:
            rest.append(t)
    folded = []
    for field, atoms in single.items():
        alts = []
        for a in atoms:
            for alt in a[1]:
                if alt not in alts:
                    alts.append(alt)
        folded.append(((field, tuple(alts), False),))
    return folded + rest


def and_terms(dnfs):
    result = [()]
    for d in dnfs:
        result = [merge_term(a + b) for a in result for b in d]
        if len(result) > 4 * MAX_TERMS:
            raise Unsupported("condition expands to more than %d rules" % (4 * MAX_TERMS))
    return result


def to_dnf(node, neg=False):
    if isinstance(node, C.ConditionAND):
        parts = [to_dnf(a, neg) for a in node.args]
        return or_terms(parts) if neg else and_terms(parts)
    if isinstance(node, C.ConditionOR):
        parts = [to_dnf(a, neg) for a in node.args]
        return and_terms(parts) if neg else or_terms(parts)
    if isinstance(node, C.ConditionNOT):
        return to_dnf(node.args[0], not neg)
    if isinstance(node, C.ConditionFieldEqualsValueExpression):
        if isinstance(node.value, T.SigmaNull):
            raise Unsupported("null value on %s" % node.field)
        return [((node.field, tuple(value_alts(node.value)), neg),)]
    raise Unsupported("condition node %s" % type(node).__name__)


def absorb(terms):
    """Drop a term when another term's atoms are a subset of it (it can only match what that one does)."""
    sets = [set(t) for t in terms]
    keep = []
    for i, t in enumerate(terms):
        if not any(j != i and sets[j] < sets[i] for j in range(len(terms))):
            keep.append(t)
    return keep


# ---------------------------------------------------------------------------------------------------
# Rendering values as PCRE2, per platform
#
# win: windows_eventchannel JSON-escapes Data values, so C:\Windows is C:\\Windows in the field and a quote
#      is \" (see Windows_Sysmon and the Sysmon health README). One literal backslash is matched by \\\\.
#      It does not decode XML entities: 2>/dev/null arrives as 2&gt;/dev/null. Both forms match.
# lin: the Sysmon for Linux decoder reads XML text, where " ' & < > may arrive as entities. Both forms match.
# web: the raw access log line.
# Everywhere: < > & are written as \x3c \x3e \x26 so the rule file never needs XML entities.
# ---------------------------------------------------------------------------------------------------

XML_ENTITY = {'"': "quot", "'": "apos", "&": "amp", "<": "lt", ">": "gt"}
HEX = {"<": r"\x3c", ">": r"\x3e", "&": r"\x26"}
REGEX_META = set("\\.^$*+?()[]{}|/#")


def lit_char(ch, platform):
    if platform == "win" and ch == "\\":
        return r"\\\\"
    if platform in ("win", "lin") and ch in XML_ENTITY:
        plain = r'\\"' if (platform == "win" and ch == '"') else HEX.get(ch, ch)
        return "(?:%s|\\x26%s;)" % (plain, XML_ENTITY[ch])
    if platform == "web" and ch == '"':
        return r'\\?"'
    if ch in HEX:
        return HEX[ch]
    if ch in REGEX_META:
        return "\\" + ch
    if ch == "\t":
        return r"\t"
    if ch in "\r\n":
        return r"\r" if ch == "\r" else r"\n"
    return ch


def str_body(parts, platform):
    """Return (body, anchored_start, anchored_end) for a Sigma string's parts."""
    parts = list(parts)
    start = not (parts and parts[0] == ("*",))
    end = not (parts and parts[-1] == ("*",))
    if not start:
        parts = parts[1:]
    if not end and parts:
        parts = parts[:-1]
    body = []
    for p in parts:
        if p == ("*",):
            body.append(r"[\s\S]*")
        elif p == ("?",):
            body.append(r"[\s\S]")
        else:
            body.append("".join(lit_char(c, platform) for c in p))
    return "".join(body), start, end


def tokenize_regex(rx):
    """Split a Python/PCRE regex into tokens: ('esc', '\\x'), ('class', negated, [members]), ('lit', ch)."""
    out, i, n = [], 0, len(rx)
    while i < n:
        c = rx[i]
        if c == "\\" and i + 1 < n:
            out.append(("esc", rx[i:i + 2]))
            i += 2
        elif c == "[":
            j = i + 1
            negated = j < n and rx[j] == "^"
            if negated:
                j += 1
            members = []
            first = True
            while j < n and (rx[j] != "]" or first):
                if rx[j] == "\\" and j + 1 < n:
                    members.append(rx[j:j + 2])
                    j += 2
                else:
                    members.append(rx[j])
                    j += 1
                first = False
            if j >= n:
                raise Unsupported("unterminated character class in %r" % rx)
            out.append(("class", negated, members))
            i = j + 1
        else:
            out.append(("lit", c))
            i += 1
    return out


def regex_for_platform(rx, platform):
    out = []
    for tok in tokenize_regex(rx):
        if tok[0] == "esc":
            ch = tok[1][1]
            if ch in '\\"\'&<>':
                out.append(lit_char(ch, platform))
            else:
                out.append(tok[1])
        elif tok[0] == "lit":
            ch = tok[1]
            if ch == '"' or ch == "'" or ch in HEX:
                out.append(lit_char(ch, platform))
            else:
                out.append(ch)
        else:
            _, negated, members = tok
            special = []
            keep = []
            for m in members:
                ch = m[1] if (len(m) == 2 and m[0] == "\\") else m
                if not negated and len(ch) == 1 and ((platform == "win" and (ch == "\\" or ch in XML_ENTITY)) or
                                                     (platform == "lin" and ch in XML_ENTITY) or
                                                     (platform == "web" and ch == '"')):
                    special.append(lit_char(ch, platform))
                elif ch in HEX and len(ch) == 1:
                    keep.append(HEX[ch])
                else:
                    keep.append(m)
            cls = ("[^" if negated else "[") + "".join(keep) + "]" if keep else ""
            alts = ([cls] if cls else []) + special
            out.append(alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")")
    return "".join(out)


def flag_wrap(body, flags):
    return "(?%s:%s)" % ("".join(flags), body) if flags else "(?:%s)" % body


def can_match_path(alt, platform):
    """False when a path-field value cannot occur on this platform (a / path on Windows, a \\ path on Linux)."""
    if alt[0] == "str":
        text = "".join(p for p in alt[1] if isinstance(p, str))
        fwd, back = "/" in text, "\\" in text
    else:
        fwd, back = "/" in alt[1], "\\\\" in alt[1]
    if platform == "win":
        return not (fwd and not back)
    if platform == "lin":
        return not (back and not fwd)
    return True


def render_field_alt(alt, platform):
    """Return (pattern, caseless): caseless patterns still need (?i), the others are self-contained."""
    if alt[0] == "str":
        body, start, end = str_body(alt[1], platform)
        return ("^" if start else "") + body + ("$" if end else ""), not alt[2]
    return flag_wrap(regex_for_platform(alt[1], platform), alt[2]), False


def alternation(rxs):
    return rxs[0] if len(rxs) == 1 else "(?:" + "|".join(rxs) + ")"


def field_regex(rendered):
    """One regex for a field's alternatives; a single (?i) when every alternative is a caseless string."""
    if all(ci for _, ci in rendered):
        return "(?i)" + alternation([rx for rx, _ in rendered])
    return alternation(["(?i:%s)" % rx if ci else rx for rx, ci in rendered])


# Wazuh's osmatch (sregex) is a plain string matcher: case-insensitive, "|" between alternatives, "^" and "$"
# anchors, every other character literal (backslashes included), whitespace kept. Most upstream values are plain
# case-insensitive strings, and osmatch costs a fraction of PCRE2 per event, so they use it. Values that need
# what osmatch cannot say stay PCRE2: wildcards inside, case-sensitive or |re values, | ^ $ ! < > & (the rule
# file cannot carry < or &), and on Linux quotes (which may arrive as &quot; / &apos;).
OSMATCH_UNSAFE = set("|^$<>&")


def osmatch_alt(alt, platform):
    if alt[0] != "str" or alt[2]:
        return None
    parts = list(alt[1])
    start = not (parts and parts[0] == ("*",))
    end = not (parts and parts[-1] == ("*",))
    core = parts[(0 if start else 1):(len(parts) if end else len(parts) - 1)]
    if len(core) != 1 or not isinstance(core[0], str) or not core[0]:
        return None
    text = core[0]
    if (OSMATCH_UNSAFE & set(text)) or text.startswith("!") or re.search(r"[\x00-\x1f]", text):
        return None
    if platform == "lin" and ('"' in text or "'" in text):
        return None
    if platform == "win":
        text = text.replace("\\", "\\\\").replace('"', '\\"')  # as windows_eventchannel escapes them
    return ("^" if start else "") + text + ("$" if end else "")


def field_osmatch(alts, platform):
    """The osmatch pattern for these alternatives, or None when one of them needs PCRE2."""
    out = []
    for a in alts:
        p = osmatch_alt(a, platform)
        if p is None:
            return None
        if p not in out:
            out.append(p)
    return "|".join(out)


WEB_PREFIXES = (r'HTTP/[\d.]+"[\s\S]*', r"^[^?]*", r"\?[\s\S]*")


def web_alternation(rxs):
    """Alternatives that share a position prefix (after the request line, in the path, in the query)."""
    for p in WEB_PREFIXES:
        if len(rxs) > 1 and all(r.startswith(p) for r in rxs):
            return p + "(?:" + "|".join(r[len(p):] for r in rxs) + ")"
    return alternation(rxs)


def render_web_alt(field, alt):
    """One web value as a pattern on the url (stem, query) or on the full log line (user agent, method)."""
    if alt[0] == "re":
        rx = regex_for_platform(alt[1], "web")
        lead = rx.startswith("^")
        trail = rx.endswith("$") and not rx.endswith("\\$")
        core = rx[1 if lead else 0:len(rx) - 1 if trail else len(rx)]
        core = flag_wrap(core, alt[2])
        if field == "cs-uri-stem":
            return ("^" if lead else "^[^?]*") + core + (r"(?=\?|$)" if trail else "")
        if field == "cs-uri-query":
            return (r"\?" if lead else r"\?[\s\S]*") + core + ("$" if trail else "")
        if field == "cs-user-agent":
            return r'HTTP/[\d.]+"[\s\S]*"' + ("" if lead else '[^"]*') + core + ('"' if trail else "")
        return '"' + core + r" \S+ HTTP/"
    body, start, end = str_body(alt[1], "web")
    ci = "" if alt[2] else "?i"
    b = "(%s:%s)" % (ci, body) if ci else "(?:%s)" % body
    if field == "cs-uri-stem":
        return {(True, True): "^%s(?:\\?|$)", (True, False): "^%s",
                (False, True): "^[^?]*%s(?:\\?|$)", (False, False): "^[^?]*%s"}[(start, end)] % b
    if field == "cs-uri-query":
        if start and end and body == "":
            return r"^[^?]*\??$"
        return {(True, True): "\\?%s$", (True, False): "\\?%s",
                (False, True): "\\?[\\s\\S]*%s$", (False, False): "\\?[\\s\\S]*%s"}[(start, end)] % b
    if field == "cs-user-agent":
        inner = {(True, True): '"%s"', (True, False): '"%s[^"]*"',
                 (False, True): '"[^"]*%s"', (False, False): '"[^"]*%s[^"]*"'}[(start, end)] % b
        return r'HTTP/[\d.]+"[\s\S]*' + inner
    if field == "cs-method":
        return '"%s \\S+ HTTP/' % b
    raise Unsupported("web field %s" % field)


def combine(atoms_rx):
    """Several (regex, negated) constraints on one single-valued option, as one lookahead regex."""
    if len(atoms_rx) == 1 and not atoms_rx[0][1]:
        return atoms_rx[0][0], False
    if len(atoms_rx) == 1:
        return atoms_rx[0][0], True
    parts = ["(?%s[\\s\\S]*?%s)" % ("!" if neg else "=", rx) for rx, neg in atoms_rx]
    return "^" + "".join(parts), False


def check_cost(element):
    """Sort key: analysisd tries a rule's fields in order and stops at the first miss, so cheap, selective checks go
    first: osmatch with every alternative anchored (^ or $), other osmatch, PCRE2, and negations (which usually
    hold) last. All fields must match, so the order changes nothing else."""
    kind, _, rx, negated, rtype = element
    if rtype == "osmatch":
        anchored = all(a.startswith("^") or a.endswith("$") for a in rx.split("|"))
        cost = 0 if anchored else 1
    else:
        cost = 2
    return (negated, cost)


def render_term(term, target):
    """Return the rule's checks for one DNF term, cheapest first, as (kind, field, pattern, negated, type) tuples;
    raise Unsupported when the term cannot be expressed for this target."""
    platform = target["platform"]
    fields = target["fields"]
    elements = []
    web = {"url": [], "log": []}
    for field, alts, negated in term:
        if field not in fields:
            raise Unsupported("field %s is not decoded for %s" % (field, target["label"]))
        if platform in ("win", "lin") and field in PATH_FIELDS:
            alts = tuple(a for a in alts if can_match_path(a, platform))
            if not alts:
                if negated:
                    continue  # not(impossible) always holds
                raise Unsupported("no %s value can occur in a %s path" % (field, platform))
        if platform == "web":
            rx = web_alternation([render_web_alt(field, a) for a in alts])
            web[fields[field]].append((rx, negated))
        else:
            osm = field_osmatch(alts, platform)
            if osm is not None:
                elements.append(("field", fields[field], osm, negated, "osmatch"))
            else:
                rx = field_regex([render_field_alt(a, platform) for a in alts])
                elements.append(("field", fields[field], rx, negated, "pcre2"))
    if platform == "web":
        if web["url"]:
            rx, neg = combine(web["url"])
            elements.append(("url", None, rx, neg, "pcre2"))
        if web["log"]:
            rx, neg = combine(web["log"])
            elements.append(("regex", None, rx, neg, "pcre2"))
    if not any(not e[3] for e in elements):
        raise Unsupported("only negative conditions left")
    return sorted(elements, key=check_cost)


# ---------------------------------------------------------------------------------------------------
# Upstream rules
# ---------------------------------------------------------------------------------------------------

def upstream_rules(root):
    folders = sorted(root.glob("frameworks/*/sigma")) + [root / "behaviors" / "sigma", root / "general" / "sigma"]
    for d in folders:
        for path in sorted(d.rglob("*.yml")):
            yield path


def framework_names(root):
    names = {}
    for m in re.finditer(r"^\| \[([^\]]+)\]\(frameworks/([a-z0-9-]+)\)", (root / "README.md").read_text(), re.M):
        names.setdefault(m.group(2), m.group(1))
    return names


def tier_of(rel):
    parts = rel.parts
    if parts[0] == "frameworks":
        return "framework", parts[1]
    return ("behavior", None) if parts[0] == "behaviors" else ("general", None)


def targets_for(doc):
    ls = doc.get("logsource") or {}
    product, category, service = ls.get("product"), ls.get("category"), ls.get("service")
    for key in (product, service):
        if key in SKIP_LOGSOURCE:
            return [], SKIP_LOGSOURCE[key]
    if category in SKIP_LOGSOURCE:
        return [], SKIP_LOGSOURCE[category]
    table = {
        "process_creation": {"windows": ["win_proc"], "linux": ["lin_proc"], None: ["win_proc", "lin_proc"]},
        "file_event": {"windows": ["win_file"], "linux": ["lin_file"], None: ["win_file", "lin_file"]},
        "registry_set": {"windows": ["win_reg"]},
        "dns_query": {"windows": ["win_dns"], None: ["win_dns"]},
        "webserver": {None: ["web"]},
    }
    if category in table and product in table[category]:
        return table[category][product], None
    return [], "log source %s/%s/%s has no Wazuh mapping here" % (product, category, service)


def wazuh_techniques():
    path = HERE / "wazuh_mitre_techniques.txt"
    return {ln.strip() for ln in path.read_text().splitlines() if ln.strip() and not ln.startswith("#")}


KNOWN_TECHNIQUES = wazuh_techniques()


def mitre_ids(tags):
    """Return (ids, omitted). A technique Wazuh's MITRE database lacks falls back to its parent technique;
    analysisd would otherwise log a warning for every alert that carries it."""
    ids, omitted = [], []
    for t in tags or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(t).lower())
        if not m:
            continue
        tid = m.group(1).upper()
        use = tid if tid in KNOWN_TECHNIQUES else tid.split(".")[0]
        if use not in KNOWN_TECHNIQUES:
            omitted.append(tid)
            continue
        if use != tid:
            omitted.append("%s as %s" % (tid, use))
        if use not in ids:
            ids.append(use)
    return ids, omitted


def xml_text(s):
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", str(s))
    return s.replace("&", "and").replace("<", "(").replace(">", ")")


def xml_comment(s):
    s = xml_text(s)
    while "--" in s:
        s = s.replace("--", "- -")
    return s


def git_head(root):
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


class IdMap(object):
    def __init__(self, path):
        self.path = path
        self.data = json.loads(path.read_text()) if path.exists() else {}
        self.used = set()

    def get(self, key, file_key):
        f = FILES[file_key]
        if key in self.data:
            rid = self.data[key]
        else:
            taken = set(self.data.values())
            rid = next((i for i in range(f["first"], f["last"] + 1) if i not in taken), None)
            if rid is None:
                raise SystemExit("rule ID range %d-%d is full" % (f["first"], f["last"]))
            self.data[key] = rid
        self.used.add(key)
        return rid

    def save(self):
        self.path.write_text(json.dumps(dict(sorted(self.data.items(), key=lambda kv: kv[1])), indent=1) + "\n")


def build(root, commit):
    names = framework_names(root)
    idmap = IdMap(ID_MAP)
    rules = {k: [] for k in FILES}
    coverage = []
    for path in upstream_rules(root):
        rel = path.relative_to(root)
        docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        doc = next((d for d in docs if "correlation" not in d and "detection" in d), None)
        if doc is None:
            coverage.append((rel, "(correlation)", "-", [], "Sigma correlation: see README (AWS bursts are frequency rules in 210100)"))
            continue
        title = doc.get("title", path.stem)
        level = str(doc.get("level", "medium")).lower()
        if doc.get("status") in ("deprecated", "unsupported"):
            coverage.append((rel, title, level, [], "status %s" % doc.get("status")))
            continue
        targets, reason = targets_for(doc)
        if not targets:
            coverage.append((rel, title, level, [], reason))
            continue
        try:
            rule = SigmaRule.from_dict(doc)
            dnf = []
            for cond in rule.detection.parsed_condition:
                dnf.extend(t for t in to_dnf(cond.parsed) if t not in dnf)
            dnf = absorb(dnf)
        except Unsupported as e:
            coverage.append((rel, title, level, [], "not converted: %s" % e))
            continue
        tier, fw = tier_of(rel)
        mitre = mitre_ids(doc.get("tags"))
        made, why = [], []
        for tkey in targets:
            target = TARGETS[tkey]
            rendered = []
            for term in dnf:
                try:
                    rendered.append(render_term(term, target))
                except Unsupported as e:
                    why.append("%s: %s" % (target["label"], e))
            if len(rendered) > MAX_TERMS:
                why.append("%s: %d rules is too many" % (target["label"], len(rendered)))
                continue
            for i, elements in enumerate(rendered):
                rid = idmap.get("%s:%s:%d" % (doc.get("id", rel.as_posix()), tkey, i), target["file"])
                rules[target["file"]].append({
                    "id": rid, "level": LEVELS.get(level, 10), "parents": target["parents"],
                    "elements": elements, "tier": tier, "framework": fw,
                    "fw_name": names.get(fw, fw), "title": title, "mitre": mitre[0], "mitre_note": mitre[1],
                    "rel": rel.as_posix(), "sigma_id": doc.get("id", ""), "sigma_level": level,
                    "suffix": target["suffix"], "label": target["label"], "term": i, "terms": len(rendered),
                })
                made.append((rid, target["label"]))
        coverage.append((rel, title, level, made, "; ".join(sorted(set(why))) if why else ""))
    idmap.save()
    for fkey, items in rules.items():
        write_xml(fkey, sorted(items, key=lambda r: r["id"]), commit)
    write_coverage(coverage, commit, rules)
    return rules, coverage


def description(r):
    if r["tier"] == "framework":
        head = "Agentic AI framework %s: " % r["fw_name"]
    elif r["tier"] == "behavior":
        head = "Agentic AI behavior: "
    else:
        head = "Agentic attack step (general intrusion): "
    return xml_text(head + r["title"]) + r["suffix"]


def groups(r):
    g = ["agentic_ai_" + r["tier"]]
    if r["framework"]:
        g.append("agentic_ai_" + r["framework"].replace("-", "_"))
    return ",".join(g) + ","


def write_xml(fkey, items, commit):
    f = FILES[fkey]
    out = [
        "<!--",
        "  Agentic AI attack detections: %s" % f["title"],
        "  GENERATED by Agentic AI Attacks/tools/build_rules.py. Do not edit by hand; see README.md.",
        "  Source: ThreatDefence agentic-attack-detections (MIT), %s" % UPSTREAM_URL,
        "  Upstream commit: %s" % commit,
        "  Created by SOCFortress. https://www.socfortress.co info@socfortress.co",
        "-->",
        '<group name="%s">' % f["groups"],
    ]
    for r in items:
        part = " (part %d of %d)" % (r["term"] + 1, r["terms"]) if r["terms"] > 1 else ""
        out.append("")
        note = " | MITRE ID not in Wazuh 4.14 database: %s" % ", ".join(r["mitre_note"]) if r["mitre_note"] else ""
        out.append("  <!-- %s%s | Sigma %s | %s | %s%s -->" % (xml_comment(r["rel"]), part, xml_comment(r["sigma_id"]),
                                                            r["sigma_level"], r["label"], xml_comment(note)))
        out.append('  <rule id="%d" level="%d">' % (r["id"], r["level"]))
        out.append("    <if_sid>%s</if_sid>" % r["parents"])
        for kind, name, rx, negated, rtype in r["elements"]:
            # The regex text comes from upstream values. It must never carry markup or control characters into
            # the rule file (render_* write < > & as \x3c \x3e \x26); refuse to write one that would.
            if re.search(r"[<&\x00-\x08\x0b\x0c\x0e-\x1f]", rx):
                raise SystemExit("rule %d: unsafe character in generated regex %r" % (r["id"], rx[:120]))
            neg = ' negate="yes"' if negated else ""
            if kind == "field":
                out.append('    <field name="%s" type="%s"%s>%s</field>' % (name, rtype, neg, rx))
            else:
                out.append('    <%s type="%s"%s>%s</%s>' % (kind, rtype, neg, rx, kind))
        out.append("    <description>%s</description>" % description(r))
        if r["mitre"]:
            out.append("    <mitre>")
            out.extend("      <id>%s</id>" % m for m in r["mitre"])
            out.append("    </mitre>")
        if f["no_full_log"]:
            out.append("    <options>no_full_log</options>")
        out.append("    <group>%s</group>" % groups(r))
        out.append("  </rule>")
    out.append("")
    out.append("</group>")
    (OUT_DIR / f["name"]).write_text("\n".join(out) + "\n", encoding="utf-8")


def write_coverage(coverage, commit, rules):
    total = sum(len(v) for v in rules.values())
    converted = sum(1 for c in coverage if c[3])
    lines = [
        "# Coverage of the ThreatDefence Sigma rules",
        "",
        "Generated by `tools/build_rules.py` from [agentic-attack-detections](%s) at commit `%s`. Do not edit." % (UPSTREAM_URL, commit),
        "",
        "%d upstream Sigma files; %d converted into %d Wazuh rules (%s)." % (
            len(coverage), converted, total,
            ", ".join("%s %d" % (FILES[k]["name"], len(v)) for k, v in rules.items())),
        "",
        "| Upstream rule | Level | Wazuh rules | Notes |",
        "|---|---|---|---|",
    ]
    for rel, title, level, made, note in coverage:
        ids = ", ".join("%d (%s)" % m for m in made) if made else "-"
        lines.append("| [%s](%s/blob/%s/%s) | %s | %s | %s |" % (
            str(title).replace("|", "/"), UPSTREAM_URL, commit, rel.as_posix(), level, ids, note.replace("|", "/")))
    (OUT_DIR / "COVERAGE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--upstream", required=True, type=Path, help="path to a clone of %s" % UPSTREAM_URL)
    args = ap.parse_args()
    root = args.upstream.resolve()
    if not (root / "frameworks").is_dir():
        sys.exit("%s does not look like an agentic-attack-detections clone" % root)
    commit = git_head(root)
    rules, coverage = build(root, commit)
    for k, v in rules.items():
        print("%s: %d rules" % (FILES[k]["name"], len(v)))
    print("COVERAGE.md: %d upstream files, %d converted" % (len(coverage), sum(1 for c in coverage if c[3])))
    print("generated %s from upstream %s" % (datetime.date.today().isoformat(), commit))


if __name__ == "__main__":
    main()
