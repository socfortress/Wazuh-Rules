#!/usr/bin/env python3
"""Parent lists for rules that a stock or SOCFortress rule must not take from them.

Among the children of a matched rule, wazuh-analysisd tries the level-0 children first, then the others from the
highest level down (load order breaks ties; an overwritten rule keeps the place of the one it replaced), and stops
at the first one that matches. A rule tried before ours takes the event, and the event can then end below our
level: on that rule (a level-0 one, say) or on one of its children (an exclusion that lowers a stock rule). So each
rule in FILE hangs on its base parents and on every rule below them that is tried before it, can see the same event,
and can end below its level (on itself, or on a rule that names it in <if_sid>); on those rules' children likewise;
and on a base parent's sibling that is tried first and takes the same event ID. Rules tried after ours need nothing.

The base parents are the <if_sid> entries that are not below another entry; everything else in <if_sid> is
regenerated. The ruleset read is the stock one in --stock, minus the files the manager's <ruleset> excludes (Wazuh's
own 0215-policy_rules.xml, and 0365-auditd_rules.xml, which the Auditd README adds), plus every rule file of this
repository, in the manager's load order. A parent has to load before the rule; one that loads after it is reported.
Run it again after a Wazuh upgrade or a change to a rule that shares a parent:

    docker create --name stock wazuh/wazuh-manager:4.14.11
    docker cp stock:/var/ossec/ruleset/rules /tmp/stock-rules && docker rm stock
    python3 -I tests/rule_parents.py --stock /tmp/stock-rules --write "Endpoint Threats/203000-endpoint_threats_windows.xml"

Without --write it prints the lists.
"""
import argparse
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EXCLUDED_STOCK = {"0215-policy_rules.xml", "0365-auditd_rules.xml"}
SKIP_DIRS = {".git", "marketing-assets"}
EVENT_ID = "win.system.eventID"
# Event IDs the rules here use. An event-ID pattern is reduced to the ones it matches.
SAMPLE_EVENT_IDS = ["1", "3", "6", "7", "10", "11", "13", "15", "17", "22", "325", "327", "1309", "1310", "1316",
                    "4104", "4663", "4698", "4704", "4781", "5145", "5157", "5829", "7045", "33205"]


class Rule:
    def __init__(self, rid, level, path, order, groups, if_sid, if_group, eids, correlation):
        self.rid, self.level, self.path, self.order, self.groups = rid, level, path, order, groups
        self.if_sid, self.if_group, self.eids, self.correlation = if_sid, if_group, eids, correlation
        self.slot = level  # the level it was first loaded with: its place among its siblings


def split(text):
    return [x.strip() for x in (text or "").split(",") if x.strip()]


RULE_RE = re.compile(r'<rule\b([^>]*)>(.*?)</rule>', re.S)
TOKEN_RE = re.compile(r'<group\s+name="([^"]*)"\s*>|</group>|<rule\b[^>]*>.*?</rule>', re.S)


def attr(tag, name):
    m = re.search(r'\b%s="([^"]*)"' % name, tag)
    return m.group(1) if m else None


def elements(body, tag):
    """(attributes, text) of each <tag> in a rule body."""
    return [(m.group(1), m.group(2)) for m in re.finditer(r"<%s\b([^>]*)>(.*?)</%s>" % (tag, tag), body, re.S)]


def event_ids(pattern):
    try:
        rx = re.compile(pattern)
    except re.error:
        return None
    return {e for e in SAMPLE_EVENT_IDS if rx.search(e)}


def load(paths):
    """Rules by ID. Rule files are read as text (no XML parser): Wazuh accepts bare '&' and '<' in its regexes."""
    rules, order = {}, 0
    for path in paths:
        text = re.sub(r"<!--.*?-->", "", path.read_text(encoding="utf-8", errors="replace"), flags=re.S)
        stack = []
        for tok in TOKEN_RE.finditer(text):
            if tok.group(1) is not None:
                stack.append(tok.group(1))
                continue
            if tok.group(0) == "</group>":
                if stack:
                    stack.pop()
                continue
            m = RULE_RE.match(tok.group(0))
            head, body = m.group(1), m.group(2)
            groups = {g for name in stack for g in split(name)}
            for _, extra in elements(body, "group"):
                groups |= set(split(extra))
            eid = [t for a, t in elements(body, "field") if attr(a, "name") == EVENT_ID and attr(a, "negate") != "yes"]
            rid = attr(head, "id")
            rule = Rule(
                rid, int(attr(head, "level") or 0), path, order, groups,
                [s for _, t in elements(body, "if_sid") for s in split(t)],
                [g for _, t in elements(body, "if_group") for g in split(t)],
                event_ids(eid[0].strip()) if eid else None,
                bool(elements(body, "if_matched_sid") or elements(body, "if_matched_group")))
            order += 1
            first = rules.get(rid)
            if first is not None and attr(head, "overwrite") == "yes":
                # The overwritten rule stays where the first one was loaded, under the same parents.
                rule.order, rule.slot, rule.if_sid, rule.if_group = first.order, first.slot, first.if_sid, first.if_group
            rules[rid] = rule
    return rules


def rule_files(stock):
    """In load order: the stock files, then etc/rules (the installer flattens this repository into it), by name."""
    files = sorted(p for p in Path(stock).glob("*.xml") if p.name not in EXCLUDED_STOCK)
    ours = [p for p in REPO.rglob("*xml") if not SKIP_DIRS & set(p.relative_to(REPO).parts)]
    return files + sorted(ours, key=lambda p: p.name)


def tree(rules):
    """Parents of each rule, and children: all of them, and those that name the parent in <if_sid>."""
    members, parents, children, named = {}, {}, {}, {}
    for rid, r in rules.items():
        for g in r.groups:
            members.setdefault(g, set()).add(rid)
    for rid, r in rules.items():
        if r.correlation:
            continue
        parents[rid] = set(r.if_sid) | {m for g in r.if_group for m in members.get(g, ())}
        for p in parents[rid]:
            children.setdefault(p, set()).add(rid)
        for p in r.if_sid:
            named.setdefault(p, set()).add(rid)
    return parents, children, named


def all_eids(rules, parents):
    """The event IDs each rule can see: its own pattern, else what its parents can see (None: any)."""
    memo = {}

    def walk(rid, path):
        if rid in memo:
            return memo[rid]
        r = rules.get(rid)
        if r is None:
            return None
        if r.eids is not None:
            memo[rid] = r.eids
            return r.eids
        found = set()
        for p in parents.get(rid, ()):
            if p not in path:
                found |= walk(p, path | {rid}) or set()
        memo[rid] = found or None
        return memo[rid]

    for rid in rules:
        walk(rid, frozenset())
    return memo


def compatible(a, b):
    return a is None or b is None or bool(a & b)


def ancestors(parents, rid, mine):
    out, stack = set(), [rid]
    while stack:
        for p in parents.get(stack.pop(), ()):
            if p not in out and p not in mine:
                out.add(p)
                stack.append(p)
    return out


def before(a, b):
    """a is tried before b among the children of a parent they share."""
    if a.slot == 0 or b.slot == 0:
        return a.slot == 0 and (b.slot != 0 or a.order < b.order)
    return a.slot > b.slot or (a.slot == b.slot and a.order < b.order)


def parent_lists(rules, mine):
    parents, children, named = tree(rules)
    eids = all_eids(rules, parents)

    def seen_by(rid):
        return eids.get(rid)

    def ends_below(rid, level, own, path=()):
        """An event that matches rid can end below level: on rid, or on a rule that names it in <if_sid> (an
        exclusion that lowers it, say)."""
        if rules[rid].level < level:
            return True
        return any(ends_below(c, level, own, path + (rid,)) for c in named.get(rid, ())
                   if c not in path and c not in mine and compatible(seen_by(c), own))

    out, warnings = {}, []
    for rid in sorted(mine, key=int):
        r = rules[rid]
        unknown = [x for x in r.if_sid if x not in rules]
        if unknown:
            sys.exit("rule %s: unknown parents %s" % (rid, ", ".join(unknown)))
        base = [x for x in r.if_sid if not any(x != o and o in ancestors(parents, x, mine) for o in r.if_sid)]
        own = r.eids if r.eids is not None else set().union(*(seen_by(b) or set() for b in base)) or None
        extra = set()

        def add(cid, why):
            if cid in mine or cid in extra or cid in base:
                return False
            if rules[cid].order > r.order:
                warnings.append("rule %s: %s (%s) %s, but loads after it" % (rid, cid, rules[cid].path.name, why))
                return False
            extra.add(cid)
            return True

        stack = list(base)
        # A base parent's sibling that is tried first and takes the same event ID.
        for b in base:
            for p in parents.get(b, ()):
                for sib in children.get(p, ()):
                    sr = rules[sib]
                    if sib != b and sr.eids is not None and compatible(sr.eids, own) and before(sr, rules[b]) \
                            and ends_below(sib, r.level, own) and add(sib, "can take the event before " + b):
                        stack.append(sib)
        while stack:
            for c in children.get(stack.pop(), ()):
                if before(rules[c], r) and compatible(seen_by(c), own) and ends_below(c, r.level, own) \
                        and add(c, "is tried first and can end the event lower"):
                    stack.append(c)
        out[rid] = base + sorted(extra, key=int)
    return out, sorted(set(warnings))


def write(path, lists):
    text = path.read_text(encoding="utf-8")

    def fix(m):
        rid = m.group(1)
        if rid not in lists:
            return m.group(0)
        return re.sub(r"<if_sid>[^<]*</if_sid>", "<if_sid>%s</if_sid>" % ", ".join(lists[rid]), m.group(0), count=1)

    path.write_text(re.sub(r'<rule id="(\d+)".*?</rule>', fix, text, flags=re.S), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stock", required=True, help="the manager image's /var/ossec/ruleset/rules, copied out")
    ap.add_argument("--write", action="store_true", help="rewrite the <if_sid> lists in FILE")
    ap.add_argument("files", nargs="+", metavar="FILE")
    args = ap.parse_args()
    targets = [Path(f).resolve() for f in args.files]
    rules = load(rule_files(args.stock))
    mine = {rid for rid, r in rules.items() if r.path.resolve() in targets and r.if_sid}
    lists, warnings = parent_lists(rules, mine)
    for w in warnings:
        print("warning: " + w, file=sys.stderr)
    if args.write:
        for t in targets:
            write(t, lists)
    else:
        for rid, ids in lists.items():
            print("%s: %s" % (rid, ", ".join(ids)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
