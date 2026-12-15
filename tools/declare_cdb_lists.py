#!/usr/bin/env python3
"""Names CDB lists in a Wazuh manager's ossec.conf, for wazuh_socfortress_rules.sh (README, "Installation").

Wazuh loads only the CDB lists that ossec.conf's <ruleset> names (<list>etc/lists/NAME</list>), and ignores a rule
whose list it didn't load (warning 7616). This adds a <list> line before the first </ruleset> for each list given
that no <ruleset> names yet, and leaves every other byte of the file as it was. As Wazuh reads it, a <list> inside a
comment doesn't count, a path ending in .cdb names the same list, and a path without a "/" is under ruleset/rules.

    declare_cdb_lists.py OSSEC_CONF etc/lists/NAME [etc/lists/NAME ...]

Prints each list it adds. Exits 1 and changes nothing when the file has no <ruleset> block, 2 on a bad argument.
The installer runs it with the manager's own Python (/var/ossec/framework/python/bin/python3), so it keeps to the
standard library and to Python 3.8, the oldest that a Wazuh 4 manager ships.
"""
import re
import sys

COMMENT = re.compile(r"<!--.*?-->", re.S)
RULESET = re.compile(r"<ruleset>(.*?)</ruleset>", re.S)
LIST = re.compile(r"<list>([^<]*)</list>")
CHILD_INDENT = re.compile(r"\n([ \t]*)<")
# What a list path may be here: under etc/lists (no "..") and nothing that would need escaping in XML.
LIST_PATH = re.compile(r"etc/lists/[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)*")


def visible(text):
    """TEXT with each comment blanked out (newlines kept), so that offsets in it are offsets in TEXT."""
    return COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)


def list_name(value):
    """The list a <list> value names, as Wazuh's Lists_OP_LoadList reads it (src/analysisd/lists.c)."""
    if "/" not in value:
        value = "ruleset/rules/" + value
    if ".cdb" in value:
        value = value[:value.index(".cdb")]
    return value


def declared(text):
    """The lists that TEXT's <ruleset> blocks name."""
    return {list_name(v) for block in RULESET.finditer(visible(text)) for v in LIST.findall(block.group(1))}


def add_lists(text, paths):
    """(TEXT with a <list> for each of PATHS that no <ruleset> names yet, the paths added); (None, []) when TEXT has
    no <ruleset> block. The lines go before the first </ruleset>, indented like that block's elements."""
    shown = visible(text)
    block = RULESET.search(shown)
    if block is None:
        return None, []
    seen, missing = declared(text), []
    for path in paths:
        if list_name(path) not in seen:
            seen.add(list_name(path))
            missing.append(path)
    if not missing:
        return text, []
    end = block.end() - len("</ruleset>")
    line_start = text.rfind("\n", 0, end) + 1
    closing_indent = text[line_start:end]
    child = CHILD_INDENT.search(shown, block.start(), end)
    if closing_indent.strip(" \t"):
        # </ruleset> shares its line with something else: put the lists right before it, on that line.
        return text[:end] + "".join("<list>%s</list>" % p for p in missing) + text[end:], missing
    indent = child.group(1) if child else closing_indent + "  "
    newline = "\r\n" if text[line_start - 2:line_start] == "\r\n" else "\n"
    lines = "".join("%s<list>%s</list>%s" % (indent, p, newline) for p in missing)
    return text[:line_start] + lines + text[line_start:], missing


def main(argv):
    if len(argv) < 3:
        print("usage: declare_cdb_lists.py OSSEC_CONF etc/lists/NAME [etc/lists/NAME ...]", file=sys.stderr)
        return 2
    conf, paths = argv[1], argv[2:]
    for path in paths:
        if not LIST_PATH.fullmatch(path):
            print("not a list path under etc/lists: %r" % path, file=sys.stderr)
            return 2
    # newline="" keeps CRLF line endings as they are; surrogateescape keeps bytes that aren't UTF-8.
    with open(conf, encoding="utf-8", errors="surrogateescape", newline="") as fh:
        text = fh.read()
    new, added = add_lists(text, paths)
    if new is None:
        print("%s has no <ruleset> block: add these lines to it by hand: %s"
              % (conf, " ".join("<list>%s</list>" % p for p in paths)), file=sys.stderr)
        return 1
    if added:
        # Written in place, so the file keeps its owner, mode and SELinux label.
        with open(conf, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
            fh.write(new)
    for path in added:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
