#!/usr/bin/env python3
"""Signed releases of the rule packs, for the CoPilots that pull them (README, "Releases").

CI runs this on every push to main once the checks pass. It builds a manifest of every rule and decoder file at
that commit and signs it with an Ed25519 key; tools/publish_release.sh then publishes the bundle twice: as
bundle.json, the only file on the orphan branch "release", which CoPilots poll, and as a GitHub Release tagged
rules-<sequence>, which keeps the history and gives an air-gapped manager a file to download. CoPilot checks the
signature against public keys shipped in its own code, so neither GitHub nor anything on the way can plant a rule
file.

The bundle ("socfortress-wazuh-rules-bundle/1") is JSON:

  {"bundle_format": "socfortress-wazuh-rules-bundle/1",
   "manifest":  base64 of the exact manifest bytes,
   "signature": base64 of the 64-byte Ed25519 signature (RFC 8032, pure, no prehash) over those bytes,
   "files":     {file name: base64 of the file's exact bytes, as committed}}

The manifest ("socfortress-wazuh-rules/1") is canonical JSON: sorted keys, no spaces, ASCII. The README lists its
fields. As for the Sysmon default ("socfortress-sysmon-default/1"), a verifier checks the signature with each
trusted key before it parses the manifest, then requires the manifest's key_id to name the key that verified it.
A bundle is reproducible: created_at is the commit's time and Ed25519 signatures are deterministic, so building
the same commit with the same key again gives the same bytes.

Ed25519 is done by an OpenSSL 3 binary in a subprocess, so nothing here needs a crypto library: --openssl PATH,
else $WAZUH_RULES_OPENSSL, else "openssl". macOS's own openssl is LibreSSL, which can't: brew install openssl@3.
The signing key is an unencrypted PEM file that only that subprocess reads; its path is never printed.

    python3 -I tools/release.py build [--stock DIR] [--out FILE]   # the unsigned manifest of HEAD, and its summary
    python3 -I tools/release.py bundle --key-id ID --signing-key PEM --stock DIR --out FILE
    python3 -I tools/release.py verify FILE                        # a CoPilot's checks, with tools/release-keys.json
    python3 -I tools/release.py compare NEW [PUBLISHED]            # publish, unchanged, stale or conflict
    python3 -I tools/release.py info FILE                          # its sequence and commit
    python3 -I tools/release.py notes FILE [--since N]             # the GitHub Release's notes
    python3 -I tools/release.py keygen --key-id ID --out PEM       # a new signing key and its trust list entry

build and bundle need PyYAML (pip install pyyaml), the whole history (no shallow clone) and a clean working tree.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import dataclasses
import datetime as _dt
import functools
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

sys.dont_write_bytecode = True  # importing tests/check_packs.py and tests/cases.py leaves no __pycache__ behind

REPO = Path(__file__).resolve().parent.parent
TESTS = REPO / "tests"
KEYS_FILE = REPO / "tools" / "release-keys.json"
HARNESS = "tests/run_tests.sh"

MANIFEST_FORMAT = "socfortress-wazuh-rules/1"
BUNDLE_FORMAT = "socfortress-wazuh-rules-bundle/1"
CHANNEL = "stable"
UNSIGNED_KEY_ID = "unsigned"  # what build puts in key_id: no trust list may hold it
MAX_BUNDLE = 16 * 1024 * 1024  # CoPilot refuses a larger bundle
RULES_DIR, DECODERS_DIR = "etc/rules", "etc/decoders"

KEY_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
HEX40_RE = re.compile(r"[0-9a-f]{40}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"
FILE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.xml")  # tests/check_packs.py's FILE_NAME
PACK_ID_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
IMAGE_RE = re.compile(r'^DEFAULT_IMAGE="wazuh/wazuh-manager:([0-9]+\.[0-9]+\.[0-9]+)"', re.M)
ZERO_OID = "0" * 40

COMMENT = re.compile(r"<!--.*?-->", re.S)
RULE = re.compile(r"<rule\b([^>]*)>(.*?)</rule>", re.S)
GROUP_NAME = re.compile(r"<group\s+name\s*=\s*(?:\"([^\"]*)\"|'([^']*)')\s*>")
GROUP_ELEMENT = re.compile(r"<group>([^<]*)</group>")

OPENSSL_ENV = "WAZUH_RULES_OPENSSL"
OPENSSL_TIMEOUT = 60
# DER SubjectPublicKeyInfo for Ed25519 (RFC 8410) up to the 32 raw key bytes.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
# RFC 8032 section 7.1, TEST 2: proves the binary verifies pure Ed25519 with -rawin before it is relied on.
_KAT_PUBLIC = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
_KAT_MESSAGE = bytes.fromhex("72")
_KAT_SIGNATURE = bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                               "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")


class ReleaseError(Exception):
    """A release can't be built, or a bundle doesn't verify (exit 1)."""


# ---- canonical bytes and hashes -----------------------------------------------------------------------------
def canonical(obj: object) -> bytes:
    """The exact bytes that are signed: sorted keys, no whitespace, ASCII only."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lf(data: bytes) -> bytes:
    """DATA with every CRLF line ending made LF: a file's hash should not depend on how a checkout wrote it."""
    return data.replace(b"\r\n", b"\n")


def sha256_lf(data: bytes) -> str:
    return sha256_hex(lf(data))


def format_time(t: _dt.datetime) -> str:
    return t.astimezone(_dt.timezone.utc).strftime(TIME_FMT)


def parse_time(text: object, what: str) -> _dt.datetime:
    if not isinstance(text, str) or not TIME_RE.fullmatch(text):
        raise ReleaseError("%s: expected a UTC time YYYY-MM-DDTHH:MM:SSZ, got %s" % (what, _short(text)))
    try:
        return _dt.datetime.strptime(text, TIME_FMT).replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        raise ReleaseError("%s: %r is not a valid time" % (what, text)) from None


def utc_now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _short(v: object, limit: int = 80) -> str:
    s = repr(v)
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _b64(text: object, what: str) -> bytes:
    if not isinstance(text, str):
        raise ReleaseError("%s: expected a base64 string" % what)
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError):
        raise ReleaseError("%s: not valid base64" % what) from None


def _int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


# ---- git ----------------------------------------------------------------------------------------------------
def git(root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    cmd = ["git", "-C", str(root), "-c", "core.quotepath=off", "-c", "log.showsignature=false", *args]
    run = subprocess.run(cmd, input=stdin, capture_output=True)
    if run.returncode != 0:
        detail = run.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ReleaseError("git %s failed: %s" % (args[0], detail[0] if detail else "exit %d" % run.returncode))
    return run.stdout


def resolve(root: Path, ref: str) -> str:
    commit = git(root, "rev-parse", "--verify", "%s^{commit}" % ref).decode().strip()
    if not HEX40_RE.fullmatch(commit):
        raise ReleaseError("%s does not name a commit" % ref)
    return commit


def sequence_of(root: Path, commit: str) -> int:
    text = git(root, "rev-list", "--count", commit).decode().strip()
    if not text.isdigit() or int(text) < 1:
        raise ReleaseError("git rev-list --count %s gave %r" % (commit[:12], text))
    return int(text)


def commit_time(root: Path, commit: str) -> str:
    text = git(root, "show", "-s", "--format=%ct", commit).decode().strip()
    if not text.isdigit():
        raise ReleaseError("can't read the time of commit %s" % commit[:12])
    return format_time(_dt.datetime.fromtimestamp(int(text), _dt.timezone.utc))


def check_full_history(root: Path) -> None:
    if git(root, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise ReleaseError("this is a shallow clone, so the sequence (git rev-list --count) and the history of each "
                           "file would be wrong: fetch the whole history (actions/checkout fetch-depth: 0, or "
                           "git fetch --unshallow)")


def check_clean(root: Path) -> None:
    """The working tree must be the commit: check_packs.py reads the files, and the samples come from cases.py."""
    out = git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all").decode("utf-8", "replace")
    dirty = [e[3:] for e in out.split("\0") if len(e) > 3 and "__pycache__/" not in e and not e.endswith(".pyc")]
    if dirty:
        raise ReleaseError("the working tree has changes (%s%s): commit or stash them first, the release is built "
                           "from the commit" % (", ".join(dirty[:3]), ", ..." if len(dirty) > 3 else ""))


def tree(root: Path, commit: str) -> dict[str, str]:
    """{path: blob} of every regular file at COMMIT."""
    out = git(root, "ls-tree", "-r", "-z", "--full-tree", commit)
    files = {}
    for entry in out.split(b"\0"):
        if not entry:
            continue
        meta, _, path = entry.partition(b"\t")
        mode, kind, oid = meta.decode().split(" ")
        if kind == "blob" and mode in ("100644", "100755"):
            files[path.decode("utf-8")] = oid
    return files


def read_blobs(root: Path, oids) -> dict[str, bytes]:
    wanted = sorted(set(oids))
    if not wanted:
        return {}
    out = git(root, "cat-file", "--batch", stdin=("\n".join(wanted) + "\n").encode())
    blobs, pos = {}, 0
    while pos < len(out):
        end = out.index(b"\n", pos)
        header = out[pos:end].decode().split(" ")
        if len(header) != 3 or header[1] != "blob":
            raise ReleaseError("git cat-file: unexpected answer %r" % out[pos:end][:80])
        size = int(header[2])
        blobs[header[0]] = out[end + 1:end + 1 + size]
        pos = end + 1 + size + 1
    missing = set(wanted) - set(blobs)
    if missing:
        raise ReleaseError("git cat-file: %d blob(s) missing, e.g. %s" % (len(missing), sorted(missing)[0]))
    return blobs


@dataclass
class Change:
    status: str  # A, M, T, D or R
    old: str | None
    new: str | None
    old_oid: str | None
    new_oid: str | None


def first_parent_history(root: Path, commit: str) -> list[tuple[str, list[Change]]]:
    """Every state main has had up to COMMIT, oldest first: each first-parent commit and its changes against its
    first parent, renames found by git. A merge counts as one change, as it did on main."""
    out = git(root, "log", "--first-parent", "-m", "-M", "--root", "--raw", "--no-abbrev", "-z",
              "--format=%x01%H", commit)
    history = []
    for chunk in out.split(b"\x01")[1:]:
        sha, _, rest = chunk.partition(b"\0")
        tokens = rest.lstrip(b"\n").split(b"\0")
        changes, i = [], 0
        while i < len(tokens):
            token = tokens[i].lstrip(b"\n")
            if not token:
                i += 1
                continue
            if not token.startswith(b":"):
                raise ReleaseError("git log: unexpected output %r" % token[:80])
            _, _, old_oid, new_oid, status = token[1:].decode().split(" ")
            kind = status[0]
            if kind in "RC":
                old, new = tokens[i + 1].decode("utf-8"), tokens[i + 2].decode("utf-8")
                i += 3
            else:
                path = tokens[i + 1].decode("utf-8")
                old, new = (None if kind == "A" else path), (None if kind == "D" else path)
                i += 2
            if kind not in "AMTDR":
                raise ReleaseError("git log: change type %r in %s is not handled" % (status, sha.decode()[:12]))
            changes.append(Change(kind, old, new, None if old_oid == ZERO_OID else old_oid,
                                  None if new_oid == ZERO_OID else new_oid))
        history.append((sha.decode(), changes))
    history.reverse()
    return history


# ---- what each file holds -----------------------------------------------------------------------------------
def is_installed(path: str | None) -> bool:
    """wazuh_socfortress_rules.sh moves every file whose name ends in "xml" into etc/rules."""
    return path is not None and path.rsplit("/", 1)[-1].endswith("xml")


def base(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def folder(path: str) -> str:
    return path.split("/", 1)[0] if "/" in path else ""


def attr(tag: str, name: str) -> str | None:
    m = re.search(r"\b%s\s*=\s*(?:\"([^\"]*)\"|'([^']*)')" % name, tag)
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else m.group(2)


def _texts(body: str, tag: str) -> list[str]:
    return re.findall(r"<%s\b[^>]*>(.*?)</%s>" % (tag, tag), body, re.S)


def _names(text: str) -> list[str]:
    return [x.strip() for x in text.split(",") if x.strip()]


@dataclass
class RuleDef:
    """One <rule>, read as text: Wazuh accepts bare '&' and '<' in its regexes, which an XML parser refuses."""
    id: int
    level: int
    overwrite: bool
    if_sid: list[int]  # <if_sid> and <if_matched_sid>
    if_group: list[str]  # <if_group> and <if_matched_group>, each an OS_Match pattern ("a|b": either group)
    groups: set[str]  # the groups it is in: the <group name=""> around it and its <group> elements
    lists: list[str]  # CDB lists named by <list>
    counts: bool  # it counts earlier events: frequency, if_matched_sid or if_matched_group


TOKEN = re.compile(r"<group\s+name\s*=\s*(?:\"([^\"]*)\"|'([^']*)')\s*>|</group>|<rule\b([^>]*)>(.*?)</rule>", re.S)


def parse_rules(text: str) -> list[RuleDef]:
    rules, stack = [], []
    for m in TOKEN.finditer(COMMENT.sub("", text)):
        if m.group(3) is None:
            if m.group(0) == "</group>":
                if stack:
                    stack.pop()
            else:
                stack.append(_names(m.group(1) if m.group(1) is not None else m.group(2)))
            continue
        head, body = m.group(3), m.group(4)
        rid, level = attr(head, "id"), (attr(head, "level") or "").strip()
        if rid is None or not rid.isdigit() or not level.isdigit():
            raise ReleaseError("a rule with id %r and level %r" % (rid, level))
        groups = {g for names in stack for g in names}
        groups.update(g for value in _texts(body, "group") for g in _names(value))
        sids = [int(x) for tag in ("if_sid", "if_matched_sid") for value in _texts(body, tag)
                for x in re.split(r"[\s,]+", value.strip()) if x.isdigit()]
        parent_groups = [g.strip() for tag in ("if_group", "if_matched_group") for value in _texts(body, tag)
                         for g in re.split(r"[|,]", value) if g.strip()]
        rules.append(RuleDef(int(rid), int(level), attr(head, "overwrite") == "yes", sids, parent_groups, groups,
                             [v.strip() for v in _texts(body, "list") if v.strip()],
                             attr(head, "frequency") is not None or "<if_matched_" in body))
    return rules


@dataclass
class Rules:
    """What a rule file defines and needs."""
    ids: list[int]
    overwrites: list[int]
    level0: list[int]
    parent_ids: list[int]  # <if_sid> and <if_matched_sid> rules the file doesn't define itself
    parent_groups: list[str]  # <if_group> and <if_matched_group> groups no rule of the file is in
    lists: list[str]
    defs: list[RuleDef]


def read_rules(data: bytes) -> Rules:
    defs = parse_rules(data.decode("utf-8"))
    ids = {r.id for r in defs}
    defined = {g for r in defs for g in r.groups}
    return Rules(sorted(ids), sorted({r.id for r in defs if r.overwrite}), sorted({r.id for r in defs if r.level == 0}),
                 sorted({p for r in defs for p in r.if_sid} - ids),
                 sorted({g for r in defs for g in r.if_group} - defined),
                 sorted({x for r in defs for x in r.lists}), defs)


def load_stock(directory: str) -> list[RuleDef]:
    """Wazuh's own rules (ruleset/rules, copied from the manager image as tests/rule_parents.py explains)."""
    paths = sorted(Path(directory).glob("*.xml"))
    if not paths:
        raise ReleaseError("--stock %s: no stock rule file found" % directory)
    rules = []
    for path in paths:
        try:
            rules += parse_rules(path.read_text(encoding="utf-8", errors="replace"))
        except ReleaseError as e:
            raise ReleaseError("--stock %s: %s" % (path.name, e)) from None
    return rules


def needs_earlier_events(rules: list[RuleDef]) -> set[int]:
    """The rules that can only fire after earlier events: those that count events, and those every parent of which
    does (as 202204 under 80255, six failed console sign-ins). A rule fires when any one of its parents matched, so
    one parent that fires by itself is enough. RULES are in load order. A later definition (overwrite="yes")
    replaces an earlier one but keeps its parents, as wazuh-analysisd does (tests/rule_parents.py)."""
    by_id: dict[int, RuleDef] = {}
    for r in rules:
        first = by_id.get(r.id)
        by_id[r.id] = r if first is None or not r.overwrite else dataclasses.replace(r, if_sid=first.if_sid,
                                                                                     if_group=first.if_group)
    members: dict[str, set[int]] = {}
    for r in by_id.values():
        for g in r.groups:
            members.setdefault(g, set()).add(r.id)
    memo: dict[int, bool] = {}

    def needs(rid: int, path: frozenset) -> bool:
        if rid in memo:
            return memo[rid]
        r = by_id.get(rid)
        if r is None or rid in path:
            return False
        parents = set(r.if_sid) | {m for g in r.if_group for m in members.get(g, ())}
        parents.discard(rid)
        result = r.counts or (bool(parents) and all(needs(p, path | {rid}) for p in parents))
        memo[rid] = result
        return result

    return {rid for rid in by_id if needs(rid, frozenset())}


# ---- packs --------------------------------------------------------------------------------------------------
def _range_text(value) -> str:
    return str(value) if _int(value) else value


def load_pack(text: str, where: str) -> dict:
    try:
        import yaml
    except ImportError:
        raise ReleaseError("building a release needs PyYAML: pip install pyyaml") from None

    class Loader(yaml.SafeLoader):
        """A safe loader that refuses a key given twice (as tests/check_packs.py does)."""

    def mapping(loader, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, "duplicate key %r" % (key,), key_node.start_mark)
            seen.add(key)
        return loader.construct_mapping(node, deep=deep)

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        data = yaml.load(text, Loader=Loader)  # noqa: S506 - a SafeLoader: plain data only
    except (yaml.YAMLError, ValueError, TypeError) as e:
        raise ReleaseError("%s: not valid YAML: %s" % (where, str(e).replace("\n", " "))) from None
    if not isinstance(data, dict) or not all(k in data for k in ("id", "title", "summary", "ranges")):
        raise ReleaseError("%s: needs at least id, title, summary and ranges (tests/check_packs.py)" % where)
    return data


def pack_entry(folder_name: str, data: dict, changed_in: int, readme: str | None) -> dict:
    entry = {
        "id": data["id"],
        "title": data["title"],
        "summary": data["summary"],
        "folder": folder_name,
        "ranges": [_range_text(r) for r in data["ranges"]],
        "files": sorted(data.get("files") or []),
        "decoders": sorted(data.get("decoders") or []),
        "prerequisites": [],
        "review_by": [],
        "changed_in": changed_in,
    }
    if readme:
        entry["readme"] = readme
    for item in data.get("prerequisites") or []:
        prerequisite = {"kind": item["kind"], "text": item["text"]}
        if "rules" in item:
            prerequisite["rules"] = [_range_text(r) for r in item["rules"]]
        if "snippet" in item:
            prerequisite["snippet"] = item["snippet"]
        entry["prerequisites"].append(prerequisite)
    for item in data.get("review_by") or []:
        date = item["date"]
        entry["review_by"].append({"group": item["group"], "date": date if isinstance(date, str) else date.isoformat()})
    return entry


# ---- the manifest -------------------------------------------------------------------------------------------
@dataclass
class Build:
    manifest: dict
    files: dict[str, bytes]  # file name -> exact bytes


def wazuh_tested(root: Path, commit: str) -> list[str]:
    harness = tree(root, commit).get(HARNESS)
    if harness is None:
        return []
    m = IMAGE_RE.search(read_blobs(root, [harness])[harness].decode("utf-8", "replace"))
    return [m.group(1)] if m else []


def build_manifest(root: Path, commit: str, *, key_id: str, phases=None, stock: list[RuleDef] | None = None) -> Build:
    """The manifest of COMMIT, and its files. PHASES are tests/cases.py's phases and STOCK Wazuh's own rules, for the
    samples."""
    files_now = tree(root, commit)
    installed = {p: oid for p, oid in files_now.items() if is_installed(p)}
    history = first_parent_history(root, commit)

    oids = set(installed.values())
    for _, changes in history:
        for c in changes:
            if is_installed(c.old) and c.old_oid:
                oids.add(c.old_oid)
            if is_installed(c.new) and c.new_oid:
                oids.add(c.new_oid)
    blobs = read_blobs(root, oids)
    lf_of = {oid: sha256_lf(data) for oid, data in blobs.items()}

    # Replay main's states: every content each name has had, renames, and the last change in each folder.
    state: dict[str, str] = {}
    contents: dict[str, set[str]] = {}
    renamed_from: dict[str, set[str]] = {}
    last_change: dict[str, str] = {}

    def folder_view(name: str) -> dict[str, str]:
        return {base(p): lf_of[o] for p, o in state.items() if folder(p) == name}

    for sha, changes in history:
        touched = {folder(p) for c in changes for p in (c.old, c.new) if is_installed(p)}
        before = {name: folder_view(name) for name in touched}
        for c in changes:
            if c.status == "D" or c.status == "R":
                state.pop(c.old, None)
            if c.status != "D" and is_installed(c.new):
                state[c.new] = c.new_oid
                contents.setdefault(base(c.new), set()).add(lf_of[c.new_oid])
            if c.status == "R" and is_installed(c.old) and is_installed(c.new) and base(c.old) != base(c.new):
                renamed_from.setdefault(base(c.new), set()).add(base(c.old))
        for name in touched:
            if folder_view(name) != before[name]:
                last_change[name] = sha
    if state != installed:
        raise ReleaseError("replaying main's history does not give the files of %s: a bug in this tool" % commit[:12])

    # Packs, from each folder's pack.yml at the commit.
    pack_files = {p: oid for p, oid in files_now.items() if base(p) == "pack.yml" and p.count("/") == 1}
    pack_texts = read_blobs(root, pack_files.values())
    packs, owner = {}, {}
    for path, oid in sorted(pack_files.items()):
        data = load_pack(pack_texts[oid].decode("utf-8"), path)
        name = folder(path)
        packs[name] = data
        for key, where in (("files", RULES_DIR), ("decoders", DECODERS_DIR)):
            for file_name in data.get(key) or []:
                owner["%s/%s" % (name, file_name)] = (data["id"], where)

    sequences: dict[str, int] = {}

    def sequence(sha: str) -> int:
        if sha not in sequences:
            sequences[sha] = sequence_of(root, sha)
        return sequences[sha]

    names_now = {base(p) for p in installed}
    files, entries, rule_pack, loaded = {}, [], {}, []
    replaced = set()
    for path, oid in sorted(installed.items(), key=lambda item: base(item[0])):
        name = base(path)
        if not FILE_NAME_RE.fullmatch(name):
            raise ReleaseError("%s: not a file name a CoPilot accepts (tests/check_packs.py)" % path)
        if path not in owner:
            raise ReleaseError("%s is in no pack.yml (tests/check_packs.py)" % path)
        if name in files:
            raise ReleaseError("two files are named %s (tests/check_packs.py)" % name)
        pack_id, where = owner[path]
        data = blobs[oid]
        try:
            rules = read_rules(data) if where == RULES_DIR else Rules([], [], [], [], [], [], [])
        except (UnicodeDecodeError, ReleaseError) as e:
            raise ReleaseError("%s: %s" % (path, e)) from None
        for rid in rules.ids:
            rule_pack[rid] = pack_id
        loaded += rules.defs  # in etc/rules' load order: by file name, after the stock rules
        earlier, stack = set(), [name]
        while stack:
            for old in renamed_from.get(stack.pop(), ()):
                if old != name and old not in earlier:
                    earlier.add(old)
                    stack.append(old)
        earlier -= names_now
        replaced |= earlier
        files[name] = data
        entries.append({
            "name": name,
            "path": path,
            "dir": where,
            "pack": pack_id,
            "sha256": sha256_hex(data),
            "sha256_lf": lf_of[oid],
            "size": len(data),
            "rule_ids": rules.ids,
            "overwrites": rules.overwrites,
            "level0": rules.level0,
            "parents": {"rules": rules.parent_ids, "groups": rules.parent_groups},
            "lists": rules.lists,
            "previous": sorted(contents.get(name, set()) - {lf_of[oid]}),
            "replaces": [{"name": old, "sha256_lf": sorted(contents.get(old, ()))} for old in sorted(earlier)],
        })

    removed = [{"name": name, "sha256_lf": sorted(hashes)} for name, hashes in sorted(contents.items())
               if name not in names_now and name not in replaced]

    pack_entries = []
    for name, data in sorted(packs.items(), key=lambda item: item[1]["id"]):
        if name not in last_change:
            raise ReleaseError("%s/pack.yml: the folder has no rule or decoder file" % name)
        readme = next((p for p in sorted(files_now) if folder(p) == name and p.count("/") == 1
                       and base(p).lower() == "readme.md"), None)
        pack_entries.append(pack_entry(name, data, sequence(last_change[name]), readme))

    manifest = {
        "format": MANIFEST_FORMAT,
        "key_id": key_id,
        "channel": CHANNEL,
        "sequence": sequence(commit),
        "commit": commit,
        "created_at": commit_time(root, commit),
        "wazuh_tested": wazuh_tested(root, commit),
        "files": entries,
        "packs": pack_entries,
        "removed": removed,
        "samples": samples(phases or [], rule_pack, needs_earlier_events((stock or []) + loaded)),
    }
    return Build(manifest, files)


def samples(phases, rule_pack: dict[int, str], dependent: set[int]) -> list[dict]:
    """tests/cases.py's log-line cases that end on a rule of this repository by themselves, for a logtest session.
    Windows events are left out: logtest hands every event to analysisd as a log line, which a Windows rule never
    sees (README, "Releases"). So are cases for DEPENDENT rules, which fire only after earlier events."""
    out = []
    for _phase, cases in phases:
        for case in cases:
            name, event, want, level = case[0], case[1], case[2], case[3]
            if event.get("kind") != "text" or not str(want).isdigit():
                continue
            rid = int(want)
            if rid not in rule_pack or rid in dependent:
                continue
            try:
                log_format = "json" if isinstance(json.loads(event["event"]), dict) else "syslog"
            except ValueError:
                log_format = "syslog"
            out.append({"name": name, "pack": rule_pack[rid], "rule": rid, "level": level,
                        "location": event["location"], "log_format": log_format, "event": event["event"]})
    out.sort(key=lambda s: s["rule"])
    return out


def checked_repository() -> list:
    """tests/check_packs.py's checks of the working tree (the commit: check_clean), and tests/cases.py's phases."""
    sys.path.insert(0, str(TESTS))
    try:
        import check_packs
        import cases
    finally:
        sys.path.pop(0)
    errors: list[str] = []
    packs = check_packs.load(errors)
    check_packs.check_repository(packs, errors)
    check_packs.check_decoders(packs, errors)
    if errors:
        raise ReleaseError("tests/check_packs.py finds %d problem(s), the first: %s" % (len(errors), errors[0]))
    return cases.phases()


def build_release(ref: str, key_id: str, stock_dir: str | None, root: Path = REPO) -> Build:
    check_full_history(root)
    check_clean(root)
    commit = resolve(root, ref)
    if commit != resolve(root, "HEAD"):
        raise ReleaseError("check out %s first: the checks run on the working tree" % ref)
    stock = load_stock(stock_dir) if stock_dir else None
    return build_manifest(root, commit, key_id=key_id, phases=checked_repository(), stock=stock)


# ---- trusted keys -------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    public_key: bytes  # the raw 32 bytes
    not_after: _dt.datetime | None

    def expired(self, now: _dt.datetime) -> bool:
        return self.not_after is not None and now > self.not_after


def parse_keys(data: object, where: str) -> list[TrustedKey]:
    """{"keys": [{"key_id", "public_key" (base64 of the raw 32 bytes), "not_after"?}]}"""
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise ReleaseError("%s: expected {\"keys\": [...]}" % where)
    keys: list[TrustedKey] = []
    for i, k in enumerate(data["keys"]):
        at = "%s: keys[%d]" % (where, i)
        if not isinstance(k, dict):
            raise ReleaseError("%s: expected an object" % at)
        unknown = set(k) - {"key_id", "public_key", "not_after"}
        if unknown:
            raise ReleaseError("%s: unknown key(s) %s" % (at, ", ".join(sorted(unknown))))
        kid = k.get("key_id")
        if not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid) or kid == UNSIGNED_KEY_ID:
            raise ReleaseError("%s: key_id must match [A-Za-z0-9._-]{1,64} (and not be %r)" % (at, UNSIGNED_KEY_ID))
        raw = _b64(k.get("public_key"), "%s (%s): public_key" % (at, kid))
        if len(raw) != 32:
            raise ReleaseError("%s (%s): public_key must be the raw 32-byte Ed25519 public key in base64 (got %d "
                               "bytes; a PEM or DER key is longer: see the README, Releases)" % (at, kid, len(raw)))
        not_after = parse_time(k["not_after"], "%s (%s): not_after" % (at, kid)) if "not_after" in k else None
        if any(x.key_id == kid for x in keys):
            raise ReleaseError("%s: duplicate key_id %s" % (at, kid))
        keys.append(TrustedKey(kid, raw, not_after))
    return keys


def load_keys(path: Path) -> list[TrustedKey]:
    try:
        data = json.loads(Path(path).read_bytes().decode("utf-8"))
    except FileNotFoundError:
        raise ReleaseError("%s: trusted keys file not found" % path) from None
    except OSError as e:
        raise ReleaseError("%s: can't read the trusted keys file: %s" % (path, e.strerror or e)) from None
    except (UnicodeDecodeError, ValueError) as e:
        raise ReleaseError("%s: not valid JSON: %s" % (path, e)) from None
    return parse_keys(data, str(path))


def public_key_pem(raw: bytes) -> str:
    """A PEM SubjectPublicKeyInfo for a raw 32-byte Ed25519 public key, built without a crypto library."""
    if len(raw) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return ("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(ED25519_SPKI_PREFIX + raw).decode("ascii")
            + "\n-----END PUBLIC KEY-----\n")


# ---- OpenSSL ------------------------------------------------------------------------------------------------
def _run_openssl(binary: str, args: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([binary, *args], capture_output=True, stdin=subprocess.DEVNULL, timeout=OPENSSL_TIMEOUT)
    except FileNotFoundError:
        raise ReleaseError("openssl binary %r not found: install OpenSSL 3 and pass --openssl PATH or set %s"
                           % (binary, OPENSSL_ENV)) from None
    except PermissionError:
        raise ReleaseError("openssl binary %r is not executable" % binary) from None
    except subprocess.TimeoutExpired:
        raise ReleaseError("openssl (%s) timed out after %ds" % (binary, OPENSSL_TIMEOUT)) from None


def _verify_raw(binary: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory(prefix="wazuh-rules-verify-") as tmp:
        d = Path(tmp)
        (d / "pub.pem").write_text(public_key_pem(public_key), encoding="ascii")
        (d / "msg.bin").write_bytes(message)
        (d / "sig.bin").write_bytes(signature)
        run = _run_openssl(binary, ["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(d / "pub.pem"),
                                    "-in", str(d / "msg.bin"), "-sigfile", str(d / "sig.bin")])
    # OpenSSL exits 0 and prints "Signature Verified Successfully" only for a good signature.
    return run.returncode == 0 and b"Verified Successfully" in run.stdout


@functools.lru_cache(maxsize=8)
def _check_openssl(binary: str) -> str:
    run = _run_openssl(binary, ["version"])
    version = (run.stdout or b"").decode("utf-8", "replace").strip()
    hint = ("use OpenSSL 3 (macOS: brew install openssl@3, then --openssl /opt/homebrew/opt/openssl@3/bin/openssl "
            "or %s=that path)" % OPENSSL_ENV)
    if "LibreSSL" in version:
        raise ReleaseError("%s is %s, which has no Ed25519 pkeyutl (-rawin): %s" % (binary, version, hint))
    if run.returncode != 0 or not version:
        raise ReleaseError("%s version failed: is it OpenSSL? %s" % (binary, hint))
    if (not _verify_raw(binary, _KAT_PUBLIC, _KAT_MESSAGE, _KAT_SIGNATURE)
            or _verify_raw(binary, _KAT_PUBLIC, b"\x73", _KAT_SIGNATURE)):
        raise ReleaseError("%s (%s) does not verify pure Ed25519 signatures (RFC 8032 known-answer test failed): %s"
                           % (binary, version, hint))
    return version


class OpenSSL:
    """An OpenSSL 3 binary, used for pure Ed25519 (pkeyutl -rawin)."""

    def __init__(self, binary: str | None = None):
        self.binary = binary or os.environ.get(OPENSSL_ENV) or "openssl"

    def check(self) -> str:
        return _check_openssl(self.binary)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        self.check()
        return len(signature) == 64 and _verify_raw(self.binary, public_key, message, signature)

    def sign(self, key_path: str, message: bytes) -> bytes:
        """Ed25519-sign MESSAGE with the PEM private key at KEY_PATH. Only openssl reads the key; its path is masked
        out of any error message."""
        self.check()
        if not Path(key_path).is_file():
            raise ReleaseError("the signing key file does not exist or is not a file (its path is not shown)")
        paths = {str(key_path), os.path.abspath(key_path), os.path.realpath(key_path)}
        with tempfile.TemporaryDirectory(prefix="wazuh-rules-sign-") as tmp:
            d = Path(tmp)
            (d / "manifest.bin").write_bytes(message)
            # -passin pass: makes an encrypted key fail instead of prompting on the terminal.
            run = _run_openssl(self.binary, ["pkeyutl", "-sign", "-rawin", "-inkey", os.path.abspath(key_path),
                                             "-passin", "pass:", "-in", str(d / "manifest.bin"),
                                             "-out", str(d / "sig.bin")])
            signature = (d / "sig.bin").read_bytes() if (d / "sig.bin").is_file() else b""
        if run.returncode != 0:
            detail = run.stderr.decode("utf-8", "replace")
            for s in sorted(paths, key=len, reverse=True):
                detail = detail.replace(s, "<signing key>")
            tail = " | ".join(line.strip() for line in detail.strip().splitlines()[:3])
            raise ReleaseError("openssl could not sign with the signing key (it must be an unencrypted Ed25519 "
                               "private key in PEM): %s" % tail)
        if len(signature) != 64:
            raise ReleaseError("openssl produced a %d-byte signature, not a 64-byte Ed25519 one: the signing key is "
                               "not an Ed25519 key" % len(signature))
        return signature

    def keygen(self, out: Path) -> bytes:
        """A new Ed25519 private key in OUT (PEM, mode 0600, refusing to overwrite); returns the raw public key."""
        self.check()
        out = Path(out)
        if out.exists():
            raise ReleaseError("%s already exists: refusing to overwrite a key" % out)
        old = os.umask(0o077)
        try:
            run = _run_openssl(self.binary, ["genpkey", "-algorithm", "ed25519", "-out", str(out)])
        finally:
            os.umask(old)
        if run.returncode != 0:
            raise ReleaseError("openssl genpkey failed: %s" % run.stderr.decode("utf-8", "replace").strip()[:300])
        der = _run_openssl(self.binary, ["pkey", "-in", str(out), "-pubout", "-outform", "DER"])
        if der.returncode != 0 or not der.stdout.startswith(ED25519_SPKI_PREFIX) or len(der.stdout) != 44:
            raise ReleaseError("openssl could not give the new key's public half")
        return der.stdout[len(ED25519_SPKI_PREFIX):]


# ---- bundles ------------------------------------------------------------------------------------------------
def make_bundle(manifest_bytes: bytes, signature: bytes, files: dict[str, bytes]) -> bytes:
    bundle = {
        "bundle_format": BUNDLE_FORMAT,
        "manifest": base64.b64encode(manifest_bytes).decode("ascii"),
        "signature": base64.b64encode(signature).decode("ascii"),
        "files": {name: base64.b64encode(data).decode("ascii") for name, data in sorted(files.items())},
    }
    return json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def _list_of(m: dict, key: str, kind, what: str) -> list:
    value = m.get(key)
    if not isinstance(value, list) or not all(kind(v) for v in value):
        raise ReleaseError("%s: %s must be a list of %s" % (what, key, kind.__doc__))
    return value


def _is_int(v):
    """integers"""
    return _int(v)


def _is_text(v):
    """strings"""
    return isinstance(v, str)


def _is_hash(v):
    """64 lowercase hex digits"""
    return isinstance(v, str) and HEX64_RE.fullmatch(v) is not None


def check_manifest(m: object, files: dict[str, bytes]) -> None:
    """The manifest's fields, and that they describe FILES. Fields it doesn't know are ignored."""
    if not isinstance(m, dict):
        raise ReleaseError("the manifest is not a JSON object")
    if m.get("format") != MANIFEST_FORMAT:
        raise ReleaseError("unknown manifest format %s (this tool knows %s)"
                           % (_short(m.get("format")), MANIFEST_FORMAT))
    if m.get("channel") != CHANNEL:
        raise ReleaseError("unknown channel %s (expected %s)" % (_short(m.get("channel")), CHANNEL))
    if not _int(m.get("sequence")) or m["sequence"] < 1:
        raise ReleaseError("sequence must be a positive integer, got %s" % _short(m.get("sequence")))
    if not isinstance(m.get("commit"), str) or not HEX40_RE.fullmatch(m["commit"]):
        raise ReleaseError("commit must be 40 lowercase hex digits")
    parse_time(m.get("created_at"), "created_at")
    _list_of(m, "wazuh_tested", _is_text, "the manifest")
    entries = m.get("files")
    if not isinstance(entries, list) or not entries:
        raise ReleaseError("files must be a non-empty list")
    seen = set()
    for i, f in enumerate(entries):
        at = "files[%d]" % i
        if not isinstance(f, dict):
            raise ReleaseError("%s: expected an object" % at)
        name = f.get("name")
        if not isinstance(name, str) or not FILE_NAME_RE.fullmatch(name):
            raise ReleaseError("%s: name %s is not a rule or decoder file name" % (at, _short(name)))
        at = "files[%d] (%s)" % (i, name)
        if name in seen:
            raise ReleaseError("%s: listed twice" % at)
        seen.add(name)
        if f.get("dir") not in (RULES_DIR, DECODERS_DIR):
            raise ReleaseError("%s: dir must be %s or %s" % (at, RULES_DIR, DECODERS_DIR))
        if not isinstance(f.get("path"), str) or base(f["path"]) != name:
            raise ReleaseError("%s: path must end in the file's name" % at)
        if not isinstance(f.get("pack"), str) or not PACK_ID_RE.fullmatch(f["pack"]):
            raise ReleaseError("%s: pack must be a pack id" % at)
        for key in ("sha256", "sha256_lf"):
            if not _is_hash(f.get(key)):
                raise ReleaseError("%s: %s must be 64 lowercase hex digits" % (at, key))
        if not _int(f.get("size")) or f["size"] < 0:
            raise ReleaseError("%s: size must be a non-negative integer" % at)
        for key in ("rule_ids", "overwrites", "level0"):
            _list_of(f, key, _is_int, at)
        parents = f.get("parents")
        if not isinstance(parents, dict):
            raise ReleaseError("%s: parents must be an object" % at)
        _list_of(parents, "rules", _is_int, at + " parents")
        _list_of(parents, "groups", _is_text, at + " parents")
        _list_of(f, "lists", _is_text, at)
        _list_of(f, "previous", _is_hash, at)
        for r in _list_of(f, "replaces", lambda v: isinstance(v, dict), at):
            if not isinstance(r.get("name"), str):
                raise ReleaseError("%s: replaces: each entry needs a name" % at)
            _list_of(r, "sha256_lf", _is_hash, "%s replaces %s" % (at, r["name"]))
        data = files.get(name)
        if data is None:
            raise ReleaseError("%s: the bundle has no such file" % at)
        if f["size"] != len(data):
            raise ReleaseError("%s: size mismatch: the manifest says %d bytes, the file has %d"
                               % (at, f["size"], len(data)))
        if f["sha256"] != sha256_hex(data):
            raise ReleaseError("%s: sha256 mismatch: the file is not what was signed" % at)
        if f["sha256_lf"] != sha256_lf(data):
            raise ReleaseError("%s: sha256_lf mismatch" % at)
    extra = sorted(set(files) - seen)
    if extra:
        raise ReleaseError("the bundle holds file(s) the manifest doesn't list: %s" % ", ".join(extra[:5]))
    packs = m.get("packs")
    if not isinstance(packs, list) or not packs:
        raise ReleaseError("packs must be a non-empty list")
    ids = set()
    for i, p in enumerate(packs):
        if not isinstance(p, dict) or not isinstance(p.get("id"), str) or not PACK_ID_RE.fullmatch(p["id"]):
            raise ReleaseError("packs[%d]: id must be a pack id" % i)
        if p["id"] in ids:
            raise ReleaseError("packs[%d]: id %s is listed twice" % (i, p["id"]))
        ids.add(p["id"])
        for key in ("title", "summary", "folder"):
            if not isinstance(p.get(key), str) or not p[key]:
                raise ReleaseError("packs[%d] (%s): %s must be text" % (i, p["id"], key))
        if not _int(p.get("changed_in")) or not 1 <= p["changed_in"] <= m["sequence"]:
            raise ReleaseError("packs[%d] (%s): changed_in must be a sequence up to %d" % (i, p["id"], m["sequence"]))
        for key in ("ranges", "files", "decoders"):
            _list_of(p, key, _is_text, "packs[%d] (%s)" % (i, p["id"]))
        for key in ("prerequisites", "review_by"):
            _list_of(p, key, lambda v: isinstance(v, dict), "packs[%d] (%s)" % (i, p["id"]))
    for f in entries:
        if f["pack"] not in ids:
            raise ReleaseError("files (%s): pack %s is not in packs" % (f["name"], f["pack"]))
    for r in _list_of(m, "removed", lambda v: isinstance(v, dict), "the manifest"):
        if not isinstance(r.get("name"), str):
            raise ReleaseError("removed: each entry needs a name")
        _list_of(r, "sha256_lf", _is_hash, "removed (%s)" % r["name"])
    for s in _list_of(m, "samples", lambda v: isinstance(v, dict), "the manifest"):
        if not (_int(s.get("rule")) and _int(s.get("level")) and all(isinstance(s.get(k), str)
                                                                    for k in ("location", "log_format", "event"))):
            raise ReleaseError("samples: each needs rule, level, location, log_format and event")
    check_limits(m)


# What every CoPilot accepts (CoPilot's backend/app/wazuh_rule_packs/schema/manifest.py): a release past these is
# refused by every CoPilot, so the build refuses it first. Change both together.
LIMITS = {"short": 255, "long": 4096, "block": 65536, "items": 10000, "pack_id": 64}
KIND_RE = re.compile(r"[a-z][a-z_]{0,31}")
LOG_FORMAT_RE = re.compile(r"[a-z0-9_-]{1,32}")
ID_RANGE_RE = re.compile(r"\d{1,9}(?:-\d{1,9})?")
VERSION_RE = re.compile(r"\d{1,4}(?:\.\d{1,4}){1,3}")
DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _within(value, limit: str, at: str) -> None:
    if not isinstance(value, str) or not 1 <= len(value) <= LIMITS[limit]:
        raise ReleaseError("%s must be text of 1 to %d characters: a CoPilot refuses it otherwise" % (at, LIMITS[limit]))


def _few(value, at: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > LIMITS["items"]:
        raise ReleaseError("%s must be a list of at most %d: a CoPilot refuses it otherwise" % (at, LIMITS["items"]))
    return value


def _like(regex, value, at: str, what: str) -> None:
    if not isinstance(value, str) or not regex.fullmatch(value):
        raise ReleaseError("%s must be %s: a CoPilot refuses it otherwise" % (at, what))


def check_limits(m: dict) -> None:
    """The lengths, counts and shapes every CoPilot accepts (LIMITS). check_manifest checks the rest."""
    for i, v in enumerate(_few(m.get("wazuh_tested"), "wazuh_tested")):
        _like(VERSION_RE, v, "wazuh_tested[%d]" % i, "a version such as 4.14.7")
    for f in _few(m.get("files"), "files"):
        at = "files (%s)" % _short(f.get("name"))
        _within(f.get("name"), "short", at + ": name")
        _within(f.get("path"), "short", at + ": path")
        if len(f.get("pack") or "") > LIMITS["pack_id"]:
            raise ReleaseError("%s: pack ids are at most %d characters" % (at, LIMITS["pack_id"]))
        for key in ("rule_ids", "overwrites", "level0", "lists", "previous", "replaces"):
            _few(f.get(key), "%s: %s" % (at, key))
        parents = f.get("parents") or {}
        _few(parents.get("rules"), at + ": parents.rules")
        for group in _few(parents.get("groups"), at + ": parents.groups"):
            _within(group, "short", at + ": a parent group")
        for name in f.get("lists") or []:
            _within(name, "short", at + ": a list")
        for r in f.get("replaces") or []:
            _within(r.get("name"), "short", at + ": replaces")
            _few(r.get("sha256_lf"), at + ": replaces")
    for p in _few(m.get("packs"), "packs"):
        at = "packs (%s)" % _short(p.get("id"))
        if len(p.get("id") or "") > LIMITS["pack_id"]:
            raise ReleaseError("%s: pack ids are at most %d characters" % (at, LIMITS["pack_id"]))
        _within(p.get("title"), "short", at + ": title")
        _within(p.get("summary"), "long", at + ": summary")
        _within(p.get("folder"), "short", at + ": folder")
        if p.get("readme") is not None:
            _within(p["readme"], "short", at + ": readme")
        for key in ("files", "decoders"):
            _few(p.get(key), "%s: %s" % (at, key))
        for r in _few(p.get("ranges"), at + ": ranges"):
            _like(ID_RANGE_RE, r, at + ": ranges", "a rule id or an id-id range")
        for q in _few(p.get("prerequisites"), at + ": prerequisites"):
            _like(KIND_RE, q.get("kind"), at + ": a prerequisite's kind", "lowercase letters and _")
            _within(q.get("text"), "long", at + ": a prerequisite's text")
            for r in _few(q.get("rules"), at + ": a prerequisite's rules"):
                _like(ID_RANGE_RE, r, at + ": a prerequisite's rules", "a rule id or an id-id range")
            if q.get("snippet") is not None:
                _within(q["snippet"], "block", at + ": a prerequisite's snippet")
        for review in _few(p.get("review_by"), at + ": review_by"):
            _within(review.get("group"), "short", at + ": review_by group")
            _like(DAY_RE, review.get("date"), at + ": review_by date", "a YYYY-MM-DD day")
    for r in _few(m.get("removed"), "removed"):
        _within(r.get("name"), "short", "removed")
        _few(r.get("sha256_lf"), "removed (%s)" % _short(r.get("name")))
    for s in _few(m.get("samples"), "samples"):
        at = "samples (%s)" % _short(s.get("name"))
        _within(s.get("name"), "short", at + ": name")
        _within(s.get("location"), "short", at + ": location")
        _within(s.get("event"), "block", at + ": event")
        _like(LOG_FORMAT_RE, s.get("log_format"), at + ": log_format", "a Wazuh log format")
        _like(PACK_ID_RE, s.get("pack"), at + ": pack", "a pack id")
        if not (_int(s.get("level")) and 0 <= s["level"] <= 16 and _int(s.get("rule")) and s["rule"] >= 0):
            raise ReleaseError("%s: level must be 0 to 16 and rule a rule id" % at)


@dataclass
class Verified:
    key: TrustedKey
    manifest: dict
    manifest_bytes: bytes
    files: dict[str, bytes]


def verify_bundle(raw: bytes, keys: list[TrustedKey], openssl: OpenSSL, now: _dt.datetime | None = None,
                  keys_where: str = "the trusted keys file") -> Verified:
    """The checks a CoPilot makes. The signature is checked against each trusted (unexpired) key BEFORE the
    manifest is parsed; the manifest's key_id must then name the key that verified it."""
    now = now or utc_now()
    if not keys:
        raise ReleaseError("no trusted release keys are configured in %s (its \"keys\" list is empty): add the "
                           "release public key first (README, Releases)" % keys_where)
    if len(raw) > MAX_BUNDLE:
        raise ReleaseError("the bundle is larger than %d bytes" % MAX_BUNDLE)
    try:
        bundle = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ReleaseError("the bundle is not JSON") from None
    if not isinstance(bundle, dict):
        raise ReleaseError("the bundle is not a JSON object")
    if bundle.get("bundle_format") != BUNDLE_FORMAT:
        raise ReleaseError("unknown bundle_format %s (this tool knows %s)"
                           % (_short(bundle.get("bundle_format")), BUNDLE_FORMAT))
    manifest_bytes = _b64(bundle.get("manifest"), "manifest")
    signature = _b64(bundle.get("signature"), "signature")
    if len(signature) != 64:
        raise ReleaseError("the signature is %d bytes, an Ed25519 signature is 64" % len(signature))
    encoded = bundle.get("files")
    if not isinstance(encoded, dict):
        raise ReleaseError("files must be an object {name: base64}")
    openssl.check()
    trusted = [k for k in keys if not k.expired(now)]
    signer = next((k for k in trusted if openssl.verify(k.public_key, manifest_bytes, signature)), None)
    if signer is None:
        expired = next((k for k in keys if k.expired(now) and openssl.verify(k.public_key, manifest_bytes, signature)),
                       None)
        if expired is not None:
            raise ReleaseError("the signature is by key %s, which is no longer trusted (not_after %s)"
                               % (expired.key_id, format_time(expired.not_after)))
        raise ReleaseError("the signature does not verify with any trusted key (%s): the manifest was changed, or "
                           "it was signed with a key that is not trusted"
                           % (", ".join(k.key_id for k in trusted) or "none unexpired"))
    # Only now is the manifest parsed.
    try:
        manifest = json.loads(manifest_bytes.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise ReleaseError("the signed manifest is not ASCII JSON") from None
    if not isinstance(manifest, dict):
        raise ReleaseError("the manifest is not a JSON object")
    kid = manifest.get("key_id")
    if not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid):
        raise ReleaseError("the manifest's key_id must match [A-Za-z0-9._-]{1,64}")
    if kid != signer.key_id:
        raise ReleaseError("the manifest names key_id %r, but it was signed by trusted key %r" % (kid, signer.key_id))
    files = {name: _b64(text, "files[%s]" % _short(name)) for name, text in encoded.items()}
    check_manifest(manifest, files)
    return Verified(signer, manifest, manifest_bytes, files)


def read_manifest(raw: bytes) -> dict:
    """A bundle's manifest WITHOUT checking its signature: for comparing with what is already published."""
    try:
        bundle = json.loads(raw.decode("utf-8"))
        manifest = json.loads(_b64(bundle["manifest"], "manifest").decode("ascii"))
    except (UnicodeDecodeError, ValueError, KeyError, TypeError):
        raise ReleaseError("not a bundle") from None
    if not isinstance(manifest, dict) or not _int(manifest.get("sequence")):
        raise ReleaseError("the bundle's manifest has no sequence")
    return manifest


def compare(new: bytes, published: bytes | None) -> str:
    """What publishing NEW over PUBLISHED does: "publish", "unchanged" (the same bytes), "stale" (a later sequence
    is out already: leave it), or "conflict" (the same sequence with other bytes, which CoPilots refuse)."""
    if published is None:
        return "publish"
    mine = read_manifest(new)
    try:
        theirs = read_manifest(published)
    except ReleaseError:
        return "publish"  # not a bundle at all: replace it
    if mine["sequence"] > theirs["sequence"]:
        return "publish"
    if mine["sequence"] < theirs["sequence"]:
        return "stale"
    return "unchanged" if new == published else "conflict"


def notes(manifest: dict, since: int | None) -> str:
    """The GitHub Release's text."""
    seq, commit = manifest["sequence"], manifest["commit"]
    rules = sum(len(f["rule_ids"]) for f in manifest["files"])
    lines = ["Signed release %d of the SOCFortress Wazuh rules, built from %s." % (seq, commit), ""]
    changed = [p for p in manifest["packs"] if since is None or p["changed_in"] > since]
    if since is None:
        lines.append("Packs:")
    elif changed:
        lines.append("Packs changed since release %d:" % since)
    else:
        lines.append("No rule or decoder file changed since release %d." % since)
    for p in changed:
        lines.append("- **%s** (%s): %s" % (p["title"], ", ".join(p["ranges"]), p["summary"]))
    lines += [
        "",
        "%d packs, %d files, %d rules, tested on Wazuh %s. `bundle.json` is the signed bundle CoPilot reads; "
        "`python3 -I tools/release.py verify bundle.json` checks it against `tools/release-keys.json`."
        % (len(manifest["packs"]), len(manifest["files"]), rules, ", ".join(manifest["wazuh_tested"]) or "-"),
    ]
    return "\n".join(lines) + "\n"


def summary(manifest: dict, size: int | None = None) -> str:
    rules = sum(len(f["rule_ids"]) for f in manifest["files"])
    text = ("sequence %d, commit %s, created %s, key %s: %d packs, %d files (%d rules), %d removed file names, "
            "%d samples" % (manifest["sequence"], manifest["commit"], manifest["created_at"], manifest["key_id"],
                            len(manifest["packs"]), len(manifest["files"]), rules, len(manifest["removed"]),
                            len(manifest["samples"])))
    return text + (", %d bytes" % size if size is not None else "")


# ---- command line -------------------------------------------------------------------------------------------
def _write(path: str, data: bytes) -> None:
    out = Path(path)
    tmp = out.with_name(".%s.tmp" % out.name)
    tmp.write_bytes(data)
    os.replace(tmp, out)


def cmd_build(args) -> int:
    built = build_release(args.ref, UNSIGNED_KEY_ID, args.stock)
    check_limits(built.manifest)
    data = json.dumps(built.manifest, indent=1, sort_keys=True).encode("ascii") + b"\n"
    if args.out:
        _write(args.out, data)
    size = len(make_bundle(canonical(built.manifest), bytes(64), built.files))
    print(summary(built.manifest, size))
    if size > MAX_BUNDLE:
        raise ReleaseError("a bundle would be %d bytes, more than the %d a CoPilot accepts" % (size, MAX_BUNDLE))
    return 0


def cmd_bundle(args) -> int:
    if not KEY_ID_RE.fullmatch(args.key_id or "") or args.key_id == UNSIGNED_KEY_ID:
        raise ReleaseError("--key-id must match [A-Za-z0-9._-]{1,64}")
    keys = load_keys(Path(args.keys))
    now = utc_now()
    mine = next((k for k in keys if k.key_id == args.key_id), None)
    if mine is None:
        raise ReleaseError("key_id %r is not in %s (trusted: %s): CoPilots would refuse the bundle"
                           % (args.key_id, args.keys, ", ".join(k.key_id for k in keys) or "none"))
    if mine.expired(now):
        raise ReleaseError("key_id %r expired at %s: rotate the key (README, Releases)"
                           % (args.key_id, format_time(mine.not_after)))
    openssl = OpenSSL(args.openssl)
    openssl.check()
    built = build_release(args.ref, args.key_id, args.stock)
    manifest_bytes = canonical(built.manifest)
    raw = make_bundle(manifest_bytes, openssl.sign(args.signing_key, manifest_bytes), built.files)
    if len(raw) > MAX_BUNDLE:
        raise ReleaseError("the bundle is %d bytes, more than the %d a CoPilot accepts" % (len(raw), MAX_BUNDLE))
    try:
        verify_bundle(raw, keys, openssl, now=now, keys_where=args.keys)
    except ReleaseError as e:
        raise ReleaseError("self-verification against %s failed: %s. Is the signing key the private half of %s?"
                           % (args.keys, e, args.key_id)) from None
    _write(args.out, raw)
    print(summary(built.manifest, len(raw)))
    return 0


def cmd_verify(args) -> int:
    raw = Path(args.bundle).read_bytes()
    verified = verify_bundle(raw, load_keys(Path(args.keys)), OpenSSL(args.openssl), keys_where=args.keys)
    print("OK: signed by %s; %s" % (verified.key.key_id, summary(verified.manifest, len(raw))))
    return 0


def cmd_compare(args) -> int:
    published = Path(args.published).read_bytes() if args.published else None
    decision = compare(Path(args.new).read_bytes(), published)
    print(decision)
    if decision == "conflict":
        print("the same sequence is already published with other bytes: main was rewritten, or the key changed for "
              "a commit already released. CoPilots refuse it; release the next commit instead.", file=sys.stderr)
        return 1
    return 0


def cmd_info(args) -> int:
    manifest = read_manifest(Path(args.bundle).read_bytes())
    commit = manifest.get("commit")
    if not isinstance(commit, str) or not HEX40_RE.fullmatch(commit):
        raise ReleaseError("the bundle's manifest has no commit")
    print(manifest["sequence"], commit)
    return 0


def cmd_notes(args) -> int:
    sys.stdout.write(notes(read_manifest(Path(args.bundle).read_bytes()), args.since))
    return 0


def cmd_keygen(args) -> int:
    if not KEY_ID_RE.fullmatch(args.key_id or "") or args.key_id == UNSIGNED_KEY_ID:
        raise ReleaseError("--key-id must match [A-Za-z0-9._-]{1,64}")
    entry = {"key_id": args.key_id, "public_key": base64.b64encode(OpenSSL(args.openssl).keygen(args.out)).decode()}
    if args.not_after:
        entry["not_after"] = format_time(parse_time(args.not_after, "--not-after"))
    print("wrote the private key (keep it out of the repository); its entry for tools/release-keys.json:",
          file=sys.stderr)
    print(json.dumps(entry, indent=2))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("build", help="the unsigned manifest of a commit (default HEAD), and a summary")
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--out", help="write the manifest here (indented JSON)")
    p.add_argument("--stock", metavar="DIR", help="Wazuh's own rules, to leave out samples that need earlier events")
    p.set_defaults(func=cmd_build)
    p = sub.add_parser("bundle", help="build, sign and verify the bundle of a commit")
    p.add_argument("--ref", default="HEAD")
    p.add_argument("--key-id", required=True)
    p.add_argument("--signing-key", required=True, help="the Ed25519 private key, unencrypted PEM")
    p.add_argument("--out", required=True)
    p.add_argument("--keys", default=str(KEYS_FILE), help="trusted keys (default tools/release-keys.json)")
    p.add_argument("--stock", metavar="DIR", required=True,
                   help="Wazuh's own rules (ruleset/rules of the tested image): samples that need earlier events "
                        "are left out")
    p.add_argument("--openssl")
    p.set_defaults(func=cmd_bundle)
    p = sub.add_parser("verify", help="a CoPilot's checks of a bundle")
    p.add_argument("bundle")
    p.add_argument("--keys", default=str(KEYS_FILE))
    p.add_argument("--openssl")
    p.set_defaults(func=cmd_verify)
    p = sub.add_parser("compare", help="what publishing NEW over PUBLISHED does")
    p.add_argument("new")
    p.add_argument("published", nargs="?")
    p.set_defaults(func=cmd_compare)
    p = sub.add_parser("info", help="a bundle's sequence and commit, unverified: for the release workflow")
    p.add_argument("bundle")
    p.set_defaults(func=cmd_info)
    p = sub.add_parser("notes", help="the GitHub Release's notes for a bundle")
    p.add_argument("bundle")
    p.add_argument("--since", type=int, help="the sequence released before: list only the packs changed since")
    p.set_defaults(func=cmd_notes)
    p = sub.add_parser("keygen", help="a new Ed25519 signing key, and its tools/release-keys.json entry")
    p.add_argument("--key-id", required=True)
    p.add_argument("--out", required=True, help="the private key's PEM file (mode 0600, never overwritten)")
    p.add_argument("--not-after", help="when CoPilots stop trusting it, YYYY-MM-DDTHH:MM:SSZ")
    p.add_argument("--openssl")
    p.set_defaults(func=cmd_keygen)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ReleaseError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
