#!/usr/bin/env bash
# Publishes a signed bundle that tools/release.py built and verified (README, "Releases"):
#   - bundle.json as the only file on the orphan branch "release", replaced by a new single commit each time, so a
#     clone of the repository downloads one bundle and not every release;
#   - a GitHub Release tagged rules-<sequence> with bundle.json attached, which keeps the history.
# The release job in .github/workflows/ci.yml runs it; tests/test_release.py runs it against a local repository.
#
#   tools/publish_release.sh BUNDLE
#
# GITHUB_REPOSITORY  owner/name, for gh
# GH_TOKEN           pushes the branch (through git's environment, never on a command line) and creates the Release
# RELEASE_REMOTE     where the branch goes (default https://github.com/$GITHUB_REPOSITORY.git)
# PYTHON             default python3
#
# What it does, from tools/release.py compare: "publish" (nothing published yet, or an older sequence), "unchanged"
# (these exact bytes: only a missing GitHub Release is created), "stale" (a later sequence is out: nothing) and
# "conflict" (the same sequence with other bytes: it fails, and CoPilots would refuse it). The push names the branch
# it replaces (--force-with-lease), so a run that loses a race fails instead of overwriting a newer release.
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "usage: $0 BUNDLE" >&2
  exit 2
fi
bundle="$1"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python="${PYTHON:-python3}"
tool() { "$python" -I -B "$here/release.py" "$@"; }
say() {
  echo "$*"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then echo "$*" >> "$GITHUB_STEP_SUMMARY"; fi
}

: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY must name the repository (owner/name)}"
remote="${RELEASE_REMOTE:-https://github.com/${GITHUB_REPOSITORY}.git}"
if [ -n "${GH_TOKEN:-}" ]; then
  # As actions/checkout does it, but in this process's environment only.
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0="http.https://github.com/.extraheader"
  GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')"
  export GIT_CONFIG_VALUE_0
fi

read -r seq commit < <(tool info "$bundle")
tmp="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/publish-release.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
work="$tmp/branch" published="$tmp/published.json" notes="$tmp/notes.md"
git init -q "$work"

old="" since=""
status=0
git ls-remote --exit-code "$remote" refs/heads/release >/dev/null || status=$?
if [ "$status" -eq 0 ]; then
  git -C "$work" fetch -q --depth=1 "$remote" "+refs/heads/release:refs/remotes/origin/release"
  old="$(git -C "$work" rev-parse refs/remotes/origin/release)"
  # A branch without bundle.json (edited by hand) reads as nothing published: compare says publish.
  git -C "$work" show "$old:bundle.json" > "$published" 2>/dev/null || : > "$published"
  read -r since _ < <(tool info "$published" 2>/dev/null) || since=""
elif [ "$status" -ne 2 ]; then
  echo "can't list $remote (git ls-remote exited $status)" >&2
  exit 1
fi

decision="$(tool compare "$bundle" ${old:+"$published"})"
say "Release $seq ($commit): $decision${since:+ (release $since is published)}"
if [ "$decision" = "stale" ]; then
  echo "::notice::release $since is already published, so release $seq is left out"
  exit 0
fi

tag="rules-$seq"
if gh release view "$tag" --repo "$GITHUB_REPOSITORY" >/dev/null 2>&1; then
  say "GitHub Release $tag exists already"
else
  tool notes "$bundle" ${since:+--since "$since"} > "$notes"
  gh release create "$tag" "$bundle" --repo "$GITHUB_REPOSITORY" --target "$commit" \
    --title "Wazuh rules release $seq" --notes-file "$notes"
  say "GitHub Release $tag created"
fi

if [ "$decision" = "publish" ]; then
  cp "$bundle" "$work/bundle.json"
  git -C "$work" add bundle.json
  git -C "$work" -c user.name="github-actions[bot]" \
    -c user.email="41898282+github-actions[bot]@users.noreply.github.com" -c commit.gpgsign=false \
    commit -q -m "Wazuh rules release $seq ($commit)"
  git -C "$work" push -q --force-with-lease="refs/heads/release:$old" "$remote" HEAD:refs/heads/release
  say "The release branch now holds release $seq"
fi
