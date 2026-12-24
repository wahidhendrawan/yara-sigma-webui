#!/usr/bin/env bash
# Download a pinned public YARA corpus for the fidelity benchmark.
#
# The corpus is fetched at test time and is not part of this repository. The
# default is YARA-Rules/rules, which is licensed under GPL-2.0; the benchmark
# only reports aggregate coverage and per-rule construct lists, it does not
# redistribute the rules. See docs/fidelity.md for the source and licence notes.
#
# Usage:
#   scripts/fetch-public-corpus.sh [--dest DIR] [--pin COMMIT] [--repo OWNER/NAME]
#
# The directory is reused when it already contains files, so repeated local
# runs and CI reruns do not download the archive again.
set -euo pipefail

REPO="Yara-Rules/rules"
# Pinned so the benchmark score is reproducible: 2026-12-24.
PIN="0f93570194a80d2f2032869055808b0ddcdfb360"
DEST=".corpus/yara-rules"

usage() {
    sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dest)
            DEST="${2:?--dest needs a directory}"
            shift 2
            ;;
        --pin)
            PIN="${2:?--pin needs a commit SHA}"
            shift 2
            ;;
        --repo)
            REPO="${2:?--repo needs OWNER/NAME}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -d "$DEST" ] && [ -n "$(find "$DEST" -type f \( -name '*.yar' -o -name '*.yara' \) -print -quit)" ]; then
    echo "Corpus already present: $DEST" >&2
    echo "$DEST"
    exit 0
fi

command -v curl >/dev/null 2>&1 || {
    echo "curl is required to download the public corpus" >&2
    exit 1
}
command -v tar >/dev/null 2>&1 || {
    echo "tar is required to unpack the public corpus" >&2
    exit 1
}

url="https://codeload.github.com/${REPO}/tar.gz/${PIN}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "Downloading ${REPO}@${PIN} ..." >&2
curl -fsSL --retry 3 --retry-delay 2 -o "$work/corpus.tar.gz" "$url"
mkdir -p "$DEST"
tar -xzf "$work/corpus.tar.gz" -C "$DEST" --strip-components=1
count="$(find "$DEST" -type f \( -name '*.yar' -o -name '*.yara' \) | wc -l | tr -d ' ')"
if [ "$count" -eq 0 ]; then
    echo "No YARA files extracted into $DEST" >&2
    exit 1
fi
echo "Fetched ${count} YARA files from ${REPO}@${PIN}" >&2
echo "$DEST"
