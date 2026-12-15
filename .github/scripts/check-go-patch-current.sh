#!/usr/bin/env bash
# Fails when the Go version go.mod pins (its `toolchain` line) is not the newest patch of its Go line today, so a release is
# built with the newest patched Go. The fix is to raise the `toolchain` line in go.mod and the GOTOOLCHAIN lines in
# .goreleaser.yml to the version this prints.
#
# Run it where a release is judged (the candidate test), not on every pull request: a Go patch released today must not
# fail an unrelated change.
set -euo pipefail

pin=$(awk '$1 == "toolchain" { print $2 }' go.mod)
if [ -z "$pin" ]; then
  echo "go.mod has no toolchain line: pin the Go version the release builds with, for example 'toolchain go1.26.12'" >&2
  exit 1
fi

if ! [[ "$pin" =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "cannot read the Go line from the pin '$pin': expected go1.X.Y" >&2
  exit 1
fi
# go1.26.12 -> go1.26 (the Go line)
line=${pin%.*}

releases=$(curl --fail --silent --show-error --location --retry 3 --retry-all-errors 'https://go.dev/dl/?mode=json&include=all')

newest=$(printf '%s' "$releases" | jq -r --arg line "$line" '
  [ .[] | select(.stable) | .version
    | select(test("^" + ($line | gsub("\\."; "\\.")) + "(\\.[0-9]+)?$")) ]
  | sort_by(sub("^[^.]*\\.[^.]*\\.?"; "") | if . == "" then 0 else tonumber end)
  | last // empty')

if [ -z "$newest" ]; then
  echo "go.dev lists no stable release of $line" >&2
  exit 1
fi

if [ "$newest" != "$pin" ]; then
  echo "go.mod pins $pin, but the newest patch of $line is $newest: raise the toolchain line in go.mod and the GOTOOLCHAIN lines in .goreleaser.yml" >&2
  exit 1
fi

echo "$pin is the newest patch of $line"
