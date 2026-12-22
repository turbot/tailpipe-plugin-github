#!/usr/bin/env bash
# Tests check-goreleaser-pin.sh against small .goreleaser.yml files: the pin set in every build passes; a missing line, another
# version in a build's env or its overrides, an unreadable env or no builds fails with a message naming the pin.
#
# Usage: .github/scripts/test-check-goreleaser-pin.sh
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/check-goreleaser-pin.sh"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

printf 'module example.com/x\n\ngo 1.26.0\n\ntoolchain go1.26.12\n' > "$dir/go.mod"
failures=0

# run <name> <want: pass|fail> <message that must appear on failure, or empty>; the yml is on stdin
run() {
  local name=$1 want=$2 msg=$3 rc=0 out
  cat > "$dir/.goreleaser.yml"
  out=$("$script" "$dir/.goreleaser.yml" "$dir/go.mod" 2>&1) || rc=$?
  if [ "$want" = pass ] && [ "$rc" -ne 0 ]; then
    echo "FAIL $name: expected a pass, got exit $rc: $out"; failures=$((failures + 1))
  elif [ "$want" = fail ] && { [ "$rc" -eq 0 ] || [[ "$out" != *"$msg"* ]]; }; then
    echo "FAIL $name: expected a failure saying '$msg', got exit $rc: $out"; failures=$((failures + 1))
  else
    echo "ok   $name"
  fi
}

run "every build sets the pin" pass "" <<'YML'
before:
  hooks:
    - go mod tidy
builds:
  - id: a
    goos:
      - linux
    env:
      - CGO_ENABLED=0
      - GOTOOLCHAIN=go1.26.12
    flags:
      - -tags=netgo
  - id: b
    env:
      - GOTOOLCHAIN=go1.26.12
      - CGO_ENABLED=0
archives:
  - format: gz
YML

run "quoted lines pass" pass "" <<'YML'
builds:
  - id: a
    env:
      - "GOTOOLCHAIN=go1.26.12"  # the pin
YML

run "a build with no GOTOOLCHAIN line" fail "build b sets no GOTOOLCHAIN" <<'YML'
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
  - id: b
    env:
      - CGO_ENABLED=0
YML

run "the failure names the pin" fail "GOTOOLCHAIN=go1.26.12" <<'YML'
builds:
  - id: a
    env:
      - CGO_ENABLED=0
YML

run "a build with no env at all" fail "build only sets no GOTOOLCHAIN" <<'YML'
builds:
  - id: only
    goos:
      - linux
archives:
  - format: gz
    env:
      - GOTOOLCHAIN=go1.26.12
YML

run "a build naming another version" fail "build a sets GOTOOLCHAIN=go1.26.10, not the go.mod pin" <<'YML'
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.10
YML

run "one good line does not cover a second wrong one" fail "GOTOOLCHAIN=local" <<'YML'
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
      - GOTOOLCHAIN=local
YML

run "a commented-out line does not count" fail "build a sets no GOTOOLCHAIN" <<'YML'
builds:
  - id: a
    env:
      - CGO_ENABLED=0
      # - GOTOOLCHAIN=go1.26.12
YML

run "an env written inline fails rather than passing unread" fail "build a sets no GOTOOLCHAIN" <<'YML'
builds:
  - id: a
    env: [CGO_ENABLED=0, GOTOOLCHAIN=go1.26.12]
YML

run "a pin only under overrides does not cover the build" fail "build a sets no GOTOOLCHAIN" <<'YML'
builds:
  - id: a
    goos:
      - linux
      - darwin
    env:
      - CGO_ENABLED=0
    overrides:
      - goos: linux
        goarch: amd64
        env:
          - GOTOOLCHAIN=go1.26.12
YML

run "a pin in env passes beside overrides" pass "" <<'YML'
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        env:
          - CC=gcc
YML

run "an override setting GOTOOLCHAIN=local fails" fail "build a sets GOTOOLCHAIN=local under overrides, not the go.mod pin GOTOOLCHAIN=go1.26.12" <<'YML'
builds:
  - id: a
    env:
      - CGO_ENABLED=0
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        goarch: amd64
        env:
          - GOTOOLCHAIN=local
YML

run "an override naming another version fails" fail "build a sets GOTOOLCHAIN=go1.26.10 under overrides" <<'YML'
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        env:
          - CC=gcc
          - "GOTOOLCHAIN=go1.26.10"  # stale
YML

run "an override repeating the pin passes" pass "" <<'YML'
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        env:
          - GOTOOLCHAIN=go1.26.12
YML

run "an override env written inline fails rather than passing unread" fail "build a has a GOTOOLCHAIN the check cannot read (env: [GOTOOLCHAIN=local])" <<'YML'
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        env: [GOTOOLCHAIN=local]
YML

run "a column 0 override setting GOTOOLCHAIN=local fails" fail "build b sets GOTOOLCHAIN=local under overrides" <<'YML'
builds:
- id: a
  env:
  - GOTOOLCHAIN=go1.26.12
- id: b
  env:
  - GOTOOLCHAIN=go1.26.12
  overrides:
  - goos: linux
    env:
    - GOTOOLCHAIN=local
YML

run "a build item opened by a bare dash still counts as a build" fail "build a sets no GOTOOLCHAIN" <<'YML'
builds:
  - id: a
    goos:
      - linux
  -
    id: b
    env:
      - GOTOOLCHAIN=go1.26.12
YML

run "a bare-dash build item with the pin passes" pass "" <<'YML'
builds:
  -
    id: a
    env:
      - GOTOOLCHAIN=go1.26.12
YML

run "an override env pulled in by an alias fails rather than passing unread" fail "build a has a GOTOOLCHAIN the check cannot read (env: *bad)" <<'YML'
x-bad: &bad
  - GOTOOLCHAIN=local
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        env: *bad
YML

run "a merge key inside a build fails rather than passing unread" fail "build a has a GOTOOLCHAIN the check cannot read (<<: *base)" <<'YML'
x-base: &base
  env:
    - GOTOOLCHAIN=local
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        <<: *base
YML

run "an alias in a flow-style override fails rather than passing unread" fail "build a has a GOTOOLCHAIN the check cannot read (- { goos: linux, env: *bad })" <<'YML'
x-bad: &bad
  - GOTOOLCHAIN=local
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - { goos: linux, env: *bad }
YML

run "an alias inside a flow list fails rather than passing unread" fail "build a has a GOTOOLCHAIN the check cannot read (env: [CGO_ENABLED=0, *tc])" <<'YML'
x-tc: &tc GOTOOLCHAIN=local
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        env: [CGO_ENABLED=0, *tc]
YML

run "a tagged alias fails rather than passing unread" fail "build a has a GOTOOLCHAIN the check cannot read (env: !!seq *bad)" <<'YML'
x-bad: &bad
  - GOTOOLCHAIN=local
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        env: !!seq *bad
YML

run "a * inside a plain or quoted value is no alias" pass "" <<'YML'
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    hooks:
      post:
        - cmd: cp *.txt dist
    ldflags:
      - -s -w -X main.pattern=a *b
      - "-X main.glob=*c"
      - '-X main.other=[d, *e]'
YML

run "a comma or brace glob in a plain value is no alias" pass "" <<'YML'
x-a: &txt dist
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    hooks:
      post:
        - cmd: cp {a,*.txt} dist
    ldflags:
      - -X main.list=x,*y
YML

run "an alias after an apostrophe in a flow override fails" fail "build a has a GOTOOLCHAIN the check cannot read" <<'YML'
x-bad: &bad
  - GOTOOLCHAIN=local
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - {goos: linux, note: it's, env: *bad, x: 'y'}
YML

run "an alias after a stray quote in a flow override fails" fail "build a has a GOTOOLCHAIN the check cannot read" <<'YML'
x-bad: &bad
  - GOTOOLCHAIN=local
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - {goos: linux, note: 'say "hi', env: *bad, x: "y"}
YML

# shellcheck disable=SC2016  # the $ is part of the anchor name, not an expansion
run "an alias of an anchor named with other characters fails" fail 'build a has a GOTOOLCHAIN the check cannot read (env: [*$tc])' <<'YML'
x-tc: [&$tc GOTOOLCHAIN=local]
builds:
  - id: a
    env:
      - GOTOOLCHAIN=go1.26.12
    overrides:
      - goos: linux
        env: [*$tc]
YML

run "a list at column 0 under builds" pass "" <<'YML'
builds:
- id: a
  env:
  - GOTOOLCHAIN=go1.26.12
- id: b
  env:
  - GOTOOLCHAIN=go1.26.12
YML

run "a column 0 list missing the pin in one build" fail "build b sets no GOTOOLCHAIN" <<'YML'
builds:
- id: a
  env:
  - GOTOOLCHAIN=go1.26.12
- id: b
  env:
  - CGO_ENABLED=0
YML

run "no builds" fail "no builds found" <<'YML'
archives:
  - format: gz
YML

# a go.mod with no toolchain line
printf 'module example.com/x\n\ngo 1.26.0\n' > "$dir/go.mod"
rc=0; out=$("$script" "$dir/.goreleaser.yml" "$dir/go.mod" 2>&1) || rc=$?
if [ "$rc" -ne 0 ] && [[ "$out" == *"has no toolchain line"* ]]; then echo "ok   go.mod with no toolchain line"; else echo "FAIL go.mod with no toolchain line: exit $rc: $out"; failures=$((failures + 1)); fi

[ "$failures" -eq 0 ] || { echo "$failures failed" >&2; exit 1; }
echo "all passed"
