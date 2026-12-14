#!/usr/bin/env bash
# Fails when a Linux release binary is not statically linked, or was built with a Go version other than the one go.mod pins.
#
# Usage: .github/scripts/check-static-binary.sh [dist-dir]   (dist-dir defaults to dist, where goreleaser writes its builds)
#
# The pin is the `toolchain` line of go.mod. Each build in .goreleaser.yml sets GOTOOLCHAIN to the same version, so the
# release builds with the pinned Go whatever Go the runner has. The binaries are read, never run: the arm64 one cannot run on
# an amd64 runner.
set -euo pipefail

dist=${1:-dist}

pin=$(awk '$1 == "toolchain" { print $2 }' go.mod)
if [ -z "$pin" ]; then
  echo "go.mod has no toolchain line: pin the Go version the release builds with, for example 'toolchain go1.26.12'" >&2
  exit 1
fi

# A stale GOTOOLCHAIN in .goreleaser.yml makes the release build with another Go than the pin.
stale=$(grep -E '^[[:space:]]*-[[:space:]]*GOTOOLCHAIN=' .goreleaser.yml | grep -v -F "GOTOOLCHAIN=$pin" || true)
if [ -n "$stale" ]; then
  echo ".goreleaser.yml sets a GOTOOLCHAIN other than the go.mod pin ($pin):" >&2
  echo "$stale" >&2
  exit 1
fi

fail=0
seen_amd64=0
seen_arm64=0

while IFS= read -r bin; do
  kind=$(file -b "$bin")
  case "$kind" in
    ELF*) ;;
    *) continue ;; # a macOS binary: nothing to check for glibc
  esac

  case "$kind" in
    *x86-64*) seen_amd64=1 ;;
    *aarch64* | *ARM\ aarch64*) seen_arm64=1 ;;
  esac

  info=$(go version -m "$bin")
  built_with=$(printf '%s\n' "$info" | head -n 1 | awk '{ print $2 }')

  if [[ "$kind" != *"statically linked"* ]]; then
    echo "NOT STATIC: $bin: $kind" >&2
    fail=1
  fi
  if ! printf '%s\n' "$info" | grep -qE $'^[[:space:]]+build[[:space:]]+CGO_ENABLED=0$'; then
    echo "BUILT WITH CGO: $bin was not built with CGO_ENABLED=0" >&2
    fail=1
  fi
  if [ "$built_with" != "$pin" ]; then
    echo "WRONG GO VERSION: $bin was built with $built_with, go.mod pins $pin" >&2
    fail=1
  fi
  echo "checked $bin: $built_with, $kind"
done < <(find "$dist" -type f -name '*.plugin' | sort)

# A rename or a missing build must not pass by checking nothing.
if [ "$seen_amd64" -eq 0 ] || [ "$seen_arm64" -eq 0 ]; then
  echo "expected a Linux amd64 and a Linux arm64 binary under $dist/ (amd64 found: $seen_amd64, arm64 found: $seen_arm64)" >&2
  fail=1
fi

exit "$fail"
