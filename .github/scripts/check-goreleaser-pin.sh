#!/usr/bin/env bash
# Fails when any build in .goreleaser.yml does not set GOTOOLCHAIN to the Go version go.mod pins (its `toolchain` line).
#
# Usage: .github/scripts/check-goreleaser-pin.sh [goreleaser-file] [go-mod-file]   (default .goreleaser.yml and go.mod)
#
# The pull request job sets up the Go go.mod pins, so its own build already uses it. The release's publish workflow installs an
# older Go and only a build's GOTOOLCHAIN line switches it to the pin. So a build with no GOTOOLCHAIN line, or one naming
# another version, passes a plain build on the runner and still ships a binary on the wrong Go. This reads the file as text:
# a build whose env it cannot read as `- GOTOOLCHAIN=<pin>` list lines fails too, never passes unread.
set -euo pipefail

cfg=${1:-.goreleaser.yml}
mod=${2:-go.mod}

pin=$(awk '$1 == "toolchain" { print $2 }' "$mod")
if [ -z "$pin" ]; then
  echo "$mod has no toolchain line: pin the Go version the release builds with, for example 'toolchain go1.26.12'" >&2
  exit 1
fi

awk -v pin="$pin" -v cfg="$cfg" '
  function finish() {
    if (!inbuild) return
    if (found == 0) {
      printf "%s: build %s sets no GOTOOLCHAIN: add `- GOTOOLCHAIN=%s` to its env, or the release builds with the runner'"'"'s older Go instead of the go.mod pin\n", cfg, name, pin > "/dev/stderr"
      bad = 1
    } else if (wrong != "") {
      printf "%s: build %s sets %s, not the go.mod pin GOTOOLCHAIN=%s\n", cfg, name, wrong, pin > "/dev/stderr"
      bad = 1
    }
    inbuild = 0
  }
  /^builds:[[:space:]]*(#.*)?$/ { insec = 1; next }
  insec && /^[^[:space:]#]/ { finish(); insec = 0 }
  !insec { next }
  /^[[:space:]]*(#.*)?$/ { next }
  {
    line = $0
    match(line, /^[[:space:]]*/)
    indent = RLENGTH
    if (line ~ /^[[:space:]]*-[[:space:]]/ && (listindent == "" || indent == listindent)) {
      finish()
      listindent = indent
      builds++
      inbuild = 1; found = 0; wrong = ""; name = "#" builds
    }
    if (!inbuild) next
    if (line ~ /^[[:space:]]*-?[[:space:]]*id:[[:space:]]/ && name == "#" builds) {
      v = line; sub(/^[[:space:]]*-?[[:space:]]*id:[[:space:]]*/, "", v); sub(/[[:space:]]*(#.*)?$/, "", v)
      if (v != "") name = v
    }
    if (line ~ /^[[:space:]]*-[[:space:]]*["'"'"']?GOTOOLCHAIN=/) {
      found++
      v = line; sub(/^[[:space:]]*-[[:space:]]*["'"'"']?/, "", v); sub(/["'"'"']?[[:space:]]*(#.*)?$/, "", v)
      if (v != "GOTOOLCHAIN=" pin) wrong = v
    }
  }
  END {
    finish()
    if (builds == 0) {
      printf "%s: no builds found: the check cannot judge which Go the release builds with\n", cfg > "/dev/stderr"
      bad = 1
    }
    exit bad
  }
' "$cfg"
