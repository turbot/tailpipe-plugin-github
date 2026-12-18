#!/usr/bin/env bash
# Fails when any build in .goreleaser.yml does not set GOTOOLCHAIN to the Go version go.mod pins (its `toolchain` line).
#
# Usage: .github/scripts/check-goreleaser-pin.sh [goreleaser-file] [go-mod-file]   (default .goreleaser.yml and go.mod)
#
# The pull request job sets up the Go go.mod pins, so its own build already uses it. The release's publish workflow installs an
# older Go and only a build's GOTOOLCHAIN line switches it to the pin. So a build with no GOTOOLCHAIN line, or one naming
# another version, passes a plain build on the runner and still ships a binary on the wrong Go. This reads the file as text:
# a build whose own env it cannot read as `- GOTOOLCHAIN=<pin>` list lines fails too, never passes unread. A GOTOOLCHAIN
# under a build's `overrides:` sets one target only, so it does not count as the build's pin; but goreleaser appends an
# override's env after the build's, so it wins for that target, and it must name the pin too. Any other GOTOOLCHAIN in a
# build that is not a `- GOTOOLCHAIN=<v>` list line fails as unreadable, as does a YAML alias of an anchor the file
# defines (it pulls in text the check cannot follow). The builds list must be indented under `builds:` or start at column 0; both
# read the same.
set -euo pipefail

cfg=${1:-.goreleaser.yml}
mod=${2:-go.mod}

pin=$(awk '$1 == "toolchain" { print $2 }' "$mod")
if [ -z "$pin" ]; then
  echo "$mod has no toolchain line: pin the Go version the release builds with, for example 'toolchain go1.26.12'" >&2
  exit 1
fi

awk -v pin="$pin" -v cfg="$cfg" '
  # true when s names `*<anchor>` for an anchor the first pass found, whole (not the start of a longer name)
  function hasalias(s,    a, i, rest, nxt) {
    for (a in anchors) {
      rest = s
      while ((i = index(rest, "*" a)) > 0) {
        nxt = substr(rest, i + length(a) + 1, 1)
        if (nxt == "" || nxt == "]" || nxt ~ /[[:space:],{}]/) return 1
        rest = substr(rest, i + 1)
      }
    }
    return 0
  }
  function finish() {
    if (!inbuild) return
    if (found == 0) {
      printf "%s: build %s sets no GOTOOLCHAIN: add `- GOTOOLCHAIN=%s` to its env, or the release builds with the runner'"'"'s older Go instead of the go.mod pin\n", cfg, name, pin > "/dev/stderr"
      bad = 1
    }
    for (i = 1; i <= nwrong; i++) {
      printf "%s: build %s sets %s%s, not the go.mod pin GOTOOLCHAIN=%s\n", cfg, name, wrongv[i], wrongat[i], pin > "/dev/stderr"
      bad = 1
    }
    for (i = 1; i <= nunread; i++) {
      printf "%s: build %s has a GOTOOLCHAIN the check cannot read (%s): write it as a `- GOTOOLCHAIN=%s` list line\n", cfg, name, unread[i], pin > "/dev/stderr"
      bad = 1
    }
    inbuild = 0
  }
  # First pass: collect every anchor name (`&name`) the file defines, so the second pass knows what an alias can be.
  NR == FNR {
    l = $0
    # a name runs to a space or a flow indicator, as in YAML; over-collecting only risks a false fail, never a pass
    while (match(l, /&[^[:space:],{}]+/)) {
      a = substr(l, RSTART + 1, RLENGTH - 1); l = substr(l, RSTART + RLENGTH)
      sub(/\].*$/, "", a)
      if (a != "") anchors[a] = 1
    }
    next
  }
  /^builds:[[:space:]]*(#.*)?$/ { insec = 1; next }
  insec && /^[^[:space:]#-]/ { finish(); insec = 0 }
  !insec { next }
  /^[[:space:]]*(#.*)?$/ { next }
  {
    line = $0
    match(line, /^[[:space:]]*/)
    indent = RLENGTH
    # a build item starts with a dash at the list'"'"'s indent, alone on its line or followed by the build'"'"'s first key
    if (line ~ /^[[:space:]]*-([[:space:]]|$)/ && (listindent == "" || indent == listindent)) {
      finish()
      listindent = indent
      builds++
      inbuild = 1; found = 0; nwrong = 0; nunread = 0; name = "#" builds; keyindent = ""; curkey = ""
      # the build'"'"'s own keys start where the text after its dash starts: read the item as if the dash were a space
      sub(/-/, " ", line)
      if (line ~ /^[[:space:]]*$/) next
      match(line, /^[[:space:]]*/)
      indent = RLENGTH
    }
    if (!inbuild) next
    if (keyindent == "") keyindent = indent
    # A build'"'"'s own keys sit at keyindent. Only its own `env:` list counts: a GOTOOLCHAIN line under `overrides:` or any
    # other nested list sets one target, not the build.
    if (indent == keyindent && line !~ /^[[:space:]]*-/) {
      curkey = line; sub(/^[[:space:]]*/, "", curkey); sub(/:.*$/, "", curkey)
      envindent = ""
      if (curkey == "id") {
        v = line; sub(/^[[:space:]]*id:[[:space:]]*/, "", v); sub(/[[:space:]]*(#.*)?$/, "", v)
        if (v != "") name = v
      }
    }
    if (curkey == "env" && line ~ /^[[:space:]]*-[[:space:]]/ && envindent == "") envindent = indent
    # Every GOTOOLCHAIN in the build must name the pin, wherever it sits: one under `overrides:` sets the Go of the targets
    # that override covers. Only one in the build'"'"'s own env list counts as the build'"'"'s pin.
    text = line; sub(/[[:space:]]+#.*$/, "", text)
    # A YAML alias pulls in text from elsewhere that this line-by-line read cannot follow: it could set GOTOOLCHAIN, so a
    # build line naming `*<anchor>` for any anchor the file defines fails as unreadable rather than passing unread. That
    # covers a merge key (`<<: *base`) and flow style too. An alias with no anchor is a YAML error goreleaser refuses.
    if (hasalias(text)) { sub(/^[[:space:]]*/, "", text); nunread++; unread[nunread] = text; next }
    if (text !~ /GOTOOLCHAIN/) next
    if (text ~ /^[[:space:]]*-[[:space:]]*["'"'"']?GOTOOLCHAIN=/) {
      v = text; sub(/^[[:space:]]*-[[:space:]]*["'"'"']?/, "", v); sub(/["'"'"']?[[:space:]]*$/, "", v)
      own = (curkey == "env" && indent == envindent)
      if (own) found++
      if (v != "GOTOOLCHAIN=" pin) { nwrong++; wrongv[nwrong] = v; wrongat[nwrong] = own ? "" : " under " curkey }
    } else {
      sub(/^[[:space:]]*/, "", text); nunread++; unread[nunread] = text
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
' "$cfg" "$cfg"
