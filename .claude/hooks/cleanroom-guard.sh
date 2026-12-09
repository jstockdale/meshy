#!/usr/bin/env bash
# MESHY-MIGRATE-IGNORE
#
# Claude Code PreToolUse hook: enforces the meshy cleanroom boundary.
#
# meshy is written from a wire-format spec, never from upstream Meshtastic
# source. This hook blocks tool calls that would fetch, clone, install, or
# search for upstream code or internals documentation, so the rule doesn't
# depend on the model remembering it.
#
# Input:  the tool call as JSON on stdin (tool_name, tool_input, ...).
# Output: exit 0 to allow; exit 2 to block (stderr is shown to Claude).
#
# No jq dependency: matches against the raw JSON text, which is enough for
# these patterns.

set -u

input=$(cat)
lower=$(printf '%s' "$input" | tr '[:upper:]' '[:lower:]')

tool=""
if [[ "$input" =~ \"tool_name\"[[:space:]]*:[[:space:]]*\"([^\"]*)\" ]]; then
    tool="${BASH_REMATCH[1]}"
fi

block() {
    cat >&2 <<EOF
Blocked by meshy cleanroom guard: $1

meshy is a cleanroom implementation. Upstream Meshtastic source, generated
protobuf code, and internals documentation are off-limits (see CLAUDE.md
and CONTRIBUTING.md). If you need protocol information you don't have,
stop and ask the user. They can supply a spec excerpt or a test vector.
EOF
    exit 2
}

# Upstream repositories and raw/archive/API hosts for them.
if [[ "$lower" =~ (github\.com|githubusercontent\.com|codeload\.github\.com|api\.github\.com/repos)/meshtastic ]]; then
    block "reference to the upstream meshtastic GitHub organization"
fi

# Repo slugs used with gh, git, or degit without a full URL.
if [[ "$lower" =~ meshtastic/(firmware|protobufs|python|web|js|meshtastic-android|meshtastic-apple|c-sharp|go) ]]; then
    block "reference to an upstream meshtastic repository"
fi

# Published protobuf schemas and packages that ship generated upstream code.
if [[ "$lower" =~ buf\.build/meshtastic ]]; then
    block "upstream protobuf schema registry"
fi
if [[ "$lower" =~ pip[0-9]*[[:space:]]+install[^\"]*meshtastic|pypi\.org/[a-z/]*meshtastic|npm[[:space:]]+(i|install|add)[^\"]*@meshtastic|yarn[[:space:]]+add[^\"]*@meshtastic|pnpm[[:space:]]+add[^\"]*@meshtastic ]]; then
    block "package that contains upstream-generated code"
fi

# Upstream documentation site (explains internals; excluded by the cleanroom contract).
if [[ "$lower" =~ meshtastic\.org ]]; then
    block "upstream documentation site"
fi

# Web searches about Meshtastic internals.
if [[ "$tool" == "WebSearch" && "$lower" =~ meshtastic ]]; then
    block "web search mentioning Meshtastic"
fi

# ---------------------------------------------------------------------------
# MeshCore: the second cleanroom.
#
# meshy's MeshCore support is written from a specification and its author's
# written rulings (docs/meshcore/CORRECTIONS.md), never from the MeshCore
# firmware, its companion apps, or anyone else's implementation of the
# protocol. The rule is in CLAUDE.md and docs/meshcore/CONTRIBUTING.md.
#
# The bare word "meshcore" is not a pattern: it is in the path of half the
# files in this repository. Every rule below needs something more: a code
# host, a package manager, a web search, or a host name.
# ---------------------------------------------------------------------------

block_meshcore() {
    cat >&2 <<EOF
Blocked by meshy cleanroom guard: $1

meshy's MeshCore support is a cleanroom implementation. The MeshCore
firmware source, its companion apps' source, third-party implementations
and packages, and discussions of their internals are off-limits (see
CLAUDE.md and docs/meshcore/CONTRIBUTING.md). The only protocol sources are
the specification and rulings recorded in docs/meshcore/CORRECTIONS.md. If
you need a protocol fact you do not have, stop and write the question down
for the user to carry to the specification's author.

Public user documentation may be consulted for operating parameters only
(which frequency a region uses), with the user's approval and a line in
CORRECTIONS.md. That is the user's call each time, which is why it is
blocked here.
EOF
    exit 2
}

# Everything on our own code host path is ours; take it out before looking.
mc=${lower//github.com\/jstockdale\//}
mc=${mc//githubusercontent.com\/jstockdale\//}
mc=${mc//api.github.com\/repos\/jstockdale\//}

# Any repository on a code host whose owner or name mentions meshcore.
if [[ "$mc" =~ (github\.com|githubusercontent\.com|codeload\.github\.com|api\.github\.com/repos|gitlab\.com|codeberg\.org|bitbucket\.org|sourcehut\.org|sr\.ht)/[^\"[:space:]]*meshcore ]]; then
    block_meshcore "MeshCore-related repository on a code host"
fi

# The firmware's organizations and repository, named without a URL (gh, git,
# degit, a submodule entry).
if [[ "$mc" =~ (meshcore-dev/|ripplebiz/meshcore) ]]; then
    block_meshcore "reference to the MeshCore firmware repository"
fi
if [[ "$mc" =~ gh[[:space:]]+(repo[[:space:]]+(clone|view|fork)|search|api)[^\"]*meshcore ]]; then
    block_meshcore "gh command reaching for a MeshCore repository"
fi

# Packages that implement or wrap the protocol. A package name is an
# argument that starts with "meshcore"; a path such as tools/meshcore/x or
# meshcore/tools/x is not.
if [[ "$mc" =~ pip[0-9]*[[:space:]]+(install|download)([[:space:]]+[^[:space:]\"]+)*[[:space:]]+meshcore[a-z0-9_.-]*([[:space:]=\<\>~!\[\"\\]|$) ]]; then
    block_meshcore "Python package that implements MeshCore"
fi
if [[ "$mc" =~ (npm|yarn|pnpm|bun)[[:space:]]+(i|install|add)[^\"]*meshcore ]]; then
    block_meshcore "JavaScript package that implements MeshCore"
fi
if [[ "$mc" =~ (pio|platformio)[[:space:]]+(pkg|lib)[[:space:]]+install[^\"]*meshcore|arduino-cli[[:space:]]+lib[[:space:]]+install[^\"]*meshcore ]]; then
    block_meshcore "embedded library that implements MeshCore"
fi
if [[ "$mc" =~ (pypi\.org|npmjs\.com|registry\.platformio\.org|crates\.io|pkg\.go\.dev)/[^\"[:space:]]*meshcore ]]; then
    block_meshcore "package registry page for a MeshCore implementation"
fi

# Any web host with meshcore in its name: the project's site, its flasher,
# its documentation.
if [[ "$mc" =~ https?://[^/\"[:space:]]*meshcore ]]; then
    block_meshcore "MeshCore project web site"
fi

# Web searches about MeshCore.
if [[ "$tool" == "WebSearch" && "$mc" =~ meshcore ]]; then
    block_meshcore "web search mentioning MeshCore"
fi

exit 0
