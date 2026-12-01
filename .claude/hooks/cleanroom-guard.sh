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

exit 0
