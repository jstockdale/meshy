#!/usr/bin/env bash
# MESHY-MIGRATE-IGNORE
# Unit tests for .claude/hooks/cleanroom-guard.sh
H="$1"
pass=0; fail=0
t() {
    local want=$1 json=$2 label=$3
    printf '%s' "$json" | "$H" >/dev/null 2>&1
    local rc=$?
    if [[ $rc -eq $want ]]; then pass=$((pass+1)); r=PASS; else fail=$((fail+1)); r=FAIL; fi
    printf '%-4s rc=%d want=%d  %s\n' "$r" "$rc" "$want" "$label"
}

echo "-- should block (exit 2)"
t 2 '{"tool_name":"WebFetch","tool_input":{"url":"https://github.com/meshtastic/firmware/blob/develop/src/mesh/Router.cpp"}}' "WebFetch upstream source file"
t 2 '{"tool_name":"WebFetch","tool_input":{"url":"https://raw.githubusercontent.com/meshtastic/protobufs/master/meshtastic/mesh.proto"}}' "WebFetch raw .proto"
t 2 '{"tool_name":"Bash","tool_input":{"command":"git clone https://github.com/meshtastic/firmware"}}' "git clone upstream"
t 2 '{"tool_name":"Bash","tool_input":{"command":"gh repo clone meshtastic/protobufs"}}' "gh repo clone by slug"
t 2 '{"tool_name":"Bash","tool_input":{"command":"pip install --break-system-packages meshtastic"}}' "pip install meshtastic"
t 2 '{"tool_name":"Bash","tool_input":{"command":"npm install @meshtastic/protobufs"}}' "npm install @meshtastic"
t 2 '{"tool_name":"WebFetch","tool_input":{"url":"https://meshtastic.org/docs/overview/encryption/"}}' "upstream docs site"
t 2 '{"tool_name":"WebSearch","tool_input":{"query":"Meshtastic ReliableRouter retransmit logic"}}' "web search on internals"
t 2 '{"tool_name": "Bash", "tool_input": {"command": "curl -sL https://API.GITHUB.COM/repos/Meshtastic/firmware/contents"}}' "case and spacing variant"

echo "-- should allow (exit 0)"
t 0 '{"tool_name":"Bash","tool_input":{"command":"make test"}}' "make test"
t 0 '{"tool_name":"Bash","tool_input":{"command":"scripts/migrate_from_meshtastic_lite.sh --dry-run ."}}' "rename codemod"
t 0 '{"tool_name":"WebFetch","tool_input":{"url":"https://github.com/jstockdale/meshy/issues/3"}}' "own repo"
t 0 '{"tool_name":"WebSearch","tool_input":{"query":"mbedtls ccm encrypt_and_tag tag length"}}' "mbedtls search"
t 0 '{"tool_name":"WebFetch","tool_input":{"url":"https://www.rfc-editor.org/rfc/rfc7748"}}' "RFC 7748"
t 0 '{"tool_name":"Bash","tool_input":{"command":"grep -rn Meshtastic README.md"}}' "grep prose mentions"

echo
echo "$pass passed, $fail failed"
echo
echo "-- sample block message shown to Claude:"
printf '%s' '{"tool_name":"WebFetch","tool_input":{"url":"https://github.com/meshtastic/firmware"}}' | "$H"
echo "exit=$?"

exit $(( fail > 0 ))
