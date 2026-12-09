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

echo "-- MeshCore: should block (exit 2)"
t 2 '{"tool_name":"Bash","tool_input":{"command":"git clone https://github.com/meshcore-dev/MeshCore"}}' "git clone the firmware"
t 2 '{"tool_name":"WebFetch","tool_input":{"url":"https://raw.githubusercontent.com/ripplebiz/MeshCore/main/src/Mesh.cpp"}}' "WebFetch firmware source, earlier organization"
t 2 '{"tool_name":"Bash","tool_input":{"command":"gh repo clone meshcore-dev/MeshCore"}}' "gh repo clone by slug"
t 2 '{"tool_name":"WebFetch","tool_input":{"url":"https://github.com/someone/meshcore-rs"}}' "third-party implementation on a code host"
t 2 '{"tool_name":"Bash","tool_input":{"command":"curl -sL https://api.github.com/repos/Someone/MeshCore-Tools/contents"}}' "code host API, case variant"
t 2 '{"tool_name":"Bash","tool_input":{"command":"gh search repos meshcore"}}' "gh search"
t 2 '{"tool_name":"Bash","tool_input":{"command":"pip install meshcore"}}' "pip install the protocol package"
t 2 '{"tool_name":"Bash","tool_input":{"command":"pip install --upgrade pytest meshcore-cli"}}' "pip install among other packages"
t 2 '{"tool_name":"Bash","tool_input":{"command":"pip3 install meshcore==2.1.0"}}' "pip install with a version"
t 2 '{"tool_name":"Bash","tool_input":{"command":"npm install @someone/meshcore.js"}}' "npm install"
t 2 '{"tool_name":"Bash","tool_input":{"command":"pio pkg install --library MeshCore"}}' "PlatformIO library"
t 2 '{"tool_name":"WebFetch","tool_input":{"url":"https://pypi.org/project/meshcore/"}}' "package registry page"
t 2 '{"tool_name":"WebFetch","tool_input":{"url":"https://flasher.meshcore.example/"}}' "project web site"
t 2 '{"tool_name":"WebSearch","tool_input":{"query":"MeshCore advert packet format"}}' "web search on the protocol"

echo "-- MeshCore: should allow (exit 0)"
t 0 '{"tool_name":"Bash","tool_input":{"command":"cmake -S . -B build -DMESHY_BUILD_MESHCORE=ON"}}' "our own build option"
t 0 '{"tool_name":"Bash","tool_input":{"command":"ctest --test-dir build/meshcore --output-on-failure"}}' "our own test directory"
t 0 '{"tool_name":"Bash","tool_input":{"command":"pip install -e tools/meshcore/meshy_meshcore_sdr"}}' "pip install our own tool from a path"
t 0 '{"tool_name":"Bash","tool_input":{"command":"pip install -e meshcore/tools/meshy_meshcore_sdr"}}' "pip install our own tool, path starting with the word"
t 0 '{"tool_name":"Bash","tool_input":{"command":"pip install numpy cryptography pynacl pytest pyserial"}}' "the Python packages the tests need"
t 0 '{"tool_name":"Bash","tool_input":{"command":"git commit -m \"Add MeshCore support to the front door\""}}' "commit message naming the protocol"
t 0 '{"tool_name":"Bash","tool_input":{"command":"gh pr create --title \"MeshCore as a first-class protocol\""}}' "pull request naming the protocol"
t 0 '{"tool_name":"Bash","tool_input":{"command":"grep -rn MeshCore docs/meshcore include/meshy/meshcore"}}' "grep our own files"
t 0 '{"tool_name":"WebFetch","tool_input":{"url":"https://github.com/jstockdale/meshy/tree/main/include/meshy/meshcore"}}' "own repository, MeshCore path"
t 0 '{"tool_name":"Bash","tool_input":{"command":"git clone https://github.com/jstockdale/rfcensus /home/u/rfcensus-meshcore"}}' "own repository cloned into a directory named for the work"
t 0 '{"tool_name":"WebFetch","tool_input":{"url":"https://www.rfc-editor.org/rfc/rfc8032"}}' "RFC 8032"
t 0 '{"tool_name":"WebSearch","tool_input":{"query":"psa_sign_message PSA_ALG_PURE_EDDSA mbedtls 3.6"}}' "mbedtls search"

echo
echo "$pass passed, $fail failed"
echo
echo "-- sample block message shown to Claude:"
printf '%s' '{"tool_name":"WebFetch","tool_input":{"url":"https://github.com/meshtastic/firmware"}}' | "$H"
echo "exit=$?"

exit $(( fail > 0 ))
