#!/usr/bin/env bash
# MESHY-MIGRATE-IGNORE
# Fixture test for scripts/migrate_from_meshtastic_lite.sh
# usage: tests/test_codemod.sh <script> <meshy-include-dir> <scratch-dir>
# Exits nonzero if any check fails.
set -u
SCRIPT=$1; INC=$2; W=$3
rm -rf "$W"; mkdir -p "$W"
P="$W/meshtastic-lite-app"          # root name contains the old name on purpose
mkdir -p "$P/src" "$P/include/meshtastic" "$P/components/meshtastic-lite/.git_placeholder" "$P/tools"

cat > "$P/src/app.cpp" <<'EOF'
#include <meshtastic/meshtastic.h>
#ifndef MESHTASTIC_LITE_RADIO_H
#error "meshtastic-lite radio header missing"
#endif
#define MESHTASTIC_FIRMWARE_COMPAT 1
#include <cstdio>
int main() {
    MeshSession s;
    s.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, 0xAAAAAAAAu);
    s.channels.addDefaultChannel();
    uint8_t frame[256];
    size_t n = s.buildTextTx(0, MESH_ADDR_BROADCAST, "ping", false, false, frame);
    std::printf("built %zu bytes, compat=%d\n", n, MESHTASTIC_FIRMWARE_COMPAT);
    return 0;
}
EOF
cat > "$P/CMakeLists.txt" <<'EOF'
find_package(meshtastic-lite REQUIRED)
target_link_libraries(app PRIVATE meshtastic::lite)
EOF
printf 'cmake -S . -B build -DMESHTASTIC_LITE_BUILD_TESTS=OFF\n' > "$P/build.sh"
cat > "$P/platformio.ini" <<'EOF'
[env:esp32]
lib_deps =
    https://github.com/jstockdale/meshtastic-lite.git
build_flags = -DMESHTASTIC_LITE_BUILD_EXAMPLES=0
extra_scripts = pre:tools/pull_meshtastic_cli.py
EOF
cat > "$P/tools/pull_meshtastic_cli.py" <<'EOF'
import meshtastic   # the upstream CLI package; must not be rewritten
EOF
printf '{"allow": ["Bash(scripts/migrate_from_meshtastic_lite.sh --dry-run:*)"]}\n' > "$P/settings.json"
printf '# Notes\nWe moved off meshtastic-lite in 2026. MESHY-MIGRATE-IGNORE\n' > "$P/HISTORY.md"
printf '// pretend vendored header\n' > "$P/include/meshtastic/meshtastic_extra.h"

# vendored submodule copy of the library (nested repo)
S="$P/components/meshtastic-lite"
rmdir "$S/.git_placeholder"; mkdir -p "$S/.git" "$S/include/meshtastic"
printf '#ifndef MESHTASTIC_LITE_H\n' > "$S/include/meshtastic/meshtastic.h"

# the project's own .git with a ref that mentions the old name
mkdir -p "$P/.git/refs/heads"; printf 'x\n' > "$P/.git/refs/heads/meshtastic-lite-port"

pass=0; fail=0
ok()   { pass=$((pass+1)); echo "PASS $1"; }
bad()  { fail=$((fail+1)); echo "FAIL $1"; }
chk()  { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

echo "=== dry run ==="
before=$(cd "$W" && find . -type f -exec cksum {} + | sort)
"$SCRIPT" --dry-run "$P"
after=$(cd "$W" && find . -type f -exec cksum {} + | sort)
echo
chk "dry run changed nothing" '[[ "$before" == "$after" ]]'

echo; echo "=== real run ==="
"$SCRIPT" "$P"
echo
A="$P/src/app.cpp"
chk "include path rewritten"           'grep -q "#include <meshy/meshy.h>" "$A"'
chk "include guard rewritten"          'grep -q "MESHY_RADIO_H" "$A"'
chk "unrelated MESHTASTIC_ macro kept" 'grep -q "MESHTASTIC_FIRMWARE_COMPAT" "$A"'
chk "find_package rewritten"           'grep -q "find_package(meshy REQUIRED)" "$P/CMakeLists.txt"'
chk "CMake target rewritten"           'grep -q "meshy::meshy" "$P/CMakeLists.txt"'
chk "build.sh flag rewritten"          'grep -q -- "-DMESHY_BUILD_TESTS=OFF" "$P/build.sh"'
chk "platformio lib_deps rewritten"    'grep -q "jstockdale/meshy.git" "$P/platformio.ini"'
chk "platformio flag rewritten"        'grep -q -- "-DMESHY_BUILD_EXAMPLES=0" "$P/platformio.ini"'
chk "platformio upstream ref kept"     'grep -q "pull_meshtastic_cli.py" "$P/platformio.ini"'
chk "python upstream import kept"      'grep -q "^import meshtastic" "$P/tools/pull_meshtastic_cli.py"'
chk "python filename not renamed"      '[[ -f "$P/tools/pull_meshtastic_cli.py" ]]'
chk "marked file untouched"            'grep -q "off meshtastic-lite" "$P/HISTORY.md"'
chk "include dir renamed"              '[[ -f "$P/include/meshy/meshy_extra.h" ]]'
chk "submodule dir NOT renamed"        '[[ -d "$P/components/meshtastic-lite" ]]'
chk "submodule contents untouched"     'grep -q MESHTASTIC_LITE_H "$P/components/meshtastic-lite/include/meshtastic/meshtastic.h"'
chk ".git untouched"                   '[[ -f "$P/.git/refs/heads/meshtastic-lite-port" ]]'
chk "target root not renamed"          '[[ -d "$W/meshtastic-lite-app" ]]'
chk "no sed backups left"              '[[ -z "$(find "$W" -name "*.meshy-bak")" ]]'
chk "migrated app compiles and runs"   'g++ -std=c++17 -Wall -Wextra -Werror -I "$INC" "$A" -o "$W/app" -lmbedtls -lmbedcrypto -lmbedx509 && "$W/app" >/dev/null'

chk "script-name reference preserved" 'grep -q "migrate_from_meshtastic_lite.sh" "$P/settings.json"'
echo; echo "=== second run ==="
out=$("$SCRIPT" "$P")
echo "$out" | head -4
chk "second run rewrites nothing" 'echo "$out" | grep -q "rewrote 0 files"'
chk "second run renames nothing"  'echo "$out" | grep -q "renamed 0 files"'

echo; echo "$pass passed, $fail failed"

exit $(( fail > 0 ))
