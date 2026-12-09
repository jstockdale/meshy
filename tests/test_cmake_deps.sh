#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/test_cmake_deps.sh
#
# The default CMake build on a machine set up for the Meshtastic-compatible
# side alone.
#
#   cmake -S . -B build && cmake --build build && ctest --test-dir build
#
# is the documented desktop build. Before the MeshCore side existed it
# needed a compiler, CMake, mbedtls and nlohmann/json, and a program or a
# fork that builds meshy that way must not have to install anything more.
# The MeshCore side is built by default wherever a crypto library for it is
# found (MESHY_BUILD_MESHCORE=AUTO), and its tests generate their vector
# headers with Python 3. So, on a machine without Python:
#
#   AUTO   the configure goes on without those tests and says so; the
#          library and its example are still built and the example still
#          runs as a test;
#   ON     the configure stops and names Python, because that side was
#          asked for by name and its tests must not go missing quietly.
#
# And on a machine with Python the tests are there, so a change that skips
# them everywhere does not pass.
#
# "No Python" is CMAKE_DISABLE_FIND_PACKAGE_Python3=ON, which makes
# find_package(Python3) answer "not found" on any machine, so this checks
# the same thing everywhere. CI's `mbedtls3` job is the real case: a
# container with no Python in it at all.
#
# Usage: tests/test_cmake_deps.sh [SOURCE_DIR [WORK_DIR]]
#
# Where the MeshCore side cannot be built at all (no OpenSSL 3 and no
# mbedTLS 3) there is nothing to check, and the script says so and exits 0.
# MESHY_TEST_REQUIRE_MESHCORE=1 makes that a failure; CI sets it.
#
# Exit status: 0 if every check passed, 1 otherwise.

SRC=${1:-.}
SRC=$(cd "$SRC" && pwd) || exit 1
if [ -n "$2" ]; then
    WORK=$2
    mkdir -p "$WORK" || exit 1
    KEEP=1
else
    WORK=$(mktemp -d) || exit 1
    KEEP=0
fi
WORK=$(cd "$WORK" && pwd) || exit 1

pass=0
fail=0
ok()  { pass=$((pass + 1)); echo "PASS $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; [ -n "$2" ] && [ -f "$2" ] && sed 's/^/     | /' "$2" | tail -25; }

finish() {
    echo
    echo "$pass passed, $fail failed"
    [ "$KEEP" = 0 ] && rm -rf "$WORK"
    [ "$fail" = 0 ] || exit 1
    exit 0
}

if ! command -v cmake >/dev/null 2>&1; then
    echo "test_cmake_deps: cmake not found"
    [ "${MESHY_TEST_REQUIRE_MESHCORE:-0}" = 1 ] && exit 1
    exit 0
fi

NOPY=-DCMAKE_DISABLE_FIND_PACKAGE_Python3=ON

# ---- AUTO, no Python: configure, build and ctest all succeed ---------------
rm -rf "$WORK/auto"
if cmake -S "$SRC" -B "$WORK/auto" $NOPY > "$WORK/auto.cfg" 2>&1; then
    ok "default build configures without Python"
else
    bad "default build configures without Python" "$WORK/auto.cfg"
    finish
fi

if grep -q 'MeshCore target not built' "$WORK/auto.cfg"; then
    echo "test_cmake_deps: no crypto library for the MeshCore side on this machine"
    echo "                 (OpenSSL 3 or mbedTLS 3), so its tests are not in question"
    if [ "${MESHY_TEST_REQUIRE_MESHCORE:-0}" = 1 ]; then
        bad "the MeshCore side is built on this machine" "$WORK/auto.cfg"
    fi
    finish
fi

if grep -q 'MeshCore tests not built' "$WORK/auto.cfg" && grep -qi 'python' "$WORK/auto.cfg"; then
    ok "the configure says the MeshCore tests were left out, and why"
else
    bad "the configure says the MeshCore tests were left out, and why" "$WORK/auto.cfg"
fi

if cmake --build "$WORK/auto" > "$WORK/auto.build" 2>&1; then
    ok "default build compiles without Python"
else
    bad "default build compiles without Python" "$WORK/auto.build"
    finish
fi

ctest --test-dir "$WORK/auto" -N > "$WORK/auto.list" 2>&1
if grep -q 'example_text_message' "$WORK/auto.list"; then
    ok "the MeshCore example is still a test"
else
    bad "the MeshCore example is still a test" "$WORK/auto.list"
fi
if grep -q 'test_wire' "$WORK/auto.list"; then
    bad "no test that needs a generated header is registered" "$WORK/auto.list"
else
    ok "no test that needs a generated header is registered"
fi
if ctest --test-dir "$WORK/auto" --output-on-failure > "$WORK/auto.ctest" 2>&1 \
        && grep -q '100% tests passed' "$WORK/auto.ctest"; then
    ok "ctest passes without Python"
else
    bad "ctest passes without Python" "$WORK/auto.ctest"
fi

# ---- ON, no Python: the configure stops and names Python -------------------
rm -rf "$WORK/on"
if cmake -S "$SRC" -B "$WORK/on" $NOPY -DMESHY_BUILD_MESHCORE=ON > "$WORK/on.cfg" 2>&1; then
    bad "MESHY_BUILD_MESHCORE=ON without Python stops the configure" "$WORK/on.cfg"
else
    ok "MESHY_BUILD_MESHCORE=ON without Python stops the configure"
fi
if grep -q 'Python3 interpreter not found' "$WORK/on.cfg"; then
    ok "and the error names Python"
else
    bad "and the error names Python" "$WORK/on.cfg"
fi

# ---- AUTO, with Python: the tests are registered ---------------------------
if command -v python3 >/dev/null 2>&1; then
    rm -rf "$WORK/py"
    if cmake -S "$SRC" -B "$WORK/py" > "$WORK/py.cfg" 2>&1 \
            && ! grep -q 'MeshCore tests not built' "$WORK/py.cfg" \
            && ctest --test-dir "$WORK/py" -N 2>/dev/null | grep -q 'test_wire'; then
        ok "with Python the MeshCore tests are registered"
    else
        bad "with Python the MeshCore tests are registered" "$WORK/py.cfg"
    fi
else
    echo "NOTE python3 not on this machine: the with-Python case was not run"
fi

finish
