#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
#
# tests/meshcore/expect_abort.sh
#
# Run "$@" and assert the child exited via SIGABRT (signal 6).  Bash
# reports a child terminated by signal N as exit status (128 + N), so
# SIGABRT comes through as 134.  Any other exit -- normal success,
# any other signal, or a different non-zero exit -- is converted to a
# failure here.
#
# This wrapper exists because CTest classifies signal-terminated
# subprocesses as `OTHER_FAULT`, a status that overrides the
# WILL_FAIL and PASS_REGULAR_EXPRESSION test properties.  Wrapping
# the death test here lets CTest see a normal exit and apply the
# usual pass/fail logic.

set -u

if [ "$#" -lt 1 ]; then
    echo "usage: expect_abort.sh <command> [args...]" >&2
    exit 2
fi

# Run the child without -e so we can read its exit status.
"$@"
status=$?

if [ "$status" -eq 134 ]; then
    # SIGABRT, the expected outcome of a null-backend call.
    exit 0
fi

if [ "$status" -ge 128 ]; then
    sig=$((status - 128))
    echo "expect_abort: child terminated by signal ${sig}, expected SIGABRT (6)" >&2
else
    echo "expect_abort: child exited normally with status ${status}, expected SIGABRT" >&2
fi
exit 1
