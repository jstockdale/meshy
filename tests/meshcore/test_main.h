// SPDX-License-Identifier: BSD-3-Clause
//
// tests/meshcore/test_main.h
//
// Dependency-free unit-test scaffolding for the codec core.  Each test
// translation unit has its own `int main()`, calls a sequence of MCT_*
// checks, then returns `mctest::report()`.  CTest invokes one
// executable per test source file and treats non-zero exit as failure.

#ifndef MESHY_MESHCORE_TESTS_TEST_MAIN_H
#define MESHY_MESHCORE_TESTS_TEST_MAIN_H

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace mctest {

struct Stats {
    int passed = 0;
    int failed = 0;
};

inline Stats& stats() noexcept {
    static Stats s;
    return s;
}

inline int report() noexcept {
    Stats& s = stats();
    std::printf("\n%s  %d passed, %d failed\n",
                s.failed == 0 ? "PASS" : "FAIL",
                s.passed, s.failed);
    return s.failed == 0 ? 0 : 1;
}

inline void print_bytes(const char* label,
                        const std::uint8_t* p,
                        std::size_t n) noexcept {
    std::printf("    %s (%zu bytes): ", label, n);
    for (std::size_t i = 0; i < n; ++i) {
        std::printf("%02x", p[i]);
    }
    std::printf("\n");
}

}  // namespace mctest

// Boolean check.
#define MCT_CHECK(expr)                                                       \
    do {                                                                       \
        if (expr) {                                                           \
            ++::mctest::stats().passed;                                        \
        } else {                                                               \
            ++::mctest::stats().failed;                                        \
            std::fprintf(stderr, "  FAIL %s:%d  %s\n",                         \
                         __FILE__, __LINE__, #expr);                          \
        }                                                                      \
    } while (false)

// Equality check.  Operands must be comparable with operator== and
// streamable to %lld via static_cast<long long>; if either fails to
// compile, write a custom check using MCT_CHECK directly.
#define MCT_CHECK_EQ(actual, expected)                                        \
    do {                                                                       \
        const auto _act = (actual);                                            \
        const auto _exp = (expected);                                          \
        if (_act == _exp) {                                                    \
            ++::mctest::stats().passed;                                        \
        } else {                                                               \
            ++::mctest::stats().failed;                                        \
            std::fprintf(stderr, "  FAIL %s:%d  %s == %s\n",                   \
                         __FILE__, __LINE__, #actual, #expected);              \
            std::fprintf(stderr, "    got:      %lld\n",                       \
                         static_cast<long long>(_act));                        \
            std::fprintf(stderr, "    expected: %lld\n",                       \
                         static_cast<long long>(_exp));                        \
        }                                                                      \
    } while (false)

// Equality check specialised for `meshy::meshcore::Status`, with named
// values printed instead of integers.
#define MCT_CHECK_STATUS(actual, expected)                                    \
    do {                                                                       \
        const auto _act = (actual);                                            \
        const auto _exp = (expected);                                          \
        if (_act == _exp) {                                                    \
            ++::mctest::stats().passed;                                        \
        } else {                                                               \
            ++::mctest::stats().failed;                                        \
            std::fprintf(stderr, "  FAIL %s:%d  %s == %s\n",                   \
                         __FILE__, __LINE__, #actual, #expected);              \
            std::fprintf(stderr, "    got:      %s\n",                         \
                         ::meshy::meshcore::to_string(_act));                    \
            std::fprintf(stderr, "    expected: %s\n",                         \
                         ::meshy::meshcore::to_string(_exp));                    \
        }                                                                      \
    } while (false)

// Byte-range equality.  Prints the first 32 bytes of each side on
// mismatch (enough for our 16-byte / 32-byte primitives).
#define MCT_CHECK_BYTES_EQ(got_ptr, got_n, exp_ptr, exp_n)                    \
    do {                                                                       \
        const std::uint8_t* _gp = (got_ptr);                                   \
        const std::uint8_t* _ep = (exp_ptr);                                   \
        const std::size_t   _gn = (got_n);                                     \
        const std::size_t   _en = (exp_n);                                     \
        if (_gn == _en && (_gn == 0 || std::memcmp(_gp, _ep, _gn) == 0)) {     \
            ++::mctest::stats().passed;                                        \
        } else {                                                               \
            ++::mctest::stats().failed;                                        \
            std::fprintf(stderr, "  FAIL %s:%d  bytes %s == %s\n",             \
                         __FILE__, __LINE__, #got_ptr, #exp_ptr);              \
            ::mctest::print_bytes("got     ", _gp, _gn);                       \
            ::mctest::print_bytes("expected", _ep, _en);                       \
        }                                                                      \
    } while (false)

#endif  // MESHY_MESHCORE_TESTS_TEST_MAIN_H
