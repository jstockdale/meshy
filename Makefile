# meshy — off-target test runner build.
#
# The library itself is header-only and has no build step. This Makefile
# only builds the conformance test runner. Downstream callers integrating
# the library should use CMakeLists.txt or simply add include/ to their
# include path.

CXX      ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -Wpedantic -O1 -g
INCLUDES ?= -I include
LDLIBS   ?= -lmbedtls -lmbedcrypto -lmbedx509

# nlohmann/json is used only by the test runner, not by the library.

TESTS_BIN := tests/run_vectors

# Every public header, in every directory under include/meshy.
HEADERS := $(wildcard include/meshy/*.h include/meshy/*/*.h include/meshy/*/*/*.h)

.PHONY: all test examples clean check tamper mutation headers fuzz fuzz-replay \
        meshcore-check meshcore-mutation kestrel-check device-node \
        test-openssl cross-backend mutation-openssl openssl-check third-party \
        cmake-deps

all: $(TESTS_BIN)

$(TESTS_BIN): tests/run_vectors.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) tests/run_vectors.cpp -o $@ $(LDLIBS)

test: $(TESTS_BIN)
	$(TESTS_BIN) tests/test_vectors

# Build all example programs into examples/build/.
examples: \
	examples/build/01_decode_frame \
	examples/build/02_build_text_broadcast \
	examples/build/03_session_round_trip \
	examples/build/04_relay \
	examples/build/05_two_protocols \
	examples/build/06_three_protocols

examples/build/%: examples/%.cpp $(HEADERS)
	@mkdir -p examples/build
	$(CXX) $(CXXFLAGS) $(INCLUDES) $< -o $@ $(LDLIBS)

# ---- Deeper checks (CI runs all of these; see .github/workflows/ci.yml) ----

# Every `expected...` value in every vector must be load-bearing.
tamper: $(TESTS_BIN)
	python3 tests/tamper_sweep.py --runner $(TESTS_BIN) --vectors tests/test_vectors

# Putting a known bug back into the headers must make a vector fail.
mutation:
	python3 tests/mutation_check.py --root . --cxx "$(CXX)"

# Standalone includes, multi-file linking, deprecation behavior.
headers:
	CXX="$(CXX)" tests/test_headers.sh include

# Everything above plus the vectors. Use before opening a pull request.
# meshcore-check is part of it when the MeshCore side can be built here
# (cmake and OpenSSL development files present); see below.
check: test headers tamper mutation fuzz-replay third-party cmake-deps openssl-check meshcore-check kestrel-check device-node

# Vendored code is byte for byte what its project released.
third-party:
	tests/check_third_party.sh .

# The plain CMake build on a machine with no Python: the MeshCore tests need
# one to generate their vector headers, and nothing else may. Under AUTO the
# configure leaves those tests out and says so; under ON it stops.
cmake-deps:
	@if ! command -v cmake >/dev/null 2>&1; then \
	    echo "cmake-deps: SKIPPED, cmake not found"; \
	else \
	    tests/test_cmake_deps.sh .; \
	fi

# ---- OpenSSL as the crypto library of the Meshtastic-compatible side --------
#
# mbedtls is the default. -DMESH_CRYPTO_USE_OPENSSL=1 builds the same library
# on OpenSSL 3 instead, with no mbedtls on the link line. These targets hold
# that build to the same vectors, compare the two libraries with each other
# case by case, and run the mutations of the OpenSSL branches.
OPENSSL_LIBS       ?= -lcrypto
OPENSSL_DEFS       := -DMESH_CRYPTO_USE_OPENSSL=1
TESTS_BIN_OPENSSL  := tests/build/run_vectors_openssl
CROSS_CASES        ?= 400

$(TESTS_BIN_OPENSSL): tests/run_vectors.cpp $(HEADERS)
	@mkdir -p tests/build
	$(CXX) $(CXXFLAGS) $(OPENSSL_DEFS) $(INCLUDES) tests/run_vectors.cpp -o $@ $(OPENSSL_LIBS)

# The same vectors, the same count, on the other library.
test-openssl: $(TESTS_BIN_OPENSSL)
	$(TESTS_BIN_OPENSSL) tests/test_vectors

tests/build/cross_mbedtls: tests/cross_backend.cpp $(HEADERS)
	@mkdir -p tests/build
	$(CXX) $(CXXFLAGS) $(INCLUDES) $< -o $@ $(LDLIBS)

tests/build/cross_openssl: tests/cross_backend.cpp $(HEADERS)
	@mkdir -p tests/build
	$(CXX) $(CXXFLAGS) $(OPENSSL_DEFS) $(INCLUDES) $< -o $@ $(OPENSSL_LIBS)

# Each library answers a few thousand generated cases and the other must
# give the same answer to every one, refusals included; then each opens what
# the other encrypted.
cross-backend: tests/build/cross_mbedtls tests/build/cross_openssl
	tests/build/cross_mbedtls emit 1 $(CROSS_CASES) | tests/build/cross_openssl check
	tests/build/cross_openssl emit 2 $(CROSS_CASES) | tests/build/cross_mbedtls check

mutation-openssl:
	python3 tests/mutation_check.py --root . --cxx "$(CXX)" --backend openssl

# All three, where OpenSSL's development files are installed. Where they are
# not, it says so and succeeds; CI always runs them.
openssl-check:
	@if printf '#include <openssl/evp.h>\nint main(){return 0;}\n' | $(CXX) -x c++ -fsyntax-only - 2>/dev/null; then \
	    $(MAKE) --no-print-directory test-openssl cross-backend mutation-openssl; \
	else \
	    echo "openssl-check: SKIPPED, OpenSSL development files not found"; \
	fi

# ---- The MeshCore side -----------------------------------------------------
#
# It has a compiled part and its own tests, built with CMake. This runs them
# in every configuration tests/meshcore/build-matrix.sh knows: OpenSSL,
# OpenSSL under ASan + UBSan, and no crypto library; clang too when CLANGXX
# is set (CLANGXX=clang++), and mbedTLS 3.x when MBEDTLS_DIR is set to its
# install prefix (MBEDTLS_DIR=/usr where the system mbedTLS is 3.x).
#
# Without cmake or OpenSSL the target says so and succeeds, so that `make
# check` still works on a machine set up only for the Meshtastic-compatible
# side. CI always runs it (job `meshcore`).
MESHCORE_BUILD ?= build-meshcore
meshcore-check:
	@if ! command -v cmake >/dev/null 2>&1; then \
	    echo "meshcore-check: SKIPPED, cmake not found"; \
	elif ! printf '#include <openssl/evp.h>\nint main(){return 0;}\n' | $(CXX) -x c++ -fsyntax-only - 2>/dev/null; then \
	    echo "meshcore-check: SKIPPED, OpenSSL development files not found"; \
	else \
	    tests/meshcore/build-matrix.sh $(MESHCORE_BUILD) && \
	    tests/meshcore/reproducers/check.sh $(MESHCORE_BUILD)/reproducers; \
	fi

# Slow: rebuilds the MeshCore tests once per mutation. CI runs it in its own
# job (`meshcore-mutation`); run it here after changing a rule or a check.
meshcore-mutation:
	python3 tests/meshcore/mutation_check.py $(MESHCORE_BUILD)-mutation
	@if [ -n "$(MBEDTLS_DIR)" ]; then \
	    python3 tests/meshcore/mutation_check.py --mbedtls=$(MBEDTLS_DIR) $(MESHCORE_BUILD)-mutation-mbedtls; \
	else \
	    echo "meshcore-mutation: the mbedTLS backend's Ed25519 glue was not run (set MBEDTLS_DIR to an mbedTLS 3.x prefix)"; \
	fi

# The small MeshCore node the device tests' conversation firmware runs
# (tests/device/common/mc_test_node.h), on the desktop, against the
# specification author's synthetic pack: frames from the pack go in, and the
# frames the node builds are compared with the pack's. It needs a crypto
# library with Ed25519, so it is built on OpenSSL.
#
# Before it, the other two pieces of code the firmware shares with the
# desktop: what its receive loops make of a reception (tests/device/common/
# rx_header_crc.h), and what the T3-S3 firmware draws on the board's display
# (status_screen.h). Those need no library at all.
device-node:
	@mkdir -p tests/build && \
	    $(CXX) $(CXXFLAGS) -I tests/device/common tests/device/common/test_rx_header_crc.cpp \
	        -o tests/build/test_rx_header_crc && \
	    tests/build/test_rx_header_crc
	@$(CXX) $(CXXFLAGS) -I tests/device/common tests/device/common/test_status_screen.cpp \
	        -o tests/build/test_status_screen && \
	    tests/build/test_status_screen
	@if printf '#include <openssl/evp.h>\nint main(){return 0;}\n' | $(CXX) -x c++ -fsyntax-only - 2>/dev/null; then \
	    mkdir -p tests/build && \
	    $(CXX) $(CXXFLAGS) -DMESHY_MESHCORE_CRYPTO_USE_OPENSSL $(INCLUDES) -I tests/device/common \
	        tests/device/common/test_mc_test_node.cpp -o tests/build/test_mc_test_node -lcrypto && \
	    tests/build/test_mc_test_node tests/meshcore/vectors/meshcore_lite_synthetic_vectors.json; \
	else \
	    echo "device-node: SKIPPED, OpenSSL development files not found"; \
	fi

# The Kestrel side: every backend and sanitizer configuration, then its
# mutations, each of which takes one security check out and must make the
# test fail. The mutations need only a compiler, so they run without cmake.
KESTREL_BUILD ?= build-kestrel
kestrel-check:
	@if ! command -v cmake >/dev/null 2>&1; then \
	    echo "kestrel-check: matrix SKIPPED, cmake not found"; \
	else \
	    tests/kestrel/build-matrix.sh $(KESTREL_BUILD); \
	fi
	python3 tests/mutation_check.py --root . --cxx "$(CXX)" --backend kestrel

FUZZ_CXX     ?= clang++
FUZZ_SECONDS ?= 60
FUZZ_FLAGS   := -std=c++17 -g -O1 -fno-omit-frame-pointer -fno-sanitize-recover=all

tests/build/fuzz_rx: tests/fuzz_rx.cpp $(HEADERS)
	@mkdir -p tests/build
	$(FUZZ_CXX) $(FUZZ_FLAGS) -fsanitize=fuzzer,address,undefined,float-cast-overflow $(INCLUDES) $< -o $@ $(LDLIBS)

tests/build/fuzz_replay: tests/fuzz_rx.cpp $(HEADERS)
	@mkdir -p tests/build
	$(CXX) $(FUZZ_FLAGS) -fsanitize=address,undefined,float-cast-overflow -DFUZZ_STANDALONE $(INCLUDES) $< -o $@ $(LDLIBS)

# New inputs go to tests/build/fuzz_work, not into the checked-in corpus.
fuzz: tests/build/fuzz_rx
	@mkdir -p tests/build/fuzz_work
	tests/build/fuzz_rx -max_len=300 -timeout=10 -max_total_time=$(FUZZ_SECONDS) \
		-artifact_prefix=tests/build/ tests/build/fuzz_work tests/fuzz_corpus

fuzz-replay: tests/build/fuzz_replay
	tests/build/fuzz_replay tests/fuzz_corpus/*

clean:
	rm -f $(TESTS_BIN)
	rm -rf examples/build tests/build $(MESHCORE_BUILD) $(MESHCORE_BUILD)-mutation $(MESHCORE_BUILD)-mutation-mbedtls $(KESTREL_BUILD)
