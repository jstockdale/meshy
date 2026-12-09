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
        meshcore-check meshcore-mutation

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
	examples/build/05_two_protocols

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
check: test headers tamper mutation fuzz-replay meshcore-check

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
	rm -rf examples/build tests/build $(MESHCORE_BUILD) $(MESHCORE_BUILD)-mutation
