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

.PHONY: all test examples clean

all: $(TESTS_BIN)

$(TESTS_BIN): tests/run_vectors.cpp $(wildcard include/meshy/*.h)
	$(CXX) $(CXXFLAGS) $(INCLUDES) tests/run_vectors.cpp -o $@ $(LDLIBS)

test: $(TESTS_BIN)
	$(TESTS_BIN) tests/test_vectors

# Build all example programs into examples/build/.
examples: \
	examples/build/01_decode_frame \
	examples/build/02_build_text_broadcast \
	examples/build/03_session_round_trip

examples/build/%: examples/%.cpp $(wildcard include/meshy/*.h)
	@mkdir -p examples/build
	$(CXX) $(CXXFLAGS) $(INCLUDES) $< -o $@ $(LDLIBS)

clean:
	rm -f $(TESTS_BIN)
	rm -rf examples/build
