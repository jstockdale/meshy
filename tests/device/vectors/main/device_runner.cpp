// SPDX-License-Identifier: BSD-3-Clause
//
// On-device conformance run. This is tests/run_vectors.cpp, unmodified,
// compiled for the target with its host entry point switched off, plus a
// loop that feeds dispatchVectors() the vector files embedded in the
// firmware image. The handlers, the CHECK macros and the vectors are the
// same ones `make test` uses on a desktop.
//
// Output ends with the runner's usual summary line and then
// "=== DEVICE RUN PASS ===" or "=== DEVICE RUN FAIL ===".

#define RUN_VECTORS_NO_MAIN
#include "run_vectors.cpp"

#include "esp_chip_info.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"
#include "esp_timer.h"
#include "mbedtls/version.h"
#include "sdkconfig.h"

#include <cinttypes>

extern const char vectors_bundle_start[] asm("_binary_vectors_bundle_start");
extern const char vectors_bundle_end[]   asm("_binary_vectors_bundle_end");

namespace {

const char kMarker[] = "@@MESHY-VECTOR-FILE ";

// Returns the start of the next marker line at or after `p`, or `end`.
const char* nextMarker(const char* p, const char* end) {
    const size_t mlen = sizeof(kMarker) - 1;
    while (p < end) {
        if (static_cast<size_t>(end - p) >= mlen && std::memcmp(p, kMarker, mlen) == 0) return p;
        const char* nl = static_cast<const char*>(std::memchr(p, '\n', static_cast<size_t>(end - p)));
        if (nl == nullptr) return end;
        p = nl + 1;
    }
    return end;
}

} // namespace

extern "C" void app_main(void) {
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    std::printf("\n=== meshy conformance vectors on device ===\n");
    std::printf("target %s, chip rev v%d.%d, %d core(s); ESP-IDF %s; mbedtls %s\n",
                CONFIG_IDF_TARGET, chip.revision / 100, chip.revision % 100, chip.cores,
                esp_get_idf_version(), MBEDTLS_VERSION_STRING);
    std::printf("sizeof(MeshSession)=%u sizeof(MeshRxResult)=%u sizeof(size_t)=%u free heap=%u\n",
                static_cast<unsigned>(sizeof(MeshSession)), static_cast<unsigned>(sizeof(MeshRxResult)),
                static_cast<unsigned>(sizeof(size_t)),
                static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_DEFAULT)));

    // EMBED_TXTFILES appends a NUL; stop before it.
    const char* end = vectors_bundle_end;
    while (end > vectors_bundle_start && end[-1] == '\0') --end;

    Stats stats;
    int files = 0;
    int64_t t0 = esp_timer_get_time();
    const char* p = nextMarker(vectors_bundle_start, end);
    while (p < end) {
        const char* name_begin = p + sizeof(kMarker) - 1;
        const char* name_end = static_cast<const char*>(std::memchr(name_begin, '\n', static_cast<size_t>(end - name_begin)));
        if (name_end == nullptr) break;
        std::string name(name_begin, name_end);
        const char* body = name_end + 1;
        const char* body_end = nextMarker(body, end);
        ++files;

        json j;
        bool parsed = true;
        try {
            j = json::parse(body, body_end);
        } catch (const std::exception& e) {
            std::printf("FAIL %s  reason=json parse: %s\n", name.c_str(), e.what());
            ++stats.failed;
            parsed = false;
        }
        if (parsed) {
            int64_t f0 = esp_timer_get_time();
            int before = stats.passed + stats.failed;
            try {
                dispatchVectors(name, j, stats);
            } catch (const std::exception& e) {
                // A missing required field (v.at) lands here, as it would end the run on a desktop.
                std::printf("FAIL %s  reason=exception: %s\n", name.c_str(), e.what());
                ++stats.failed;
            }
            std::printf("---- %s: %d vector(s) in %" PRId64 " ms\n", name.c_str(),
                        stats.passed + stats.failed - before, (esp_timer_get_time() - f0) / 1000);
        }
        p = body_end;
    }

    std::printf("\n%d passed, %d failed, %d skipped\n", stats.passed, stats.failed, stats.skipped);
    std::printf("%d vector file(s), total %" PRId64 " ms, minimum free heap %u\n", files,
                (esp_timer_get_time() - t0) / 1000,
                static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_DEFAULT)));
    bool ok = stats.failed == 0 && stats.skipped == 0 && stats.passed > 0 && files > 0;
    std::printf("=== DEVICE RUN %s ===\n", ok ? "PASS" : "FAIL");
}
