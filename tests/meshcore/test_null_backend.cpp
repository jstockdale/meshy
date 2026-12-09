// SPDX-License-Identifier: BSD-3-Clause
//
// tests/test_null_backend.cpp
//
// Non-death checks for the null crypto backend.  The actual
// abort-on-call behaviour is exercised by the per-primitive death
// tests (death_test_null_backend.cpp); this file just verifies the
// plumbing -- vtable population, default selection, runtime override.

#include "test_main.h"
#include "meshy/meshcore/meshcore.h"

int main() {
    using meshy::meshcore::detail::CryptoBackend;
    using meshy::meshcore::detail::current_backend;
    using meshy::meshcore::detail::default_backend;
    using meshy::meshcore::detail::null_backend_vtable;
    using meshy::meshcore::detail::set_test_backend;

    // ---- the build picked some backend; default_backend() returns it ------
    const CryptoBackend* def = default_backend();
    MCT_CHECK(def != nullptr);

    // ---- every slot in the active default vtable must be populated --------
    MCT_CHECK(def->sha256                  != nullptr);
    MCT_CHECK(def->hmac_sha256             != nullptr);
    MCT_CHECK(def->aes128_ecb_encrypt      != nullptr);
    MCT_CHECK(def->aes128_ecb_decrypt      != nullptr);
    MCT_CHECK(def->ed25519_sign            != nullptr);
    MCT_CHECK(def->ed25519_verify          != nullptr);
    MCT_CHECK(def->ed25519_pubkey_from_seed != nullptr);
    MCT_CHECK(def->x25519_ecdh_from_ed25519 != nullptr);
    MCT_CHECK(def->random_secure           != nullptr);
    MCT_CHECK(def->random_fast             != nullptr);

    // ---- and the null vtable, regardless of the active backend, is whole --
    const CryptoBackend* nul = null_backend_vtable();
    MCT_CHECK(nul != nullptr);
    MCT_CHECK(nul->sha256                  != nullptr);
    MCT_CHECK(nul->hmac_sha256             != nullptr);
    MCT_CHECK(nul->aes128_ecb_encrypt      != nullptr);
    MCT_CHECK(nul->aes128_ecb_decrypt      != nullptr);
    MCT_CHECK(nul->ed25519_sign            != nullptr);
    MCT_CHECK(nul->ed25519_verify          != nullptr);
    MCT_CHECK(nul->ed25519_pubkey_from_seed != nullptr);
    MCT_CHECK(nul->x25519_ecdh_from_ed25519 != nullptr);
    MCT_CHECK(nul->random_secure           != nullptr);
    MCT_CHECK(nul->random_fast             != nullptr);

    // ---- current_backend equals default_backend when no override is set ---
    MCT_CHECK(current_backend() == def);

    // ---- runtime override toggles correctly --------------------------------
    static const CryptoBackend kStub = {};   // every fn-ptr null; never called here
    set_test_backend(&kStub);
    MCT_CHECK(current_backend() == &kStub);
    MCT_CHECK(current_backend() != def);

    set_test_backend(nullptr);
    MCT_CHECK(current_backend() == def);

    return mctest::report();
}
