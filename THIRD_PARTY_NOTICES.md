# Third-party notices

meshy is BSD-3-Clause ([LICENSE](LICENSE)). One part of the tree is someone
else's work under its own licence, kept exactly as its authors released it.

## Monocypher

- **What**: Monocypher 4.0.3, <https://monocypher.org/>, five files in
  [src/monocypher/](src/monocypher/README.md), unmodified. That directory's
  README records where they came from and the SHA-256 of each;
  `tests/check_third_party.sh` holds them to it.
- **Used for**:
  1. Ed25519 (RFC 8032) for the MeshCore side when it is built on mbedTLS,
     which has none. Builds of the MeshCore side on OpenSSL, and the
     Meshtastic-compatible side on either library, do not use it.
  2. Default cryptographic backend (`MONOCYPHER`) for the Kestrel v1 side
     (`meshy::kestrel`): Ed25519, X25519, ChaCha20-Poly1305, and BLAKE2b.
     Because `MESHY_BUILD_KESTREL` defaults to `ON` with `MONOCYPHER`,
     default desktop and ESP-IDF builds compile and link Monocypher. Build
     with `-DMESHY_KESTREL_CRYPTO_BACKEND=OPENSSL` (or
     `-DMESHY_BUILD_KESTREL=OFF`) if you need a build without Monocypher.
- **Licence**: Monocypher is dual-licensed, 2-clause BSD or CC0-1.0, at the
  user's choice. meshy uses it under the 2-clause BSD licence, reproduced
  here as that licence requires of binary distributions:

```
Copyright (c) 2017-2023, Loup Vaillant
Copyright (c) 2017-2019, Michael Savage
Copyright (c) 2017-2023, Fabio Scotoni
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the
   distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

If you ship a binary that includes the MeshCore side built on mbedTLS or the
Kestrel side built on Monocypher (including any ESP-IDF firmware that uses
either), include the notice above in your documentation or other materials,
as the second condition says.
