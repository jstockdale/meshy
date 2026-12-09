// SPDX-License-Identifier: BSD-3-Clause
//
// examples/meshcore/text_message/main.cpp
//
// Alice sends Bob a text message; Bob receives it and builds the
// acknowledgement.  Everything a radio would carry is in `air`.
//
// The library never allocates: every output goes into a buffer the
// caller owns, and every call returns a Status.

#include <meshy/meshcore/meshcore.h>

#include <cstdio>
#include <cstring>

using namespace meshy::meshcore;

#define CHECK(expr)                                                        \
    do {                                                                   \
        const Status check_s = (expr);                                     \
        if (check_s != Status::Ok) {                                       \
            std::printf("%s -> %s\n", #expr, to_string(check_s));          \
            return 1;                                                      \
        }                                                                  \
    } while (0)

int main() {
    // Deriving a public key from a seed needs Ed25519.  Stock mbedTLS 3.6
    // does not have it (see the README, "Crypto backends"), so say so
    // and stop; exit code 77 tells ctest this was skipped, not broken.
    if (!ed25519_available()) {
        std::printf("this crypto backend has no Ed25519; cannot create an identity\n");
        return 77;
    }

    // Identities.  A real node calls generate_identity() once and stores
    // the seed; fixed seeds keep this example reproducible.
    std::uint8_t alice_seed[32], bob_seed[32];
    std::memset(alice_seed, 0x41, sizeof alice_seed);
    std::memset(bob_seed,   0x42, sizeof bob_seed);
    Identity alice, bob;
    CHECK(identity_from_seed(alice_seed, alice));
    CHECK(identity_from_seed(bob_seed, bob));

    // ---- Alice: text -> plaintext -> encrypted payload -> frame ----------
    const char text[] = "hello bob";
    TxtMsgPlaintext msg;
    msg.timestamp = 1764460800;                     // seconds since the Unix epoch
    msg.txt_type  = static_cast<std::uint8_t>(TxtType::Plain);
    msg.attempt   = 0;                              // first transmission
    msg.body      = const_byte_span{ reinterpret_cast<const std::uint8_t*>(text),
                                     sizeof text - 1 };

    std::uint8_t plaintext[kTxtMsgMaxPlaintext];
    std::size_t  plaintext_len = 0;
    CHECK(encode_txt_msg_plaintext(msg, byte_span{ plaintext, sizeof plaintext }, &plaintext_len));

    std::uint8_t payload[kMaxPacketPayload];
    std::size_t  payload_len = 0;
    CHECK(pair_enc_encrypt(alice.seed, bob.pubkey,
                           identity_hash(bob.pubkey), identity_hash(alice.pubkey),
                           const_byte_span{ plaintext, plaintext_len },
                           byte_span{ payload, sizeof payload }, &payload_len));

    Frame out;
    out.route_type       = static_cast<std::uint8_t>(RouteType::Flood);
    out.payload_type     = static_cast<std::uint8_t>(PayloadType::TxtMsg);
    out.path_length_byte = pack_path_length_byte(0, 0);   // no hops yet, 1-byte hashes
    out.payload          = const_byte_span{ payload, payload_len };

    std::uint8_t air[kMaxFrameSize];
    std::size_t  air_len = 0;
    CHECK(encode_frame(out, byte_span{ air, sizeof air }, &air_len));
    std::printf("on air (%zu bytes): ", air_len);
    for (std::size_t i = 0; i < air_len; ++i) std::printf("%02x", air[i]);
    std::printf("\n");

    // ---- Bob: frame -> payload -> plaintext -> text -----------------------
    Frame in;
    CHECK(decode_frame(const_byte_span{ air, air_len }, in));
    if (in.payload_type != static_cast<std::uint8_t>(PayloadType::TxtMsg)) return 1;

    // The payload names its sender only by a 1-byte hash; a real node
    // tries each contact whose public key starts with that byte.  Here
    // Bob has one contact, Alice.
    std::uint8_t decrypted[kMaxPacketPayload];
    std::size_t  decrypted_len = 0;
    CHECK(pair_enc_decrypt(bob.seed, alice.pubkey, in.payload,
                           byte_span{ decrypted, sizeof decrypted }, &decrypted_len));

    TxtMsgPlaintext got;
    CHECK(decode_txt_msg_plaintext(const_byte_span{ decrypted, decrypted_len }, got));
    std::printf("bob read: \"%.*s\" (timestamp %u, attempt %u)\n",
                static_cast<int>(got.body.size),
                reinterpret_cast<const char*>(got.body.data),
                static_cast<unsigned>(got.timestamp), static_cast<unsigned>(got.attempt));

    // ---- Bob: the acknowledgement Alice is waiting for --------------------
    // The ACK carries a 4-byte CRC over the message as received, including
    // its raw flags byte, and the sender's public key.
    std::uint8_t crc[4];
    CHECK(compute_ack_crc_txt_plain(got.timestamp, got.flags, got.body, alice.pubkey, crc));
    std::uint8_t ack[kAckPayloadMaxBytes];
    std::size_t  ack_len = 0;
    CHECK(build_ack_payload(crc, byte_span{ ack, sizeof ack }, &ack_len));
    std::printf("ack payload: %02x%02x%02x%02x\n", ack[0], ack[1], ack[2], ack[3]);

    return std::memcmp(got.body.data, text, sizeof text - 1) == 0 ? 0 : 1;
}
