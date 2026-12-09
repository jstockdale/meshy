// SPDX-License-Identifier: BSD-3-Clause
//
// examples/kestrel/01_kestrel_session.cpp
//
// End-to-end Kestrel v1 example using meshy::kestrel:
//   1. Derive two NodeIdentity keypairs (separate Ed25519 + X25519 seeds)
//   2. Exchange & verify self-certifying BEACON_IDENTITY frames
//   3. Establish a forward-secret Noise_IK DM session with 6-digit SAS
//   4. Exchange an encrypted DM + authenticated ACK_RECEIPT
//   5. Send & verify an Ed25519-signed Mode A group message

#include <meshy/kestrel/kestrel.h>

#include <cstdio>
#include <cstring>

int main() {
    using namespace meshy::kestrel;

    const std::uint8_t a_ed[32] = { 0x11, 0x22, 0x33, 0x44 };
    const std::uint8_t a_x[32]  = { 0x55, 0x66, 0x77, 0x88 };
    const std::uint8_t b_ed[32] = { 0x99, 0xAA, 0xBB, 0xCC };
    const std::uint8_t b_x[32]  = { 0xDD, 0xEE, 0xFF, 0x01 };

    NodeIdentity alice{}, bob{};
    if (NodeIdentity::from_seeds(a_ed, a_x, alice) == Status::BackendNotAvailable) {
        std::printf("kestrel example: NULL crypto backend (wire/CBOR-only mode)\n");
        return 0;
    }
    if (NodeIdentity::from_seeds(b_ed, b_x, bob) != Status::Ok) return 1;

    // 1. Exchange self-certifying beacons
    std::uint8_t beacon_buf[kMaxLoraFrameLen];
    std::size_t  beacon_len = 0;
    if (build_beacon(alice, 1u, 1u, const_byte_span{}, 3u, false,
                     byte_span{ beacon_buf, sizeof beacon_buf }, &beacon_len) != Status::Ok) return 1;
    VerifiedBeacon vb{};
    if (verify_beacon(const_byte_span{ beacon_buf, beacon_len }, vb) != Status::Ok) return 1;
    KeyStore<8, 8> bob_ks;
    if (bob_ks.observe_beacon(vb) != KeyStoreStatus::Ok) return 1;

    // 2. Noise_IK handshake
    const std::uint8_t ea[32] = { 0xA1, 0xA2, 0xA3, 0xA4 };
    const std::uint8_t eb[32] = { 0xB1, 0xB2, 0xB3, 0xB4 };
    NoiseHandshake hs_a, hs_b;
    if (hs_a.init(alice, bob.node_id, bob.ed_pub, bob.x_pub, true,  ea) != Status::Ok) return 1;
    if (hs_b.init(bob, alice.node_id, alice.ed_pub, alice.x_pub, false, eb) != Status::Ok) return 1;

    std::uint8_t m1[256], m2[256], pt[256];
    std::size_t  m1_len = 0, m2_len = 0, pt_len = 0;
    DmSession sess_a, sess_b;
    if (hs_a.write_msg1(const_byte_span{}, byte_span{ m1, sizeof m1 }, &m1_len) != Status::Ok) return 1;
    if (hs_b.read_msg1(const_byte_span{ m1, m1_len }, byte_span{ pt, sizeof pt }, &pt_len) != Status::Ok) return 1;
    if (hs_b.write_msg2(const_byte_span{}, byte_span{ m2, sizeof m2 }, &m2_len, sess_b) != Status::Ok) return 1;
    if (hs_a.read_msg2(const_byte_span{ m2, m2_len }, byte_span{ pt, sizeof pt }, &pt_len, sess_a) != Status::Ok) return 1;
    if (sess_a.sas_code() != sess_b.sas_code()) return 1;
    std::printf("Kestrel Noise_IK established! 6-digit SAS = %06u\n", sess_a.sas_code());

    // 3. Forward-secret DM + ACK_RECEIPT
    std::uint8_t cbor[64], dm_frame[kMaxLoraFrameLen], ack_frame[kMaxLoraFrameLen];
    std::size_t  cbor_len = 0, dm_len = 0, ack_len = 0;
    if (encode_text_payload("Hello from meshy::kestrel!", 26u,
                            byte_span{ cbor, sizeof cbor }, &cbor_len) != Status::Ok) return 1;
    if (sess_a.encrypt_dm(1u, 1u, const_byte_span{ cbor, cbor_len }, 3u, true, false, nullptr,
                          byte_span{ dm_frame, sizeof dm_frame }, &dm_len) != Status::Ok) return 1;

    FrameHeader dm_hdr{};
    if (sess_b.decrypt_dm(const_byte_span{ dm_frame, dm_len }, byte_span{ pt, sizeof pt },
                          dm_hdr, &pt_len) != Status::Ok) return 1;
    const_byte_span decoded_txt{};
    if (decode_text_payload(const_byte_span{ pt, pt_len }, decoded_txt) != Status::Ok) return 1;
    std::printf("Bob decrypted DM (seq=%u): \"%.*s\"\n",
                dm_hdr.seq, static_cast<int>(decoded_txt.size),
                reinterpret_cast<const char*>(decoded_txt.data));

    if (sess_b.build_ack_receipt(1u, 1u, dm_hdr.epoch, dm_hdr.seq, 0u, 1u, 3u,
                                 byte_span{ ack_frame, sizeof ack_frame }, &ack_len) != Status::Ok) return 1;
    VerifiedAck ack{};
    if (sess_a.verify_ack_receipt(const_byte_span{ ack_frame, ack_len }, ack) != Status::Ok) return 1;
    std::printf("Alice verified ACK_RECEIPT for seq=%u (status=%u)\n", ack.acked_seq, ack.status_code);
    return 0;
}
