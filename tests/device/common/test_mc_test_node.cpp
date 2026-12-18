// SPDX-License-Identifier: BSD-3-Clause
//
// Desktop test of the device tests' MeshCore node (mc_test_node.h): the
// logic the conversation firmware runs, run here without a radio.
//
// Usage: test_mc_test_node <meshcore_lite_synthetic_vectors.json>
//
// Every expected value comes from the specification author's synthetic
// pack, read at run time; none is typed in here. Two kinds of check:
//
//   - the node against the pack: frames the pack holds are handed to the
//     node, and frames the node builds are compared with the pack's, byte
//     for byte where the pack has the same frame;
//   - two nodes against each other, with a relay's part played by the
//     library's own forwarding functions.

#define MESHY_MESHCORE_IMPLEMENTATION
#include "mc_test_node.h"

#include <nlohmann/json.hpp>

#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

namespace mc = meshy::meshcore;
using nlohmann::json;
using Bytes = std::vector<std::uint8_t>;

namespace {

int g_pass = 0, g_fail = 0;

void check(bool ok, const char* what) {
    if (ok) { ++g_pass; return; }
    ++g_fail;
    std::printf("FAIL %s\n", what);
}

Bytes unhex(const std::string& s) {
    Bytes out;
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
    }
    return out;
}

mc::const_byte_span span(const Bytes& b) { return mc::const_byte_span{ b.data(), b.size() }; }
mc::const_byte_span span(const std::string& s) {
    return mc::const_byte_span{ reinterpret_cast<const std::uint8_t*>(s.data()), s.size() };
}
bool same(const std::uint8_t* a, std::size_t n, const Bytes& b) {
    return n == b.size() && (n == 0 || std::memcmp(a, b.data(), n) == 0);
}
bool same_text(const mc_test::Event& ev, const std::string& s) {
    return ev.text != nullptr && ev.text_len == s.size() && std::memcmp(ev.text, s.data(), s.size()) == 0;
}

struct Pack {
    json doc;
    const json& vec(const char* label) const {
        for (const auto& v : doc.at("vectors")) {
            if (v.contains("label") && v.at("label") == label) return v;
        }
        std::printf("FAIL the pack has no vector '%s'\n", label);
        std::exit(2);
    }
    Bytes frame(const char* label) const { return unhex(vec(label).at("raw_frame_hex").get<std::string>()); }
    Bytes seed(const char* who) const { return unhex(doc.at("fixtures").at("identities").at(who).at("seed_hex").get<std::string>()); }
    Bytes pub(const char* who) const { return unhex(doc.at("fixtures").at("identities").at(who).at("pubkey_hex").get<std::string>()); }
    Bytes psk(const char* ch) const { return unhex(doc.at("fixtures").at("channels").at(ch).at("psk_hex").get<std::string>()); }
};

mc_test::Node make_node(const Pack& p, const char* who, const char* name, mc::AdvertType type = mc::AdvertType::Chat) {
    mc_test::Node n;
    check(n.init(p.seed(who).data(), name, static_cast<std::uint8_t>(type)) == mc::Status::Ok, "node init");
    check(same(n.pubkey(), 32, p.pub(who)), "the node's public key is the pack's for that seed");
    return n;
}

// What a relay does to a flood frame, and to a direct one, by the library.
Bytes relay_flood(const Bytes& in, const Bytes& relay_pk) {
    std::uint8_t buf[mc::kMaxFrameSize];
    std::size_t  len = in.size();
    std::memcpy(buf, in.data(), len);
    check(mc::prepare_flood_forward(mc::byte_span{ buf, sizeof buf }, &len, relay_pk.data()) == mc::Status::Ok, "relay appends itself to a flood frame");
    return Bytes(buf, buf + len);
}
Bytes relay_direct(const Bytes& in) {
    std::uint8_t buf[mc::kMaxFrameSize];
    std::size_t  len = in.size();
    std::memcpy(buf, in.data(), len);
    check(mc::prepare_direct_forward(mc::byte_span{ buf, sizeof buf }, &len) == mc::Status::Ok, "relay pops itself off a direct frame");
    return Bytes(buf, buf + len);
}

// Open a PATH return as its addressee would, with the library alone.
bool open_path(const mc_test::Outgoing& out, const Bytes& my_seed, const Bytes& sender_pk,
               std::uint8_t pt[mc::kMaxPacketPayload], mc::PathReturnPlaintext& p, mc::Frame& f) {
    std::size_t pt_len = 0;
    return mc::decode_frame(mc::const_byte_span{ out.bytes, out.len }, f) == mc::Status::Ok &&
           f.payload_type == static_cast<std::uint8_t>(mc::PayloadType::Path) &&
           mc::pair_enc_decrypt(my_seed.data(), sender_pk.data(), f.payload,
                                mc::byte_span{ pt, mc::kMaxPacketPayload }, &pt_len) == mc::Status::Ok &&
           mc::decode_path_return_plaintext(mc::const_byte_span{ pt, pt_len }, p) == mc::Status::Ok;
}

// ---------------------------------------------------------------------------

void receives_the_packs_frames(const Pack& p) {
    mc_test::Node bob = make_node(p, "bob", "Bob");
    mc_test::Event ev;
    mc_test::Outgoing reply;

    // ADVERT: learned once, then a duplicate, and one that is not newer is refused.
    const Bytes adv = p.frame("advert_chat_alice_name_only");
    bob.receive(adv.data(), adv.size(), ev, reply);
    check(ev.what == mc_test::What::Advert && ev.new_contact && ev.contact >= 0 && !reply.present, "alice's ADVERT makes a contact and gets no reply");
    const int alice = ev.contact;
    check(alice >= 0 && same(bob.contact(alice).pubkey, 32, p.pub("alice")), "the contact has the pack's public key for alice");
    check(ev.timestamp == p.vec("advert_chat_alice_name_only").at("ground_truth").at("advert").at("timestamp").get<std::uint32_t>(), "the ADVERT's time is the pack's");
    bob.receive(adv.data(), adv.size(), ev, reply);
    check(ev.what == mc_test::What::Duplicate, "the same ADVERT again is a duplicate");
    const Bytes adv2 = p.frame("advert_chat_alice_with_location");
    const bool newer = p.vec("advert_chat_alice_with_location").at("ground_truth").at("advert").at("timestamp").get<std::uint32_t>() >
                       p.vec("advert_chat_alice_name_only").at("ground_truth").at("advert").at("timestamp").get<std::uint32_t>();
    bob.receive(adv2.data(), adv2.size(), ev, reply);
    check(newer ? ev.what == mc_test::What::Advert : ev.what == mc_test::What::AdvertRefused, "a second ADVERT is taken only if its time is later (section 11.7)");

    // A direct message by flood: read, and answered with the path and the ACK in one frame.
    const char* texts[] = { "txt_msg_flood_alice_to_bob_short", "txt_msg_flood_block_aligned_n11",
                            "txt_msg_flood_block_aligned_n10_regression",
                            "txt_msg_flood_long_multiblock", "txt_msg_flood_extended_attempt_5" };
    for (const char* label : texts) {
        const json& gt = p.vec(label).at("ground_truth");
        const json& pt = gt.at("pair_enc").at("plaintext");
        const Bytes fr = p.frame(label);
        bob.receive(fr.data(), fr.size(), ev, reply);
        check(ev.what == mc_test::What::Text && ev.status == mc::Status::Ok && ev.contact == alice, label);
        check(same_text(ev, pt.at("text").get<std::string>()), "the text is the pack's");
        check(ev.timestamp == pt.at("timestamp").get<std::uint32_t>(), "the time is the pack's");
        if (pt.contains("extended_attempt") && !pt.at("extended_attempt").is_null()) {
            check(ev.attempt == pt.at("extended_attempt").get<int>(), "the attempt number is the pack's");
        }
        check(same(ev.crc, 4, unhex(gt.at("expected_ack_crc_hex").get<std::string>())), "the ACK checksum is the pack's");
        check(reply.present && reply.delay_ms == 200, "there is a reply, 200 ms later");

        std::uint8_t buf[mc::kMaxPacketPayload];
        mc::PathReturnPlaintext pr;
        mc::Frame rf, in;
        check(open_path(reply, p.seed("alice"), p.pub("bob"), buf, pr, rf), "the reply is a PATH return alice can open");
        check(rf.route_type == static_cast<std::uint8_t>(mc::RouteType::Flood) && rf.path.size == 0, "it goes by flood with an empty path");
        check(mc::decode_frame(span(fr), in) == mc::Status::Ok && pr.path_length_byte == in.path_length_byte &&
              pr.path.size == in.path.size, "it carries the path the message arrived with");
        check(pr.extra_type == static_cast<std::uint8_t>(mc::PayloadType::Ack) && pr.extra_data.size >= 4 &&
              std::memcmp(pr.extra_data.data, ev.crc, 4) == 0, "and the ACK inside it");

        bob.receive(fr.data(), fr.size(), ev, reply);
        check(ev.what == mc_test::What::Duplicate && !reply.present, "the same message again is a duplicate and is not answered twice");
    }

    // Two- and three-byte path hashes: the PATH return keeps the size code.
    // The two vectors carry one message, so each gets a node that has not
    // seen the other: the packet hash does not cover the path.
    for (const char* label : { "txt_msg_flood_2byte_path_hashes", "txt_msg_flood_3byte_path_hashes" }) {
        mc_test::Node fresh = make_node(p, "bob", "Bob");
        fresh.add_contact(p.pub("alice").data());
        const Bytes fr = p.frame(label);
        mc::Frame in, rf;
        std::uint8_t buf[mc::kMaxPacketPayload];
        mc::PathReturnPlaintext pr;
        fresh.receive(fr.data(), fr.size(), ev, reply);
        check(ev.what == mc_test::What::Text && reply.present, label);
        check(mc::decode_frame(span(fr), in) == mc::Status::Ok && open_path(reply, p.seed("alice"), p.pub("bob"), buf, pr, rf) &&
              pr.path_length_byte == in.path_length_byte, "the PATH return keeps the hash size of the message's path");
    }
    {   // And the second of them, to a node that has had the first, is a duplicate.
        const Bytes two = p.frame("txt_msg_flood_2byte_path_hashes"), three = p.frame("txt_msg_flood_3byte_path_hashes");
        bob.receive(two.data(), two.size(), ev, reply);
        const bool first_taken = ev.what == mc_test::What::Text;
        bob.receive(three.data(), three.size(), ev, reply);
        check(first_taken && ev.what == mc_test::What::Duplicate && !reply.present, "one message arriving twice with different path hash sizes is answered once");
    }

    // A frame under a region scope this node is not in: not for it.
    const Bytes scoped = p.frame("transport_flood_txt_msg_scoped");
    bob.receive(scoped.data(), scoped.size(), ev, reply);
    check(ev.what == mc_test::What::NotForUs && !reply.present, "a message under a scope the node is not in is left alone");

    // An ACK nobody here is waiting for.
    const Bytes ack = p.frame("ack_flood_4byte");
    bob.receive(ack.data(), ack.size(), ev, reply);
    check(ev.what == mc_test::What::Ack && !ev.ack_matched &&
          same(ev.crc, 4, unhex(p.vec("ack_flood_4byte").at("ground_truth").at("ack_crc_hex").get<std::string>())), "an ACK is read, and matches nothing when nothing is pending");
}

void plain_ack_is_the_other_answer(const Pack& p) {
    mc_test::Node bob = make_node(p, "bob", "Bob");
    bob.cfg.ack_reply = mc_test::AckReply::FloodAck;
    check(bob.add_contact(p.pub("alice").data()) == 0, "alice added by her public key");
    mc_test::Event ev;
    mc_test::Outgoing reply;
    const Bytes fr = p.frame("txt_msg_flood_alice_to_bob_short");
    bob.receive(fr.data(), fr.size(), ev, reply);
    mc::Frame rf;
    mc::AckDecoded a;
    check(ev.what == mc_test::What::Text && reply.present &&
          mc::decode_frame(mc::const_byte_span{ reply.bytes, reply.len }, rf) == mc::Status::Ok &&
          rf.payload_type == static_cast<std::uint8_t>(mc::PayloadType::Ack) &&
          rf.route_type == static_cast<std::uint8_t>(mc::RouteType::Flood) &&
          mc::decode_ack_lenient(rf.payload, a) == mc::Status::Ok &&
          same(a.crc, 4, unhex(p.vec("txt_msg_flood_alice_to_bob_short").at("ground_truth").at("expected_ack_crc_hex").get<std::string>())),
          "told to, the node answers with a plain flood ACK carrying the pack's checksum");
}

void direct_frames_arrive_in_either_form(const Pack& p) {
    // The pack's direct frame, since v1.2: the path is the relay alone, and
    // the destination is named by the envelope's dest_hash (section 8.2).
    const char* label = "txt_msg_direct_alice_to_bob_via_relay";
    const Bytes as_sent = p.frame(label);                 // path: the relay
    const Bytes want_crc = unhex(p.vec(label).at("ground_truth").at("expected_ack_crc_hex").get<std::string>());
    const std::string want_text = p.vec(label).at("ground_truth").at("pair_enc").at("plaintext").at("text").get<std::string>();
    mc_test::Event ev;
    mc_test::Outgoing reply;

    {   // Before the relay has acted, the head of the path is the relay: not ours.
        mc_test::Node bob = make_node(p, "bob", "Bob");
        bob.add_contact(p.pub("alice").data());
        bob.receive(as_sent.data(), as_sent.size(), ev, reply);
        check(ev.what == mc_test::What::NotForUs && !reply.present, "a direct frame whose next hop is someone else is left alone");
    }
    {   // After the relay: no hops left. Delivered, with the pack's text and checksum.
        mc_test::Node bob = make_node(p, "bob", "Bob");
        bob.add_contact(p.pub("alice").data());
        const Bytes none_left = relay_direct(as_sent);
        mc::Frame nf;
        check(mc::decode_frame(mc::const_byte_span{ none_left.data(), none_left.size() }, nf) == mc::Status::Ok &&
              mc::hop_count_from_path_byte(nf.path_length_byte) == 0, "the relay's pop leaves no hops");
        bob.receive(none_left.data(), none_left.size(), ev, reply);
        check(ev.what == mc_test::What::Text && same_text(ev, want_text) && same(ev.crc, 4, want_crc), "a direct frame with no hops left is delivered, with the pack's text and checksum");
        mc::Frame rf;
        check(reply.present && mc::decode_frame(mc::const_byte_span{ reply.bytes, reply.len }, rf) == mc::Status::Ok &&
              rf.payload_type == static_cast<std::uint8_t>(mc::PayloadType::Ack), "a direct message is answered with a plain ACK");
    }
    {   // The pack's direct frame between neighbours: no hops from the start.
        const char* nlabel = "txt_msg_direct_alice_to_bob_neighbors";
        const Bytes fr = p.frame(nlabel);
        mc_test::Node bob = make_node(p, "bob", "Bob");
        bob.add_contact(p.pub("alice").data());
        bob.receive(fr.data(), fr.size(), ev, reply);
        check(ev.what == mc_test::What::Text && reply.present &&
              same_text(ev, p.vec(nlabel).at("ground_truth").at("pair_enc").at("plaintext").at("text").get<std::string>()) &&
              same(ev.crc, 4, unhex(p.vec(nlabel).at("ground_truth").at("expected_ack_crc_hex").get<std::string>())),
              "a direct frame sent with no hops is delivered, with the pack's text and checksum");
    }
    {   // The form the pack had until v1.2: the relay, then the destination's
        // own hash. Section 8.2 now rules it out, and a stock companion drops
        // a frame whose one remaining hop is itself. This node still takes
        // it. Pinned here, not endorsed, until the node is changed; the frame
        // is built by putting bob's hash after the relay's.
        Bytes old_form;
        old_form.push_back(as_sent[0]);
        old_form.push_back(0x02);                                    // two 1-byte hops
        old_form.push_back(as_sent[2]);                              // the relay
        old_form.push_back(mc::identity_hash(p.pub("bob").data()));  // then bob
        old_form.insert(old_form.end(), as_sent.begin() + 3, as_sent.end());
        mc_test::Node bob = make_node(p, "bob", "Bob");
        bob.add_contact(p.pub("alice").data());
        const Bytes one_left = relay_direct(old_form);
        bob.receive(one_left.data(), one_left.size(), ev, reply);
        check(ev.what == mc_test::What::Text && same_text(ev, want_text) && same(ev.crc, 4, want_crc), "a direct frame whose last hop is this node is still taken (the form before v1.2)");
    }
}

void reads_the_channels(const Pack& p) {
    mc_test::Event ev;
    mc_test::Outgoing reply;
    for (const auto& pair : { std::make_pair("public", "grp_txt_flood_public_channel"),
                              std::make_pair("private", "grp_txt_flood_private_channel_32byte_psk") }) {
        mc_test::Node n = make_node(p, "bob", "Bob");
        check(n.set_channel(span(p.psk(pair.first))) == mc::Status::Ok, "channel key taken");
        const Bytes fr = p.frame(pair.second);
        n.receive(fr.data(), fr.size(), ev, reply);
        check(ev.what == mc_test::What::ChannelText && ev.status == mc::Status::Ok &&
              same_text(ev, p.vec(pair.second).at("ground_truth").at("chan_enc").at("plaintext").at("body").get<std::string>()) && !reply.present,
              "a channel message is read with its key, and is the pack's text");
        mc_test::Node other = make_node(p, "bob", "Bob");
        other.set_channel(span(p.psk(std::string(pair.first) == "public" ? "private" : "public")));
        other.receive(fr.data(), fr.size(), ev, reply);
        check(ev.what == mc_test::What::NotForUs, "and is left alone by a node on another channel");
    }
}

void learns_a_path_from_the_packs_returns(const Pack& p) {
    mc_test::Event ev;
    mc_test::Outgoing reply;
    for (const char* label : { "path_return_with_ack_piggyback", "path_return_no_extra_dummy_0xff" }) {
        const json& pt = p.vec(label).at("ground_truth").at("pair_enc").at("plaintext");
        mc_test::Node alice = make_node(p, "alice", "Alice");
        const int bob = alice.add_contact(p.pub("bob").data());
        const Bytes fr = p.frame(label);
        alice.receive(fr.data(), fr.size(), ev, reply);
        const Bytes want_path = unhex(pt.at("path_hex").get<std::string>());
        check(ev.what == mc_test::What::Path && ev.status == mc::Status::Ok && ev.contact == bob && ev.path_learned && !reply.present, label);
        check(alice.contact(bob).has_out_path &&
              alice.contact(bob).out_path_byte == std::stoul(pt.at("path_length_byte").get<std::string>(), nullptr, 16) &&
              same(alice.contact(bob).out_path, want_path.size(), want_path), "the path learned is the pack's");
        const bool has_ack = pt.at("extra_type").get<int>() == static_cast<int>(mc::PayloadType::Ack);
        if (has_ack) check(same(ev.crc, 4, unhex(pt.at("extra_data_hex").get<std::string>())) && !ev.ack_matched, "the ACK inside is read, and matches nothing when nothing is pending");
    }
}

void builds_the_packs_frames(const Pack& p) {
    mc_test::Outgoing out;

    {   // ADVERT: Ed25519 is deterministic, so the bytes are the pack's.
        const json& a = p.vec("advert_chat_alice_name_only").at("ground_truth").at("advert");
        mc_test::Node alice = make_node(p, "alice", a.at("app_data").at("name").get<std::string>().c_str());
        check(alice.make_advert(a.at("timestamp").get<std::uint32_t>(), out) == mc::Status::Ok &&
              same(out.bytes, out.len, p.frame("advert_chat_alice_name_only")), "the ADVERT the node builds is the pack's, byte for byte");
    }
    {   // Direct messages, and the ACK the node then waits for.
        // Two of these texts fill their block (11 characters): since v1.2
        // the pack sends them, as the node does, with no zero byte after.
        for (const char* label : { "txt_msg_flood_alice_to_bob_short", "txt_msg_flood_block_aligned_n11",
                                   "txt_msg_flood_block_aligned_n10_regression", "txt_msg_flood_extended_attempt_5" }) {
            const json& gt = p.vec(label).at("ground_truth");
            const json& pt = gt.at("pair_enc").at("plaintext");
            mc_test::Node alice = make_node(p, "alice", "Alice");
            const int bob = alice.add_contact(p.pub("bob").data());
            const std::uint8_t attempt = (pt.contains("extended_attempt") && !pt.at("extended_attempt").is_null())
                                             ? static_cast<std::uint8_t>(pt.at("extended_attempt").get<int>()) : 0;
            const std::string text = pt.at("text").get<std::string>();
            check(alice.make_text(bob, span(text), pt.at("timestamp").get<std::uint32_t>(), attempt, out) == mc::Status::Ok &&
                  same(out.bytes, out.len, p.frame(label)), label);
            check(alice.waiting_for_ack() && same(alice.pending_crc(), 4, unhex(gt.at("expected_ack_crc_hex").get<std::string>())),
                  "and the ACK it waits for is the pack's");
        }
    }
    {   // Read back: another node takes the same text and checksum from a
        // frame the node built for a text that fills its block.
        const char* label = "txt_msg_flood_block_aligned_n11";
        const json& gt = p.vec(label).at("ground_truth");
        const json& pt = gt.at("pair_enc").at("plaintext");
        const std::string text = pt.at("text").get<std::string>();
        const Bytes want_crc = unhex(gt.at("expected_ack_crc_hex").get<std::string>());
        mc_test::Node alice = make_node(p, "alice", "Alice");
        const int bob_c = alice.add_contact(p.pub("bob").data());
        check((5 + text.size()) % 16 == 0 && pt.at("plaintext_len").get<std::size_t>() == 5 + text.size(), "the pack's n11 text fills its block");
        check(alice.make_text(bob_c, span(text), pt.at("timestamp").get<std::uint32_t>(), 0, out) == mc::Status::Ok &&
              same(out.bytes, out.len, p.frame(label)), "a text that fills its block goes out as the pack's frame");
        mc_test::Node bob = make_node(p, "bob", "Bob");
        bob.add_contact(p.pub("alice").data());
        mc_test::Event ev;
        mc_test::Outgoing reply;
        bob.receive(out.bytes, out.len, ev, reply);
        check(ev.what == mc_test::What::Text && ev.status == mc::Status::Ok && same_text(ev, text) &&
              same(ev.crc, 4, want_crc) && reply.present, "and is read to the same text and acknowledged with the pack's checksum");
    }
    {   // A channel message: "name: text".
        const json& pt = p.vec("grp_txt_flood_public_channel").at("ground_truth").at("chan_enc").at("plaintext");
        const std::string body = pt.at("body").get<std::string>();
        const std::size_t colon = body.find(": ");
        check(colon != std::string::npos, "the pack's channel text has the name, a colon and a space in front");
        mc_test::Node alice = make_node(p, "alice", body.substr(0, colon).c_str());
        const std::string text = body.substr(colon + 2);
        check(alice.set_channel(span(p.psk("public"))) == mc::Status::Ok &&
              alice.make_channel_text(span(text), pt.at("timestamp").get<std::uint32_t>(), out) == mc::Status::Ok &&
              same(out.bytes, out.len, p.frame("grp_txt_flood_public_channel")), "the channel message the node builds is the pack's, byte for byte");
    }
    {   // Logins.
        for (const auto& l : { std::make_pair("anon_req_repeater_login_carl_to_relay", "relay"),
                               std::make_pair("anon_req_room_login_carl_to_bob", "bob") }) {
            const json& pt = p.vec(l.first).at("ground_truth").at("anon_enc").at("plaintext");
            const bool room = pt.contains("sync_since");
            mc_test::Node carl = make_node(p, "carl", "Carl");
            const int peer = carl.add_contact(p.pub(l.second).data());
            const std::string pw = pt.at("password").get<std::string>();
            const bool comparable = !room || pt.at("sync_since").get<std::uint32_t>() == 0;
            check(carl.make_login(peer, span(pw), pt.at("timestamp").get<std::uint32_t>(), room, out) == mc::Status::Ok &&
                  (!comparable || same(out.bytes, out.len, p.frame(l.first))), l.first);
        }
    }
    {   // A PATH return with nothing inside, after a message that came through one relay.
        const json& pt = p.vec("path_return_no_extra_dummy_0xff").at("ground_truth").at("pair_enc").at("plaintext");
        mc_test::Node bob = make_node(p, "bob", "Bob");
        const int alice = bob.add_contact(p.pub("alice").data());
        mc_test::Event ev;
        mc_test::Outgoing reply;
        const Bytes via = relay_flood(p.frame("txt_msg_flood_alice_to_bob_short"), p.pub("relay"));
        bob.receive(via.data(), via.size(), ev, reply);
        check(ev.what == mc_test::What::Text && ev.hop_count == 1 && bob.contact(alice).has_in_path, "a message through one relay arrives with one hop");
        std::uint8_t buf[mc::kMaxPacketPayload];
        mc::PathReturnPlaintext pr;
        mc::Frame rf;
        check(open_path(reply, p.seed("alice"), p.pub("bob"), buf, pr, rf) &&
              same(pr.path.data, pr.path.size, unhex(pt.at("path_hex").get<std::string>())), "its PATH return names that relay, as the pack's does");
        const Bytes r4 = unhex(pt.at("extra_data_hex").get<std::string>());
        check(r4.size() == 4 && bob.make_path_return(alice, r4.data(), out) == mc::Status::Ok &&
              same(out.bytes, out.len, p.frame("path_return_no_extra_dummy_0xff")), "the PATH return with nothing inside is the pack's, byte for byte");
    }
}

void two_nodes_converse(const Pack& p) {
    mc_test::Node a = make_node(p, "alice", "Alice");
    mc_test::Node b = make_node(p, "bob", "Bob");
    const Bytes relay_pk = p.pub("relay");
    mc_test::Event ev;
    mc_test::Outgoing out, reply, none;
    const std::uint32_t t0 = 1800000000u;

    // Each hears the other's ADVERT.
    check(a.make_advert(t0, out) == mc::Status::Ok, "a builds an ADVERT");
    b.receive(out.bytes, out.len, ev, reply);
    check(ev.what == mc_test::What::Advert && ev.new_contact, "b learns a");
    const int a_at_b = ev.contact;
    a.receive(out.bytes, out.len, ev, reply);
    check(ev.what == mc_test::What::Duplicate, "a's own frame, heard back, is a duplicate (section 19, step 4)");
    check(b.make_advert(t0, out) == mc::Status::Ok, "b builds an ADVERT");
    a.receive(out.bytes, out.len, ev, reply);
    check(ev.what == mc_test::What::Advert && ev.new_contact, "a learns b");
    const int b_at_a = ev.contact;

    // A message with no relay between: answered, the ACK matches, a path of no hops is learned.
    const std::string hello = "one";
    check(a.make_text(b_at_a, span(hello), t0 + 1, 0, out) == mc::Status::Ok && a.waiting_for_ack(), "a sends a message and waits");
    b.receive(out.bytes, out.len, ev, reply);
    check(ev.what == mc_test::What::Text && same_text(ev, hello) && ev.contact == a_at_b && reply.present, "b reads it");
    a.receive(reply.bytes, reply.len, ev, none);
    check(ev.what == mc_test::What::Path && ev.ack_matched && ev.path_learned && ev.hop_count == 0 && !a.waiting_for_ack() && !none.present,
          "b's PATH return gives a the ACK it waited for and a path of no hops, and is not itself answered");
    a.receive(reply.bytes, reply.len, ev, none);
    check(ev.what == mc_test::What::Duplicate, "the same PATH return again is a duplicate");

    // The same through one relay: the path names the relay.
    const std::string two = "two";
    check(a.make_text(b_at_a, span(two), t0 + 2, 0, out) == mc::Status::Ok, "a sends a second message");
    const Bytes via = relay_flood(Bytes(out.bytes, out.bytes + out.len), relay_pk);
    b.receive(via.data(), via.size(), ev, reply);
    check(ev.what == mc_test::What::Text && same_text(ev, two) && ev.hop_count == 1, "b reads it with one hop");
    const Bytes back = relay_flood(Bytes(reply.bytes, reply.bytes + reply.len), relay_pk);
    a.receive(back.data(), back.size(), ev, none);
    check(ev.what == mc_test::What::Path && ev.ack_matched && ev.hop_count == 1 &&
          a.contact(b_at_a).has_out_path && a.contact(b_at_a).out_path[0] == relay_pk[0], "a learns the path through the relay, and gets its ACK");

    // Direct, in each form: the relay pops itself and b takes what is left.
    for (const mc_test::DirectForm form : { mc_test::DirectForm::RelaysOnly, mc_test::DirectForm::RelaysThenDestination }) {
        a.cfg.send_direct = true;
        a.cfg.direct_form = form;
        const std::string text = form == mc_test::DirectForm::RelaysOnly ? "three" : "four";
        check(a.make_text(b_at_a, span(text), t0 + 3, 0, out) == mc::Status::Ok, "a sends direct");
        mc::Frame f;
        check(mc::decode_frame(mc::const_byte_span{ out.bytes, out.len }, f) == mc::Status::Ok &&
              f.route_type == static_cast<std::uint8_t>(mc::RouteType::Direct) &&
              mc::hop_count_from_path_byte(f.path_length_byte) == (form == mc_test::DirectForm::RelaysOnly ? 1 : 2) &&
              f.path.data[0] == relay_pk[0], "the frame is direct and its first hop is the relay");
        b.receive(out.bytes, out.len, ev, reply);
        check(ev.what == mc_test::What::NotForUs, "b does not take it before the relay has");
        const Bytes after = relay_direct(Bytes(out.bytes, out.bytes + out.len));
        b.receive(after.data(), after.size(), ev, reply);
        check(ev.what == mc_test::What::Text && same_text(ev, text) && reply.present, "b takes it after the relay");
        a.receive(reply.bytes, reply.len, ev, none);
        check(ev.what == mc_test::What::Ack && ev.ack_matched, "and its plain ACK is the one a waited for");
    }
    a.cfg.send_direct = false;

    // A message to a third node is not b's, and b says nothing.
    mc_test::Node c = make_node(p, "carl", "Carl");
    const int c_at_a = a.add_contact(c.pubkey());
    check(c_at_a >= 0 && a.make_text(c_at_a, span(hello), t0 + 5, 0, out) == mc::Status::Ok, "a sends to a third node");
    b.receive(out.bytes, out.len, ev, reply);
    check(ev.what == mc_test::What::NotForUs && !reply.present, "b leaves it alone");

    // The channel, both ways.
    check(a.set_channel(span(p.psk("private"))) == mc::Status::Ok && b.set_channel(span(p.psk("private"))) == mc::Status::Ok, "both on one channel");
    check(a.make_channel_text(span(hello), t0 + 6, out) == mc::Status::Ok, "a sends on the channel");
    b.receive(out.bytes, out.len, ev, reply);
    check(ev.what == mc_test::What::ChannelText && same_text(ev, "Alice: one") && !reply.present, "b reads it, with a's name in front");
    check(b.make_channel_text(span(two), t0 + 7, out) == mc::Status::Ok, "b sends on the channel");
    a.receive(out.bytes, out.len, ev, reply);
    check(ev.what == mc_test::What::ChannelText && same_text(ev, "Bob: two"), "a reads b's");

    // A text that fills its blocks exactly, with no zero byte after it, as
    // stock devices send it (docs/VALIDATION.md, 2026-12-16). By the
    // specification author's ruling of 2026-12-18 the text runs to the end
    // of the plaintext, so the node reads all 27 characters and
    // acknowledges them.
    {
        std::uint8_t pt[32], payload[mc::kMaxPacketPayload], frame[mc::kMaxFrameSize];
        std::size_t  payload_len = 0, frame_len = 0;
        std::memset(pt, 'x', sizeof pt);
        pt[0] = 0x01; pt[1] = 0x02; pt[2] = 0x03; pt[3] = 0x6b;     // a time
        pt[4] = 0x00;                                               // flags: plain, attempt 0
        mc::Frame f;
        f.route_type   = static_cast<std::uint8_t>(mc::RouteType::Flood);
        f.payload_type = static_cast<std::uint8_t>(mc::PayloadType::TxtMsg);
        check(mc::pair_enc_encrypt(p.seed("alice").data(), p.pub("bob").data(), mc::identity_hash(p.pub("bob").data()),
                                   mc::identity_hash(p.pub("alice").data()), mc::const_byte_span{ pt, sizeof pt },
                                   mc::byte_span{ payload, sizeof payload }, &payload_len) == mc::Status::Ok, "a 32-byte plaintext with no zero byte encrypts");
        f.payload = mc::const_byte_span{ payload, payload_len };
        check(mc::encode_frame(f, mc::byte_span{ frame, sizeof frame }, &frame_len) == mc::Status::Ok, "and frames");
        b.receive(frame, frame_len, ev, reply);
        check(ev.what == mc_test::What::Text && ev.status == mc::Status::Ok &&
              same_text(ev, "xxxxxxxxxxxxxxxxxxxxxxxxxxx") && reply.present,
              "a text with no zero byte after it is read to the end of the plaintext and acknowledged");
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) { std::fprintf(stderr, "usage: %s <synthetic pack .json>\n", argv[0]); return 2; }
    Pack p;
    std::ifstream in(argv[1]);
    if (!in) { std::fprintf(stderr, "cannot open %s\n", argv[1]); return 2; }
    in >> p.doc;

    receives_the_packs_frames(p);
    plain_ack_is_the_other_answer(p);
    direct_frames_arrive_in_either_form(p);
    reads_the_channels(p);
    learns_a_path_from_the_packs_returns(p);
    builds_the_packs_frames(p);
    two_nodes_converse(p);

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
