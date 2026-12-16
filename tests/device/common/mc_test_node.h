// SPDX-License-Identifier: BSD-3-Clause
//
// tests/device/common/mc_test_node.h
//
// A small MeshCore node for the device tests: enough of one to hold a
// conversation with a real device. It announces itself, takes direct
// messages and acknowledges them, sends direct messages and recognises the
// acknowledgement, exchanges messages on one channel, and logs in to a
// repeater or a room server.
//
// It is test code, not library API. meshy's MeshCore side is a codec and
// the per-packet decisions; the node layer that belongs on top of it is on
// the roadmap and its shape is not decided here. This file exists so that
// the test firmware and a desktop test run the same logic.
//
// Written from the protocol specification and its author's rulings, like
// the library it uses. The parts that are node behaviour, with their
// sources:
//
//   - A direct message that arrived by flood is answered with a PATH
//     return that carries the path the flood took and the ACK inside it,
//     sent by flood, about 200 ms later (section 11.11; ruling R1 on
//     TXT_ACK_DELAY; the author's vector path_return_with_ack_piggyback).
//   - A plain ACK, flood or direct, is also a valid answer (section 11.6),
//     and one of them without extras is the default for a direct message
//     (R4.Q6). Which is sent is the caller's choice here, so that a test
//     can try each.
//   - The ACK's checksum is section 11.5.1's, over the flags byte as it
//     was on the air.
//   - Our own frames are put in the seen table before they are sent
//     (section 19, step 4), and a frame is handled once (section 18).
//   - A stored path to a peer is either unknown or known, and a known path
//     may have no hops (R4.Q4).
//   - Nothing is retried automatically (R4.Q5).
//
// One thing the specification does not settle is left to the caller. A
// direct-routed frame "is delivered locally" when its path "becomes empty
// at the destination" (section 8.2), which reads as a path of relays only;
// the author's two direct vectors carry the destination's own hash as the
// last entry. On receive this node takes both. On send it floods unless
// told to send direct, and then in the form it is told.

#ifndef MESHY_TESTS_DEVICE_MC_TEST_NODE_H
#define MESHY_TESTS_DEVICE_MC_TEST_NODE_H

#include <meshy/meshcore/meshcore.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mc_test {

namespace mc = meshy::meshcore;

inline constexpr std::size_t kMaxContacts = 8;
inline constexpr std::size_t kMaxName     = 23;

struct Contact {
    bool          used       = false;
    std::uint8_t  pubkey[32] = {};
    std::uint8_t  type       = 0;        // mc::AdvertType, 0 when added by hand
    std::uint32_t advert_ts  = 0;        // time in the last ADVERT accepted from it
    // The path a PATH return from this peer gave us: the relays our flood
    // went through, in order. "Not known" is a state of its own.
    bool          has_out_path  = false;
    std::uint8_t  out_path_byte = 0;     // section 6.4: size code and hop count
    std::uint8_t  out_path[mc::kMaxPath] = {};
    // The path of the last flood frame we took from this peer, as it arrived.
    bool          has_in_path  = false;
    std::uint8_t  in_path_byte = 0;
    std::uint8_t  in_path[mc::kMaxPath] = {};
};

// A frame for the caller to transmit.
struct Outgoing {
    bool          present  = false;
    std::uint8_t  bytes[mc::kMaxFrameSize] = {};
    std::size_t   len      = 0;
    std::uint32_t delay_ms = 0;
    const char*   what     = "";
};

enum class What : std::uint8_t {
    Nothing,        // not looked at yet
    NotAFrame,      // decode_frame refused it
    Duplicate,      // seen before
    NotForUs,       // addressed to another node, or a direct frame passing by
    Advert,         // a valid ADVERT; `contact` says whose
    AdvertRefused,  // an ADVERT that did not verify, was not newer, or found the table full
    Text,           // a direct message to us; `text` is valid if `status` is Ok
    Ack,            // an ACK; `ack_matched` says whether it is for the message we are waiting on
    Path,           // a PATH return to us
    ChannelText,    // a message on our channel
    Response,       // a RESPONSE to us that decrypted; `data` is its plaintext
    Undecrypted,    // for us by its hash bytes, and no key we hold opens it
    Other,          // a payload type this node does nothing with
};

struct Event {
    What          what         = What::Nothing;
    mc::Status    status       = mc::Status::Ok;
    std::uint8_t  payload_type = 0;
    std::uint8_t  route_type   = 0;
    std::uint8_t  hop_count    = 0;
    int           contact      = -1;
    bool          new_contact  = false;
    // Text and ChannelText. `text` points into the node and is valid until
    // the next call to receive().
    const std::uint8_t* text      = nullptr;
    std::size_t         text_len  = 0;
    std::uint32_t       timestamp = 0;
    std::uint8_t        txt_type  = 0;
    std::uint8_t        attempt   = 0;
    // Ack and Path.
    std::uint8_t  crc[4]       = {};
    bool          ack_matched  = false;
    bool          path_learned = false;
    // Response.
    const std::uint8_t* data     = nullptr;
    std::size_t         data_len = 0;
};

enum class AckReply : std::uint8_t {
    PathReturn,     // section 11.11: the path the flood took, with the ACK inside
    FloodAck,       // section 11.6: a 4-byte ACK, by flood
};

enum class DirectForm : std::uint8_t {
    RelaysOnly,             // the path as a PATH return gave it
    RelaysThenDestination,  // the same, then the destination's own hash, as the author's vectors have it
};

struct Config {
    AckReply      ack_reply    = AckReply::PathReturn;
    bool          send_direct  = false;                  // false: every frame of ours goes by flood
    DirectForm    direct_form  = DirectForm::RelaysOnly;
    std::uint32_t ack_delay_ms = 200;                    // R1: TXT_ACK_DELAY
};

class Node {
public:
    Config cfg;

    // `name` is what the ADVERT says and what goes in front of a channel
    // message. `type` is an mc::AdvertType.
    mc::Status init(const std::uint8_t seed[32], const char* name, std::uint8_t type) noexcept {
        *this = Node{};
        const std::size_t n = std::strlen(name);
        if (n == 0 || n > kMaxName) return mc::Status::InvalidArgument;
        const mc::Status s = mc::identity_from_seed(seed, id_);
        if (s != mc::Status::Ok) return s;
        std::memcpy(name_, name, n);
        name_len_ = n;
        type_     = type;
        ready_    = true;
        return mc::Status::Ok;
    }

    void clear() noexcept {
        mc::secure_zero(id_.seed, sizeof id_.seed);
        mc::secure_zero(chan_secret_, sizeof chan_secret_);
        mc::secure_zero(pt_, sizeof pt_);
        ready_ = false;
    }

    const std::uint8_t* pubkey() const noexcept { return id_.pubkey; }
    const Contact&      contact(int i) const noexcept { return contacts_[i]; }
    bool                waiting_for_ack() const noexcept { return pending_; }
    const std::uint8_t* pending_crc() const noexcept { return pending_crc_; }

    int find_contact(const std::uint8_t pk[32]) const noexcept {
        for (std::size_t i = 0; i < kMaxContacts; ++i) {
            if (contacts_[i].used && std::memcmp(contacts_[i].pubkey, pk, 32) == 0) return static_cast<int>(i);
        }
        return -1;
    }

    // Add a peer by its public key, for a device whose ADVERT was not heard.
    // Returns its index, or -1 if the key is not a usable one or the table is full.
    int add_contact(const std::uint8_t pk[32], std::uint8_t type = 0) noexcept {
        if (!mc::is_valid_pubkey(pk) || mc::is_small_order_pubkey(pk)) return -1;
        if (std::memcmp(pk, id_.pubkey, 32) == 0) return -1;
        const int have = find_contact(pk);
        if (have >= 0) return have;
        for (std::size_t i = 0; i < kMaxContacts; ++i) {
            if (!contacts_[i].used) {
                contacts_[i] = Contact{};
                contacts_[i].used = true;
                contacts_[i].type = type;
                std::memcpy(contacts_[i].pubkey, pk, 32);
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    // The one channel this node reads and writes, by its key (16 or 32 bytes).
    mc::Status set_channel(mc::const_byte_span psk) noexcept {
        has_channel_ = false;
        mc::Status s = mc::channel_secret_from_psk(psk, chan_secret_);
        if (s == mc::Status::Ok) s = mc::channel_hash_from_psk(psk, chan_hash_);
        has_channel_ = (s == mc::Status::Ok);
        return s;
    }
    bool         has_channel() const noexcept { return has_channel_; }
    std::uint8_t channel_hash() const noexcept { return chan_hash_; }

    // ---- frames this node originates -----------------------------------

    // A signed ADVERT, by flood, with the time given.
    mc::Status make_advert(std::uint32_t now, Outgoing& out) noexcept {
        out = Outgoing{};
        if (!ready_) return mc::Status::InvalidArgument;
        mc::AdvertAppData ad;
        ad.type     = type_;
        ad.has_name = true;
        ad.name     = mc::const_byte_span{ name_, name_len_ };
        std::uint8_t app[mc::kAdvertMaxAppData], payload[mc::kAdvertHeaderSize + mc::kAdvertMaxAppData];
        std::size_t  app_len = 0, payload_len = 0;
        mc::Advert adv;
        std::memcpy(adv.pubkey, id_.pubkey, 32);
        adv.timestamp = now;
        mc::Status s = mc::encode_advert_app_data(ad, mc::byte_span{ app, sizeof app }, &app_len);
        if (s != mc::Status::Ok) return s;
        adv.app_data = mc::const_byte_span{ app, app_len };
        s = mc::sign_advert(id_.seed, adv);
        if (s != mc::Status::Ok) return s;
        s = mc::encode_advert(adv, mc::byte_span{ payload, sizeof payload }, &payload_len);
        if (s != mc::Status::Ok) return s;
        return finish(mc::PayloadType::Advert, mc::const_byte_span{ payload, payload_len }, nullptr, "advert", out);
    }

    // A direct message to a contact. Remembers the ACK it expects.
    mc::Status make_text(int c, mc::const_byte_span text, std::uint32_t now,
                         std::uint8_t attempt, Outgoing& out) noexcept {
        out = Outgoing{};
        if (!ready_ || !valid(c)) return mc::Status::InvalidArgument;
        mc::TxtMsgPlaintext msg;
        msg.timestamp = now;
        msg.txt_type  = static_cast<std::uint8_t>(mc::TxtType::Plain);
        msg.attempt   = attempt;
        msg.body      = text;
        std::uint8_t pt[mc::kTxtMsgMaxPlaintext], payload[mc::kMaxPacketPayload], crc[4];
        std::size_t  pt_len = 0, payload_len = 0;
        mc::Status s = mc::encode_txt_msg_plaintext(msg, mc::byte_span{ pt, sizeof pt }, &pt_len);
        if (s == mc::Status::Ok) {
            s = mc::pair_enc_encrypt(id_.seed, contacts_[c].pubkey, mc::identity_hash(contacts_[c].pubkey),
                                     mc::identity_hash(id_.pubkey), mc::const_byte_span{ pt, pt_len },
                                     mc::byte_span{ payload, sizeof payload }, &payload_len);
        }
        if (s == mc::Status::Ok) {
            s = mc::compute_ack_crc_txt_plain(now, mc::txt_wire_flags(msg.txt_type, attempt), text, id_.pubkey, crc);
        }
        mc::secure_zero(pt, sizeof pt);
        if (s != mc::Status::Ok) return s;
        s = finish(mc::PayloadType::TxtMsg, mc::const_byte_span{ payload, payload_len }, &contacts_[c], "text", out);
        if (s == mc::Status::Ok) {
            pending_ = true;
            std::memcpy(pending_crc_, crc, 4);
        }
        return s;
    }

    // A message on the channel. The text goes out as "name: text", the
    // form the author's channel vector notes.
    mc::Status make_channel_text(mc::const_byte_span text, std::uint32_t now, Outgoing& out) noexcept {
        out = Outgoing{};
        if (!ready_ || !has_channel_) return mc::Status::InvalidArgument;
        std::uint8_t body[mc::kTxtMsgMaxPlaintext];
        if (name_len_ + 2 + text.size > sizeof body) return mc::Status::BufferTooSmall;
        std::memcpy(body, name_, name_len_);
        body[name_len_] = ':';
        body[name_len_ + 1] = ' ';
        if (text.size != 0) std::memcpy(body + name_len_ + 2, text.data, text.size);
        mc::TxtMsgPlaintext msg;
        msg.timestamp = now;
        msg.txt_type  = static_cast<std::uint8_t>(mc::TxtType::Plain);
        msg.body      = mc::const_byte_span{ body, name_len_ + 2 + text.size };
        std::uint8_t pt[mc::kTxtMsgMaxPlaintext], payload[mc::kMaxPacketPayload];
        std::size_t  pt_len = 0, payload_len = 0;
        mc::Status s = mc::encode_txt_msg_plaintext(msg, mc::byte_span{ pt, sizeof pt }, &pt_len);
        if (s == mc::Status::Ok) {
            s = mc::chan_enc_encrypt(chan_secret_, chan_hash_, mc::const_byte_span{ pt, pt_len },
                                     mc::byte_span{ payload, sizeof payload }, &payload_len);
        }
        mc::secure_zero(pt, sizeof pt);
        if (s != mc::Status::Ok) return s;
        return finish(mc::PayloadType::GrpTxt, mc::const_byte_span{ payload, payload_len }, nullptr, "channel_text", out);
    }

    // A PATH return with nothing inside it: the path the last flood frame
    // from this contact took, the 0xFF marker, and four bytes the caller
    // draws at random (section 11.11).
    mc::Status make_path_return(int c, const std::uint8_t random4[4], Outgoing& out) noexcept {
        out = Outgoing{};
        if (!ready_ || !valid(c) || !contacts_[c].has_in_path || random4 == nullptr) return mc::Status::InvalidArgument;
        const Contact& k = contacts_[c];
        const std::size_t n = path_bytes(k.in_path_byte);
        return path_return(k, k.in_path_byte, mc::const_byte_span{ k.in_path, n }, 0xFFu,
                           mc::const_byte_span{ random4, 4 }, nullptr, "path_return", out);
    }

    // A login to a repeater, or to a room server.
    mc::Status make_login(int c, mc::const_byte_span password, std::uint32_t now, bool room, Outgoing& out) noexcept {
        out = Outgoing{};
        if (!ready_ || !valid(c)) return mc::Status::InvalidArgument;
        std::uint8_t pt[64], payload[mc::kMaxPacketPayload];
        std::size_t  pt_len = 0, payload_len = 0;
        mc::Status s;
        if (room) {
            mc::AnonReqRoomLoginPlaintext p;
            p.timestamp = now;
            p.password  = password;
            s = mc::encode_anon_req_room_login(p, mc::byte_span{ pt, sizeof pt }, &pt_len);
        } else {
            mc::AnonReqRepeaterLoginPlaintext p;
            p.timestamp = now;
            p.password  = password;
            s = mc::encode_anon_req_repeater_login(p, mc::byte_span{ pt, sizeof pt }, &pt_len);
        }
        if (s == mc::Status::Ok) {
            s = mc::anon_enc_encrypt(id_.seed, id_.pubkey, contacts_[c].pubkey, mc::identity_hash(contacts_[c].pubkey),
                                     mc::const_byte_span{ pt, pt_len }, mc::byte_span{ payload, sizeof payload }, &payload_len);
        }
        mc::secure_zero(pt, sizeof pt);
        if (s != mc::Status::Ok) return s;
        return finish(mc::PayloadType::AnonReq, mc::const_byte_span{ payload, payload_len }, &contacts_[c], "login", out);
    }

    // ---- a frame from the radio ------------------------------------------

    // Looks at one received frame, in the order of section 18. `ev` says
    // what it was. `reply` holds a frame to send in answer, if there is one.
    void receive(const std::uint8_t* raw, std::size_t len, Event& ev, Outgoing& reply) noexcept {
        ev    = Event{};
        reply = Outgoing{};
        if (!ready_ || raw == nullptr) { ev.what = What::NotAFrame; ev.status = mc::Status::InvalidArgument; return; }

        mc::Frame f;
        ev.status = mc::decode_frame(mc::const_byte_span{ raw, len }, f);                    // step 1
        if (ev.status != mc::Status::Ok) { ev.what = What::NotAFrame; return; }
        ev.payload_type = f.payload_type;
        ev.route_type   = f.route_type;
        ev.hop_count    = is(f, mc::PayloadType::Trace) ? 0 : mc::hop_count_from_path_byte(f.path_length_byte);

        std::uint8_t h[8];
        if (mc::packet_hash(f, h) != mc::Status::Ok) { ev.what = What::NotAFrame; ev.status = mc::Status::BackendNotAvailable; return; }
        if (is(f, mc::PayloadType::Trace)) { ev.what = What::Other; return; }                 // step 3: not a relay, not a trace target

        // Steps 4 and 5. This node relays nothing. A direct frame is for it
        // when no hops are left, or when the one hop left is itself.
        const mc::DirectRouteRole role = mc::direct_route_role(f, id_.pubkey);
        if (role == mc::DirectRouteRole::Drop) { ev.what = What::Other; return; }
        if (role == mc::DirectRouteRole::Relay || role == mc::DirectRouteRole::OffPath) {
            if (mc::is_direct_ack_early_delivery(f)) {                                        // R1.E1: before and regardless of dedup
                take_ack(f.payload, ev);
                if (role == mc::DirectRouteRole::Relay) mc::mark_seen(f, h, seen_, acks_);
                return;
            }
            const bool last_hop_is_us = role == mc::DirectRouteRole::Relay && ev.hop_count == 1;
            if (!last_hop_is_us) { ev.what = What::NotForUs; return; }
        }

        if (!mc::matches_any_transport_scope(f, nullptr, 0)) { ev.what = What::NotForUs; return; }   // step 6: no scope is ours
        if (mc::already_seen(f, h, seen_, acks_)) { ev.what = What::Duplicate; return; }      // step 7
        mc::mark_seen(f, h, seen_, acks_);                                                    // step 9

        switch (static_cast<mc::PayloadType>(f.payload_type)) {
            case mc::PayloadType::Advert:   take_advert(f, ev); break;
            case mc::PayloadType::TxtMsg:   take_text(f, ev, reply); break;
            case mc::PayloadType::Ack:      take_ack(f.payload, ev); break;
            case mc::PayloadType::Path:     take_path(f, ev); break;
            case mc::PayloadType::GrpTxt:   take_channel_text(f, ev); break;
            case mc::PayloadType::Response: take_response(f, ev); break;
            default:                        ev.what = What::Other; break;
        }
    }

private:
    static bool is(const mc::Frame& f, mc::PayloadType t) noexcept {
        return f.payload_type == static_cast<std::uint8_t>(t);
    }
    bool valid(int c) const noexcept {
        return c >= 0 && static_cast<std::size_t>(c) < kMaxContacts && contacts_[c].used;
    }
    static std::size_t path_bytes(std::uint8_t path_byte) noexcept {
        return static_cast<std::size_t>(mc::hop_count_from_path_byte(path_byte)) *
               mc::hash_size_for_code(mc::size_code_from_path_byte(path_byte));
    }

    // Wrap a payload in a frame, routed as the configuration says, and put
    // it in the seen table before it goes out (section 19, step 4).
    mc::Status finish(mc::PayloadType type, mc::const_byte_span payload, const Contact* to,
                      const char* what, Outgoing& out) noexcept {
        mc::Frame f;
        f.payload_type = static_cast<std::uint8_t>(type);
        f.payload      = payload;
        f.route_type   = static_cast<std::uint8_t>(mc::RouteType::Flood);
        std::uint8_t path[mc::kMaxPath];
        if (to != nullptr && cfg.send_direct && to->has_out_path) {
            const std::uint8_t code = mc::size_code_from_path_byte(to->out_path_byte);
            const std::size_t  hs   = mc::hash_size_for_code(code);
            std::uint8_t       hops = mc::hop_count_from_path_byte(to->out_path_byte);
            std::size_t        n    = static_cast<std::size_t>(hops) * hs;
            std::memcpy(path, to->out_path, n);
            if (cfg.direct_form == DirectForm::RelaysThenDestination) {
                if (n + hs > mc::kMaxPath || hops >= mc::kMaxHopCount) return mc::Status::PathTooLong;
                std::memcpy(path + n, to->pubkey, hs);
                n += hs;
                ++hops;
            }
            f.route_type       = static_cast<std::uint8_t>(mc::RouteType::Direct);
            f.path_length_byte = mc::pack_path_length_byte(hops, code);
            f.path             = mc::const_byte_span{ path, n };
        }
        const mc::Status s = mc::encode_frame(f, mc::byte_span{ out.bytes, sizeof out.bytes }, &out.len);
        if (s != mc::Status::Ok) { out = Outgoing{}; return s; }
        mc::Frame back;
        std::uint8_t h[8];
        if (mc::decode_frame(mc::const_byte_span{ out.bytes, out.len }, back) != mc::Status::Ok ||
            mc::packet_hash(back, h) != mc::Status::Ok) {
            out = Outgoing{};
            return mc::Status::InvalidArgument;
        }
        mc::mark_seen(back, h, seen_, acks_);
        out.present = true;
        out.what    = what;
        return mc::Status::Ok;
    }

    mc::Status path_return(const Contact& to, std::uint8_t path_byte, mc::const_byte_span path,
                           std::uint8_t extra_type, mc::const_byte_span extra, const Contact* route,
                           const char* what, Outgoing& out) noexcept {
        mc::PathReturnPlaintext p;
        p.path_length_byte = path_byte;
        p.path             = path;
        p.extra_type       = extra_type;
        p.extra_data       = extra;
        std::uint8_t pt[mc::kPathReturnMaxPlaintext + 16], payload[mc::kMaxPacketPayload];
        std::size_t  pt_len = 0, payload_len = 0;
        mc::Status s = mc::encode_path_return_plaintext(p, mc::byte_span{ pt, sizeof pt }, &pt_len);
        if (s == mc::Status::Ok) {
            s = mc::pair_enc_encrypt(id_.seed, to.pubkey, mc::identity_hash(to.pubkey), mc::identity_hash(id_.pubkey),
                                     mc::const_byte_span{ pt, pt_len }, mc::byte_span{ payload, sizeof payload }, &payload_len);
        }
        if (s != mc::Status::Ok) return s;
        return finish(mc::PayloadType::Path, mc::const_byte_span{ payload, payload_len }, route, what, out);
    }

    mc::Status plain_ack(const std::uint8_t crc[4], const Contact* route, Outgoing& out) noexcept {
        std::uint8_t ack[mc::kAckPayloadMaxBytes];
        std::size_t  ack_len = 0;
        const mc::Status s = mc::build_ack_payload(crc, mc::byte_span{ ack, sizeof ack }, &ack_len);
        if (s != mc::Status::Ok) return s;
        return finish(mc::PayloadType::Ack, mc::const_byte_span{ ack, ack_len }, route, "ack", out);
    }

    // Open a PAIR-ENC payload addressed to us with each contact whose hash
    // byte is the sender's, until one fits (section 21, on hash collisions).
    int open_pair(const mc::Frame& f, std::size_t& pt_len, mc::Status& why) noexcept {
        mc::PairEncEnvelope env;
        why = mc::decode_pair_enc_envelope(f.payload, env);
        if (why != mc::Status::Ok) return -2;
        if (env.dest_hash != mc::identity_hash(id_.pubkey)) return -3;
        why = mc::Status::MacMismatch;
        for (std::size_t i = 0; i < kMaxContacts; ++i) {
            if (!contacts_[i].used || mc::identity_hash(contacts_[i].pubkey) != env.src_hash) continue;
            const mc::Status s = mc::pair_enc_decrypt(id_.seed, contacts_[i].pubkey, f.payload,
                                                      mc::byte_span{ pt_, sizeof pt_ }, &pt_len);
            if (s == mc::Status::Ok) { why = s; return static_cast<int>(i); }
            why = s;
        }
        return -1;
    }

    void take_advert(const mc::Frame& f, Event& ev) noexcept {
        ev.what = What::AdvertRefused;
        mc::Advert adv;
        ev.status = mc::decode_advert(f.payload, adv);
        if (ev.status != mc::Status::Ok) return;
        if (!mc::verify_advert(adv)) { ev.status = mc::Status::SignatureInvalid; return; }
        mc::AdvertAppData ad;
        ev.status = mc::decode_advert_app_data(adv.app_data, ad);
        if (ev.status != mc::Status::Ok) return;
        if (std::memcmp(adv.pubkey, id_.pubkey, 32) == 0) { ev.status = mc::Status::InvalidArgument; return; }
        int c = find_contact(adv.pubkey);
        if (c >= 0 && contacts_[c].advert_ts != 0 && adv.timestamp <= contacts_[c].advert_ts) {
            ev.contact = c;
            ev.status  = mc::Status::DropAsDuplicate;       // section 11.7: strictly newer, or not at all
            return;
        }
        if (c < 0) {
            c = add_contact(adv.pubkey, ad.type);
            if (c < 0) { ev.status = mc::Status::BufferTooSmall; return; }
            ev.new_contact = true;
        }
        contacts_[c].type      = ad.type;
        contacts_[c].advert_ts = adv.timestamp;
        ev.what      = What::Advert;
        ev.contact   = c;
        ev.timestamp = adv.timestamp;
    }

    void take_text(const mc::Frame& f, Event& ev, Outgoing& reply) noexcept {
        std::size_t pt_len = 0;
        const int c = open_pair(f, pt_len, ev.status);
        if (c == -3) { ev.what = What::NotForUs; ev.status = mc::Status::Ok; return; }
        if (c < 0) { ev.what = What::Undecrypted; return; }
        ev.what    = What::Text;
        ev.contact = c;
        mc::TxtMsgPlaintext msg;
        ev.status = mc::decode_txt_msg_plaintext(mc::const_byte_span{ pt_, pt_len }, msg);
        if (ev.status != mc::Status::Ok) return;             // it was for us and it is not a text we can read: no ACK
        ev.text      = msg.body.data;
        ev.text_len  = msg.body.size;
        ev.timestamp = msg.timestamp;
        ev.txt_type  = msg.txt_type;
        ev.attempt   = msg.attempt;

        // Section 11.5.1. The checksum is over the flags byte as it arrived.
        if (msg.txt_type == static_cast<std::uint8_t>(mc::TxtType::SignedPlain)) {
            ev.status = mc::compute_ack_crc_txt_signed(msg.timestamp, msg.flags, msg.sender_prefix, msg.body, id_.pubkey, ev.crc);
        } else {
            ev.status = mc::compute_ack_crc_txt_plain(msg.timestamp, msg.flags, msg.body, contacts_[c].pubkey, ev.crc);
        }
        if (ev.status != mc::Status::Ok) return;

        Contact& k = contacts_[c];
        const bool by_flood = mc::is_flood(static_cast<mc::RouteType>(f.route_type));
        mc::Status rs;
        if (by_flood) {
            k.has_in_path  = true;
            k.in_path_byte = f.path_length_byte;
            if (f.path.size != 0) std::memcpy(k.in_path, f.path.data, f.path.size);
            if (cfg.ack_reply == AckReply::PathReturn) {
                rs = path_return(k, f.path_length_byte, f.path, static_cast<std::uint8_t>(mc::PayloadType::Ack),
                                 mc::const_byte_span{ ev.crc, 4 }, nullptr, "path_return_with_ack", reply);
            } else {
                rs = plain_ack(ev.crc, nullptr, reply);
            }
        } else {
            rs = plain_ack(ev.crc, &k, reply);
        }
        if (rs == mc::Status::Ok) reply.delay_ms = cfg.ack_delay_ms;
        else ev.status = rs;
    }

    void take_ack(mc::const_byte_span payload, Event& ev) noexcept {
        ev.what = What::Ack;
        mc::AckDecoded a;
        ev.status = mc::decode_ack_lenient(payload, a);
        if (ev.status != mc::Status::Ok) return;
        std::memcpy(ev.crc, a.crc, 4);
        match_ack(ev);
    }

    void match_ack(Event& ev) noexcept {
        if (pending_ && std::memcmp(ev.crc, pending_crc_, 4) == 0) {
            ev.ack_matched = true;
            pending_ = false;
        }
    }

    void take_path(const mc::Frame& f, Event& ev) noexcept {
        std::size_t pt_len = 0;
        const int c = open_pair(f, pt_len, ev.status);
        if (c == -3) { ev.what = What::NotForUs; ev.status = mc::Status::Ok; return; }
        if (c < 0) { ev.what = What::Undecrypted; return; }
        ev.what    = What::Path;
        ev.contact = c;
        mc::PathReturnPlaintext p;
        ev.status = mc::decode_path_return_plaintext(mc::const_byte_span{ pt_, pt_len }, p);
        if (ev.status != mc::Status::Ok) return;
        Contact& k = contacts_[c];
        k.has_out_path  = true;                              // the relays our flood went through
        k.out_path_byte = p.path_length_byte;
        if (p.path.size != 0) std::memcpy(k.out_path, p.path.data, p.path.size);
        ev.path_learned = true;
        ev.hop_count    = mc::hop_count_from_path_byte(p.path_length_byte);
        if (mc::path_extra_type_masked(p.extra_type) == static_cast<std::uint8_t>(mc::PayloadType::Ack) &&
            p.extra_data.size >= 4) {
            std::memcpy(ev.crc, p.extra_data.data, 4);
            match_ack(ev);
        }
    }

    void take_channel_text(const mc::Frame& f, Event& ev) noexcept {
        ev.what = What::Undecrypted;
        mc::ChanEncEnvelope env;
        ev.status = mc::decode_chan_enc_envelope(f.payload, env);
        if (ev.status != mc::Status::Ok) return;
        if (!has_channel_ || env.channel_hash != chan_hash_) { ev.what = What::NotForUs; return; }
        std::size_t pt_len = 0;
        ev.status = mc::chan_enc_decrypt(chan_secret_, f.payload, mc::byte_span{ pt_, sizeof pt_ }, &pt_len);
        if (ev.status != mc::Status::Ok) return;
        ev.what = What::ChannelText;
        mc::TxtMsgPlaintext msg;
        ev.status = mc::decode_txt_msg_plaintext(mc::const_byte_span{ pt_, pt_len }, msg);
        if (ev.status != mc::Status::Ok) return;
        ev.text      = msg.body.data;
        ev.text_len  = msg.body.size;
        ev.timestamp = msg.timestamp;
        ev.txt_type  = msg.txt_type;
    }

    void take_response(const mc::Frame& f, Event& ev) noexcept {
        std::size_t pt_len = 0;
        const int c = open_pair(f, pt_len, ev.status);
        if (c == -3) { ev.what = What::NotForUs; ev.status = mc::Status::Ok; return; }
        if (c < 0) { ev.what = What::Undecrypted; return; }
        ev.what     = What::Response;
        ev.contact  = c;
        ev.data     = pt_;
        ev.data_len = pt_len;
    }

    bool                ready_ = false;
    mc::Identity        id_{};
    std::uint8_t        name_[kMaxName + 1] = {};
    std::size_t         name_len_ = 0;
    std::uint8_t        type_ = 0;
    Contact             contacts_[kMaxContacts];
    bool                has_channel_ = false;
    std::uint8_t        chan_secret_[32] = {};
    std::uint8_t        chan_hash_ = 0;
    mc::PacketHashDedup seen_;
    mc::AckCrcDedup     acks_;
    bool                pending_ = false;
    std::uint8_t        pending_crc_[4] = {};
    std::uint8_t        pt_[mc::kMaxPacketPayload] = {};     // the last plaintext opened; events point into it
};

}  // namespace mc_test

#endif  // MESHY_TESTS_DEVICE_MC_TEST_NODE_H
