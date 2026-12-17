// SPDX-License-Identifier: BSD-3-Clause
//
// tools/meshcore/mc_inspect/mc_inspect.cpp
//
// mc-inspect: runs MeshCore frames through meshy-meshcore and reports, as
// one JSON object per input line, everything the library can say about
// them.  It is the C++ half of the meshy-meshcore-sdr test instrument: a parent
// process (tools/meshcore/meshy_meshcore_sdr) feeds it frames demodulated from real radio
// signals and compares its view with an independent reference parser.
//
// Protocol (stdin -> stdout, one line in, one JSON line out, flushed):
//
//   channel        NAME PSK_HEX         16- or 32-byte channel PSK (§12)
//   channel_public [NAME]               the public channel's key, built in
//                                       (hash 0x11; NAME defaults to #Public)
//   identity  NAME SEED_HEX [PUB_HEX]   own Ed25519 seed (§4); PUB_HEX is
//                                       needed only when the backend has no
//                                       Ed25519 (stock mbedTLS)
//   contact   NAME PUBKEY_HEX           known peer public key
//   scope     NAME KEY_HEX              16-byte transport key (§10)
//   scopename NAME NAME_HEX             public scope, key = SHA-256(name)[0..16]
//   frame     ID FRAME_HEX              decode one on-air frame
//   reset                               forget dedup state, learned contacts and
//                                       advert timestamps (configured keys stay)
//   version                             library version, backend, Ed25519 support
//   quit                                exit 0
//
// Empty lines and lines starting with '#' produce no output; every other
// line produces exactly one JSON object.  NAME and ID tokens are 1..64 of
// [A-Za-z0-9._:@#+-] and are echoed back; hex arguments are never echoed,
// and no secret (PSK, seed, shared secret) is written to stdout or stderr.
// Malformed input of any kind produces {"type":"error",...} and the program
// carries on.  Exit status: 0 on EOF or `quit`.

#include <meshy/meshcore/meshcore.h>

#include "json_writer.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifndef MC_INSPECT_BACKEND_NAME
#define MC_INSPECT_BACKEND_NAME "unknown"
#endif

namespace {

using namespace meshy::meshcore;

// ===========================================================================
// Key tables
// ===========================================================================

constexpr std::size_t kMaxChannels   = 64;
constexpr std::size_t kMaxIdentities = 16;
constexpr std::size_t kMaxContacts   = 4096;
constexpr std::size_t kMaxScopes     = 32;
constexpr std::size_t kMaxPairTrials = 256;   // CPU bound per frame
constexpr std::size_t kMaxLine       = 4096;

struct ChannelKey {
    std::string  name;
    std::uint8_t secret[32];
    std::uint8_t hash;
};
struct IdentityKey {
    std::string  name;
    std::uint8_t seed[32];
    std::uint8_t pubkey[32];
};
struct ContactKey {
    std::string  name;
    std::uint8_t pubkey[32];
    bool         learned;      // from a validly signed advert or ANON_REQ
};
struct ScopeKey {
    std::string  name;
    std::uint8_t key[16];
};

struct State {
    std::vector<ChannelKey>  channels;
    std::vector<IdentityKey> identities;
    std::vector<ContactKey>  contacts;
    std::vector<ScopeKey>    scopes;
    PacketHashDedup          seen_hashes;
    AckCrcDedup              seen_acks;
    AdvertMonotonicityTable<1024> advert_ts;
    bool                     ed25519 = false;

    void wipe() noexcept {
        for (auto& c : channels)   secure_zero(c.secret, sizeof c.secret);
        for (auto& i : identities) secure_zero(i.seed, sizeof i.seed);
        for (auto& s : scopes)     secure_zero(s.key, sizeof s.key);
    }
};

// ===========================================================================
// Small helpers
// ===========================================================================

const char* route_name(std::uint8_t rt) noexcept {
    switch (rt & 3u) {
        case 0: return "TRANSPORT_FLOOD";
        case 1: return "FLOOD";
        case 2: return "DIRECT";
        default: return "TRANSPORT_DIRECT";
    }
}

const char* payload_name(std::uint8_t pt) noexcept {
    switch (pt) {
        case 0x00: return "REQ";
        case 0x01: return "RESPONSE";
        case 0x02: return "TXT_MSG";
        case 0x03: return "ACK";
        case 0x04: return "ADVERT";
        case 0x05: return "GRP_TXT";
        case 0x06: return "GRP_DATA";
        case 0x07: return "ANON_REQ";
        case 0x08: return "PATH";
        case 0x09: return "TRACE";
        case 0x0A: return "MULTIPART";
        case 0x0B: return "CONTROL";
        case 0x0F: return "RAW_CUSTOM";
        default:   return "RESERVED";
    }
}

const char* advert_type_name(std::uint8_t t) noexcept {
    switch (t) {
        case 0: return "NONE";
        case 1: return "CHAT";
        case 2: return "REPEATER";
        case 3: return "ROOM_SERVER";
        case 4: return "SENSOR";
        default: return "RESERVED";
    }
}

bool valid_name(const std::string& s) noexcept {
    if (s.empty() || s.size() > 64) return false;
    for (char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                        c == ':' || c == '@' || c == '#' || c == '+' || c == '-';
        if (!ok) return false;
    }
    return true;
}

// Decode a hex token into `out` (capacity `cap`).  Returns false on any
// non-hex character, odd length or overflow.  Never logs the token.
bool parse_hex(const std::string& tok, std::uint8_t* out, std::size_t cap,
               std::size_t& n_out) noexcept {
    if ((tok.size() & 1u) != 0u || tok.size() / 2 > cap) return false;
    std::size_t written = 0;
    const Status s = hex_decode(
        const_byte_span{ reinterpret_cast<const std::uint8_t*>(tok.data()), tok.size() },
        byte_span{ out, cap }, &written);
    if (s != Status::Ok) return false;
    n_out = written;
    return true;
}

// Fixed-point decimal from an integer scaled by 1e6 (lat/lon, §13).
std::string e6_decimal(std::int32_t v) {
    const std::int64_t x = v;
    const std::int64_t a = x < 0 ? -x : x;
    char buf[32];
    std::snprintf(buf, sizeof buf, "%s%lld.%06lld", x < 0 ? "-" : "",
                  static_cast<long long>(a / 1000000), static_cast<long long>(a % 1000000));
    return buf;
}

// Signed SNR x4 byte as a dB decimal with two places (exact: quarters).
std::string snr_x4_decimal(std::int8_t v) {
    const int x = v;
    const int a = x < 0 ? -x : x;
    char buf[16];
    std::snprintf(buf, sizeof buf, "%s%d.%02d", x < 0 ? "-" : "", a / 4, (a % 4) * 25);
    return buf;
}

// Emit `bytes` as "<key>_hex" plus "<key>" (text, or null when the bytes
// are not valid UTF-8).
void emit_text(mci::JsonWriter& j, const char* hex_key, const char* text_key,
               const_byte_span bytes) {
    j.key(hex_key);
    j.hex(bytes.data, bytes.size);
    j.key(text_key);
    if (bytes.size == 0) {
        j.str("");
    } else if (mci::utf8_valid(bytes.data, bytes.size)) {
        j.utf8(bytes.data, bytes.size);
    } else {
        j.null();
    }
}

struct StatusLog {
    std::vector<std::pair<const char*, Status>> entries;
    Status add(const char* step, Status s) { entries.emplace_back(step, s); return s; }
    void emit(mci::JsonWriter& j) const {
        j.key("statuses");
        j.begin_array();
        for (const auto& e : entries) {
            j.begin_object();
            j.key("step");   j.str(e.first);
            j.key("status"); j.str(to_string(e.second));
            j.end_object();
        }
        j.end_array();
    }
};

const ContactKey* find_contact(const State& st, const std::uint8_t pk[32]) {
    for (const auto& c : st.contacts) {
        if (std::memcmp(c.pubkey, pk, 32) == 0) return &c;
    }
    return nullptr;
}

std::string learned_name(const char* prefix, const std::uint8_t pk[32]) {
    char buf[48];
    std::snprintf(buf, sizeof buf, "%s:%02x%02x%02x%02x", prefix, pk[0], pk[1], pk[2], pk[3]);
    return buf;
}

// Returns true if a learned contact was added.
bool learn_contact(State& st, const char* prefix, const std::uint8_t pk[32]) {
    if (find_contact(st, pk) != nullptr) return false;
    for (const auto& id : st.identities) {
        if (std::memcmp(id.pubkey, pk, 32) == 0) return false;
    }
    if (st.contacts.size() >= kMaxContacts) return false;
    ContactKey c;
    c.name = learned_name(prefix, pk);
    std::memcpy(c.pubkey, pk, 32);
    c.learned = true;
    st.contacts.push_back(c);
    return true;
}

// ===========================================================================
// Per-payload decoders.  Each writes the members of the "payload" object.
// ===========================================================================

void decode_txt_plaintext_fields(mci::JsonWriter& j, StatusLog& log,
                                 const_byte_span pt, const std::uint8_t sender_pk[32],
                                 const std::uint8_t receiver_pk[32], bool with_ack) {
    TxtMsgPlaintext t;
    const Status s = log.add("decode_txt_msg_plaintext", decode_txt_msg_plaintext(pt, t));
    j.key("plaintext_status"); j.str(to_string(s));
    if (s != Status::Ok) return;
    const std::uint8_t flags = t.flags;   // as received: what the ACK CRC covers
    j.key("timestamp");        j.u64(t.timestamp);
    j.key("flags_hex");        j.hex(&flags, 1);
    j.key("txt_type");         j.u64(t.txt_type);
    j.key("attempt");          j.u64(t.attempt);
    j.key("extended_attempt"); j.boolean(t.extended_attempt);
    if (t.txt_type == static_cast<std::uint8_t>(TxtType::SignedPlain)) {
        j.key("sender_prefix_hex"); j.hex(t.sender_prefix, 4);
    }
    emit_text(j, "body_hex", "body", t.body);
    if (!with_ack) return;
    std::uint8_t crc[4] = {};
    Status cs;
    if (t.txt_type == static_cast<std::uint8_t>(TxtType::SignedPlain)) {
        cs = log.add("ack_crc_txt_signed",
                     compute_ack_crc_txt_signed(t.timestamp, flags, t.sender_prefix, t.body,
                                                receiver_pk, crc));
    } else {
        cs = log.add("ack_crc_txt_plain",
                     compute_ack_crc_txt_plain(t.timestamp, flags, t.body, sender_pk, crc));
    }
    j.key("expected_ack_crc_hex");
    if (cs == Status::Ok) j.hex(crc, 4); else j.null();
}

void decode_path_fields(mci::JsonWriter& j, StatusLog& log, const_byte_span pt) {
    PathReturnPlaintext p;
    const Status s = log.add("decode_path_return_plaintext", decode_path_return_plaintext(pt, p));
    j.key("plaintext_status"); j.str(to_string(s));
    if (s != Status::Ok) return;
    const std::uint8_t masked = path_extra_type_masked(p.extra_type);
    j.key("path_length_byte");   j.u64(p.path_length_byte);
    j.key("hop_count");          j.u64(hop_count_from_path_byte(p.path_length_byte));
    j.key("hash_size");          j.u64(hash_size_for_code(size_code_from_path_byte(p.path_length_byte)));
    j.key("path_hex");           j.hex(p.path.data, p.path.size);
    j.key("extra_type");         j.u64(p.extra_type);
    j.key("extra_type_masked");  j.u64(masked);
    j.key("extra_type_name");    j.str(payload_name(masked));
    j.key("extra_is_dummy");     j.boolean(path_extra_is_dummy(p.extra_type));
    j.key("extra_data_padded_hex"); j.hex(p.extra_data.data, p.extra_data.size);
    // ACK and the 0xFF dummy both carry exactly 4 meaningful bytes (§11.11);
    // the rest of extra_data is AES padding.
    const bool four = (masked == static_cast<std::uint8_t>(PayloadType::Ack) ||
                       path_extra_is_dummy(p.extra_type)) && p.extra_data.size >= 4;
    j.key("extra_data_hex");
    if (four) j.hex(p.extra_data.data, 4); else j.hex(p.extra_data.data, p.extra_data.size);
    if (masked == static_cast<std::uint8_t>(PayloadType::Ack) && p.extra_data.size >= 4) {
        j.key("ack_crc_hex"); j.hex(p.extra_data.data, 4);
    }
}

void decode_req_fields(mci::JsonWriter& j, StatusLog& log, const_byte_span pt,
                       const std::uint8_t sender_pk[32]) {
    if (pt.size < 4) return;
    j.key("timestamp"); j.u64(load_le_u32(pt.data));
    if (pt.size >= 5) { j.key("req_type"); j.u64(pt.data[4]); }
    j.key("req_data_hex"); j.hex(pt.data + 4, pt.size - 4);
    if (pt.size >= 5 && pt.data[4] == kReqTypeKeepAlive) {
        KeepAliveReqPlaintext ka;
        const Status s = log.add("decode_keepalive_req_plaintext",
                                 decode_keepalive_req_plaintext(pt, ka));
        j.key("keepalive");
        j.begin_object();
        j.key("status"); j.str(to_string(s));
        if (s == Status::Ok) {
            j.key("sync_since"); j.u64(ka.sync_since);
            std::uint8_t crc[4] = {};
            const Status cs = log.add("ack_crc_keepalive",
                compute_ack_crc_keepalive(const_byte_span{ pt.data, kKeepAliveReqPlaintextSize },
                                          sender_pk, crc));
            j.key("expected_ack_crc_hex");
            if (cs == Status::Ok) j.hex(crc, 4); else j.null();
        }
        j.end_object();
    }
}

void payload_pair_enc(mci::JsonWriter& j, StatusLog& log, State& st, const Frame& f) {
    PairEncEnvelope env;
    const Status es = log.add("decode_pair_enc_envelope", decode_pair_enc_envelope(f.payload, env));
    j.key("envelope_status"); j.str(to_string(es));
    if (es != Status::Ok) return;
    j.key("dest_hash");      j.u64(env.dest_hash);
    j.key("src_hash");       j.u64(env.src_hash);
    j.key("mac_hex");        j.hex(env.mac, 2);
    j.key("ciphertext_len"); j.u64(env.ciphertext.size);

    // Candidate senders: configured contacts plus own identities (two
    // identities configured in one session may talk to each other).
    std::vector<std::pair<std::string, const std::uint8_t*>> peers;
    for (const auto& c : st.contacts) {
        if (c.pubkey[0] == env.src_hash) peers.emplace_back(c.name, c.pubkey);
    }
    for (const auto& i : st.identities) {
        if (i.pubkey[0] == env.src_hash) peers.emplace_back(i.name, i.pubkey);
    }

    std::uint8_t pt[kMaxPacketPayload];
    std::size_t  pt_len = 0;
    const IdentityKey* me = nullptr;
    const std::uint8_t* sender = nullptr;
    std::string sender_name;
    std::size_t trials = 0;
    bool capped = false;
    j.key("attempts");
    j.begin_array();
    for (const auto& id : st.identities) {
        if (id.pubkey[0] != env.dest_hash) continue;
        for (const auto& p : peers) {
            if (trials >= kMaxPairTrials) { capped = true; break; }
            ++trials;
            const Status s = log.add("pair_enc_decrypt",
                pair_enc_decrypt(id.seed, p.second, f.payload, byte_span{ pt, sizeof pt }, &pt_len));
            j.begin_object();
            j.key("identity"); j.str(id.name);
            j.key("peer");     j.str(p.first);
            j.key("status");   j.str(to_string(s));
            j.end_object();
            if (s == Status::Ok) { me = &id; sender = p.second; sender_name = p.first; break; }
        }
        if (me != nullptr || capped) break;
    }
    // The other end.  ECDH gives the same secret from either side, so a
    // frame that one of our identities SENT opens with that identity's
    // seed and the addressee's public key, when the addressee is a known
    // contact.  (An addressee that is itself a configured identity was
    // covered above.)  "identity" stays the addressee and "peer" the
    // sender in what is reported, whichever side opened the frame.
    const std::uint8_t* receiver_pk = me != nullptr ? me->pubkey : nullptr;
    std::string receiver_name = me != nullptr ? me->name : std::string();
    bool as_sender = false;
    if (me == nullptr && !capped) {
        for (const auto& id : st.identities) {
            if (id.pubkey[0] != env.src_hash) continue;
            for (const auto& c : st.contacts) {
                if (c.pubkey[0] != env.dest_hash) continue;
                if (trials >= kMaxPairTrials) { capped = true; break; }
                ++trials;
                const Status s = log.add("pair_enc_decrypt",
                    pair_enc_decrypt(id.seed, c.pubkey, f.payload, byte_span{ pt, sizeof pt }, &pt_len));
                j.begin_object();
                j.key("identity"); j.str(c.name);
                j.key("peer");     j.str(id.name);
                j.key("side");     j.str("sender");
                j.key("status");   j.str(to_string(s));
                j.end_object();
                if (s == Status::Ok) {
                    as_sender = true;
                    sender = id.pubkey; sender_name = id.name;
                    receiver_pk = c.pubkey; receiver_name = c.name;
                    break;
                }
            }
            if (as_sender || capped) break;
        }
    }
    j.end_array();
    if (capped) { j.key("attempts_capped"); j.boolean(true); }
    j.key("decrypted"); j.boolean(me != nullptr || as_sender);
    if (me == nullptr && !as_sender) {
        j.key("decrypt_note");
        j.str(trials == 0 ? "no configured identity/peer pair matches dest_hash/src_hash"
                          : "no configured key pair verified the MAC");
        return;
    }
    j.key("identity"); j.str(receiver_name);
    j.key("peer");     j.str(sender_name);
    j.key("opened_as"); j.str(as_sender ? "sender" : "addressee");
    const const_byte_span ptv{ pt, pt_len };
    j.key("plaintext_padded_hex"); j.hex(pt, pt_len);
    j.key("plaintext");
    j.begin_object();
    switch (static_cast<PayloadType>(f.payload_type)) {
        case PayloadType::TxtMsg:
            decode_txt_plaintext_fields(j, log, ptv, sender, receiver_pk, true);
            break;
        case PayloadType::Req:
            decode_req_fields(j, log, ptv, sender);
            break;
        case PayloadType::Path:
            decode_path_fields(j, log, ptv);
            break;
        default:   // RESPONSE: application-defined (§11.4)
            if (pt_len >= 1) { j.key("first_byte"); j.u64(pt[0]); }
            break;
    }
    j.end_object();
    secure_zero(pt, sizeof pt);
}

void payload_chan_enc(mci::JsonWriter& j, StatusLog& log, State& st, const Frame& f) {
    ChanEncEnvelope env;
    const Status es = log.add("decode_chan_enc_envelope", decode_chan_enc_envelope(f.payload, env));
    j.key("envelope_status"); j.str(to_string(es));
    if (es != Status::Ok) return;
    j.key("channel_hash");   j.u64(env.channel_hash);
    j.key("mac_hex");        j.hex(env.mac, 2);
    j.key("ciphertext_len"); j.u64(env.ciphertext.size);

    std::uint8_t pt[kMaxPacketPayload];
    std::size_t  pt_len = 0;
    const ChannelKey* hit = nullptr;
    std::size_t candidate_index = 0;
    std::size_t hit_index = 0;
    j.key("attempts");
    j.begin_array();
    for (const auto& c : st.channels) {
        if (c.hash != env.channel_hash) continue;
        const Status s = log.add("chan_enc_decrypt",
            chan_enc_decrypt(c.secret, f.payload, byte_span{ pt, sizeof pt }, &pt_len));
        j.begin_object();
        j.key("channel"); j.str(c.name);
        j.key("status");  j.str(to_string(s));
        j.end_object();
        if (s == Status::Ok) { hit = &c; hit_index = candidate_index; break; }
        ++candidate_index;
    }
    j.end_array();
    j.key("decrypted"); j.boolean(hit != nullptr);
    if (hit == nullptr) {
        j.key("decrypt_note");
        j.str(candidate_index == 0 ? "no configured channel has this channel hash"
                                   : "no configured channel verified the MAC");
        return;
    }
    j.key("channel"); j.str(hit->name);
    // §12.2: the reference receive path tests at most 4 candidates.
    j.key("beyond_four_candidate_cap"); j.boolean(hit_index >= 4);
    j.key("plaintext_padded_hex"); j.hex(pt, pt_len);
    j.key("plaintext");
    j.begin_object();
    const const_byte_span ptv{ pt, pt_len };
    if (f.payload_type == static_cast<std::uint8_t>(PayloadType::GrpTxt)) {
        decode_txt_plaintext_fields(j, log, ptv, nullptr, nullptr, false);
    } else {
        GrpDataPlaintext g;
        const Status s = log.add("decode_grp_data_plaintext", decode_grp_data_plaintext(ptv, g));
        j.key("plaintext_status"); j.str(to_string(s));
        if (s == Status::Ok) {
            j.key("data_type"); j.u64(g.data_type);
            j.key("data_len");  j.u64(g.data.size);
            j.key("data_hex");  j.hex(g.data.data, g.data.size);
        }
    }
    j.end_object();
    secure_zero(pt, sizeof pt);
}

void payload_anon(mci::JsonWriter& j, StatusLog& log, State& st, const Frame& f) {
    AnonEncEnvelope env;
    const Status es = log.add("decode_anon_enc_envelope", decode_anon_enc_envelope(f.payload, env));
    j.key("envelope_status"); j.str(to_string(es));
    if (es != Status::Ok) return;
    j.key("dest_hash");         j.u64(env.dest_hash);
    j.key("sender_pubkey_hex"); j.hex(env.sender_pubkey, 32);
    j.key("mac_hex");           j.hex(env.mac, 2);
    j.key("ciphertext_len");    j.u64(env.ciphertext.size);

    std::uint8_t pt[kMaxPacketPayload];
    std::size_t  pt_len = 0;
    const IdentityKey* me = nullptr;
    j.key("attempts");
    j.begin_array();
    for (const auto& id : st.identities) {
        if (id.pubkey[0] != env.dest_hash) continue;
        const Status s = log.add("anon_enc_decrypt",
            anon_enc_decrypt(id.seed, f.payload, byte_span{ pt, sizeof pt }, &pt_len));
        j.begin_object();
        j.key("identity"); j.str(id.name);
        j.key("status");   j.str(to_string(s));
        j.end_object();
        if (s == Status::Ok) { me = &id; break; }
    }
    // The other end, as for PAIR-ENC: when the key in the frame is one of
    // our identities', the frame opens with that identity's seed and the
    // addressee's public key, if the addressee is a known contact.
    const ContactKey* to = nullptr;
    const IdentityKey* from = nullptr;
    if (me == nullptr) {
        for (const auto& id : st.identities) {
            if (std::memcmp(id.pubkey, env.sender_pubkey, 32) != 0) continue;
            std::size_t trials = 0;
            for (const auto& c : st.contacts) {
                if (c.pubkey[0] != env.dest_hash) continue;
                if (++trials > kMaxPairTrials) break;
                std::uint8_t shared[32] = {};
                Status s = Status::BackendNotAvailable;
                const auto* be = detail::current_backend();
                if (be != nullptr && be->x25519_ecdh_from_ed25519(id.seed, c.pubkey, shared)) {
                    s = composite_decrypt(shared, env.ciphertext, env.mac, byte_span{ pt, sizeof pt }, &pt_len);
                }
                secure_zero(shared, sizeof shared);
                log.add("anon_enc_decrypt", s);
                j.begin_object();
                j.key("identity"); j.str(c.name);
                j.key("peer");     j.str(id.name);
                j.key("side");     j.str("sender");
                j.key("status");   j.str(to_string(s));
                j.end_object();
                if (s == Status::Ok) { to = &c; from = &id; break; }
            }
            if (to != nullptr) break;
        }
    }
    j.end_array();
    j.key("decrypted"); j.boolean(me != nullptr || to != nullptr);
    if (me == nullptr && to == nullptr) {
        j.key("decrypt_note"); j.str("no configured identity verified the MAC");
        return;
    }
    if (me != nullptr) {
        j.key("identity"); j.str(me->name);
        j.key("opened_as"); j.str("addressee");
        // The sender's long-term key arrives in clear and is now authenticated
        // by the MAC under our identity (§11.10); remember it as a contact.
        const bool learned = learn_contact(st, "anon", env.sender_pubkey);
        j.key("contact_learned"); j.boolean(learned);
    } else {
        j.key("identity"); j.str(to->name);
        j.key("peer");     j.str(from->name);
        j.key("opened_as"); j.str("sender");
    }
    j.key("plaintext_padded_hex"); j.hex(pt, pt_len);
    const const_byte_span ptv{ pt, pt_len };
    // The wire does not say which login form this is (§11.10): report both.
    AnonReqRoomLoginPlaintext room;
    const Status rs = log.add("decode_anon_req_room_login", decode_anon_req_room_login(ptv, room));
    j.key("room_login");
    j.begin_object();
    j.key("status"); j.str(to_string(rs));
    if (rs == Status::Ok) {
        j.key("timestamp");  j.u64(room.timestamp);
        j.key("sync_since"); j.u64(room.sync_since);
        emit_text(j, "password_hex", "password", room.password);
    }
    j.end_object();
    AnonReqRepeaterLoginPlaintext rep;
    const Status ps = log.add("decode_anon_req_repeater_login",
                              decode_anon_req_repeater_login(ptv, rep));
    j.key("repeater_login");
    j.begin_object();
    j.key("status"); j.str(to_string(ps));
    if (ps == Status::Ok) {
        j.key("timestamp"); j.u64(rep.timestamp);
        emit_text(j, "password_hex", "password", rep.password);
    }
    j.end_object();
    secure_zero(pt, sizeof pt);
}

void payload_advert(mci::JsonWriter& j, StatusLog& log, State& st, const Frame& f) {
    Advert adv;
    const Status ds = log.add("decode_advert", decode_advert(f.payload, adv));
    j.key("advert_status"); j.str(to_string(ds));
    if (ds != Status::Ok) return;
    j.key("pubkey_hex");    j.hex(adv.pubkey, 32);
    j.key("timestamp");     j.u64(adv.timestamp);
    j.key("signature_hex"); j.hex(adv.signature, 64);
    j.key("app_data_hex");  j.hex(adv.app_data.data, adv.app_data.size);

    AdvertAppData ad;
    const Status as = log.add("decode_advert_app_data", decode_advert_app_data(adv.app_data, ad));
    j.key("app_data");
    j.begin_object();
    j.key("status"); j.str(to_string(as));
    if (as == Status::Ok) {
        j.key("type");          j.u64(ad.type);
        j.key("type_name");     j.str(advert_type_name(ad.type));
        j.key("has_lat_lon");   j.boolean(ad.has_lat_lon);
        if (ad.has_lat_lon) {
            j.key("latitude_e6");  j.i64(ad.latitude_e6);
            j.key("longitude_e6"); j.i64(ad.longitude_e6);
            j.key("lat"); j.number(e6_decimal(ad.latitude_e6).c_str());
            j.key("lon"); j.number(e6_decimal(ad.longitude_e6).c_str());
        }
        j.key("has_feature_1"); j.boolean(ad.has_feature_1);
        if (ad.has_feature_1) { j.key("feature_1"); j.u64(ad.feature_1); }
        j.key("has_feature_2"); j.boolean(ad.has_feature_2);
        if (ad.has_feature_2) { j.key("feature_2"); j.u64(ad.feature_2); }
        j.key("has_name");      j.boolean(ad.has_name);
        if (ad.has_name) emit_text(j, "name_hex", "name", ad.name);
    }
    j.end_object();

    j.key("ed25519_available"); j.boolean(st.ed25519);
    j.key("signature_valid");
    bool valid = false;
    if (st.ed25519) {
        valid = verify_advert(adv);
        j.boolean(valid);
    } else {
        j.null();
    }
    // §11.7: strict-greater monotonicity, applied only after the signature
    // verified (an unverifiable advert must not move the stored timestamp).
    j.key("monotonicity");
    bool admitted = false;
    if (!valid) {
        j.str(st.ed25519 ? "not_checked_signature_invalid" : "not_checked_no_ed25519");
    } else {
        std::uint32_t last = 0;
        const bool known = st.advert_ts.lookup(adv.pubkey, last);
        admitted = st.advert_ts.admit(adv.pubkey, adv.timestamp);
        j.str(!admitted ? "rejected_not_newer" : (known ? "accepted_newer" : "accepted_new"));
        if (known) { j.key("previous_timestamp"); j.u64(last); }
    }
    bool learned = false;
    if (valid && admitted) learned = learn_contact(st, "advert", adv.pubkey);
    j.key("contact_learned"); j.boolean(learned);
}

void payload_trace(mci::JsonWriter& j, StatusLog& log, const Frame& f) {
    j.key("flood_trace_drop"); j.boolean(is_flood_trace_drop(f));
    TracePayload tp;
    const Status s = log.add("decode_trace_payload", decode_trace_payload(f.payload, tp));
    j.key("trace_status"); j.str(to_string(s));
    j.key("cursor"); j.u64(f.path_length_byte);
    j.key("snr_log_hex"); j.hex(f.path.data, f.path.size);
    j.key("snr_log_db");
    j.begin_array();
    for (std::size_t i = 0; i < f.path.size; ++i) {
        j.number(snr_x4_decimal(static_cast<std::int8_t>(f.path.data[i])).c_str());
    }
    j.end_array();
    if (s != Status::Ok) return;
    j.key("tag");              j.u64(tp.tag);
    j.key("auth_code");        j.u64(tp.auth_code);
    j.key("flags_hex");        j.hex(&tp.flags, 1);
    j.key("hash_size_code");   j.u64(tp.hash_size_code);
    j.key("hash_size_bytes");  j.u64(tp.hash_size_bytes);
    j.key("forward_path_hex"); j.hex(tp.forward_path.data, tp.forward_path.size);
    j.key("at_destination");   j.boolean(trace_at_destination(f.path_length_byte, tp));
}

void payload_control(mci::JsonWriter& j, StatusLog& log, const Frame& f) {
    if (f.payload.size < 1) {
        j.key("control_status"); j.str(to_string(Status::MalformedFrame));
        log.add("control_first_byte", Status::MalformedFrame);
        return;
    }
    const std::uint8_t b0 = f.payload.data[0];
    const std::uint8_t sub = control_sub_type(b0);
    j.key("first_byte_hex"); j.hex(&b0, 1);
    j.key("sub_type");       j.u64(sub);
    // §11.14: sub_type >= 8 must be zero-hop direct.
    j.key("zero_hop_required"); j.boolean(control_is_zero_hop_only(b0));
    if (sub == kControlSubTypeDiscoverReq) {
        DiscoverReq r;
        const Status s = log.add("decode_discover_req", decode_discover_req(f.payload, r));
        j.key("sub_type_name"); j.str("DISCOVER_REQ");
        j.key("control_status"); j.str(to_string(s));
        if (s == Status::Ok) {
            j.key("prefix_only"); j.boolean(r.prefix_only);
            j.key("type_filter"); j.u64(r.type_filter);
            j.key("tag");         j.u64(r.tag);
            j.key("since");
            if (r.has_since) j.u64(r.since); else j.null();
        }
    } else if (sub == kControlSubTypeDiscoverResp) {
        DiscoverResp r;
        const Status s = log.add("decode_discover_resp", decode_discover_resp(f.payload, r));
        j.key("sub_type_name"); j.str("DISCOVER_RESP");
        j.key("control_status"); j.str(to_string(s));
        if (s == Status::Ok) {
            j.key("node_type");  j.u64(r.node_type);
            j.key("snr_x4");     j.i64(r.snr_x4);
            j.key("tag");        j.u64(r.tag);
            j.key("is_prefix");  j.boolean(r.is_prefix);
            j.key("pubkey_hex"); j.hex(r.pubkey.data, r.pubkey.size);
        }
    } else {
        j.key("sub_type_name"); j.str("UNKNOWN");
    }
}

void payload_multipart(mci::JsonWriter& j, StatusLog& log, State& st, const Frame& f,
                       bool& ack_seen_out, bool& have_ack) {
    MultipartHeader mh;
    const Status s = log.add("decode_multipart", decode_multipart(f.payload, mh));
    j.key("multipart_status"); j.str(to_string(s));
    if (s != Status::Ok) return;
    j.key("remaining");          j.u64(mh.remaining);
    j.key("inner_payload_type"); j.u64(mh.inner_payload_type);
    j.key("inner_payload_name"); j.str(payload_name(mh.inner_payload_type));
    j.key("inner_payload_hex");  j.hex(mh.inner_payload.data, mh.inner_payload.size);
    if (mh.inner_payload_type == static_cast<std::uint8_t>(PayloadType::Ack)) {
        AckDecoded a;
        const Status as = log.add("decode_multipart_ack", decode_multipart_ack(mh, a));
        j.key("inner_ack_status"); j.str(to_string(as));
        if (as == Status::Ok) {
            j.key("ack_crc_hex"); j.hex(a.crc, 4);
            j.key("unsynced_count");
            if (a.has_unsynced_count) j.u64(a.unsynced_count); else j.null();
            // Reported against the ACK-CRC table for information; the
            // library's own dedup key for a MULTIPART frame is its packet
            // hash (see "dedup" below).
            ack_seen_out = st.seen_acks.check_and_mark(a.crc);
            have_ack = true;
        }
    }
}

// ===========================================================================
// Frame command
// ===========================================================================

void handle_frame(State& st, const std::string& id, const std::uint8_t* raw, std::size_t n,
                  mci::JsonWriter& j) {
    StatusLog log;
    j.begin_object();
    j.key("type"); j.str("frame");
    j.key("id");   j.str(id);
    j.key("frame_len"); j.u64(n);

    Frame f;
    const Status ds = log.add("decode_frame", decode_frame(const_byte_span{ raw, n }, f));
    j.key("decode_status"); j.str(to_string(ds));
    j.key("decoded");       j.boolean(ds == Status::Ok);
    if (ds != Status::Ok) {
        j.key("envelope"); j.null();
        j.key("packet_hash_hex"); j.null();
        j.key("dedup"); j.null();
        j.key("payload"); j.null();
        log.emit(j);
        j.end_object();
        return;
    }

    const bool is_trace = f.payload_type == static_cast<std::uint8_t>(PayloadType::Trace);
    j.key("envelope");
    j.begin_object();
    j.key("header_hex");        j.hex(raw, 1);
    j.key("route_type");        j.u64(f.route_type);
    j.key("route_type_name");   j.str(route_name(f.route_type));
    j.key("payload_type");      j.u64(f.payload_type);
    j.key("payload_type_name"); j.str(payload_name(f.payload_type));
    j.key("payload_version");   j.u64(f.payload_version);
    j.key("has_transport_codes"); j.boolean(f.has_transport_codes);
    j.key("transport_code_1");
    if (f.has_transport_codes) j.u64(f.transport_code_1); else j.null();
    j.key("transport_code_2");
    if (f.has_transport_codes) j.u64(f.transport_code_2); else j.null();
    j.key("path_length_byte");  j.u64(f.path_length_byte);
    // TRACE repurposes the byte as a raw cursor (§11.12): no hop/size split.
    j.key("hop_count");
    if (is_trace) j.null(); else j.u64(hop_count_from_path_byte(f.path_length_byte));
    j.key("hash_size");
    if (is_trace) j.null(); else j.u64(hash_size_for_code(size_code_from_path_byte(f.path_length_byte)));
    j.key("path_hex");    j.hex(f.path.data, f.path.size);
    j.key("path_len");    j.u64(f.path.size);
    j.key("payload_len"); j.u64(f.payload.size);
    j.key("payload_hex"); j.hex(f.payload.data, f.payload.size);
    if (f.has_transport_codes) {
        j.key("transport_scope");
        j.begin_object();
        j.key("configured"); j.u64(st.scopes.size());
        j.key("match");
        const ScopeKey* match = nullptr;
        for (const auto& sc : st.scopes) {
            if (matches_any_transport_scope(f, sc.key, 1)) { match = &sc; break; }
        }
        if (match != nullptr) j.str(match->name); else j.null();
        j.end_object();
    }
    j.end_object();

    std::uint8_t h[8] = {};
    const Status hs = log.add("packet_hash", packet_hash(f, h));
    j.key("packet_hash_hex");
    if (hs == Status::Ok) j.hex(h, 8); else j.null();

    const bool is_ack = f.payload_type == static_cast<std::uint8_t>(PayloadType::Ack);
    bool hash_seen = false;
    if (!is_ack && hs == Status::Ok) hash_seen = st.seen_hashes.check_and_mark(h);
    bool ack_seen = false;
    bool have_ack = false;

    j.key("payload");
    j.begin_object();
    j.key("kind"); j.str(payload_name(f.payload_type));
    switch (static_cast<PayloadType>(f.payload_type)) {
        case PayloadType::Req:
        case PayloadType::Response:
        case PayloadType::TxtMsg:
        case PayloadType::Path:
            payload_pair_enc(j, log, st, f);
            break;
        case PayloadType::GrpTxt:
        case PayloadType::GrpData:
            payload_chan_enc(j, log, st, f);
            break;
        case PayloadType::AnonReq:
            payload_anon(j, log, st, f);
            break;
        case PayloadType::Advert:
            payload_advert(j, log, st, f);
            break;
        case PayloadType::Ack: {
            AckDecoded a;
            const Status s = log.add("decode_ack_lenient", decode_ack_lenient(f.payload, a));
            j.key("ack_status"); j.str(to_string(s));
            if (s == Status::Ok) {
                j.key("ack_crc_hex"); j.hex(a.crc, 4);
                j.key("unsynced_count");
                if (a.has_unsynced_count) j.u64(a.unsynced_count); else j.null();
                ack_seen = st.seen_acks.check_and_mark(a.crc);
                have_ack = true;
            }
            break;
        }
        case PayloadType::Trace:
            payload_trace(j, log, f);
            break;
        case PayloadType::Control:
            payload_control(j, log, f);
            break;
        case PayloadType::Multipart:
            payload_multipart(j, log, st, f, ack_seen, have_ack);
            break;
        case PayloadType::RawCustom:
            j.key("note"); j.str("application-defined payload (§11.15)");
            break;
        default:
            j.key("note"); j.str("reserved payload type (§11)");
            break;
    }
    j.end_object();

    j.key("dedup");
    j.begin_object();
    j.key("packet_hash_seen_before");
    if (is_ack || hs != Status::Ok) j.null(); else j.boolean(hash_seen);
    j.key("ack_crc_seen_before");
    if (have_ack) j.boolean(ack_seen); else j.null();
    j.end_object();

    log.emit(j);
    j.end_object();
}

// ===========================================================================
// Command dispatch
// ===========================================================================

void emit_error(mci::JsonWriter& j, const char* command, const char* message) {
    j.begin_object();
    j.key("type");    j.str("error");
    j.key("command");
    if (command != nullptr) j.str(command); else j.null();
    j.key("message"); j.str(message);
    j.end_object();
}

void emit_config_ok(mci::JsonWriter& j, const char* command, const std::string& name) {
    j.key("type");    j.str("config");
    j.key("command"); j.str(command);
    j.key("name");    j.str(name);
    j.key("ok");      j.boolean(true);
}

// Known command words; anything else is reported without being echoed.
const char* known_command(const std::string& w) {
    static const char* const kCmds[] = { "channel", "channel_public", "identity", "contact", "scope",
                                         "scopename", "frame", "reset", "version", "quit" };
    for (const char* c : kCmds) {
        if (w == c) return c;
    }
    return nullptr;
}

// Returns false when the program should exit.
bool handle_line(State& st, const std::vector<std::string>& tok, mci::JsonWriter& j) {
    const char* cmd = known_command(tok[0]);
    if (cmd == nullptr) { emit_error(j, nullptr, "unknown command"); return true; }
    const std::string c = cmd;

    if (c == "quit")  { return false; }
    if (c == "version") {
        if (tok.size() != 1) { emit_error(j, cmd, "takes no arguments"); return true; }
        char ver[32];
        std::snprintf(ver, sizeof ver, "%d.%d.%d", MESHY_MESHCORE_VERSION_MAJOR,
                      MESHY_MESHCORE_VERSION_MINOR, MESHY_MESHCORE_VERSION_PATCH);
        j.begin_object();
        j.key("type");              j.str("version");
        j.key("library_version");   j.str(ver);
        j.key("crypto_backend");    j.str(MC_INSPECT_BACKEND_NAME);
        j.key("ed25519_available"); j.boolean(st.ed25519);
        j.end_object();
        return true;
    }
    if (c == "reset") {
        if (tok.size() != 1) { emit_error(j, cmd, "takes no arguments"); return true; }
        st.seen_hashes.clear();
        st.seen_acks.clear();
        st.advert_ts.clear();
        std::vector<ContactKey> kept;
        for (const auto& k : st.contacts) if (!k.learned) kept.push_back(k);
        st.contacts.swap(kept);
        j.begin_object();
        j.key("type"); j.str("reset");
        j.key("ok");   j.boolean(true);
        j.end_object();
        return true;
    }

    if (c == "channel_public") {
        if (tok.size() > 2) { emit_error(j, cmd, "wrong number of arguments"); return true; }
        const std::string ch_name = (tok.size() == 2) ? tok[1] : std::string("#Public");
        if (!valid_name(ch_name)) {
            emit_error(j, cmd, "invalid name/id (1-64 of A-Z a-z 0-9 . _ : @ # + -)");
            return true;
        }
        if (st.channels.size() >= kMaxChannels) {
            emit_error(j, cmd, "too many channels");
            return true;
        }
        // The public channel's key, which every user of the protocol has. It
        // is the "public" fixture channel of the specification author's
        // synthetic pack, and the tool's tests hold these bytes to the pack
        // (test_channel_public_is_the_packs_public_channel). Kept in the
        // tools, not in the protocol library; see docs/meshcore/CORRECTIONS.md.
        static const std::uint8_t kPublicPsk[16] = {
            0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a,
            0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72,
        };
        ChannelKey k;
        k.name = ch_name;
        const Status s  = channel_secret_from_psk(const_byte_span{ kPublicPsk, sizeof kPublicPsk }, k.secret);
        const Status hs = channel_hash_from_psk(const_byte_span{ kPublicPsk, sizeof kPublicPsk }, k.hash);
        if (s != Status::Ok) { emit_error(j, cmd, "channel_secret_from_psk failed"); return true; }
        if (hs != Status::Ok) {
            secure_zero(k.secret, sizeof k.secret);
            emit_error(j, cmd, "channel_hash_from_psk failed");
            return true;
        }
        st.channels.push_back(k);
        secure_zero(k.secret, sizeof k.secret);
        j.begin_object();
        emit_config_ok(j, cmd, ch_name);
        j.key("channel_hash"); j.hex(&st.channels.back().hash, 1);
        j.key("psk_len"); j.u64(sizeof kPublicPsk);
        j.end_object();
        return true;
    }

    // Everything else is "<cmd> NAME HEX [HEX]".
    const std::size_t max_args = (c == "identity") ? 4u : 3u;
    if (tok.size() < 3 || tok.size() > max_args) {
        emit_error(j, cmd, "wrong number of arguments");
        return true;
    }
    if (!valid_name(tok[1])) {
        emit_error(j, cmd, "invalid name/id (1-64 of A-Z a-z 0-9 . _ : @ # + -)");
        return true;
    }

    if (c == "frame") {
        std::uint8_t raw[512];
        std::size_t n = 0;
        if (!parse_hex(tok[2], raw, sizeof raw, n)) {
            emit_error(j, cmd, "frame hex invalid or longer than 512 bytes");
            return true;
        }
        handle_frame(st, tok[1], raw, n, j);
        return true;
    }

    std::uint8_t buf[64];
    std::size_t n = 0;
    const bool hex_ok = parse_hex(tok[2], buf, sizeof buf, n);
    if (c == "channel") {
        if (!hex_ok || (n != 16 && n != 32)) {
            secure_zero(buf, sizeof buf);
            emit_error(j, cmd, "PSK must be 16 or 32 bytes of hex");
            return true;
        }
        if (st.channels.size() >= kMaxChannels) {
            secure_zero(buf, sizeof buf);
            emit_error(j, cmd, "too many channels");
            return true;
        }
        ChannelKey k;
        k.name = tok[1];
        const Status s  = channel_secret_from_psk(const_byte_span{ buf, n }, k.secret);
        const Status hs = channel_hash_from_psk(const_byte_span{ buf, n }, k.hash);
        secure_zero(buf, sizeof buf);
        if (s != Status::Ok) { emit_error(j, cmd, "channel_secret_from_psk failed"); return true; }
        if (hs != Status::Ok) {
            secure_zero(k.secret, sizeof k.secret);
            emit_error(j, cmd, "channel_hash_from_psk failed");
            return true;
        }
        st.channels.push_back(k);
        secure_zero(k.secret, sizeof k.secret);
        j.begin_object();
        emit_config_ok(j, cmd, tok[1]);
        j.key("channel_hash"); j.hex(&st.channels.back().hash, 1);
        j.key("psk_len"); j.u64(n);
        j.end_object();
        return true;
    }
    if (c == "identity") {
        if (!hex_ok || n != 32) {
            secure_zero(buf, sizeof buf);
            emit_error(j, cmd, "seed must be 32 bytes of hex");
            return true;
        }
        if (st.identities.size() >= kMaxIdentities) {
            secure_zero(buf, sizeof buf);
            emit_error(j, cmd, "too many identities");
            return true;
        }
        IdentityKey k;
        k.name = tok[1];
        Identity idn;
        const Status s = identity_from_seed(buf, idn);
        std::memcpy(k.seed, buf, 32);
        secure_zero(buf, sizeof buf);
        std::uint8_t given[32] = {};
        bool have_given = false;
        if (tok.size() == 4) {
            std::size_t pn = 0;
            if (!parse_hex(tok[3], given, sizeof given, pn) || pn != 32) {
                secure_zero(k.seed, sizeof k.seed);
                secure_zero(idn.seed, sizeof idn.seed);
                emit_error(j, cmd, "public key must be 32 bytes of hex");
                return true;
            }
            have_given = true;
        }
        const char* note = nullptr;
        if (s == Status::BackendNotAvailable) {
            if (!have_given) {
                secure_zero(k.seed, sizeof k.seed);
                secure_zero(idn.seed, sizeof idn.seed);
                emit_error(j, cmd, "backend has no Ed25519: pass the public key as a 4th argument");
                return true;
            }
            if (std::memcmp(given, k.seed, 32) == 0) {
                // The seed passed twice: refuse, and never echo it.
                secure_zero(k.seed, sizeof k.seed);
                secure_zero(idn.seed, sizeof idn.seed);
                secure_zero(given, sizeof given);
                emit_error(j, cmd, "the public key argument equals the seed (a secret); "
                                   "pass the identity's public key");
                return true;
            }
            std::memcpy(k.pubkey, given, 32);
            note = "public key taken from the command and not checked against the seed "
                   "(backend cannot derive it); not echoed";
        } else {
            std::memcpy(k.pubkey, idn.pubkey, 32);
            if (have_given && std::memcmp(given, idn.pubkey, 32) != 0) {
                secure_zero(k.seed, sizeof k.seed);
                secure_zero(idn.seed, sizeof idn.seed);
                emit_error(j, cmd, "given public key does not match the seed");
                return true;
            }
            if (s == Status::KeyRejected) note = "public key starts with 0x00/0xFF (§4); kept for decoding";
        }
        secure_zero(idn.seed, sizeof idn.seed);
        st.identities.push_back(k);
        secure_zero(k.seed, sizeof k.seed);
        j.begin_object();
        emit_config_ok(j, cmd, tok[1]);
        // Echo the public key only when it was derived from the seed: an
        // unchecked argument might be a mistyped secret.
        if (s != Status::BackendNotAvailable) {
            j.key("pubkey_hex"); j.hex(st.identities.back().pubkey, 32);
        }
        secure_zero(given, sizeof given);
        j.key("identity_status"); j.str(to_string(s));
        if (note != nullptr) { j.key("note"); j.str(note); }
        j.end_object();
        return true;
    }
    if (c == "contact") {
        if (!hex_ok || n != 32) { emit_error(j, cmd, "public key must be 32 bytes of hex"); return true; }
        if (st.contacts.size() >= kMaxContacts) { emit_error(j, cmd, "too many contacts"); return true; }
        ContactKey k;
        k.name = tok[1];
        std::memcpy(k.pubkey, buf, 32);
        k.learned = false;
        st.contacts.push_back(k);
        j.begin_object();
        emit_config_ok(j, cmd, tok[1]);
        j.key("pubkey_hex"); j.hex(k.pubkey, 32);
        j.end_object();
        return true;
    }
    if (c == "scope" || c == "scopename") {
        ScopeKey k;
        k.name = tok[1];
        if (c == "scope") {
            if (!hex_ok || n != 16) {
                secure_zero(buf, sizeof buf);
                emit_error(j, cmd, "transport key must be 16 bytes of hex");
                return true;
            }
            std::memcpy(k.key, buf, 16);
        } else {
            if (!hex_ok || n == 0) { emit_error(j, cmd, "scope name must be 1-64 bytes of hex"); return true; }
            if (transport_key_from_name(const_byte_span{ buf, n }, k.key) != Status::Ok) {
                secure_zero(buf, sizeof buf);
                emit_error(j, cmd, "transport_key_from_name failed");
                return true;
            }
        }
        secure_zero(buf, sizeof buf);
        if (st.scopes.size() >= kMaxScopes) {
            secure_zero(k.key, sizeof k.key);
            emit_error(j, cmd, "too many scopes");
            return true;
        }
        st.scopes.push_back(k);
        secure_zero(k.key, sizeof k.key);
        j.begin_object();
        emit_config_ok(j, cmd, tok[1]);
        j.end_object();
        return true;
    }
    emit_error(j, cmd, "unhandled command");
    return true;
}

// Reads one line (without the terminator) into `line`.  Returns false at
// EOF with nothing read.  Sets `too_long` when the line exceeded kMaxLine
// (the remainder is consumed and discarded).
bool read_line(std::string& line, bool& too_long) {
    line.clear();
    too_long = false;
    int ch;
    bool any = false;
    while ((ch = std::getc(stdin)) != EOF) {
        any = true;
        if (ch == '\n') return true;
        if (line.size() < kMaxLine) {
            line.push_back(static_cast<char>(ch));
        } else {
            too_long = true;
        }
    }
    return any;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc > 1) {
        const std::string a = argv[1];
        if (a == "--version") {
            std::printf("mc-inspect (meshy-meshcore %d.%d.%d, %s backend)\n",
                        MESHY_MESHCORE_VERSION_MAJOR, MESHY_MESHCORE_VERSION_MINOR,
                        MESHY_MESHCORE_VERSION_PATCH, MC_INSPECT_BACKEND_NAME);
            return 0;
        }
        std::fputs("usage: mc-inspect [--version]\n"
                   "Reads commands on stdin, one per line; writes one JSON object\n"
                   "per command on stdout.  See tools/meshcore/README.md for the grammar.\n",
                   stderr);
        return (a == "--help" || a == "-h") ? 0 : 2;
    }

    State st;
    st.ed25519 = ed25519_available();

    std::string line;
    bool too_long = false;
    while (read_line(line, too_long)) {
        mci::JsonWriter j;
        if (too_long) {
            emit_error(j, nullptr, "line too long");
        } else {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            std::vector<std::string> tok;
            std::size_t i = 0;
            bool bad_char = false;
            while (i < line.size()) {
                while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
                if (i >= line.size()) break;
                std::size_t k = i;
                while (k < line.size() && line[k] != ' ' && line[k] != '\t') {
                    const unsigned char c = static_cast<unsigned char>(line[k]);
                    if (c < 0x21u || c > 0x7Eu) bad_char = true;
                    ++k;
                }
                tok.emplace_back(line, i, k - i);
                i = k;
            }
            if (tok.empty() || tok[0][0] == '#') {
                secure_zero(&line[0], line.size());
                continue;
            }
            if (bad_char) {
                emit_error(j, nullptr, "non-printable or non-ASCII character in command");
            } else if (tok.size() > 4) {
                emit_error(j, known_command(tok[0]), "too many arguments");
            } else if (!handle_line(st, tok, j)) {
                for (auto& t : tok) if (!t.empty()) secure_zero(&t[0], t.size());
                secure_zero(&line[0], line.size());
                break;
            }
            for (auto& t : tok) if (!t.empty()) secure_zero(&t[0], t.size());
        }
        if (!line.empty()) secure_zero(&line[0], line.size());
        std::string out = j.text();
        out.push_back('\n');
        std::fwrite(out.data(), 1, out.size(), stdout);
        std::fflush(stdout);
    }
    st.wipe();
    return 0;
}
