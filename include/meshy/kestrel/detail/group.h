// SPDX-License-Identifier: BSD-3-Clause
//
// meshy/kestrel/detail/group.h
//
// RFC-0003 §5 authenticated group channels:
//   - Mode A: Ed25519-Signed Sender Keys (mitigates intra-group spoofing)
//   - Mode B: Per-sender HKDF symmetric group key (opt-in closed teams)
// Plus RFC-0003 §5.1 DM-only SenderKeyDist (app_port = 3) CBOR codec.

#ifndef MESHY_KESTREL_DETAIL_GROUP_H
#define MESHY_KESTREL_DETAIL_GROUP_H

#include "meshy/kestrel/detail/beacon.h"
#include "meshy/kestrel/detail/blake2s.h"
#include "meshy/kestrel/detail/cbor.h"
#include "meshy/kestrel/detail/common.h"
#include "meshy/kestrel/detail/crypto_backend.h"
#include "meshy/kestrel/detail/wire.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace meshy::kestrel {

inline constexpr std::uint16_t kDomainGroupData        = 0x0002u;
inline constexpr std::uint16_t kDirGroupOrLink         = 0x0000u;
inline constexpr std::size_t   kMaxSenderSkip          = 32u;
inline constexpr std::uint16_t kMaxEpochRatchetJump    = 64u;
inline constexpr std::size_t   kMaxGroupSkippedKeys    = 8u;
inline constexpr std::size_t   kMaxSenderKeyDistCborLen = 140u;

enum class GroupMode : std::uint8_t {
    SignedSenderKeys = 0,
    SymmetricGroup   = 1,
};

struct SenderKeyDist {
    std::uint8_t  group_id[32]   = {};
    std::uint16_t sender_epoch   = 0;
    std::uint8_t  chain_key[32]  = {};
    std::uint32_t chain_seq      = 0;
    bool          has_epoch_root = false;
    std::uint8_t  epoch_root[32] = {};

    ~SenderKeyDist() noexcept {
        secure_zero(chain_key, sizeof chain_key);
        secure_zero(epoch_root, sizeof epoch_root);
    }

    Status encode_cbor(byte_span out, std::size_t* out_len) const noexcept {
        if (out_len != nullptr) *out_len = 0;
        if (sender_epoch == 0u || ct_is_zero(chain_key, 32)) {
            return Status::InvalidArgument;
        }
        if (has_epoch_root && ct_is_zero(epoch_root, 32)) {
            return Status::InvalidArgument;
        }
        CborWriter w(out);
        Status st = w.write_map_header(has_epoch_root ? 6u : 5u);
        if (st != Status::Ok) return st;
        st = w.write_uint(0u); if (st != Status::Ok) return st;
        st = w.write_uint(kAppPortSenderKeyDist); if (st != Status::Ok) return st;
        st = w.write_uint(1u); if (st != Status::Ok) return st;
        st = w.write_bytes(const_byte_span{ group_id, 32 }); if (st != Status::Ok) return st;
        st = w.write_uint(2u); if (st != Status::Ok) return st;
        st = w.write_uint(sender_epoch); if (st != Status::Ok) return st;
        st = w.write_uint(3u); if (st != Status::Ok) return st;
        st = w.write_bytes(const_byte_span{ chain_key, 32 }); if (st != Status::Ok) return st;
        st = w.write_uint(4u); if (st != Status::Ok) return st;
        st = w.write_uint(chain_seq); if (st != Status::Ok) return st;
        if (has_epoch_root) {
            st = w.write_uint(5u); if (st != Status::Ok) return st;
            st = w.write_bytes(const_byte_span{ epoch_root, 32 }); if (st != Status::Ok) return st;
        }
        if (out_len != nullptr) *out_len = w.len();
        return Status::Ok;
    }

    static Status decode_cbor(const_byte_span cbor, SenderKeyDist& out) noexcept {
        Status st = validate_deterministic_cbor(cbor);
        if (st != Status::Ok) return st;
        if (cbor.size < 1u || (cbor.data[0] != 0xA5u && cbor.data[0] != 0xA6u)) {
            return Status::CborUnsupportedType;
        }
        const bool expect_epoch_root = (cbor.data[0] == 0xA6u);
        CborReader r(cbor.subspan(1u, cbor.size - 1u));
        std::uint64_t k = 0, v = 0;

        st = r.read_uint(k); if (st != Status::Ok || k != 0u) return Status::CborUnsupportedType;
        st = r.read_uint(v); if (st != Status::Ok || v != kAppPortSenderKeyDist) return Status::CborUnsupportedType;

        st = r.read_uint(k); if (st != Status::Ok || k != 1u) return Status::CborUnsupportedType;
        const_byte_span gid{};
        st = r.read_bytes(gid); if (st != Status::Ok || gid.size != 32u) return Status::CborUnsupportedType;

        st = r.read_uint(k); if (st != Status::Ok || k != 2u) return Status::CborUnsupportedType;
        st = r.read_uint(v); if (st != Status::Ok || v == 0u || v > 0xFFFFu) return Status::CborUnsupportedType;
        const std::uint16_t ep = static_cast<std::uint16_t>(v);

        st = r.read_uint(k); if (st != Status::Ok || k != 3u) return Status::CborUnsupportedType;
        const_byte_span ck{};
        st = r.read_bytes(ck);
        if (st != Status::Ok || ck.size != 32u || ct_is_zero(ck.data, 32)) {
            return Status::CborUnsupportedType;
        }

        st = r.read_uint(k); if (st != Status::Ok || k != 4u) return Status::CborUnsupportedType;
        st = r.read_uint(v); if (st != Status::Ok || v > 0xFFFFFFFFull) return Status::CborUnsupportedType;
        const std::uint32_t seq = static_cast<std::uint32_t>(v);

        const_byte_span er{};
        if (expect_epoch_root) {
            st = r.read_uint(k); if (st != Status::Ok || k != 5u) return Status::CborUnsupportedType;
            st = r.read_bytes(er);
            if (st != Status::Ok || er.size != 32u || ct_is_zero(er.data, 32)) {
                return Status::CborUnsupportedType;
            }
        }

        st = r.finish();
        if (st != Status::Ok) return st;

        std::memcpy(out.group_id, gid.data, 32);
        out.sender_epoch = ep;
        std::memcpy(out.chain_key, ck.data, 32);
        out.chain_seq = seq;
        out.has_epoch_root = expect_epoch_root;
        if (expect_epoch_root) {
            std::memcpy(out.epoch_root, er.data, 32);
        } else {
            secure_zero(out.epoch_root, sizeof out.epoch_root);
        }
        return Status::Ok;
    }
};

struct DecryptedGroupFrame {
    FrameHeader header;
    std::size_t plaintext_len       = 0;
    bool        individually_signed = false;
};

namespace detail {

inline void build_group_aad(const_byte_span    imm_hdr,
                            const std::uint8_t group_id[32],
                            std::uint8_t       out[66]) noexcept {
    static constexpr std::uint8_t kDomain[14] = {
        'k','e','s','t','r','e','l','-','v','1','-','g','r','p'
    };
    std::memcpy(out + 0,  kDomain, 14);
    std::memcpy(out + 14, imm_hdr.data, kImmutableHeaderLen);
    std::memcpy(out + 34, group_id, 32);
}

inline void derive_epoch_init_root(const std::uint8_t chain_key[32],
                                   std::uint8_t       root_out[32]) noexcept {
    static constexpr std::uint8_t kInitLabel[25] = {
        'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','e','p','o','c','h','-','i','n','i','t'
    };
    const const_byte_span parts[1] = { const_byte_span{ kInitLabel, sizeof kInitLabel } };
    hkdf_expand_32(chain_key, parts, 1, root_out);
}

inline void advance_epoch_root_one_way(const std::uint8_t root_in[32],
                                       std::uint16_t      steps,
                                       std::uint8_t       root_out[32],
                                       std::uint8_t       ck_out[32]) noexcept {
    static constexpr std::uint8_t kRootLabel[25] = {
        'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','e','p','o','c','h','-','r','o','o','t'
    };
    static constexpr std::uint8_t kChainLabel[26] = {
        'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','e','p','o','c','h','-','c','h','a','i','n'
    };
    std::uint8_t cur[32];
    std::memcpy(cur, root_in, 32);
    const const_byte_span r_parts[1] = { const_byte_span{ kRootLabel, sizeof kRootLabel } };
    for (std::uint16_t i = 0; i < steps; ++i) {
        std::uint8_t next[32];
        hkdf_expand_32(cur, r_parts, 1, next);
        std::memcpy(cur, next, 32);
        secure_zero(next, sizeof next);
    }
    std::memcpy(root_out, cur, 32);
    const const_byte_span c_parts[1] = { const_byte_span{ kChainLabel, sizeof kChainLabel } };
    hkdf_expand_32(cur, c_parts, 1, ck_out);
    secure_zero(cur, sizeof cur);
}

inline Status check_group_allowed_port(const_byte_span cbor_payload,
                                       GroupMode       mode = GroupMode::SignedSenderKeys) noexcept {
    Status st = validate_deterministic_cbor(cbor_payload);
    if (st != Status::Ok) return st;
    if (cbor_payload.size == 0u) return Status::CborTruncated;
    const std::uint8_t head = cbor_payload.data[0];
    if (static_cast<std::uint8_t>(head >> 5) != 5u) {
        return Status::CborUnsupportedType;
    }
    const std::uint8_t ai = static_cast<std::uint8_t>(head & 0x1Fu);
    if (ai == 0u) return Status::CborUnsupportedType; // Reject empty CBOR payload map.
    std::size_t map_hdr_len = 0;
    if (ai <= 23u)      map_hdr_len = 1u;
    else if (ai == 24u) map_hdr_len = 2u;
    else if (ai == 25u) map_hdr_len = 3u;
    else return Status::CborUnsupportedType;

    if (map_hdr_len > cbor_payload.size) return Status::CborTruncated;
    CborReader r(cbor_payload.subspan(map_hdr_len, cbor_payload.size - map_hdr_len));
    std::uint64_t k0 = 0;
    if (r.read_uint(k0) != Status::Ok || k0 != 0u) {
        return Status::CborUnsupportedType;
    }
    std::uint64_t port = 0;
    if (r.read_uint(port) != Status::Ok) {
        return Status::CborUnsupportedType;
    }
    if (port == kAppPortAdmin ||
        port == kAppPortSenderKeyDist ||
        port == kAppPortGatewayControl ||
        (mode == GroupMode::SymmetricGroup && port == kAppPortGatewayEnvelope)) {
        return Status::DmOnlyPortForbidden;
    }
    return Status::Ok;
}

}  // namespace detail

template <std::size_t MaxMembers = 16>
class GroupChannel {
public:
    GroupChannel() noexcept = default;
    ~GroupChannel() noexcept { clear(); }

    void clear() noexcept {
        secure_zero(group_secret_, sizeof group_secret_);
        has_group_secret_ = false;
        require_allowlist_ = false;
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            secure_zero(chains_[i].chain_key, sizeof chains_[i].chain_key);
            secure_zero(chains_[i].epoch_root, sizeof chains_[i].epoch_root);
            chains_[i].used = false;
            chains_[i].sender_epoch = 0u;
            allowed_members_[i].used = false;
            std::memset(allowed_members_[i].member_id, 0, 8);
            sym_replay_[i]  = SymReplaySlot{};
        }
        for (std::size_t i = 0; i < kMaxGroupSkippedKeys; ++i) {
            secure_zero(skipped_keys_[i].chain_key, sizeof skipped_keys_[i].chain_key);
            skipped_keys_[i].used  = false;
            skipped_keys_[i].epoch = 0u;
        }
        skipped_cursor_  = 0u;
        has_last_tx_     = false;
        last_tx_epoch_   = 0u;
        last_tx_seq_     = 0u;
        sym_replay_tick_ = 0u;
    }

    Status init(const std::uint8_t  group_id[32],
                GroupMode           mode,
                const std::uint8_t* group_secret_32 = nullptr) noexcept {
        clear();
        if (mode == GroupMode::SymmetricGroup && group_secret_32 == nullptr) {
            return Status::InvalidArgument;
        }
        std::memcpy(group_id_, group_id, 32);
        derive_group_tag(group_id_, group_tag_);
        mode_ = mode;
        if (group_secret_32 != nullptr) {
            std::memcpy(group_secret_, group_secret_32, 32);
            has_group_secret_ = true;
        }
        return Status::Ok;
    }

    const std::uint8_t* group_id()  const noexcept { return group_id_; }
    const std::uint8_t* group_tag() const noexcept { return group_tag_; }
    GroupMode           mode()      const noexcept { return mode_; }

    // Enable or disable strict per-group Mode A member allowlist enforcement (RFC-0003 §5.1).
    void set_require_allowlist(bool require) noexcept { require_allowlist_ = require; }
    bool require_allowlist() const noexcept { return require_allowlist_; }

    Status allow_member(const std::uint8_t member_id[8]) noexcept {
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (allowed_members_[i].used && ct_equal(allowed_members_[i].member_id, member_id, 8)) {
                return Status::Ok;
            }
        }
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (!allowed_members_[i].used) {
                allowed_members_[i].used = true;
                std::memcpy(allowed_members_[i].member_id, member_id, 8);
                return Status::Ok;
            }
        }
        return Status::MemberTableFull;
    }

    bool is_member_allowed(const std::uint8_t member_id[8]) const noexcept {
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (allowed_members_[i].used && ct_equal(allowed_members_[i].member_id, member_id, 8)) {
                return true;
            }
        }
        return false;
    }

    void revoke_member(const std::uint8_t member_id[8]) noexcept {
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (allowed_members_[i].used && ct_equal(allowed_members_[i].member_id, member_id, 8)) {
                allowed_members_[i].used = false;
                std::memset(allowed_members_[i].member_id, 0, 8);
            }
            if (chains_[i].used && ct_equal(chains_[i].sender_id, member_id, 8)) {
                secure_zero(chains_[i].chain_key, sizeof chains_[i].chain_key);
                secure_zero(chains_[i].epoch_root, sizeof chains_[i].epoch_root);
                chains_[i].used = false;
                chains_[i].sender_epoch = 0u;
            }
        }
        for (std::size_t i = 0; i < kMaxGroupSkippedKeys; ++i) {
            if (skipped_keys_[i].used && ct_equal(skipped_keys_[i].sender_id, member_id, 8)) {
                secure_zero(skipped_keys_[i].chain_key, sizeof skipped_keys_[i].chain_key);
                skipped_keys_[i].used  = false;
                skipped_keys_[i].epoch = 0u;
            }
        }
    }

    void restore_last_tx(std::uint16_t epoch, std::uint32_t seq) noexcept {
        if (epoch > 0u && seq > 0u) {
            has_last_tx_   = true;
            last_tx_epoch_ = epoch;
            last_tx_seq_   = seq;
        }
    }
    bool          has_last_tx()   const noexcept { return has_last_tx_; }
    std::uint16_t last_tx_epoch() const noexcept { return last_tx_epoch_; }
    std::uint32_t last_tx_seq()   const noexcept { return last_tx_seq_; }

    Status set_sender_chain(const std::uint8_t sender_id[8],
                            const std::uint8_t chain_key[32]) noexcept {
        return set_sender_chain_for_epoch(sender_id, 0u, chain_key);
    }

    Status set_sender_chain_for_epoch(const std::uint8_t sender_id[8],
                                      std::uint16_t      sender_epoch,
                                      const std::uint8_t chain_key[32]) noexcept {
        std::uint8_t root[32];
        detail::derive_epoch_init_root(chain_key, root);
        const Status st = set_sender_chain_with_epoch(sender_id, sender_epoch, chain_key, root);
        secure_zero(root, sizeof root);
        return st;
    }

    Status set_sender_chain_with_epoch(const std::uint8_t sender_id[8],
                                       std::uint16_t      sender_epoch,
                                       const std::uint8_t chain_key[32],
                                       const std::uint8_t epoch_root[32]) noexcept {
        if (mode_ == GroupMode::SignedSenderKeys && require_allowlist_ &&
            !is_member_allowed(sender_id)) {
            return Status::UnauthorizedMember;
        }
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (chains_[i].used && ct_equal(chains_[i].sender_id, sender_id, 8)) {
                chains_[i].sender_epoch = sender_epoch;
                std::memcpy(chains_[i].chain_key, chain_key, 32);
                std::memcpy(chains_[i].epoch_root, epoch_root, 32);
                return Status::Ok;
            }
        }
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (!chains_[i].used) {
                chains_[i].used = true;
                chains_[i].sender_epoch = sender_epoch;
                std::memcpy(chains_[i].sender_id, sender_id, 8);
                std::memcpy(chains_[i].chain_key, chain_key, 32);
                std::memcpy(chains_[i].epoch_root, epoch_root, 32);
                return Status::Ok;
            }
        }
        return Status::MemberTableFull;
    }

    void bind_sender_epoch(const std::uint8_t sender_id[8], std::uint16_t epoch) noexcept {
        if (epoch == 0u) return;
        SenderChain* slot = find_chain_mut(sender_id);
        if (slot != nullptr && slot->sender_epoch == 0u) {
            slot->sender_epoch = epoch;
        }
    }

    bool get_sender_chain(const std::uint8_t sender_id[8],
                          std::uint8_t       chain_key_out[32]) const noexcept {
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (chains_[i].used && ct_equal(chains_[i].sender_id, sender_id, 8)) {
                std::memcpy(chain_key_out, chains_[i].chain_key, 32);
                return true;
            }
        }
        return false;
    }

    bool get_sender_chain_full(const std::uint8_t sender_id[8],
                               std::uint16_t*     sender_epoch_out,
                               std::uint8_t       chain_key_out[32],
                               std::uint8_t       epoch_root_out[32]) const noexcept {
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (chains_[i].used && ct_equal(chains_[i].sender_id, sender_id, 8)) {
                if (sender_epoch_out != nullptr) *sender_epoch_out = chains_[i].sender_epoch;
                if (chain_key_out != nullptr) std::memcpy(chain_key_out, chains_[i].chain_key, 32);
                if (epoch_root_out != nullptr) std::memcpy(epoch_root_out, chains_[i].epoch_root, 32);
                return true;
            }
        }
        return false;
    }

    // Encrypt (and in Mode A, Ed25519-sign) a GROUP_DATA frame into `out`.
    // Enforces strictly monotonic (epoch, seq) across sends so Mode B (and Mode A)
    // can never reuse a ChaCha20-Poly1305 (key, nonce) pair. Callers MUST persist
    // and increment `epoch` across reboots before resetting `seq` to 1.
    Status encrypt_group(const NodeIdentity& sender,
                         std::uint16_t       epoch,
                         std::uint32_t       seq,
                         const_byte_span     cbor_payload,
                         std::uint8_t        hop_start,
                         bool                ok_to_bridge,
                         byte_span           out,
                         std::size_t*        out_len) noexcept {
        if (out_len != nullptr) *out_len = 0;
        if (has_last_tx_) {
            const bool strictly_newer =
                (epoch > last_tx_epoch_) ||
                (epoch == last_tx_epoch_ && seq > last_tx_seq_);
            if (!strictly_newer) {
                return Status::ReplayOrMissingKey;
            }
        }
        Status st = detail::check_group_allowed_port(cbor_payload, mode_);
        if (st != Status::Ok) return st;

        const std::size_t sig_overhead = (mode_ == GroupMode::SignedSenderKeys) ? 64u : 0u;
        const std::size_t total = kHeaderLen + cbor_payload.size + kAeadTagLen + sig_overhead;
        if (total > kMaxLoraFrameLen || out.data == nullptr || total > out.size) {
            return Status::FrameTooLarge;
        }

        FrameHeader hdr{};
        hdr.hop_limit     = hop_start;
        hdr.transit_flags = 0u;
        hdr.next_hop      = 0u;
        hdr.relay_id      = 0u;
        hdr.frame_type    = FrameType::GroupData;
        hdr.hop_start     = hop_start;
        hdr.want_ack      = false;
        hdr.ok_to_bridge  = ok_to_bridge;
        hdr.is_broadcast  = true;
        hdr.qos_class     = 1u;
        std::memcpy(hdr.src_id,  sender.node_id, 8);
        std::memcpy(hdr.dst_tag, group_tag_,     4);
        hdr.epoch         = epoch;
        hdr.seq           = seq;

        st = encode_header(hdr, out);
        if (st != Status::Ok) return st;

        const const_byte_span imm_hdr{ out.data + kMutablePrefixLen, kImmutableHeaderLen };
        std::uint8_t aad[66];
        detail::build_group_aad(imm_hdr, group_id_, aad);

        std::uint8_t nonce[12];
        build_nonce(kDomainGroupData, kDirGroupOrLink, epoch, seq, nonce);

        std::uint8_t  mk[32];
        SenderChain*  mode_a_slot = nullptr;
        std::uint16_t eff_epoch   = 0u;
        std::uint8_t  eff_root[32] = {};
        std::uint8_t  next_ck[32]  = {};
        if (mode_ == GroupMode::SignedSenderKeys) {
            mode_a_slot = find_chain_mut(sender.node_id);
            if (mode_a_slot == nullptr) return Status::MissingSenderChain;

            std::uint8_t eff_ck[32];
            if (mode_a_slot->sender_epoch == 0u) {
                eff_epoch = epoch;
                std::memcpy(eff_root, mode_a_slot->epoch_root, 32);
                std::memcpy(eff_ck, mode_a_slot->chain_key, 32);
            } else if (epoch > mode_a_slot->sender_epoch) {
                const std::uint16_t jump = static_cast<std::uint16_t>(epoch - mode_a_slot->sender_epoch);
                if (jump > kMaxEpochRatchetJump) {
                    return Status::SkipLimitExceeded;
                }
                eff_epoch = epoch;
                detail::advance_epoch_root_one_way(mode_a_slot->epoch_root, jump, eff_root, eff_ck);
            } else {
                eff_epoch = mode_a_slot->sender_epoch;
                std::memcpy(eff_root, mode_a_slot->epoch_root, 32);
                std::memcpy(eff_ck, mode_a_slot->chain_key, 32);
            }

            static constexpr std::uint8_t kMkLabel[17] = {
                'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','m','k'
            };
            static constexpr std::uint8_t kCkLabel[17] = {
                'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','c','k'
            };
            std::uint8_t ep_le[2];
            std::uint8_t sq_le[4];
            write_le16(ep_le, epoch);
            write_le32(sq_le, seq);
            const const_byte_span mk_parts[3] = {
                const_byte_span{ kMkLabel, sizeof kMkLabel },
                const_byte_span{ ep_le, 2 },
                const_byte_span{ sq_le, 4 },
            };
            hkdf_expand_32(eff_ck, mk_parts, 3, mk);

            const const_byte_span ck_parts[1] = {
                const_byte_span{ kCkLabel, sizeof kCkLabel },
            };
            hkdf_expand_32(eff_ck, ck_parts, 1, next_ck);
            secure_zero(eff_ck, sizeof eff_ck);
        } else {
            if (!has_group_secret_) return Status::InvalidArgument;
            static constexpr std::uint8_t kSymLabel[17] = {
                'k','e','s','t','r','e','l','-','v','1','-','s','y','m','g','r','p'
            };
            const const_byte_span sym_parts[3] = {
                const_byte_span{ kSymLabel, sizeof kSymLabel },
                const_byte_span{ group_id_, 32 },
                const_byte_span{ sender.node_id, 8 },
            };
            hkdf_expand_32(group_secret_, sym_parts, 3, mk);
        }

        std::size_t ct_len = 0;
        st = aead_encrypt_detached(
            mk, nonce,
            const_byte_span{ aad, sizeof aad },
            cbor_payload,
            byte_span{ out.data + kHeaderLen, out.size - kHeaderLen },
            &ct_len);
        secure_zero(mk, sizeof mk);
        if (st != Status::Ok) {
            secure_zero(eff_root, sizeof eff_root);
            secure_zero(next_ck, sizeof next_ck);
            return st;
        }

        if (mode_ == GroupMode::SignedSenderKeys) {
            static constexpr std::uint8_t kSigLabel[18] = {
                'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','s','i','g'
            };
            std::uint8_t sig_in[18 + 20 + 32 + kMaxLoraFrameLen];
            const std::size_t sig_in_len = 18u + 20u + 32u + ct_len;
            if (sig_in_len > sizeof sig_in) {
                secure_zero(eff_root, sizeof eff_root);
                secure_zero(next_ck, sizeof next_ck);
                return Status::FrameTooLarge;
            }
            std::memcpy(sig_in + 0,  kSigLabel, 18);
            std::memcpy(sig_in + 18, imm_hdr.data, kImmutableHeaderLen);
            std::memcpy(sig_in + 38, group_id_, 32);
            std::memcpy(sig_in + 70, out.data + kHeaderLen, ct_len);

            std::uint8_t sig[64];
            st = sender.sign(const_byte_span{ sig_in, sig_in_len }, sig);
            if (st != Status::Ok) {
                secure_zero(eff_root, sizeof eff_root);
                secure_zero(next_ck, sizeof next_ck);
                return st;
            }
            std::memcpy(out.data + kHeaderLen + ct_len, sig, 64);
            mode_a_slot->sender_epoch = eff_epoch;
            std::memcpy(mode_a_slot->epoch_root, eff_root, 32);
            std::memcpy(mode_a_slot->chain_key, next_ck, 32);
            secure_zero(eff_root, sizeof eff_root);
            secure_zero(next_ck, sizeof next_ck);
            if (out_len != nullptr) *out_len = kHeaderLen + ct_len + 64u;
        } else {
            if (out_len != nullptr) *out_len = kHeaderLen + ct_len;
        }
        has_last_tx_   = true;
        last_tx_epoch_ = epoch;
        last_tx_seq_   = seq;
        return Status::Ok;
    }

    template <std::size_t MaxPinned, std::size_t MaxObserved>
    Status decrypt_group(const_byte_span                        frame,
                         const KeyStore<MaxPinned, MaxObserved>& ks,
                         byte_span                              pt_out,
                         DecryptedGroupFrame&                   res_out,
                         std::size_t                            max_mtu = kMaxLoraFrameLen) noexcept {
        Frame parsed{};
        Status st = decode_frame(frame, parsed, max_mtu);
        if (st != Status::Ok) return st;
        if (parsed.header.frame_type != FrameType::GroupData ||
            !ct_equal(parsed.header.dst_tag, group_tag_, 4)) {
            return Status::GroupMismatch;
        }

        std::uint8_t aad[66];
        detail::build_group_aad(parsed.immutable_header, group_id_, aad);
        std::uint8_t nonce[12];
        build_nonce(kDomainGroupData, kDirGroupOrLink,
                    parsed.header.epoch, parsed.header.seq, nonce);

        std::size_t pt_len = 0;
        bool signed_flag = false;

        // Staged Mode A commit state (committed ONLY after AEAD + CBOR port validation succeed).
        SenderChain*  commit_slot       = nullptr;
        std::size_t   commit_skip_hit   = kMaxGroupSkippedKeys;
        std::uint16_t commit_epoch      = 0u;
        std::uint8_t  commit_root[32]   = {};
        std::uint8_t  commit_next_ck[32]= {};
        std::uint8_t  staged_skips[kMaxGroupSkippedKeys][32] = {};
        std::size_t   staged_skip_len   = 0u;

        auto zero_staged = [&]() noexcept {
            secure_zero(commit_root, sizeof commit_root);
            secure_zero(commit_next_ck, sizeof commit_next_ck);
            secure_zero(staged_skips, sizeof staged_skips);
        };

        if (mode_ == GroupMode::SignedSenderKeys) {
            if (parsed.body.size < kAeadTagLen + 64u + 1u) {
                return Status::TruncatedFrame;
            }
            const std::size_t ct_len = parsed.body.size - 64u;
            const const_byte_span ct = parsed.body.subspan(0u, ct_len);
            std::uint8_t sig[64];
            std::memcpy(sig, parsed.body.data + ct_len, 64);

            if (require_allowlist_ && !is_member_allowed(parsed.header.src_id)) {
                return Status::UnauthorizedMember;
            }
            const PeerRecord* peer = ks.get(parsed.header.src_id);
            if (peer == nullptr) return Status::NodeIdMismatch;

            // 1. Verify Ed25519 signature BEFORE any chain ratchet lookahead!
            static constexpr std::uint8_t kSigLabel[18] = {
                'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','s','i','g'
            };
            std::uint8_t sig_in[18 + 20 + 32 + kMaxBleFrameLen];
            const std::size_t sig_in_len = 18u + 20u + 32u + ct_len;
            if (sig_in_len > sizeof sig_in) return Status::FrameTooLarge;
            std::memcpy(sig_in + 0,  kSigLabel, 18);
            std::memcpy(sig_in + 18, parsed.immutable_header.data, kImmutableHeaderLen);
            std::memcpy(sig_in + 38, group_id_, 32);
            std::memcpy(sig_in + 70, ct.data, ct_len);

            st = ed25519_verify_checked(peer->ed_pub, sig,
                                        const_byte_span{ sig_in, sig_in_len });
            if (st != Status::Ok) return st;

            static constexpr std::uint8_t kMkLabel[17] = {
                'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','m','k'
            };
            static constexpr std::uint8_t kCkLabel[17] = {
                'k','e','s','t','r','e','l','-','v','1','-','g','r','p','-','c','k'
            };
            std::uint8_t ep_le[2];
            std::uint8_t sq_le[4];
            write_le16(ep_le, parsed.header.epoch);
            write_le32(sq_le, parsed.header.seq);
            const const_byte_span mk_parts[3] = {
                const_byte_span{ kMkLabel, sizeof kMkLabel },
                const_byte_span{ ep_le, 2 },
                const_byte_span{ sq_le, 4 },
            };
            const const_byte_span ck_parts[1] = {
                const_byte_span{ kCkLabel, sizeof kCkLabel },
            };

            // 2. Check cached skipped chain keys for out-of-order Mode A packets first.
            for (std::size_t i = 0; i < kMaxGroupSkippedKeys; ++i) {
                const SkippedGroupKey& sk = skipped_keys_[i];
                if (sk.used && sk.epoch == parsed.header.epoch &&
                    ct_equal(sk.sender_id, parsed.header.src_id, 8)) {
                    std::uint8_t mk[32];
                    hkdf_expand_32(sk.chain_key, mk_parts, 3, mk);
                    const Status dec = aead_decrypt_detached(
                        mk, nonce, const_byte_span{ aad, sizeof aad }, ct, pt_out, &pt_len);
                    secure_zero(mk, sizeof mk);
                    if (dec == Status::Ok) {
                        commit_skip_hit = i;
                        break;
                    }
                }
            }

            if (commit_skip_hit == kMaxGroupSkippedKeys) {
                // 3. One-way epoch root advancement + bounded forward lookahead (0..=32).
                SenderChain* slot = find_chain_mut(parsed.header.src_id);
                if (slot == nullptr) return Status::MissingSenderChain;

                std::uint8_t cand_ck[32];
                if (slot->sender_epoch == 0u) {
                    commit_epoch = parsed.header.epoch;
                    std::memcpy(commit_root, slot->epoch_root, 32);
                    std::memcpy(cand_ck, slot->chain_key, 32);
                } else if (parsed.header.epoch > slot->sender_epoch) {
                    const std::uint16_t jump =
                        static_cast<std::uint16_t>(parsed.header.epoch - slot->sender_epoch);
                    if (jump > kMaxEpochRatchetJump) {
                        return Status::SkipLimitExceeded;
                    }
                    commit_epoch = parsed.header.epoch;
                    detail::advance_epoch_root_one_way(slot->epoch_root, jump, commit_root, cand_ck);
                } else if (parsed.header.epoch == slot->sender_epoch) {
                    commit_epoch = slot->sender_epoch;
                    std::memcpy(commit_root, slot->epoch_root, 32);
                    std::memcpy(cand_ck, slot->chain_key, 32);
                } else {
                    return Status::SkipLimitExceeded;
                }

                bool found = false;
                for (std::size_t step = 0; step <= kMaxSenderSkip; ++step) {
                    std::uint8_t mk[32];
                    hkdf_expand_32(cand_ck, mk_parts, 3, mk);
                    const Status dec = aead_decrypt_detached(
                        mk, nonce, const_byte_span{ aad, sizeof aad }, ct, pt_out, &pt_len);
                    secure_zero(mk, sizeof mk);
                    if (dec == Status::Ok) {
                        hkdf_expand_32(cand_ck, ck_parts, 1, commit_next_ck);
                        commit_slot = slot;
                        found = true;
                        break;
                    }
                    if (step < kMaxSenderSkip) {
                        if (staged_skip_len < kMaxGroupSkippedKeys) {
                            std::memcpy(staged_skips[staged_skip_len], cand_ck, 32);
                            ++staged_skip_len;
                        } else {
                            std::memmove(staged_skips[0], staged_skips[1],
                                         (kMaxGroupSkippedKeys - 1u) * 32u);
                            std::memcpy(staged_skips[kMaxGroupSkippedKeys - 1u], cand_ck, 32);
                        }
                        std::uint8_t next_ck[32];
                        hkdf_expand_32(cand_ck, ck_parts, 1, next_ck);
                        std::memcpy(cand_ck, next_ck, 32);
                        secure_zero(next_ck, sizeof next_ck);
                    }
                }
                secure_zero(cand_ck, sizeof cand_ck);
                if (!found) {
                    zero_staged();
                    return Status::SkipLimitExceeded;
                }
            }
            signed_flag = true;
        } else {
            if (!has_group_secret_) return Status::InvalidArgument;
            if (is_sym_replay(parsed.header.src_id, parsed.header.epoch, parsed.header.seq)) {
                return Status::ReplayOrMissingKey;
            }
            static constexpr std::uint8_t kSymLabel[17] = {
                'k','e','s','t','r','e','l','-','v','1','-','s','y','m','g','r','p'
            };
            const const_byte_span sym_parts[3] = {
                const_byte_span{ kSymLabel, sizeof kSymLabel },
                const_byte_span{ group_id_, 32 },
                const_byte_span{ parsed.header.src_id, 8 },
            };
            std::uint8_t k_sender[32];
            hkdf_expand_32(group_secret_, sym_parts, 3, k_sender);
            st = aead_decrypt_detached(
                k_sender, nonce, const_byte_span{ aad, sizeof aad },
                parsed.body, pt_out, &pt_len);
            secure_zero(k_sender, sizeof k_sender);
            if (st != Status::Ok) return st;
            signed_flag = false;
        }

        st = detail::check_group_allowed_port(const_byte_span{ pt_out.data, pt_len }, mode_);
        if (st != Status::Ok) {
            zero_staged();
            if (pt_out.data != nullptr && pt_len > 0u) {
                secure_zero(pt_out.data, pt_len);
            }
            return st;
        }

        // Commit Mode A ratchet/skipped-key state ONLY after AEAD + port checks succeed.
        if (mode_ == GroupMode::SignedSenderKeys) {
            if (commit_skip_hit < kMaxGroupSkippedKeys) {
                secure_zero(skipped_keys_[commit_skip_hit].chain_key, 32);
                skipped_keys_[commit_skip_hit].used  = false;
                skipped_keys_[commit_skip_hit].epoch = 0u;
            } else if (commit_slot != nullptr) {
                commit_slot->sender_epoch = commit_epoch;
                std::memcpy(commit_slot->epoch_root, commit_root, 32);
                std::memcpy(commit_slot->chain_key, commit_next_ck, 32);
                for (std::size_t i = 0; i < staged_skip_len; ++i) {
                    const std::size_t idx = skipped_cursor_ % kMaxGroupSkippedKeys;
                    secure_zero(skipped_keys_[idx].chain_key, 32);
                    skipped_keys_[idx].used  = true;
                    std::memcpy(skipped_keys_[idx].sender_id, parsed.header.src_id, 8);
                    skipped_keys_[idx].epoch = parsed.header.epoch;
                    std::memcpy(skipped_keys_[idx].chain_key, staged_skips[i], 32);
                    ++skipped_cursor_;
                }
            }
            zero_staged();
        } else {
            record_sym_seen(parsed.header.src_id, parsed.header.epoch, parsed.header.seq);
        }

        res_out.header              = parsed.header;
        res_out.plaintext_len       = pt_len;
        res_out.individually_signed = signed_flag;
        return Status::Ok;
    }

private:
    struct SenderChain {
        bool          used           = false;
        std::uint8_t  sender_id[8]   = {};
        std::uint16_t sender_epoch   = 0u;
        std::uint8_t  chain_key[32]  = {};
        std::uint8_t  epoch_root[32] = {};
    };

    struct AllowedMember {
        bool         used         = false;
        std::uint8_t member_id[8] = {};
    };

    struct SkippedGroupKey {
        bool          used          = false;
        std::uint8_t  sender_id[8]  = {};
        std::uint16_t epoch         = 0u;
        std::uint8_t  chain_key[32] = {};
    };

    struct SymReplaySlot {
        bool          used         = false;
        std::uint8_t  sender_id[8] = {};
        std::uint16_t last_epoch   = 0u;
        std::uint32_t max_seq      = 0u;
        std::uint64_t bitmap       = 0u;
        std::uint64_t lru_tick     = 0u;
    };

    bool is_sym_replay(const std::uint8_t sender_id[8],
                       std::uint16_t      epoch,
                       std::uint32_t      seq) const noexcept {
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            const SymReplaySlot& s = sym_replay_[i];
            if (!s.used || !ct_equal(s.sender_id, sender_id, 8)) continue;
            if (epoch < s.last_epoch) return true;
            if (epoch > s.last_epoch) return false;
            if (seq > s.max_seq) return false;
            const std::uint32_t diff = s.max_seq - seq;
            if (diff >= 64u) return true;
            return ((s.bitmap >> diff) & 1u) != 0u;
        }
        return false;
    }

    void record_sym_seen(const std::uint8_t sender_id[8],
                         std::uint16_t      epoch,
                         std::uint32_t      seq) noexcept {
        ++sym_replay_tick_;
        std::size_t free_idx = MaxMembers;
        std::size_t lru_idx  = 0u;
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            SymReplaySlot& s = sym_replay_[i];
            if (s.used && ct_equal(s.sender_id, sender_id, 8)) {
                if (epoch > s.last_epoch) {
                    s.last_epoch = epoch;
                    s.max_seq    = seq;
                    s.bitmap     = 1u;
                } else if (epoch == s.last_epoch) {
                    if (seq > s.max_seq) {
                        const std::uint32_t shift = seq - s.max_seq;
                        s.bitmap  = (shift >= 64u) ? 1u : ((s.bitmap << shift) | 1u);
                        s.max_seq = seq;
                    } else {
                        const std::uint32_t diff = s.max_seq - seq;
                        if (diff < 64u) {
                            s.bitmap |= (std::uint64_t{1} << diff);
                        }
                    }
                }
                s.lru_tick = sym_replay_tick_;
                return;
            }
            if (!s.used && free_idx == MaxMembers) free_idx = i;
            if (s.used && sym_replay_[lru_idx].used && s.lru_tick < sym_replay_[lru_idx].lru_tick) {
                lru_idx = i;
            }
        }
        const std::size_t target = (free_idx < MaxMembers) ? free_idx : lru_idx;
        SymReplaySlot& dst = sym_replay_[target];
        dst.used       = true;
        std::memcpy(dst.sender_id, sender_id, 8);
        dst.last_epoch = epoch;
        dst.max_seq    = seq;
        dst.bitmap     = 1u;
        dst.lru_tick   = sym_replay_tick_;
    }

    SenderChain* find_chain_mut(const std::uint8_t sender_id[8]) noexcept {
        for (std::size_t i = 0; i < MaxMembers; ++i) {
            if (chains_[i].used && ct_equal(chains_[i].sender_id, sender_id, 8)) {
                return &chains_[i];
            }
        }
        return nullptr;
    }

    std::uint8_t    group_id_[32]                          = {};
    std::uint8_t    group_tag_[4]                          = {};
    GroupMode       mode_                                  = GroupMode::SignedSenderKeys;
    bool            has_group_secret_                      = false;
    std::uint8_t    group_secret_[32]                      = {};
    bool            require_allowlist_                     = false;
    AllowedMember   allowed_members_[MaxMembers]           = {};
    SenderChain     chains_[MaxMembers]                    = {};
    SkippedGroupKey skipped_keys_[kMaxGroupSkippedKeys]    = {};
    std::size_t     skipped_cursor_                        = 0u;
    bool            has_last_tx_                           = false;
    std::uint16_t   last_tx_epoch_                         = 0u;
    std::uint32_t   last_tx_seq_                           = 0u;
    SymReplaySlot   sym_replay_[MaxMembers]                = {};
    std::uint64_t   sym_replay_tick_                       = 0u;
};

}  // namespace meshy::kestrel

#endif  // MESHY_KESTREL_DETAIL_GROUP_H
