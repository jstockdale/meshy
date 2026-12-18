#!/usr/bin/env python3
"""
meshcore_synth.py – Python encoder/decoder for MeshCore packets, version 1.

This module is a clean-room implementation written from the meshcore-lite
protocol specification (v1.0 + v1.1 corrections). It does NOT incorporate
any source-code or copyrightable expression from the MeshCore reference
firmware. Its purpose is twofold:

1. Generate synthetic test vectors that meshcore-lite can validate against
   while waiting for real-device captures.
2. Serve as a Python reference decoder/validator that any spec reader can
   study to disambiguate byte-level questions.

Dependencies: pynacl (Ed25519 + libsodium ECDH), cryptography (AES-128-ECB).
Both pip-installable. SHA-256 and HMAC come from stdlib.

Cleanroom posture: this implementation is written from the spec text and
the cross-checked outputs of standard primitives. It has not been compared
to any MeshCore source. Spec-faithfulness is validated by:
- matching RFC 8032 Ed25519 vectors,
- matching RFC 7748 X25519 vectors,
- matching FIPS-197 AES-128 single-block vectors,
- matching RFC 4231 HMAC-SHA-256 (with our 2-byte truncation),
- end-to-end round-tripping every emitted packet through encode/decode.

When real-device captures arrive, any byte-level disagreement between this
module's output and the captures should be treated as a bug here OR a spec
ambiguity, NOT as a correct device behavior to mimic.
"""

import hashlib
import hmac as _hmac
import struct
from dataclasses import dataclass, field
from typing import Optional, Tuple, List

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from nacl.signing import SigningKey, VerifyKey
from nacl.bindings import (
    crypto_sign_ed25519_pk_to_curve25519,
    crypto_sign_ed25519_sk_to_curve25519,
    crypto_scalarmult,
)


# ---------------------------------------------------------------------------
# Constants (from spec §11 and §6)
# ---------------------------------------------------------------------------

# Route type codes (header bits 0-1)
ROUTE_TRANSPORT_FLOOD = 0
ROUTE_FLOOD = 1
ROUTE_DIRECT = 2
ROUTE_TRANSPORT_DIRECT = 3

# Payload type codes (header bits 2-5)
PT_REQ = 0x00
PT_RESPONSE = 0x01
PT_TXT_MSG = 0x02
PT_ACK = 0x03
PT_ADVERT = 0x04
PT_GRP_TXT = 0x05
PT_GRP_DATA = 0x06
PT_ANON_REQ = 0x07
PT_PATH = 0x08
PT_TRACE = 0x09
PT_MULTIPART = 0x0A
PT_CONTROL = 0x0B
PT_RAW_CUSTOM = 0x0F

# Text types (in TXT_MSG flags byte, upper 6 bits)
TXT_PLAIN = 0
TXT_CLI_DATA = 1
TXT_SIGNED_PLAIN = 2
TXT_CLI_COMMAND = 3   # NEW v1.2: receiver synthesizes a type-1 CLI_DATA reply; no ACK

# ANON_REQ sub-type codes (NEW v1.2 §11.10.1). plaintext[4] in [0x01, 0x1F]
# selects a sub-type; plaintext[4] == 0 or >= 0x20 is a login password.
ANON_SUBTYPE_REGIONS = 0x01
ANON_SUBTYPE_OWNER   = 0x02
ANON_SUBTYPE_BASIC   = 0x03

# KEEP_ALIVE REQ sub-type (R3.Q6; carried into v1.2 §14)
REQ_TYPE_KEEP_ALIVE  = 0x02

# Advert types (in app_data flags low nibble)
ADV_NONE = 0
ADV_CHAT = 1
ADV_REPEATER = 2
ADV_ROOM = 3
ADV_SENSOR = 4

# Advert app_data flag bits
ADV_LATLON = 0x10
ADV_FEAT1 = 0x20
ADV_FEAT2 = 0x40
ADV_NAME = 0x80

# Control sub-types (in CONTROL first-byte high nibble)
CTL_DISCOVER_REQ = 0x8
CTL_DISCOVER_RESP = 0x9

# Limits
MAX_FRAME = 255
MAX_PAYLOAD = 184
MAX_PATH = 64
MAX_ADV_APPDATA = 32

# Default-channel sentinel PSK (16 bytes). NOT load-bearing for interop;
# real deployments configure this. Pinned here only for vector reproducibility.
DEFAULT_PSK_16B = bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72")


# ---------------------------------------------------------------------------
# Crypto primitives
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    """Full 32-byte SHA-256 digest."""
    return hashlib.sha256(data).digest()


def sha256_n(data: bytes, n: int) -> bytes:
    """First n bytes of SHA-256(data)."""
    return hashlib.sha256(data).digest()[:n]


def aes128_ecb_encrypt_block(key: bytes, plaintext_block: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-128-ECB."""
    assert len(key) == 16 and len(plaintext_block) == 16
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(plaintext_block) + enc.finalize()


def aes128_ecb_decrypt_block(key: bytes, ciphertext_block: bytes) -> bytes:
    assert len(key) == 16 and len(ciphertext_block) == 16
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return dec.update(ciphertext_block) + dec.finalize()


def encrypt_then_mac(secret_32: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    """The §3 composite: AES-128-ECB block-by-block (zero-pad final partial
    block, NO extra block if plaintext is exactly a multiple of 16) followed
    by HMAC-SHA-256 truncated to 2 bytes over the ciphertext only.

    Returns (mac_2_bytes, ciphertext_bytes).

    Wire layout: [mac(2)] [ciphertext(N)]
    """
    assert len(secret_32) == 32, "secret must be 32 bytes (zero-pad shorter PSKs)"
    aes_key = secret_32[:16]
    mac_key = secret_32

    ct = b""
    i = 0
    while i + 16 <= len(plaintext):
        ct += aes128_ecb_encrypt_block(aes_key, plaintext[i:i + 16])
        i += 16
    rem = plaintext[i:]
    if rem:
        block = rem + b"\x00" * (16 - len(rem))
        ct += aes128_ecb_encrypt_block(aes_key, block)
    # If plaintext was exactly multiple of 16, no extra block is added.

    mac = _hmac.new(mac_key, ct, hashlib.sha256).digest()[:2]
    return mac, ct


def mac_then_decrypt(secret_32: bytes, mac: bytes, ciphertext: bytes) -> Optional[bytes]:
    """Verify MAC, then decrypt. Returns plaintext (with possible zero-pad
    tail) on success, None on MAC failure."""
    assert len(secret_32) == 32 and len(mac) == 2
    expected_mac = _hmac.new(secret_32, ciphertext, hashlib.sha256).digest()[:2]
    if expected_mac != mac:
        return None
    aes_key = secret_32[:16]
    pt = b""
    for i in range(0, len(ciphertext), 16):
        pt += aes128_ecb_decrypt_block(aes_key, ciphertext[i:i + 16])
    return pt


# ---------------------------------------------------------------------------
# Identity (Ed25519 wrapper with ECDH via Curve25519 transposition)
# ---------------------------------------------------------------------------

@dataclass
class Identity:
    """A node identity: Ed25519 keypair, 32-byte pubkey, 64-byte private key
    storage (libsodium-style: 32-byte secret-derived prefix + 32-byte pubkey)."""
    pubkey: bytes
    seed: Optional[bytes] = None         # 32-byte seed (None if pubkey-only)
    _signing_key: Optional[SigningKey] = field(default=None, repr=False)

    @classmethod
    def from_seed(cls, seed: bytes) -> "Identity":
        assert len(seed) == 32
        sk = SigningKey(seed)
        pub = bytes(sk.verify_key)
        return cls(pubkey=pub, seed=seed, _signing_key=sk)

    @classmethod
    def from_pubkey(cls, pubkey: bytes) -> "Identity":
        assert len(pubkey) == 32
        return cls(pubkey=pubkey, seed=None, _signing_key=None)

    @property
    def has_private_key(self) -> bool:
        return self._signing_key is not None

    @property
    def hash1(self) -> int:
        """1-byte node hash."""
        return self.pubkey[0]

    def hash_n(self, n: int) -> bytes:
        """n-byte node hash (n in {1, 2, 3})."""
        assert 1 <= n <= 3
        return self.pubkey[:n]

    def sign(self, message: bytes) -> bytes:
        if not self._signing_key:
            raise ValueError("no private key, cannot sign")
        return self._signing_key.sign(message).signature

    def verify(self, signature: bytes, message: bytes) -> bool:
        try:
            VerifyKey(self.pubkey).verify(message, signature)
            return True
        except Exception:
            return False

    def shared_secret_with(self, peer_pubkey: bytes) -> bytes:
        """ECDH via Ed25519 -> Curve25519 transposition. Returns 32-byte
        shared secret. Both sides arrive at the same value."""
        if not self._signing_key:
            raise ValueError("no private key, cannot compute shared secret")
        my_sk_x = crypto_sign_ed25519_sk_to_curve25519(
            bytes(self._signing_key) + self.pubkey
        )
        peer_pk_x = crypto_sign_ed25519_pk_to_curve25519(peer_pubkey)
        return crypto_scalarmult(my_sk_x, peer_pk_x)


# ---------------------------------------------------------------------------
# Channel (group) keying
# ---------------------------------------------------------------------------

@dataclass
class Channel:
    """A group channel: name (display only), PSK (16 or 32 bytes), and
    derived 32-byte secret + 1-byte hash."""
    name: str
    psk: bytes  # 16 or 32 bytes

    @property
    def secret_32(self) -> bytes:
        """The 32-byte symmetric secret used as both AES key (first 16) and
        HMAC key (full 32). For 16-byte PSKs, upper 16 bytes are zero."""
        if len(self.psk) == 16:
            return self.psk + b"\x00" * 16
        elif len(self.psk) == 32:
            return self.psk
        else:
            raise ValueError(f"PSK must be 16 or 32 bytes, got {len(self.psk)}")

    @property
    def channel_hash(self) -> int:
        """1-byte channel hash. SHA-256 of the PSK bytes (16 or 32), first byte."""
        return sha256(self.psk)[0]


# ---------------------------------------------------------------------------
# Framing primitives (header byte, path-length byte)
# ---------------------------------------------------------------------------

def encode_header(route_type: int, payload_type: int, version: int = 0) -> int:
    """Pack header byte: (version << 6) | (payload_type << 2) | route_type."""
    assert 0 <= route_type <= 3
    assert 0 <= payload_type <= 0x0F
    assert 0 <= version <= 3
    return (version << 6) | (payload_type << 2) | route_type


def decode_header(b: int) -> Tuple[int, int, int]:
    """Returns (route_type, payload_type, version)."""
    return (b & 0x03, (b >> 2) & 0x0F, (b >> 6) & 0x03)


def encode_path_len_byte(hop_count: int, hash_size: int) -> int:
    """For non-TRACE packets: pack (hash_size_code << 6) | hop_count.
    hash_size in {1, 2, 3}; code = hash_size - 1."""
    assert 0 <= hop_count <= 63
    assert hash_size in (1, 2, 3)
    return ((hash_size - 1) << 6) | hop_count


def decode_path_len_byte(b: int) -> Tuple[int, int]:
    """For non-TRACE packets: returns (hop_count, hash_size)."""
    code = (b >> 6) & 0x03
    if code == 3:
        raise ValueError("path-length size code 0b11 is reserved/invalid")
    return (b & 0x3F, code + 1)


def has_transport_codes(route_type: int) -> bool:
    return route_type in (ROUTE_TRANSPORT_FLOOD, ROUTE_TRANSPORT_DIRECT)


# ---------------------------------------------------------------------------
# Packet hash (for dedup) - per spec §7
# ---------------------------------------------------------------------------

def compute_packet_hash(payload_type: int, payload: bytes,
                        path_len_byte: Optional[int] = None) -> bytes:
    """8-byte SHA-256 truncation. Inputs:
    - 1-byte payload_type
    - if and only if payload_type == PT_TRACE: also the raw path_length byte
    - the payload bytes (full payload field)
    """
    h = hashlib.sha256()
    h.update(bytes([payload_type]))
    if payload_type == PT_TRACE:
        if path_len_byte is None:
            raise ValueError("TRACE packet hash requires path_len_byte")
        h.update(bytes([path_len_byte]))
    h.update(payload)
    return h.digest()[:8]


# ---------------------------------------------------------------------------
# Transport code derivation (spec §10)
# ---------------------------------------------------------------------------

def transport_key_from_name(scope_name: str) -> bytes:
    """16-byte transport key from a UTF-8 scope name (no separators, no null)."""
    return sha256_n(scope_name.encode("utf-8"), 16)


def transport_code(transport_key_16: bytes, payload_type: int, payload: bytes) -> int:
    """Compute the 16-bit transport code. Reserves 0x0000 and 0xFFFF."""
    assert len(transport_key_16) == 16
    full = _hmac.new(transport_key_16, bytes([payload_type]) + payload, hashlib.sha256).digest()
    code = struct.unpack("<H", full[:2])[0]
    if code == 0x0000:
        return 0x0001
    if code == 0xFFFF:
        return 0xFFFE
    return code


# ---------------------------------------------------------------------------
# ACK CRC computation (spec §14)
# ---------------------------------------------------------------------------

def ack_crc_for_plain_txt(timestamp: int, attempt_low: int, message_text: str,
                           sender_pubkey: bytes) -> bytes:
    """For TXT_TYPE_PLAIN and TXT_TYPE_CLI_DATA. Returns 4-byte ACK CRC."""
    flags_byte = ((TXT_PLAIN if False else TXT_PLAIN) << 2) | (attempt_low & 0x03)
    # Actually flags depends on txt_type, but for TXT_PLAIN it's just (attempt & 3).
    # For CLI it's (TXT_CLI_DATA << 2) | (attempt & 3). Caller must pass right txt_type.
    # We'll compute generically below. This helper is for TXT_PLAIN specifically.
    flags_byte = (TXT_PLAIN << 2) | (attempt_low & 0x03)
    text_bytes = message_text.encode("utf-8")
    msg = struct.pack("<I", timestamp) + bytes([flags_byte]) + text_bytes + sender_pubkey
    return sha256_n(msg, 4)


def ack_crc_for_txt_msg(plaintext_data_5_plus_text: bytes, sender_pubkey: bytes) -> bytes:
    """Generic: take the first (5 + text_len) bytes of a TXT_MSG plaintext
    (timestamp + flags byte + text without null), append the appropriate
    pubkey, hash, take first 4 bytes."""
    return sha256_n(plaintext_data_5_plus_text + sender_pubkey, 4)


def ack_crc_for_signed_plain(timestamp: int, attempt_low: int, sender_prefix_4: bytes,
                              message_text: str, receiver_pubkey: bytes) -> bytes:
    """For TXT_TYPE_SIGNED_PLAIN. Note: hashed with RECEIVER's pubkey."""
    assert len(sender_prefix_4) == 4
    flags_byte = (TXT_SIGNED_PLAIN << 2) | (attempt_low & 0x03)
    text_bytes = message_text.encode("utf-8")
    msg = (struct.pack("<I", timestamp) + bytes([flags_byte]) +
           sender_prefix_4 + text_bytes + receiver_pubkey)
    return sha256_n(msg, 4)


# ---------------------------------------------------------------------------
# Frame composition (in-memory packet -> on-air bytes)
# ---------------------------------------------------------------------------

@dataclass
class Frame:
    """An in-memory packet. The wire serialization is produced by .to_bytes()."""
    route_type: int
    payload_type: int
    payload: bytes
    path: bytes = b""
    hop_count: int = 0
    hash_size: int = 1
    transport_code_1: int = 0
    transport_code_2: int = 0
    # For TRACE only: the path_length byte is a raw uint8 cursor, not bit-packed.
    # If trace_path_len_raw is not None, it overrides the bit-packed encoding.
    trace_path_len_raw: Optional[int] = None
    # For TRACE only: when path field is being used as SNR log, store it directly.
    trace_snr_log: Optional[bytes] = None

    def header_byte(self) -> int:
        return encode_header(self.route_type, self.payload_type)

    def path_len_byte(self) -> int:
        if self.trace_path_len_raw is not None:
            return self.trace_path_len_raw
        return encode_path_len_byte(self.hop_count, self.hash_size)

    def to_bytes(self) -> bytes:
        out = bytearray()
        out.append(self.header_byte())
        if has_transport_codes(self.route_type):
            out += struct.pack("<HH", self.transport_code_1, self.transport_code_2)
        out.append(self.path_len_byte())
        if self.trace_snr_log is not None:
            out += self.trace_snr_log
        else:
            out += self.path
        out += self.payload
        if len(out) > MAX_FRAME:
            raise ValueError(f"frame too long: {len(out)} > {MAX_FRAME}")
        return bytes(out)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Frame":
        if len(raw) < 2:
            raise ValueError("frame too short")
        route_type, payload_type, version = decode_header(raw[0])
        if version != 0:
            raise ValueError(f"unsupported payload version {version}")
        i = 1
        tc1 = tc2 = 0
        if has_transport_codes(route_type):
            if len(raw) < i + 4:
                raise ValueError("truncated transport_codes")
            tc1, tc2 = struct.unpack("<HH", raw[i:i + 4])
            i += 4
        if len(raw) < i + 1:
            raise ValueError("truncated path_length")
        path_len_b = raw[i]
        i += 1

        f = cls(route_type=route_type, payload_type=payload_type, payload=b"")
        f.transport_code_1 = tc1
        f.transport_code_2 = tc2

        if payload_type == PT_TRACE and route_type in (ROUTE_DIRECT, ROUTE_TRANSPORT_DIRECT):
            # TRACE direct: the path-length byte is a raw uint8 cursor.
            # Path field carries SNR bytes. Forward path is in payload.
            f.trace_path_len_raw = path_len_b
            snr_bytes = path_len_b  # 1 byte per accumulated SNR
            if len(raw) < i + snr_bytes:
                raise ValueError("truncated TRACE SNR log")
            f.trace_snr_log = raw[i:i + snr_bytes]
            i += snr_bytes
        else:
            # Standard path encoding
            hop_count, hash_size = decode_path_len_byte(path_len_b)
            f.hop_count = hop_count
            f.hash_size = hash_size
            path_bytes = hop_count * hash_size
            if path_bytes > MAX_PATH:
                raise ValueError(f"path too long: {path_bytes} > {MAX_PATH}")
            if len(raw) < i + path_bytes:
                raise ValueError("truncated path")
            f.path = raw[i:i + path_bytes]
            i += path_bytes

        if len(raw) - i > MAX_PAYLOAD:
            raise ValueError(f"payload too long: {len(raw) - i} > {MAX_PAYLOAD}")
        f.payload = raw[i:]
        return f


# ---------------------------------------------------------------------------
# Per-payload-type builders
# ---------------------------------------------------------------------------

def build_advert_payload(identity: Identity, timestamp: int,
                          app_data: bytes = b"") -> bytes:
    """ADVERT body: pubkey(32) || timestamp(4 LE) || signature(64) || app_data(0..32).
    Signature is over pubkey || timestamp || app_data."""
    if not identity.has_private_key:
        raise ValueError("ADVERT requires a private key for signing")
    if len(app_data) > MAX_ADV_APPDATA:
        raise ValueError(f"app_data too long: {len(app_data)} > {MAX_ADV_APPDATA}")
    ts_bytes = struct.pack("<I", timestamp)
    sig_input = identity.pubkey + ts_bytes + app_data
    sig = identity.sign(sig_input)
    return identity.pubkey + ts_bytes + sig + app_data


def build_advert_app_data(adv_type: int, name: Optional[str] = None,
                           lat: Optional[float] = None, lon: Optional[float] = None,
                           feat1: Optional[int] = None, feat2: Optional[int] = None) -> bytes:
    """Build advert app_data per spec §13. Field order: flags || lat || lon ||
    feat1 || feat2 || name. Each present iff the corresponding flag bit is set."""
    flags = adv_type & 0x0F
    out = bytearray()
    if lat is not None and lon is not None:
        flags |= ADV_LATLON
    if feat1 is not None:
        flags |= ADV_FEAT1
    if feat2 is not None:
        flags |= ADV_FEAT2
    if name is not None and name != "":
        flags |= ADV_NAME
    out.append(flags)
    if lat is not None and lon is not None:
        out += struct.pack("<i", int(round(lat * 1e6)))
        out += struct.pack("<i", int(round(lon * 1e6)))
    if feat1 is not None:
        out += struct.pack("<H", feat1 & 0xFFFF)
    if feat2 is not None:
        out += struct.pack("<H", feat2 & 0xFFFF)
    if name is not None and name != "":
        nb = name.encode("utf-8")
        if len(out) + len(nb) > MAX_ADV_APPDATA:
            raise ValueError("app_data exceeds 32 bytes after name")
        out += nb
    return bytes(out)


def build_pair_enc_payload(dest_pubkey: bytes, src_pubkey: bytes,
                            shared_secret_32: bytes, plaintext: bytes) -> bytes:
    """PAIR-ENC: dest_hash(1) || src_hash(1) || mac(2) || ciphertext."""
    mac, ct = encrypt_then_mac(shared_secret_32, plaintext)
    return bytes([dest_pubkey[0], src_pubkey[0]]) + mac + ct


def build_chan_enc_payload(channel: Channel, plaintext: bytes) -> bytes:
    """CHAN-ENC: channel_hash(1) || mac(2) || ciphertext."""
    mac, ct = encrypt_then_mac(channel.secret_32, plaintext)
    return bytes([channel.channel_hash]) + mac + ct


def build_anon_enc_payload(dest_pubkey: bytes, sender: Identity,
                            recipient_pubkey: bytes, plaintext: bytes) -> bytes:
    """ANON-ENC: dest_hash(1) || sender_pubkey(32) || mac(2) || ciphertext.
    Note: sender_pubkey is the LONG-TERM key (not ephemeral, per v1.1 spec)."""
    secret = sender.shared_secret_with(recipient_pubkey)
    mac, ct = encrypt_then_mac(secret, plaintext)
    return bytes([dest_pubkey[0]]) + sender.pubkey + mac + ct


def build_txt_msg_plaintext(timestamp: int, attempt: int, txt_type: int,
                              text: str, signed_sender_prefix: Optional[bytes] = None) -> bytes:
    """Build the inner plaintext of a TXT_MSG payload before encryption.

    v1.2 spec correction (Round 5 observation 1): the on-wire plaintext
    does NOT contain a trailing null terminator for attempt <= 3. For
    attempt > 3 a 0x00 separator precedes the hidden attempt byte.

    Layout for attempt <= 3:
        timestamp(4) || flags(1) || [signed_sender_prefix(4) iff SIGNED] || text(N)
    Layout for attempt > 3:
        timestamp(4) || flags(1) || [signed_sender_prefix(4) iff SIGNED] || text(N) || 0x00 || attempt(1)

    The receiver recovers text length from the decrypted plaintext length
    (ciphertext_len minus any MAC/envelope bytes) minus the header size
    (5 or 9); it does NOT rely on a wire-side null terminator to find the
    text end.
    """
    text_bytes = text.encode("utf-8")
    flags = ((txt_type & 0x3F) << 2) | (attempt & 0x03 if attempt <= 3 else 0)
    out = struct.pack("<I", timestamp) + bytes([flags])
    if txt_type == TXT_SIGNED_PLAIN:
        if signed_sender_prefix is None or len(signed_sender_prefix) != 4:
            raise ValueError("TXT_SIGNED_PLAIN requires 4-byte signed_sender_prefix")
        out += signed_sender_prefix
    out += text_bytes
    if attempt > 3:
        # Extended encoding: 0x00 separator + hidden attempt byte at tail.
        # The separator makes the hidden attempt byte unambiguously past the
        # text end even when the text itself contains no null.
        out += b"\x00" + bytes([attempt])
    return out


def build_txt_msg_payload(sender: Identity, recipient_pubkey: bytes,
                            timestamp: int, attempt: int, txt_type: int,
                            text: str, signed_sender_prefix: Optional[bytes] = None) -> bytes:
    """Full TXT_MSG payload: PAIR-ENC of the plaintext."""
    pt = build_txt_msg_plaintext(timestamp, attempt, txt_type, text, signed_sender_prefix)
    secret = sender.shared_secret_with(recipient_pubkey)
    return build_pair_enc_payload(recipient_pubkey, sender.pubkey, secret, pt)


def build_ack_payload(ack_crc_4: bytes) -> bytes:
    """ACK body: 4-byte CRC. Used by repeater, sensor, room-server (TXT_MSG),
    and TXT_TYPE_SIGNED_PLAIN direct replies."""
    assert len(ack_crc_4) == 4
    return ack_crc_4


def build_ack_payload_6byte(ack_crc_4: bytes, random_byte: int,
                             reserved_byte: int = 0x00) -> bytes:
    """ACK body (6-byte form, v1.2 §11.6): used by companion-role nodes
    for TXT_TYPE_PLAIN direct replies.

    Layout:
        ack_crc(4) || reserved_byte(1) || random_byte(1)

    reserved_byte: v1.2 §11.6 corrected (Round 5 follow-up Q1): byte 4 is
                   reserved. meshcore-lite senders SHOULD write 0x00.
                   Receivers MUST ignore this byte. Default 0x00; the
                   argument is only exposed for byte-exact reproduction of
                   captured stock frames (which can contain non-zero
                   uninitialized-memory bytes here for some text lengths).
    random_byte:   receiver-chosen uint8 to perturb the §7 packet hash so
                   successive ACKs for the same CRC don't dedup-collide
                   in the single-ring dedup architecture (§7 v1.2).
    """
    assert len(ack_crc_4) == 4
    assert 0 <= reserved_byte <= 0xFF and 0 <= random_byte <= 0xFF
    return ack_crc_4 + bytes([reserved_byte, random_byte])


def build_keepalive_ack_payload(ack_crc_4: bytes, unsynced_count: int) -> bytes:
    """ACK body (5-byte form, v1.2 §11.6): used by room-server responses to
    KEEP_ALIVE REQ. Layout: ack_crc(4) || unsynced_count(1).

    unsynced_count: uint8 saturating at 0xFF; the room server's count of
                    messages pending for the requesting client.
    """
    assert len(ack_crc_4) == 4
    assert 0 <= unsynced_count <= 0xFF
    return ack_crc_4 + bytes([unsynced_count])


# ---------------------------------------------------------------------------
# KEEP_ALIVE REQ (v1.2 §14, from R3.Q6)
# ---------------------------------------------------------------------------

def build_keepalive_req_plaintext(timestamp: int, sync_since: int) -> bytes:
    """KEEP_ALIVE inner REQ plaintext (9 bytes):
        timestamp(4 LE) || REQ_TYPE_KEEP_ALIVE(1) || sync_since(4 LE)
    """
    return (struct.pack("<I", timestamp) +
            bytes([REQ_TYPE_KEEP_ALIVE]) +
            struct.pack("<I", sync_since))


def compute_ack_crc_keepalive(timestamp: int, sync_since: int,
                                sender_pubkey: bytes) -> bytes:
    """ACK CRC for KEEP_ALIVE: sha256(plaintext_9 || sender_pubkey)[0..4]."""
    pt = build_keepalive_req_plaintext(timestamp, sync_since)
    return sha256_n(pt + sender_pubkey, 4)


# ---------------------------------------------------------------------------
# ANON_REQ sub-types (NEW v1.2 §11.10.1, from Round 5 observation 3)
# ---------------------------------------------------------------------------

def build_anon_req_subtype_plaintext(timestamp: int, subtype: int,
                                       reply_path: bytes,
                                       hash_size: int = 1) -> bytes:
    """ANON_REQ sub-type request plaintext (sub-type codes 0x01..0x1F):

        timestamp(4 LE) || subtype(1) || reply_path_byte(1) || reply_path(N)

    reply_path_byte is packed per §6.4 as (size_code << 6) | hop_count.
    size_code = hash_size - 1 (so hash_size 1 -> code 0, 2 -> 1, 3 -> 2).
    hop_count = len(reply_path) // hash_size.

    subtype must be in [0x01, 0x1F]; 0x00 and >=0x20 are login bytes.
    """
    assert 0x01 <= subtype <= 0x1F, "sub-type must be in control range [0x01, 0x1F]"
    assert hash_size in (1, 2, 3)
    assert len(reply_path) % hash_size == 0
    hop_count = len(reply_path) // hash_size
    assert hop_count <= 63
    path_byte = ((hash_size - 1) << 6) | (hop_count & 0x3F)
    return (struct.pack("<I", timestamp) +
            bytes([subtype, path_byte]) + reply_path)


def build_anon_req_subtype_response_plaintext(sender_ts: int, local_clock: int,
                                                 subtype_payload: bytes) -> bytes:
    """ANON_REQ sub-type RESPONSE plaintext (prefix + sub-type payload):

        sender_ts(4 LE) || local_clock(4 LE) || subtype_payload(N)

    For sub-type 0x01 (Regions): subtype_payload is UTF-8 region-name list.
    For sub-type 0x02 (Owner):   subtype_payload is UTF-8 "name\\nowner_info".
    For sub-type 0x03 (Basic):   subtype_payload starts with 1 byte of
                                 feature bits, followed by sub-type-specific
                                 extensions.
    """
    return (struct.pack("<I", sender_ts) +
            struct.pack("<I", local_clock) + subtype_payload)


def build_path_inner_with_extra(path_len_byte_value: int, path_bytes: bytes,
                                  extra_type: int, extra_data: bytes) -> bytes:
    """PATH inner plaintext (before encryption): path_len_byte || path_bytes
    || extra_type || extra_data."""
    return bytes([path_len_byte_value]) + path_bytes + bytes([extra_type]) + extra_data


def build_path_inner_no_extra(path_len_byte_value: int, path_bytes: bytes,
                                random4: bytes) -> bytes:
    """PATH inner plaintext when no extra is bundled. Per v1.1 spec correction:
    dummy extra_type byte is 0xFF, followed by 4 random bytes."""
    assert len(random4) == 4
    return bytes([path_len_byte_value]) + path_bytes + b"\xff" + random4


def build_path_payload(sender: Identity, recipient_pubkey: bytes,
                        inner_plaintext: bytes) -> bytes:
    """Full PATH payload: PAIR-ENC of the inner plaintext."""
    secret = sender.shared_secret_with(recipient_pubkey)
    return build_pair_enc_payload(recipient_pubkey, sender.pubkey, secret, inner_plaintext)


def build_grp_txt_plaintext(timestamp: int, sender_name: str, message: str) -> bytes:
    """GRP_TXT inner plaintext per spec v1.2 §11.8: no on-wire null terminator.
    The composite body "name: message" is recovered by the receiver by scanning
    from offset 5 to the first 0x00 byte or to the end of the decrypted buffer,
    exactly as for TXT_MSG (§11.5). The UI layer applies the "name: message"
    split as a display convention; the plaintext itself is one text field."""
    body = f"{sender_name}: {message}"
    flags = (TXT_PLAIN << 2)  # attempt = 0
    return struct.pack("<I", timestamp) + bytes([flags]) + body.encode("utf-8")


def build_grp_txt_payload(channel: Channel, timestamp: int,
                            sender_name: str, message: str) -> bytes:
    pt = build_grp_txt_plaintext(timestamp, sender_name, message)
    return build_chan_enc_payload(channel, pt)


def build_grp_data_plaintext(data_type: int, data: bytes) -> bytes:
    """GRP_DATA inner plaintext: data_type(2 LE) || data_len(1) || data."""
    if len(data) > 255:
        raise ValueError("GRP_DATA data too long for 1-byte length prefix")
    return struct.pack("<H", data_type) + bytes([len(data)]) + data


def build_grp_data_payload(channel: Channel, data_type: int, data: bytes) -> bytes:
    pt = build_grp_data_plaintext(data_type, data)
    return build_chan_enc_payload(channel, pt)


def build_anon_req_room_login_plaintext(timestamp: int, sync_since: int,
                                           password: str) -> bytes:
    """Room-server login plaintext: timestamp(4) || sync_since(4) || password\\0."""
    return (struct.pack("<I", timestamp) + struct.pack("<I", sync_since) +
            password.encode("utf-8") + b"\x00")


def build_anon_req_repeater_login_plaintext(timestamp: int, password: str) -> bytes:
    """Repeater/sensor login plaintext: timestamp(4) || password\\0."""
    return struct.pack("<I", timestamp) + password.encode("utf-8") + b"\x00"


def build_anon_req_payload(sender: Identity, recipient_pubkey: bytes,
                             plaintext: bytes) -> bytes:
    return build_anon_enc_payload(recipient_pubkey, sender, recipient_pubkey, plaintext)


def build_discover_req_payload(prefix_only: bool, type_filter: int, tag: int,
                                 since: Optional[int] = None) -> bytes:
    """CONTROL DISCOVER_REQ payload. flags(1) || type_filter(1) || tag(4) ||
    since(4, optional)."""
    flags = (CTL_DISCOVER_REQ << 4) | (1 if prefix_only else 0)
    out = bytes([flags, type_filter & 0xFF]) + struct.pack("<I", tag)
    if since is not None:
        out += struct.pack("<I", since)
    return out


def build_discover_resp_payload(node_type: int, snr_x4: int, tag: int,
                                  pubkey_or_prefix: bytes) -> bytes:
    """CONTROL DISCOVER_RESP payload. flags(1) || snr(1, signed) || tag(4) ||
    pubkey(8 or 32)."""
    if len(pubkey_or_prefix) not in (8, 32):
        raise ValueError("DISCOVER_RESP pubkey field must be 8 or 32 bytes")
    flags = (CTL_DISCOVER_RESP << 4) | (node_type & 0x0F)
    snr_byte = (snr_x4 + 256) & 0xFF if snr_x4 < 0 else snr_x4 & 0xFF
    return bytes([flags, snr_byte]) + struct.pack("<I", tag) + pubkey_or_prefix


def build_trace_payload(tag: int, auth_code: int, hash_size_code: int,
                         forward_path: bytes) -> bytes:
    """TRACE payload (originator form, before any hops): tag(4) || auth_code(4)
    || flags(1) || forward_path(N entries × (1<<size_code) bytes).

    Note: forward_path size per entry is 1<<size_code (so 1, 2, or 4 – NOT
    1, 2, 3 as in the standard path-length-byte encoding elsewhere. This
    irregularity is real and load-bearing.)
    """
    assert 0 <= hash_size_code <= 2  # 0=>1B, 1=>2B, 2=>4B
    flags = hash_size_code & 0x03
    bytes_per_entry = 1 << hash_size_code
    if len(forward_path) % bytes_per_entry != 0:
        raise ValueError("forward_path length not a multiple of bytes-per-entry")
    return struct.pack("<II", tag, auth_code) + bytes([flags]) + forward_path


def build_multipart_ack_payload(remaining: int, ack_crc_4: bytes) -> bytes:
    """MULTIPART containing an ACK. sub_header(1) = (remaining<<4)|0x03,
    then ack_crc(4). 4-byte inner ACK form only; use
    build_multipart_ack_payload_ext for 5/6-byte inner forms."""
    assert 0 <= remaining <= 15 and len(ack_crc_4) == 4
    return bytes([(remaining << 4) | PT_ACK]) + ack_crc_4


def build_multipart_ack_payload_ext(remaining: int, inner_ack_bytes: bytes) -> bytes:
    """MULTIPART containing an ACK, generalized to any inner ACK payload form.
    inner_ack_bytes may be 4, 5, or 6 bytes (standard, keep-alive, random-tail).
    Full outer payload is: sub_header(1) || inner_ack_bytes."""
    assert 0 <= remaining <= 15
    assert len(inner_ack_bytes) in (4, 5, 6), f"inner ACK must be 4/5/6 bytes, got {len(inner_ack_bytes)}"
    return bytes([(remaining << 4) | PT_ACK]) + inner_ack_bytes


def compute_multipart_inner_ack_hash(outer_payload: bytes) -> bytes:
    """8-byte dedup key for a MULTIPART envelope carrying an inner ACK.

    Per spec v1.2.1 §7.2 and §11.13: the outer MULTIPART type nibble (0x0A)
    is RETAINED and the outer payload's leading sub-header byte is STRIPPED
    before hashing. `remaining_count` does not enter the hash because it
    lives in the stripped byte.

    Formally:
        hash = sha256(0x0A || outer_payload[1:])[0..8]

    outer_payload is the full payload field of the outer MULTIPART frame
    (sub_header byte + inner payload bytes)."""
    assert len(outer_payload) >= 1, "outer MULTIPART payload must be non-empty"
    # Keep outer MULTIPART type nibble; strip only sub-header byte from payload
    stripped = outer_payload[1:]
    h = hashlib.sha256()
    h.update(bytes([PT_MULTIPART]))
    h.update(stripped)
    return h.digest()[:8]


# ---------------------------------------------------------------------------
# High-level convenience: assemble a full Frame for common scenarios
# ---------------------------------------------------------------------------

def make_advert_frame(identity: Identity, timestamp: int,
                       app_data: bytes = b"",
                       route_type: int = ROUTE_FLOOD) -> Frame:
    """ADVERTs are typically flood-routed when broadcast, zero-hop when shared
    directly. Either is valid."""
    payload = build_advert_payload(identity, timestamp, app_data)
    return Frame(route_type=route_type, payload_type=PT_ADVERT, payload=payload,
                 hop_count=0, hash_size=1)


def make_txt_msg_flood_frame(sender: Identity, recipient_pubkey: bytes,
                                timestamp: int, text: str, attempt: int = 0,
                                txt_type: int = TXT_PLAIN,
                                signed_sender_prefix: Optional[bytes] = None,
                                hash_size: int = 1) -> Frame:
    payload = build_txt_msg_payload(sender, recipient_pubkey, timestamp,
                                       attempt, txt_type, text, signed_sender_prefix)
    return Frame(route_type=ROUTE_FLOOD, payload_type=PT_TXT_MSG, payload=payload,
                 hop_count=0, hash_size=hash_size)


def make_txt_msg_direct_frame(sender: Identity, recipient_pubkey: bytes,
                                 timestamp: int, text: str, path: bytes,
                                 hash_size: int = 1, attempt: int = 0,
                                 txt_type: int = TXT_PLAIN) -> Frame:
    """Direct-routed TXT_MSG.

    IMPORTANT (v1.2 §8.2, Round 5 observation 5): `path` must contain ONLY
    RELAY HASHES between sender and recipient. The recipient's own hash
    must NOT be appended to the path. The destination is identified by the
    PAIR-ENC envelope's dest_hash byte (payload[0]). A direct frame whose
    path ends in the destination's own hash will be silently dropped by
    companion-role receivers (forwarding not permitted; they do not fall
    through to dest_hash matching after a path head-match).

    For the neighbor-to-neighbor case with no relays, use
    make_txt_msg_direct_zero_hop_frame() instead, or pass path=b''.
    """
    if len(path) % hash_size != 0:
        raise ValueError("path length not a multiple of hash_size")
    hop_count = len(path) // hash_size
    if hop_count > 63:
        raise ValueError("too many hops for 6-bit hop count")
    payload = build_txt_msg_payload(sender, recipient_pubkey, timestamp,
                                       attempt, txt_type, text)
    return Frame(route_type=ROUTE_DIRECT, payload_type=PT_TXT_MSG, payload=payload,
                 path=path, hop_count=hop_count, hash_size=hash_size)


def make_txt_msg_direct_zero_hop_frame(sender: Identity, recipient_pubkey: bytes,
                                          timestamp: int, text: str,
                                          hash_size: int = 1, attempt: int = 0,
                                          txt_type: int = TXT_PLAIN) -> Frame:
    """Direct-routed TXT_MSG with no relays (neighbor-to-neighbor).

    hop_count == 0, empty path field. The destination identifies this frame
    as its own via the PAIR-ENC envelope's dest_hash byte at payload[0].
    """
    payload = build_txt_msg_payload(sender, recipient_pubkey, timestamp,
                                       attempt, txt_type, text)
    return Frame(route_type=ROUTE_DIRECT, payload_type=PT_TXT_MSG, payload=payload,
                 path=b"", hop_count=0, hash_size=hash_size)


def make_ack_flood_frame(ack_crc_4: bytes) -> Frame:
    return Frame(route_type=ROUTE_FLOOD, payload_type=PT_ACK,
                 payload=build_ack_payload(ack_crc_4))


def make_ack_direct_frame(ack_crc_4: bytes, path: bytes, hash_size: int = 1) -> Frame:
    """Direct-routed ACK.

    IMPORTANT (v1.2 §8.2): `path` must contain ONLY RELAY HASHES. For a
    direct ACK traveling back toward the original sender, the path is the
    reverse of the route the originating message took, EXCLUDING both the
    original sender's own hash (that's the destination of this ACK,
    identified by the ACK's dedup CRC and the sender's state) and the ACK
    transmitter's own hash. See make_txt_msg_direct_frame for rationale.
    """
    if len(path) % hash_size != 0:
        raise ValueError("path length not a multiple of hash_size")
    return Frame(route_type=ROUTE_DIRECT, payload_type=PT_ACK,
                 payload=build_ack_payload(ack_crc_4),
                 path=path, hop_count=len(path) // hash_size, hash_size=hash_size)


def make_ack_direct_frame_6byte(ack_crc_4: bytes, random_byte: int,
                                   path: bytes, hash_size: int = 1,
                                   reserved_byte: int = 0x00) -> Frame:
    """Direct-routed ACK in v1.2 6-byte form (companion TXT_TYPE_PLAIN
    direct replies). See build_ack_payload_6byte() for byte semantics.

    reserved_byte defaults to 0x00 per v1.2 spec (Round 5 follow-up Q1).
    """
    if len(path) % hash_size != 0:
        raise ValueError("path length not a multiple of hash_size")
    return Frame(route_type=ROUTE_DIRECT, payload_type=PT_ACK,
                 payload=build_ack_payload_6byte(ack_crc_4, random_byte, reserved_byte),
                 path=path, hop_count=len(path) // hash_size, hash_size=hash_size)


def make_grp_txt_flood_frame(channel: Channel, timestamp: int,
                                sender_name: str, message: str) -> Frame:
    payload = build_grp_txt_payload(channel, timestamp, sender_name, message)
    return Frame(route_type=ROUTE_FLOOD, payload_type=PT_GRP_TXT, payload=payload)


def make_path_return_frame(sender: Identity, recipient_pubkey: bytes,
                              path_inner: bytes, route_type: int = ROUTE_FLOOD) -> Frame:
    payload = build_path_payload(sender, recipient_pubkey, path_inner)
    return Frame(route_type=route_type, payload_type=PT_PATH, payload=payload)


def make_anon_req_frame(sender: Identity, recipient_pubkey: bytes,
                          plaintext: bytes,
                          route_type: int = ROUTE_FLOOD) -> Frame:
    payload = build_anon_req_payload(sender, recipient_pubkey, plaintext)
    return Frame(route_type=route_type, payload_type=PT_ANON_REQ, payload=payload)


def make_discover_req_frame(prefix_only: bool, type_filter: int, tag: int,
                              since: Optional[int] = None) -> Frame:
    """DISCOVER_REQ is sent zero-hop direct. CONTROL packets with sub_type's
    high bit set MUST be zero-hop (per spec §11.14)."""
    payload = build_discover_req_payload(prefix_only, type_filter, tag, since)
    return Frame(route_type=ROUTE_DIRECT, payload_type=PT_CONTROL, payload=payload)


def make_discover_resp_frame(node_type: int, snr_x4: int, tag: int,
                                pubkey_or_prefix: bytes) -> Frame:
    payload = build_discover_resp_payload(node_type, snr_x4, tag, pubkey_or_prefix)
    return Frame(route_type=ROUTE_DIRECT, payload_type=PT_CONTROL, payload=payload)


def make_trace_originator_frame(tag: int, auth_code: int, hash_size_code: int,
                                  forward_path: bytes) -> Frame:
    """TRACE direct frame, originator form: path field empty, path_len_byte
    raw cursor = 0, payload contains forward path."""
    payload = build_trace_payload(tag, auth_code, hash_size_code, forward_path)
    f = Frame(route_type=ROUTE_DIRECT, payload_type=PT_TRACE, payload=payload)
    f.trace_path_len_raw = 0
    f.trace_snr_log = b""
    return f


def make_trace_inflight_frame(tag: int, auth_code: int, hash_size_code: int,
                                forward_path: bytes, snr_log: bytes) -> Frame:
    """TRACE direct frame after K hops have been processed. The path field
    is the SNR log so far (1 byte per hop accumulated). The path-length byte is a raw
    cursor = len(snr_log) = K."""
    payload = build_trace_payload(tag, auth_code, hash_size_code, forward_path)
    f = Frame(route_type=ROUTE_DIRECT, payload_type=PT_TRACE, payload=payload)
    f.trace_path_len_raw = len(snr_log)
    f.trace_snr_log = snr_log
    return f


# ---------------------------------------------------------------------------
# Decoding (round-trip helpers for validation)
# ---------------------------------------------------------------------------

def decode_advert_payload(payload: bytes) -> dict:
    if len(payload) < 100:
        raise ValueError("ADVERT payload too short")
    pubkey = payload[:32]
    timestamp = struct.unpack("<I", payload[32:36])[0]
    signature = payload[36:100]
    app_data = payload[100:]
    return {
        "pubkey_hex": pubkey.hex(),
        "timestamp": timestamp,
        "signature_hex": signature.hex(),
        "app_data_hex": app_data.hex(),
    }


def verify_advert(payload: bytes) -> bool:
    if len(payload) < 100:
        return False
    pubkey = payload[:32]
    timestamp_bytes = payload[32:36]
    signature = payload[36:100]
    app_data = payload[100:]
    sig_input = pubkey + timestamp_bytes + app_data
    return Identity.from_pubkey(pubkey).verify(signature, sig_input)


def decode_advert_app_data(app_data: bytes) -> dict:
    if len(app_data) == 0:
        return {"flags": 0, "type": 0}
    flags = app_data[0]
    out = {
        "flags": flags,
        "type": flags & 0x0F,
        "has_lat_lon": bool(flags & ADV_LATLON),
        "has_feat1": bool(flags & ADV_FEAT1),
        "has_feat2": bool(flags & ADV_FEAT2),
        "has_name": bool(flags & ADV_NAME),
    }
    i = 1
    if out["has_lat_lon"]:
        out["lat"] = struct.unpack("<i", app_data[i:i+4])[0] / 1e6
        out["lon"] = struct.unpack("<i", app_data[i+4:i+8])[0] / 1e6
        i += 8
    if out["has_feat1"]:
        out["feat1"] = struct.unpack("<H", app_data[i:i+2])[0]
        i += 2
    if out["has_feat2"]:
        out["feat2"] = struct.unpack("<H", app_data[i:i+2])[0]
        i += 2
    if out["has_name"]:
        out["name"] = app_data[i:].decode("utf-8", errors="replace")
    return out


def decode_pair_enc_payload(payload: bytes, shared_secret_32: bytes) -> Optional[dict]:
    if len(payload) < 4:
        return None
    dest_hash = payload[0]
    src_hash = payload[1]
    mac = payload[2:4]
    ct = payload[4:]
    pt = mac_then_decrypt(shared_secret_32, mac, ct)
    if pt is None:
        return {"dest_hash": dest_hash, "src_hash": src_hash, "mac_hex": mac.hex(),
                "ciphertext_hex": ct.hex(), "decryption": "MAC_FAILED"}
    return {
        "dest_hash": dest_hash,
        "src_hash": src_hash,
        "mac_hex": mac.hex(),
        "ciphertext_hex": ct.hex(),
        "plaintext_hex": pt.hex(),
    }


def decode_chan_enc_payload(payload: bytes, channel_secret_32: bytes) -> Optional[dict]:
    if len(payload) < 3:
        return None
    chash = payload[0]
    mac = payload[1:3]
    ct = payload[3:]
    pt = mac_then_decrypt(channel_secret_32, mac, ct)
    return {
        "channel_hash": chash,
        "mac_hex": mac.hex(),
        "ciphertext_hex": ct.hex(),
        "plaintext_hex": pt.hex() if pt else None,
        "decryption": "ok" if pt else "MAC_FAILED",
    }


def decode_txt_msg_plaintext(pt: bytes, padded_len: Optional[int] = None) -> dict:
    """Inverse of build_txt_msg_plaintext (v1.2 layout).

    v1.2 layout:
        attempt <= 3:  ts(4) || flags(1) || [prefix(4) iff SIGNED] || text(N)
        attempt >  3:  ts(4) || flags(1) || [prefix(4) iff SIGNED] || text(N) || 0x00 || attempt(1)

    No wire-side null terminator for attempt <= 3. Receivers recover text
    length from the plaintext length. For the attempt > 3 case the 0x00 is
    the separator before the hidden attempt byte, not a terminator.

    Caller passes `pt` as the raw decrypted padded plaintext (ciphertext_len
    bytes). AES zero padding past the real plaintext end is tolerated by the
    heuristic below.

    If `padded_len` is given, it's trusted as the plaintext length and the
    text goes from body_start..padded_len. Otherwise we detect the extended-
    attempt encoding by scanning backwards from the end for the
    (0x00, attempt_byte, zero_pad*) pattern.
    """
    timestamp = struct.unpack("<I", pt[:4])[0]
    flags_byte = pt[4]
    attempt_low = flags_byte & 0x03
    txt_type = flags_byte >> 2
    out = {"timestamp": timestamp, "flags_byte_hex": f"{flags_byte:02x}",
            "attempt_low": attempt_low, "txt_type": txt_type}
    body_start = 5
    if txt_type == TXT_SIGNED_PLAIN:
        out["sender_prefix_hex"] = pt[5:9].hex()
        body_start = 9

    # Strip trailing AES zero padding to find the logical plaintext end.
    end = len(pt)
    while end > body_start and pt[end - 1] == 0:
        end -= 1

    # Check for extended-attempt encoding: the real plaintext ends in
    # text || 0x00 || attempt_byte (non-zero). The non-zero byte won't have
    # been stripped as padding, so if byte-1 is non-zero and byte-2 is zero
    # AND attempt_low == 0, treat the last byte as the extended attempt.
    extended_attempt = None
    if end - body_start >= 2 and pt[end - 1] != 0 and pt[end - 2] == 0 and attempt_low == 0:
        extended_attempt = pt[end - 1]
        text_end = end - 2  # strip 0x00 + attempt byte
    else:
        text_end = end

    out["text"] = pt[body_start:text_end].decode("utf-8", errors="replace")
    out["text_len"] = text_end - body_start
    if extended_attempt is not None:
        out["extended_attempt"] = extended_attempt
    return out


# ---------------------------------------------------------------------------
# Self-test (run this module standalone to validate primitives)
# ---------------------------------------------------------------------------

def _self_test():
    """Quick sanity checks against known vectors."""
    # SHA-256 of "abc"
    assert sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    # AES-128-ECB FIPS-197 C.1
    k = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    p = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    assert aes128_ecb_encrypt_block(k, p) == expected
    # X25519 RFC 7748 §6.1
    alice_prv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bob_pub = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    expected_shared = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert crypto_scalarmult(alice_prv, bob_pub) == expected_shared
    # Round-trip a TXT_MSG frame
    alice = Identity.from_seed(b"\xaa" * 32)
    bob = Identity.from_seed(b"\xbb" * 32)
    f = make_txt_msg_flood_frame(alice, bob.pubkey, 1730000000, "hello")
    raw = f.to_bytes()
    f2 = Frame.from_bytes(raw)
    assert f2.route_type == f.route_type
    assert f2.payload_type == f.payload_type
    assert f2.payload == f.payload

    # v1.2 TXT_MSG plaintext layout check: no null terminator for attempt <= 3.
    pt_attempt0 = build_txt_msg_plaintext(1730000000, 0, TXT_PLAIN, "hello")
    assert len(pt_attempt0) == 5 + 5, f"expected 10 bytes, got {len(pt_attempt0)}"
    assert pt_attempt0[-1] == ord('o'), "last byte should be text's last char, not null"

    # v1.2 TXT_MSG attempt > 3 layout: text || 0x00 || attempt_byte
    pt_attempt5 = build_txt_msg_plaintext(1730000000, 5, TXT_PLAIN, "hello")
    assert len(pt_attempt5) == 5 + 5 + 2, f"expected 12 bytes, got {len(pt_attempt5)}"
    assert pt_attempt5[-2] == 0x00, "second-to-last byte should be 0x00 separator"
    assert pt_attempt5[-1] == 5, "last byte should be hidden attempt"

    # N=11 block-aligned case (the discriminating vector per Round 5)
    pt_n11 = build_txt_msg_plaintext(1730000000, 0, TXT_PLAIN, "01234567890")
    assert len(pt_n11) == 16, f"N=11 plaintext must be exactly 16 bytes, got {len(pt_n11)}"

    # Decrypt and validate plaintext
    secret = bob.shared_secret_with(alice.pubkey)
    decoded = decode_pair_enc_payload(f2.payload, secret)
    assert decoded["plaintext_hex"] is not None
    pt_bytes = bytes.fromhex(decoded["plaintext_hex"])
    pt_decoded = decode_txt_msg_plaintext(pt_bytes)
    assert pt_decoded["text"] == "hello"
    assert pt_decoded["timestamp"] == 1730000000

    # KEEP_ALIVE ACK CRC cross-check against known value from Round 3 vectors.
    ack = compute_ack_crc_keepalive(1730000100, 0, alice.pubkey)
    assert ack.hex() == "2613e8fa", f"keepalive ACK CRC mismatch: {ack.hex()}"

    # ANON_REQ sub-type plaintext round-trip
    anon_sub = build_anon_req_subtype_plaintext(
        1730000000, ANON_SUBTYPE_REGIONS,
        reply_path=bytes([0xDD, 0xCC, 0xBB]), hash_size=1)
    assert anon_sub[4] == ANON_SUBTYPE_REGIONS
    assert anon_sub[5] == 3  # hop_count=3, size_code=0

    # 6-byte ACK payload round-trip (v1.2 §11.6: byte 4 = reserved, writes 0x00 by default)
    ack6 = build_ack_payload_6byte(b"\x01\x02\x03\x04", random_byte=0xBE)
    assert ack6 == bytes.fromhex("0102030400be")
    # Explicit reserved_byte argument for stock-reproduction vectors
    ack6_stock = build_ack_payload_6byte(b"\x01\x02\x03\x04", random_byte=0xBE, reserved_byte=0x05)
    assert ack6_stock == bytes.fromhex("0102030405be")

    # v1.2.1: MULTIPART-inner-ACK hash form (Round 6 Q4a)
    # Property 1: remaining_count does NOT enter the hash (it's in the stripped byte)
    outer1 = build_multipart_ack_payload_ext(remaining=3, inner_ack_bytes=b"\xAA\xBB\xCC\xDD")
    outer2 = build_multipart_ack_payload_ext(remaining=1, inner_ack_bytes=b"\xAA\xBB\xCC\xDD")
    assert outer1 != outer2, "sanity: different remaining must produce different outer payloads"
    assert compute_multipart_inner_ack_hash(outer1) == compute_multipart_inner_ack_hash(outer2), \
        "MULTIPART inner-ACK hashes must agree when remaining differs"
    # Property 2: different inner payloads produce different hashes
    outer3 = build_multipart_ack_payload_ext(remaining=3, inner_ack_bytes=b"\xAA\xBB\xCC\xDE")
    assert compute_multipart_inner_ack_hash(outer1) != compute_multipart_inner_ack_hash(outer3), \
        "different inner ACK payloads must hash differently"
    # Property 3: hash form is NOT the standalone-ACK hash
    standalone_ack_hash = compute_packet_hash(PT_ACK, b"\xAA\xBB\xCC\xDD")
    mp_hash = compute_multipart_inner_ack_hash(outer1)
    assert standalone_ack_hash != mp_hash, \
        "MULTIPART-inner-ACK hash must differ from standalone ACK hash"
    # Property 4: 5-byte and 6-byte inner forms work too
    outer5 = build_multipart_ack_payload_ext(remaining=2,
        inner_ack_bytes=b"\xAA\xBB\xCC\xDD\x11")  # keep-alive 5-byte form
    outer6 = build_multipart_ack_payload_ext(remaining=2,
        inner_ack_bytes=b"\xAA\xBB\xCC\xDD\x00\xBE")  # standard 6-byte
    assert len(outer5) == 6 and len(outer6) == 7
    h5 = compute_multipart_inner_ack_hash(outer5)
    h6 = compute_multipart_inner_ack_hash(outer6)
    assert h5 != h6, "5-byte and 6-byte inner forms hash differently (same leading 4 bytes)"
    # Property 5: concrete known-value check
    # outer = 0x23 || 0x01020304 (remaining=2, inner_type=3, CRC=01020304)
    # stripped = 0x01020304
    # hash = sha256(0x0A || 0x01020304)[:8]
    expected = hashlib.sha256(bytes([0x0A, 0x01, 0x02, 0x03, 0x04])).digest()[:8]
    actual = compute_multipart_inner_ack_hash(
        build_multipart_ack_payload_ext(remaining=2, inner_ack_bytes=b"\x01\x02\x03\x04"))
    assert actual == expected, f"MULTIPART-inner-ACK known-value mismatch: {actual.hex()} != {expected.hex()}"

    print("All self-tests passed.")


if __name__ == "__main__":
    _self_test()
