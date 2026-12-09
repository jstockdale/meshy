# SPDX-License-Identifier: BSD-3-Clause
"""Key material for decryption: channel PSKs, own identities, contacts,
transport scopes.  Secrets (PSKs, seeds, private scope keys) live only in
this object and in the mc-inspect child process; error messages name the
offending field but never repeat its value.

Keys file (JSON), so secrets stay out of shell history::

    {
      "channels":   [{"name": "public", "psk_hex": "8b33..."},
                     {"name": "club",   "psk_base64": "AQID..."}],
      "identities": [{"name": "me", "seed_hex": "<64 hex>",
                      "pubkey_hex": "<64 hex, optional>"}],
      "contacts":   [{"name": "alice", "pubkey_hex": "<64 hex>"}],
      "scopes":     [{"name": "region", "scope_name": "#my-region"},
                     {"name": "private", "key_hex": "<32 hex>"}]
    }
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

_NAME_RE = re.compile(r"^[A-Za-z0-9._:@#+\-]{1,64}$")


class KeyError_(ValueError):
    """Invalid key specification (message never contains the secret)."""


def _name(v: str, where: str) -> str:
    if not isinstance(v, str) or not _NAME_RE.match(v):
        raise KeyError_(f"{where}: name must be 1-64 of A-Z a-z 0-9 . _ : @ # + -")
    return v


def _hex(v, n_allowed: Tuple[int, ...], where: str) -> bytes:
    if not isinstance(v, str):
        raise KeyError_(f"{where}: expected a hex string")
    try:
        b = bytes.fromhex(v.strip())
    except ValueError:
        raise KeyError_(f"{where}: not valid hex") from None
    if len(b) not in n_allowed:
        raise KeyError_(f"{where}: must be {' or '.join(str(n) for n in n_allowed)} bytes, "
                        f"got {len(b)}")
    return b


def derive_pubkey(seed: bytes) -> Optional[bytes]:
    """Ed25519 public key of a 32-byte seed via PyNaCl, when installed.

    mc-inspect derives it itself on OpenSSL (and checks a given key against
    the seed); the stock mbedTLS backend has no Ed25519, so without this an
    --identity there would need its public key spelled out."""
    try:
        from nacl.signing import SigningKey
    except ImportError:
        return None
    return SigningKey(bytes(seed)).verify_key.encode()


@dataclass
class KeySet:
    channels: List[Tuple[str, bytes]] = field(default_factory=list)
    identities: List[Tuple[str, bytes, Optional[bytes]]] = field(default_factory=list)
    contacts: List[Tuple[str, bytes]] = field(default_factory=list)
    scopes: List[Tuple[str, str, bytes]] = field(default_factory=list)  # (name, kind, value)

    # -- construction ---------------------------------------------------
    def add_psk_arg(self, arg: str) -> None:
        name, sep, val = arg.partition(":")
        if not sep:
            raise KeyError_("--psk must be NAME:HEX")
        self.channels.append((_name(name, "--psk"), _hex(val, (16, 32), f"--psk {name}")))

    def add_identity_arg(self, arg: str) -> None:
        name, sep, val = arg.partition(":")
        if not sep:
            raise KeyError_("--identity must be NAME:SEEDHEX")
        self.identities.append((_name(name, "--identity"),
                                _hex(val, (32,), f"--identity {name}"), None))

    def add_contact_arg(self, arg: str) -> None:
        name, sep, val = arg.partition(":")
        if not sep:
            raise KeyError_("--contact must be NAME:PUBHEX")
        self.contacts.append((_name(name, "--contact"), _hex(val, (32,), f"--contact {name}")))

    def add_scope_arg(self, arg: str) -> None:
        name, sep, val = arg.partition(":")
        if not sep or not val:
            raise KeyError_("--scope must be NAME:#scope-name")
        self.scopes.append((_name(name, "--scope"), "name", val.encode("utf-8")))

    def load_file(self, path: Path) -> List[str]:
        """Merge a keys file; returns warnings (e.g. permissive file mode)."""
        warnings = []
        try:
            st = path.stat()
            if os.name == "posix" and st.st_mode & (stat.S_IRGRP | stat.S_IROTH):
                warnings.append(f"keys file {path} is readable by other users "
                                f"(chmod 600 {path})")
            data = json.loads(path.read_text())
        except OSError as e:
            raise KeyError_(f"cannot read keys file {path}: {e.strerror}") from None
        except json.JSONDecodeError as e:
            raise KeyError_(f"keys file {path} is not valid JSON (line {e.lineno})") from None
        if not isinstance(data, dict):
            raise KeyError_(f"keys file {path}: top level must be an object")
        unknown = set(data) - {"channels", "identities", "contacts", "scopes", "comment"}
        if unknown:
            raise KeyError_(f"keys file {path}: unknown sections {sorted(unknown)}")
        for i, c in enumerate(data.get("channels", [])):
            w = f"{path}: channels[{i}]"
            if not isinstance(c, dict):
                raise KeyError_(f"{w}: must be an object")
            if "psk_hex" in c:
                psk = _hex(c["psk_hex"], (16, 32), f"{w}.psk_hex")
            elif "psk_base64" in c:
                try:
                    psk = base64.b64decode(c["psk_base64"], validate=True)
                except (binascii.Error, TypeError, ValueError):
                    raise KeyError_(f"{w}.psk_base64: not valid base64") from None
                if len(psk) not in (16, 32):
                    raise KeyError_(f"{w}.psk_base64: must decode to 16 or 32 bytes (§12.1)")
            else:
                raise KeyError_(f"{w}: needs psk_hex or psk_base64")
            self.channels.append((_name(c.get("name", ""), w), psk))
        for i, c in enumerate(data.get("identities", [])):
            w = f"{path}: identities[{i}]"
            if not isinstance(c, dict):
                raise KeyError_(f"{w}: must be an object")
            pub = _hex(c["pubkey_hex"], (32,), f"{w}.pubkey_hex") if "pubkey_hex" in c else None
            self.identities.append((_name(c.get("name", ""), w),
                                    _hex(c.get("seed_hex"), (32,), f"{w}.seed_hex"), pub))
        for i, c in enumerate(data.get("contacts", [])):
            w = f"{path}: contacts[{i}]"
            if not isinstance(c, dict):
                raise KeyError_(f"{w}: must be an object")
            self.contacts.append((_name(c.get("name", ""), w),
                                  _hex(c.get("pubkey_hex"), (32,), f"{w}.pubkey_hex")))
        for i, c in enumerate(data.get("scopes", [])):
            w = f"{path}: scopes[{i}]"
            if not isinstance(c, dict):
                raise KeyError_(f"{w}: must be an object")
            if "scope_name" in c and isinstance(c["scope_name"], str) and c["scope_name"]:
                self.scopes.append((_name(c.get("name", ""), w), "name",
                                    c["scope_name"].encode("utf-8")))
            elif "key_hex" in c:
                self.scopes.append((_name(c.get("name", ""), w), "key",
                                    _hex(c["key_hex"], (16,), f"{w}.key_hex")))
            else:
                raise KeyError_(f"{w}: needs scope_name or key_hex")
        return warnings

    # -- use ----------------------------------------------------------------
    def inspect_commands(self) -> Iterable[str]:
        """mc-inspect configuration lines (contain secrets: never log them)."""
        for name, psk in self.channels:
            yield f"channel {name} {psk.hex()}"
        for name, seed, pub in self.identities:
            pub = pub or derive_pubkey(seed)
            yield f"identity {name} {seed.hex()}" + (f" {pub.hex()}" if pub else "")
        for name, pub in self.contacts:
            yield f"contact {name} {pub.hex()}"
        for name, kind, val in self.scopes:
            if len(val) > 64:
                raise KeyError_(f"scope {name}: scope name longer than 64 bytes")
            yield f"{'scope' if kind == 'key' else 'scopename'} {name} {val.hex()}"

    def secret_strings(self) -> List[str]:
        """Text forms of every secret, for the output scrubber."""
        out: List[str] = []
        blobs = [psk for _, psk in self.channels] + [seed for _, seed, _ in self.identities]
        blobs += [v for _, k, v in self.scopes if k == "key"]
        for b in blobs:
            out += [b.hex(), b.hex().upper(), base64.b64encode(b).decode()]
        return out

    def summary(self) -> str:
        return (f"{len(self.channels)} channel(s), {len(self.identities)} identity(ies), "
                f"{len(self.contacts)} contact(s), {len(self.scopes)} scope(s)")
