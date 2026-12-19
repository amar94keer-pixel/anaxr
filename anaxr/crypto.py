"""Cryptographic primitives for ANAXR: double SHA-512, secp256k1 ECDSA, Base58Check, and Merkle trees."""

from __future__ import annotations

import hashlib
from typing import Iterable

from ecdsa import BadSignatureError, SECP256k1, SigningKey, VerifyingKey
from ecdsa.util import sigdecode_der, sigencode_der

from anaxr import ADDRESS_VERSION, HTLC_VERSION, MULTISIG_VERSION

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {ch: i for i, ch in enumerate(BASE58_ALPHABET)}


def sha512(data: bytes) -> bytes:
    """Return single SHA-512 digest (64 bytes)."""
    return hashlib.sha512(data).digest()


def hash512(data: bytes) -> bytes:
    """Return double SHA-512 digest (64 bytes)."""
    return hashlib.sha512(hashlib.sha512(data).digest()).digest()


def hash512_hex(data: bytes) -> str:
    """Return double SHA-512 digest as 128-character lowercase hex string."""
    return hash512(data).hex()


def hash160_512(data: bytes) -> bytes:
    """Return a 20-byte address hash from SHA-512(data) via BLAKE2b-160."""
    return hashlib.blake2b(sha512(data), digest_size=20).digest()


SCRATCHPAD_SLOTS = 128  # 128 * 64B = 8 KB scratchpad
MIX_ROUNDS = 8


def pow_hash(header_bytes: bytes) -> bytes:
    """ANAXR-PoW: SHA-512 -> BLAKE2b-512 8KB scratchpad -> SHA3-512 data-dependent mix -> BLAKE2b-512."""
    s0 = hashlib.sha512(header_bytes).digest()

    # Stage 1: Fill 8 KB scratchpad sequentially with BLAKE2b-512
    pad: list[bytes] = [b""] * SCRATCHPAD_SLOTS
    prev = s0
    for i in range(SCRATCHPAD_SLOTS):
        prev = hashlib.blake2b(prev + i.to_bytes(2, "little"), digest_size=64).digest()
        pad[i] = prev

    # Stage 2: Data-dependent random memory reads mixed with SHA3-512 (Keccak)
    acc = hashlib.sha3_512(s0).digest()
    for _ in range(MIX_ROUNDS):
        idx = int.from_bytes(acc[:4], "little") % SCRATCHPAD_SLOTS
        acc = hashlib.sha3_512(acc + pad[idx]).digest()

    # Stage 3: Final 512-bit digest
    return hashlib.blake2b(acc + s0, digest_size=64).digest()


def pow_hash_hex(header_bytes: bytes) -> str:
    """Return ANAXR-PoW 512-bit digest as 128-character hex string."""
    return pow_hash(header_bytes).hex()


def base58_encode(data: bytes) -> str:
    """Encode raw bytes into Base58."""
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break
    return ("1" * leading_zeros) + "".join(reversed(chars))


def base58_decode(text: str) -> bytes:
    """Decode a Base58 string into raw bytes."""
    if not text:
        raise ValueError("Empty Base58 string")
    num = 0
    for ch in text:
        if ch not in _BASE58_INDEX:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + _BASE58_INDEX[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading_zeros = 0
    for ch in text:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    return (b"\x00" * leading_zeros) + raw


def base58check_encode(version: int, payload: bytes) -> str:
    """Encode version + payload with a 4-byte double-SHA-512 checksum."""
    body = bytes([version]) + payload
    checksum = hash512(body)[:4]
    return base58_encode(body + checksum)


def base58check_decode(address: str) -> tuple[int, bytes]:
    """Decode and verify a Base58Check address, returning (version, payload)."""
    raw = base58_decode(address)
    if len(raw) < 5:
        raise ValueError("Address too short")
    body, checksum = raw[:-4], raw[-4:]
    if hash512(body)[:4] != checksum:
        raise ValueError("Invalid address checksum")
    return body[0], body[1:]


def address_type(address: str) -> str | None:
    """Return 'p2pkh', 'multisig', 'htlc', or None if invalid."""
    try:
        version, payload = base58check_decode(address)
    except ValueError:
        return None
    if len(payload) != 20:
        return None
    if version == ADDRESS_VERSION:
        return "p2pkh"
    if version == MULTISIG_VERSION:
        return "multisig"
    if version == HTLC_VERSION:
        return "htlc"
    return None


def is_valid_address(address: str) -> bool:
    """Return True if address is valid Base58Check with a supported ANAXR version byte."""
    return address_type(address) is not None


def script_to_address(script: str, version: int) -> str:
    """Encode a canonical script string into a Base58Check P2SH address."""
    return base58check_encode(version, hash160_512(script.encode("utf-8")))


def make_multisig_script(required: int, pubkeys_hex: list[str]) -> str:
    """Build canonical M-of-N multisig redeem script."""
    if required < 1 or required > len(pubkeys_hex):
        raise ValueError("Invalid multisig threshold")
    return f"MULTISIG:{required}:{','.join(pubkeys_hex)}"


def multisig_address(required: int, pubkeys_hex: list[str]) -> str:
    """Return Base58Check address for an M-of-N multisig escrow."""
    return script_to_address(make_multisig_script(required, pubkeys_hex), MULTISIG_VERSION)


def make_htlc_script(hashlock_hex: str, recipient_pubkey: str, refund_pubkey: str, locktime: int) -> str:
    """Build canonical HTLC atomic-swap redeem script (SHA-512 hashlock + block-height locktime)."""
    if len(hashlock_hex) != 128:
        raise ValueError("HTLC hashlock must be a 128-char SHA-512 hex digest")
    return f"HTLC:{hashlock_hex}:{recipient_pubkey}:{refund_pubkey}:{locktime}"


def htlc_address(hashlock_hex: str, recipient_pubkey: str, refund_pubkey: str, locktime: int) -> str:
    """Return Base58Check address for an HTLC atomic swap."""
    return script_to_address(
        make_htlc_script(hashlock_hex, recipient_pubkey, refund_pubkey, locktime),
        HTLC_VERSION,
    )


def generate_keypair() -> tuple[str, str]:
    """Generate a new secp256k1 (private_key_hex, compressed_public_key_hex)."""
    sk = SigningKey.generate(curve=SECP256k1)
    vk = sk.get_verifying_key()
    return sk.to_string().hex(), vk.to_string("compressed").hex()


def pubkey_from_privkey(privkey_hex: str) -> str:
    """Derive compressed public key hex from a 32-byte private key hex."""
    sk = SigningKey.from_string(bytes.fromhex(privkey_hex), curve=SECP256k1)
    return sk.get_verifying_key().to_string("compressed").hex()


def pubkey_to_address(pubkey_hex: str) -> str:
    """Convert a public key hex string to an ANAXR Base58Check address."""
    pubkey_bytes = bytes.fromhex(pubkey_hex)
    return base58check_encode(ADDRESS_VERSION, hash160_512(pubkey_bytes))


def sign_digest(privkey_hex: str, digest: bytes) -> str:
    """Sign a 64-byte SHA-512 digest with secp256k1 deterministic ECDSA (DER hex)."""
    sk = SigningKey.from_string(bytes.fromhex(privkey_hex), curve=SECP256k1)
    sig = sk.sign_digest_deterministic(
        digest, hashfunc=hashlib.sha512, sigencode=sigencode_der, allow_truncate=True
    )
    return sig.hex()


def verify_signature(pubkey_hex: str, digest: bytes, sig_hex: str) -> bool:
    """Verify a DER-encoded secp256k1 ECDSA signature against a digest."""
    try:
        vk = VerifyingKey.from_string(bytes.fromhex(pubkey_hex), curve=SECP256k1)
        return vk.verify_digest(
            bytes.fromhex(sig_hex), digest, sigdecode=sigdecode_der, allow_truncate=True
        )
    except (BadSignatureError, ValueError):
        return False


def compute_merkle_root(txids_hex: Iterable[str]) -> str:
    """Compute Bitcoin-style binary Merkle root using double SHA-512."""
    nodes = [bytes.fromhex(txid) for txid in txids_hex]
    if not nodes:
        return "00" * 64
    while len(nodes) > 1:
        if len(nodes) % 2 == 1:
            nodes.append(nodes[-1])
        next_level: list[bytes] = []
        for i in range(0, len(nodes), 2):
            next_level.append(hash512(nodes[i] + nodes[i + 1]))
        nodes = next_level
    return nodes[0].hex()
