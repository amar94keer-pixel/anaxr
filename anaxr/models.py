"""Core data structures for ANAXR transactions, blocks, and 512-bit compact targets."""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass, field
from typing import Any

from anaxr.crypto import hash512, hash512_hex, pow_hash_hex

ZERO_HASH_512 = "00" * 64
MAX_512_BIT = (1 << 512) - 1


def bits_to_target(bits: int) -> int:
    """Convert compact 32-bit `bits` representation into a 512-bit integer target."""
    exponent = (bits >> 24) & 0xFF
    mantissa = bits & 0x00FFFFFF
    if mantissa & 0x00800000:
        raise ValueError("Negative compact target mantissa is invalid")
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    return target


def target_to_bits(target: int) -> int:
    """Encode a positive 512-bit integer target into compact 32-bit `bits`."""
    if target <= 0:
        raise ValueError("Target must be positive")
    raw = target.to_bytes((target.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    exponent = len(raw)
    padded = raw[:3].ljust(3, b"\x00")
    mantissa = int.from_bytes(padded, "big")
    return (exponent << 24) | mantissa


def block_work(bits: int) -> int:
    """Compute Proof-of-Work represented by `bits` in 512-bit space."""
    target = bits_to_target(bits)
    if target <= 0:
        return 0
    return (1 << 512) // (target + 1)


def bits_to_difficulty(bits: int, max_target: int) -> float:
    """Return human-readable difficulty relative to genesis max_target."""
    target = bits_to_target(bits)
    if target <= 0:
        return float("inf")
    return max_target / target


@dataclass
class TxInput:
    """Reference to an unspent transaction output (or coinbase input)."""

    prev_txid: str
    prev_vout: int
    signature: str = ""
    pubkey: str = ""
    redeem_script: str = ""
    secret: str = ""

    def to_dict(self, include_sig: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "prev_txid": self.prev_txid,
            "prev_vout": self.prev_vout,
            "signature": self.signature if include_sig else "",
            "pubkey": self.pubkey if include_sig else "",
        }
        if self.redeem_script:
            data["redeem_script"] = self.redeem_script
        if include_sig and self.secret:
            data["secret"] = self.secret
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TxInput:
        return cls(
            prev_txid=data["prev_txid"],
            prev_vout=int(data["prev_vout"]),
            signature=data.get("signature", ""),
            pubkey=data.get("pubkey", ""),
            redeem_script=data.get("redeem_script", ""),
            secret=data.get("secret", ""),
        )


@dataclass
class TxOutput:
    """Value locked to an ANAXR Base58Check address."""

    amount: int  # in base units (1 ANX = 100,000,000)
    address: str

    def to_dict(self) -> dict[str, Any]:
        return {"amount": self.amount, "address": self.address}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TxOutput:
        return cls(amount=int(data["amount"]), address=data["address"])


@dataclass
class Transaction:
    """UTXO-based transaction."""

    inputs: list[TxInput]
    outputs: list[TxOutput]
    version: int = 1
    locktime: int = 0

    def is_coinbase(self) -> bool:
        return (
            len(self.inputs) == 1
            and self.inputs[0].prev_txid == ZERO_HASH_512
            and self.inputs[0].prev_vout == 0xFFFFFFFF
        )

    def serialize(self, include_sigs: bool = True) -> bytes:
        payload = {
            "version": self.version,
            "inputs": [inp.to_dict(include_sig=include_sigs) for inp in self.inputs],
            "outputs": [out.to_dict() for out in self.outputs],
            "locktime": self.locktime,
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def txid(self) -> str:
        return hash512_hex(self.serialize(include_sigs=True))

    def signing_digest(self, input_index: int, prev_address: str) -> bytes:
        """Compute deterministic 64-byte digest for signing `inputs[input_index]`."""
        base = self.serialize(include_sigs=False)
        extra = f"|{input_index}|{prev_address}".encode("utf-8")
        return hash512(base + extra)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "inputs": [inp.to_dict(include_sig=True) for inp in self.inputs],
            "outputs": [out.to_dict() for out in self.outputs],
            "locktime": self.locktime,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Transaction:
        return cls(
            version=int(data.get("version", 1)),
            inputs=[TxInput.from_dict(i) for i in data["inputs"]],
            outputs=[TxOutput.from_dict(o) for o in data["outputs"]],
            locktime=int(data.get("locktime", 0)),
        )


@dataclass
class BlockHeader:
    """148-byte fixed binary block header hashed with double SHA-512."""

    version: int
    prev_block_hash: str
    merkle_root: str
    timestamp: int
    bits: int
    nonce: int = 0

    _STRUCT = struct.Struct("<I64s64sIIQ")

    def serialize(self) -> bytes:
        return self._STRUCT.pack(
            self.version,
            bytes.fromhex(self.prev_block_hash),
            bytes.fromhex(self.merkle_root),
            self.timestamp,
            self.bits,
            self.nonce,
        )

    def block_hash(self) -> str:
        """Canonical block identifier (double SHA-512)."""
        return hash512_hex(self.serialize())

    def pow_hash(self) -> str:
        """Proof-of-Work puzzle digest (ANAXR-PoW multi-algorithm memory-mixed hash)."""
        return pow_hash_hex(self.serialize())

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "prev_block_hash": self.prev_block_hash,
            "merkle_root": self.merkle_root,
            "timestamp": self.timestamp,
            "bits": self.bits,
            "nonce": self.nonce,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BlockHeader:
        return cls(
            version=int(data["version"]),
            prev_block_hash=data["prev_block_hash"],
            merkle_root=data["merkle_root"],
            timestamp=int(data["timestamp"]),
            bits=int(data["bits"]),
            nonce=int(data["nonce"]),
        )


@dataclass
class Block:
    """Full ANAXR block containing header and ordered transactions."""

    header: BlockHeader
    transactions: list[Transaction] = field(default_factory=list)

    def block_hash(self) -> str:
        return self.header.block_hash()

    def to_dict(self) -> dict[str, Any]:
        return {
            "header": self.header.to_dict(),
            "transactions": [tx.to_dict() for tx in self.transactions],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Block:
        return cls(
            header=BlockHeader.from_dict(data["header"]),
            transactions=[Transaction.from_dict(tx) for tx in data["transactions"]],
        )
