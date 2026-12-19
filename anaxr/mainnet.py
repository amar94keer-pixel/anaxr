"""Official ANAXR (ANX) Mainnet Genesis Block and default seed-peer configuration."""

from __future__ import annotations

from typing import Any

from anaxr.consensus import Blockchain
from anaxr.models import ZERO_HASH_512, Block
from anaxr.storage import ChainStorage

# Add your always-on public VPS seed nodes here as "IP:8333" (or "seed.yourdomain.com:8333")
MAINNET_SEED_PEERS: list[str] = []

MAINNET_GENESIS_DICT: dict[str, Any] = {
    "header": {
        "version": 1,
        "prev_block_hash": ZERO_HASH_512,
        "merkle_root": "1376acb7823a07f582656a9c339c989a4246d22870e645e829273b60ccaf4fba49170ecf119dfd37c4f7ec98dffa759658ee4bfda3ad6598d5fc47d403d2d48c",
        "timestamp": 1766159400,
        "bits": 1058013184,
        "nonce": 1096,
    },
    "transactions": [
        {
            "version": 1,
            "inputs": [
                {
                    "prev_txid": ZERO_HASH_512,
                    "prev_vout": 4294967295,
                    "signature": "ANAXR Mainnet Genesis 2026",
                    "pubkey": "ANAXR/SHA512",
                }
            ],
            "outputs": [
                {
                    "amount": 5000000000,
                    "address": "ARfKWGgg1mjxrZG58urRiFdKfh99JXQ4E5",
                }
            ],
            "locktime": 0,
        }
    ],
}

MAINNET_GENESIS_HASH = "021b440c0f68e7094cb1b9e808e9655f308305024702f517608ad425a90201508eb7528107161d748f8f4cd46c0f9981e91db6f09b17d45447eeeb391e12e9b6"


def get_mainnet_genesis_block() -> Block:
    """Return a fresh copy of the official ANAXR Mainnet Genesis Block."""
    return Block.from_dict(MAINNET_GENESIS_DICT)


def ensure_mainnet_genesis(chain: Blockchain, storage: ChainStorage | None = None) -> bool:
    """Initialize `chain` (and optional SQLite `storage`) with the official Mainnet Genesis Block if empty."""
    if chain.blocks:
        return False
    genesis = get_mainnet_genesis_block()
    ok, err = chain.add_block(genesis, now=max(genesis.header.timestamp, 10**10))
    if not ok:
        raise RuntimeError(f"Invalid mainnet genesis block: {err}")
    if storage is not None:
        storage.save_block(0, genesis)
    return True
