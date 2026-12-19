"""Official ANAXR (ANX) Mainnet Genesis Block, parameters, and seed-peer configuration."""

from __future__ import annotations

from typing import Any

from anaxr import COIN
from anaxr.consensus import Blockchain, ChainParams
from anaxr.models import ZERO_HASH_512, Block
from anaxr.storage import ChainStorage

# Official mainnet consensus rules: 10,000,000 ANX genesis + 11,000,000 ANX mineable = 21,000,000 ANX max
MAINNET_PARAMS = ChainParams(genesis_premine=10_000_000 * COIN)

# Add your always-on public VPS seed nodes here as "IP:8333" (or "seed.yourdomain.com:8333")
MAINNET_SEED_PEERS: list[str] = []

MAINNET_GENESIS_DICT: dict[str, Any] = {
    "header": {
        "version": 1,
        "prev_block_hash": ZERO_HASH_512,
        "merkle_root": "4b71def6f9a797d8ad899b85d118ffbd283ff4c3ad67784db37915853f16ed8cb9c032f874e4fc100a86e0b082c4b2e2dd6a01142e58c591c0936550f0bf905b",
        "timestamp": 1766159400,
        "bits": 1058013184,
        "nonce": 1309,
    },
    "transactions": [
        {
            "version": 1,
            "inputs": [
                {
                    "prev_txid": ZERO_HASH_512,
                    "prev_vout": 4294967295,
                    "signature": "ANAXR Mainnet Genesis 2026 (10M Treasury)",
                    "pubkey": "ANAXR/SHA512",
                }
            ],
            "outputs": [
                {
                    "amount": 1_000_000_000_000_000,
                    "address": "AdHdiKwnBPeEFZYmCLaNTaeso5R36fDU1E",
                }
            ],
            "locktime": 0,
        }
    ],
}

MAINNET_GENESIS_HASH = "575918535a9dea8a161a670ebe0aa0392381d43c209e44a366d05ee0e714dd7f6671865c47b2fcb2550879ba917781b279004f8d29bd8d0e47e76b93a2dae313"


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
