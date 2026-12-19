"""SQLite chain persistence and JSON wallet management for ANAXR."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from anaxr.consensus import Blockchain, ChainParams
from anaxr.crypto import generate_keypair, pubkey_to_address
from anaxr.models import Block


class ChainStorage:
    """Persists ANAXR blocks in SQLite and reconstructs Blockchain state on load."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocks (
                    height INTEGER PRIMARY KEY,
                    block_hash TEXT NOT NULL,
                    data TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mempool (
                    txid TEXT PRIMARY KEY,
                    data TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_block(self, height: int, block: Block) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO blocks (height, block_hash, data) VALUES (?, ?, ?)",
                (height, block.block_hash(), json.dumps(block.to_dict())),
            )
            conn.commit()

    def overwrite_chain(self, blocks: list[Block]) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM blocks")
            for height, block in enumerate(blocks):
                conn.execute(
                    "INSERT INTO blocks (height, block_hash, data) VALUES (?, ?, ?)",
                    (height, block.block_hash(), json.dumps(block.to_dict())),
                )
            conn.commit()

    def load_chain(self, params: ChainParams | None = None) -> Blockchain:
        chain = Blockchain(params=params)
        with self._connect() as conn:
            rows = conn.execute("SELECT data FROM blocks ORDER BY height ASC").fetchall()
        for (raw,) in rows:
            block = Block.from_dict(json.loads(raw))
            ok, err = chain.add_block(block, now=max(block.header.timestamp, 10**10))
            if not ok:
                raise RuntimeError(f"Corrupted local chain database: {err}")
        with self._connect() as conn:
            tx_rows = conn.execute("SELECT data FROM mempool").fetchall()
        from anaxr.models import Transaction

        for (raw,) in tx_rows:
            tx = Transaction.from_dict(json.loads(raw))
            chain.add_to_mempool(tx)
        return chain

    def save_mempool(self, chain: Blockchain) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM mempool")
            for txid, tx in chain.mempool.items():
                conn.execute("INSERT INTO mempool (txid, data) VALUES (?, ?)", (txid, json.dumps(tx.to_dict())))
            conn.commit()


class WalletStore:
    """Stores ANAXR keypairs in a local JSON file."""

    def __init__(self, wallet_path: Path) -> None:
        self.wallet_path = Path(wallet_path)
        self.wallet_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.wallet_path.exists():
            self._save({"keys": {}})

    def _load(self) -> dict[str, Any]:
        return json.loads(self.wallet_path.read_text(encoding="utf-8"))

    def _save(self, data: dict[str, Any]) -> None:
        self.wallet_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def create_address(self, label: str = "") -> dict[str, str]:
        priv, pub = generate_keypair()
        addr = pubkey_to_address(pub)
        data = self._load()
        data["keys"][addr] = {"privkey": priv, "pubkey": pub, "label": label}
        self._save(data)
        return {"address": addr, "pubkey": pub, "label": label}

    def list_addresses(self) -> list[dict[str, str]]:
        data = self._load()
        return [
            {"address": addr, "label": info.get("label", ""), "pubkey": info["pubkey"]}
            for addr, info in data["keys"].items()
        ]

    def get_key(self, address: str) -> tuple[str, str]:
        data = self._load()
        entry = data["keys"].get(address)
        if not entry:
            raise KeyError(f"Address not found in wallet: {address}")
        return entry["privkey"], entry["pubkey"]
