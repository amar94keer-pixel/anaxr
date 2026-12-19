"""Proof-of-Work double SHA-512 miner for ANAXR."""

from __future__ import annotations

import multiprocessing as mp
import time
from dataclasses import dataclass

from anaxr.consensus import Blockchain, block_subsidy, make_coinbase_tx, validate_transaction
from anaxr.crypto import compute_merkle_root, pow_hash
from anaxr.models import ZERO_HASH_512, Block, BlockHeader, Transaction, bits_to_target


@dataclass
class MiningResult:
    block: Block
    hashes: int
    elapsed_seconds: float

    @property
    def hashrate(self) -> float:
        return self.hashes / max(self.elapsed_seconds, 1e-9)


def build_candidate_block(chain: Blockchain, reward_address: str, timestamp: int | None = None) -> Block:
    """Assemble a candidate block from the current chain tip and mempool."""
    height = len(chain.blocks)
    prev_hash = chain.blocks[-1].block_hash() if chain.blocks else ZERO_HASH_512
    bits = chain.next_bits()
    ts = int(time.time()) if timestamp is None else timestamp
    if chain.blocks and ts < chain.blocks[-1].header.timestamp:
        ts = chain.blocks[-1].header.timestamp

    # Select valid mempool transactions and compute fees
    working_utxo = dict(chain.utxo_set)
    selected_txs: list[Transaction] = []
    total_fees = 0
    for tx in chain.mempool.values():
        ok, fee, _ = validate_transaction(tx, working_utxo, current_height=height)
        if ok:
            selected_txs.append(tx)
            total_fees += fee
            for inp in tx.inputs:
                working_utxo.pop((inp.prev_txid, inp.prev_vout), None)
            txid = tx.txid()
            for vout, out in enumerate(tx.outputs):
                working_utxo[(txid, vout)] = out

    subsidy = block_subsidy(height, chain.params)
    remaining_supply = max(0, chain.params.max_supply - chain.total_minted)
    coinbase_amount = min(subsidy, remaining_supply) + total_fees
    coinbase_tx = make_coinbase_tx(height=height, reward_address=reward_address, amount=coinbase_amount)

    transactions = [coinbase_tx] + selected_txs
    merkle_root = compute_merkle_root([tx.txid() for tx in transactions])
    header = BlockHeader(
        version=1,
        prev_block_hash=prev_hash,
        merkle_root=merkle_root,
        timestamp=ts,
        bits=bits,
        nonce=0,
    )
    return Block(header=header, transactions=transactions)


def _search_nonce_range(header_prefix: bytes, target_bytes: bytes, start_nonce: int, step: int) -> tuple[int, int]:
    """Search nonces `start_nonce, start_nonce + step, ...` until pow_hash <= target_bytes."""
    nonce = start_nonce
    hashes = 0
    while True:
        raw = header_prefix + nonce.to_bytes(8, "little")
        digest = pow_hash(raw)
        hashes += 1
        if digest <= target_bytes:
            return nonce, hashes
        nonce += step


def _mp_worker(args: tuple[bytes, bytes, int, int, mp.Event, mp.Queue]) -> None:
    prefix, target_bytes, start_nonce, step, stop_event, result_queue = args
    nonce = start_nonce
    hashes = 0
    while not stop_event.is_set():
        raw = prefix + nonce.to_bytes(8, "little")
        if pow_hash(raw) <= target_bytes:
            stop_event.set()
            result_queue.put((nonce, hashes + 1))
            return
        hashes += 1
        nonce += step


def mine_candidate_block(candidate: Block, workers: int = 1) -> MiningResult:
    """Solve `ANAXR-PoW` for an already-constructed candidate `Block`."""
    target = bits_to_target(candidate.header.bits)
    target_bytes = target.to_bytes(64, "big")
    prefix = candidate.header.serialize()[:-8]

    t0 = time.perf_counter()
    if workers <= 1:
        nonce, hashes = _search_nonce_range(prefix, target_bytes, start_nonce=0, step=1)
    else:
        stop_event = mp.Event()
        result_queue: mp.Queue = mp.Queue()
        procs = [
            mp.Process(
                target=_mp_worker,
                args=((prefix, target_bytes, wid, workers, stop_event, result_queue),),
            )
            for wid in range(workers)
        ]
        for p in procs:
            p.start()
        nonce, worker_hashes = result_queue.get()
        stop_event.set()
        for p in procs:
            p.join(timeout=2)
            if p.is_alive():
                p.terminate()
        hashes = worker_hashes * workers

    elapsed = time.perf_counter() - t0
    candidate.header.nonce = nonce
    return MiningResult(block=candidate, hashes=hashes, elapsed_seconds=elapsed)


def mine_block(chain: Blockchain, reward_address: str, workers: int = 1, timestamp: int | None = None) -> MiningResult:
    """Build and mine a valid block on `chain` using `workers` CPU processes."""
    candidate = build_candidate_block(chain, reward_address=reward_address, timestamp=timestamp)
    return mine_candidate_block(candidate, workers=workers)
