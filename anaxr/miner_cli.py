"""Standalone multi-core ANAXR-PoW miner client (connects to any ANAXR node over binary TCP)."""

from __future__ import annotations

import argparse
import os
import time

from anaxr import COIN, COIN_NAME, TICKER
from anaxr.crypto import is_valid_address
from anaxr.miner import mine_candidate_block
from anaxr.models import Block
from anaxr.p2p import tcp_rpc


def run_remote_miner(
    node_addr: str,
    reward_address: str,
    workers: int = 1,
    blocks: int = 0,
    retry_delay: float = 2.0,
) -> int:
    """Continuously fetch `getwork` templates from `node_addr`, mine, and submit solved blocks."""
    if not is_valid_address(reward_address):
        raise ValueError(f"Invalid {COIN_NAME} reward address: {reward_address}")

    mined_count = 0
    total_earned = 0
    print(f"Starting {COIN_NAME} ({TICKER}) miner -> node={node_addr} | address={reward_address} | workers={workers}")

    try:
        while blocks == 0 or mined_count < blocks:
            resp = tcp_rpc(node_addr, "getwork", {"address": reward_address})
            if not resp or resp[0] != "work":
                err = resp[1].get("error", "connection failed") if resp else "node unreachable"
                print(f"[miner] Waiting for node ({err})...")
                time.sleep(retry_delay)
                continue

            height = int(resp[1]["height"])
            candidate = Block.from_dict(resp[1]["block"])
            res = mine_candidate_block(candidate, workers=workers)

            submit = tcp_rpc(node_addr, "block", res.block.to_dict())
            if submit and submit[0] == "ack" and submit[1].get("ok"):
                mined_count += 1
                reward_units = sum(o.amount for o in res.block.transactions[0].outputs)
                total_earned += reward_units
                print(
                    f"[ACCEPTED] block #{height} | hash={res.block.block_hash()[:24]}... "
                    f"| nonce={res.block.header.nonce} | {res.hashrate:,.0f} H/s "
                    f"| +{reward_units / COIN:.4f} {TICKER} (total={total_earned / COIN:.4f} {TICKER})"
                )
            else:
                reason = submit[1].get("result", "stale or rejected") if submit else "submit failed"
                print(f"[STALE] block #{height} not accepted ({reason}); fetching fresh work...")
    except KeyboardInterrupt:
        print(f"\nMiner stopped. Blocks mined: {mined_count} | Total earned: {total_earned / COIN:.4f} {TICKER}")
    return mined_count


def main(argv: list[str] | None = None) -> int:
    default_workers = max(1, (os.cpu_count() or 2) // 2)
    parser = argparse.ArgumentParser(prog="anaxr-miner", description=f"Standalone {COIN_NAME} ({TICKER}) TCP Miner")
    parser.add_argument("--node", default="127.0.0.1:8333", help="Node binary TCP address (host:port)")
    parser.add_argument("--address", required=True, help="Payout ANAXR address")
    parser.add_argument("--workers", type=int, default=default_workers, help="CPU worker processes")
    parser.add_argument("--blocks", type=int, default=0, help="Blocks to mine (0 = continuous until Ctrl+C)")
    args = parser.parse_args(argv)
    run_remote_miner(args.node, args.address, workers=args.workers, blocks=args.blocks)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
