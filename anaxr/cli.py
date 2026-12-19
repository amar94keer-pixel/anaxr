"""Command-line interface for ANAXR (ANX) wallet, miner, and node."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import threading

from anaxr import COIN, COIN_NAME, TICKER
from anaxr.consensus import ChainParams
from anaxr.crypto import htlc_address, make_htlc_script, make_multisig_script, multisig_address, sha512
from anaxr.mainnet import MAINNET_PARAMS, MAINNET_SEED_PEERS, ensure_mainnet_genesis
from anaxr.miner import mine_block
from anaxr.miner_cli import run_remote_miner
from anaxr.models import bits_to_difficulty, bits_to_target
from anaxr.node import ANAXRNode, build_signed_transaction, make_http_server
from anaxr.p2p import P2PManager, P2PTCPServer
from anaxr.storage import ChainStorage, WalletStore
from anaxr.web import WebLaunchpadApp, make_web_server


def _default_data_dir() -> Path:
    env_dir = os.environ.get("ANAXR_DATA_DIR")
    if env_dir:
        return Path(env_dir)
    custom = Path(r"D:\ADK\Documents\AMAR\coinbase\ANAXR")
    if custom.parent.exists():
        return custom
    return Path.cwd() / ".anaxr_data"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="anaxr", description=f"{COIN_NAME} ({TICKER}) SHA-512 PoW CLI")
    parser.add_argument("--data-dir", type=Path, default=_default_data_dir(), help="Directory for chain DB and wallet")
    sub = parser.add_subparsers(dest="command", required=True)

    # wallet
    w_parser = sub.add_parser("wallet", help="Manage ANAXR wallet addresses")
    w_sub = w_parser.add_subparsers(dest="wallet_cmd", required=True)
    w_new = w_sub.add_parser("new", help="Generate a new ANAXR address")
    w_new.add_argument("--label", default="", help="Optional label")
    w_sub.add_parser("list", help="List saved wallet addresses")
    w_bal = w_sub.add_parser("balance", help="Check address balance")
    w_bal.add_argument("address", help="ANAXR Base58Check address")

    # send
    s_parser = sub.add_parser("send", help="Create and sign a transaction into the local mempool")
    s_parser.add_argument("--from", dest="from_addr", required=True, help="Sender address")
    s_parser.add_argument("--to", dest="to_addr", required=True, help="Recipient address")
    s_parser.add_argument("--amount", type=float, required=True, help="Amount in ANX")
    s_parser.add_argument("--fee", type=float, default=0.0001, help="Fee in ANX")

    # mine (local solo)
    m_parser = sub.add_parser("mine", help="Mine ANAXR blocks directly to local chain.db")
    m_parser.add_argument("--address", required=True, help="Reward address")
    m_parser.add_argument("--blocks", type=int, default=1, help="Number of blocks to mine")
    m_parser.add_argument("--workers", type=int, default=1, help="CPU worker processes")

    # miner (remote TCP continuous miner)
    rm_parser = sub.add_parser("miner", help="Run standalone miner against a live ANAXR TCP node")
    rm_parser.add_argument("--node", default="127.0.0.1:8333", help="Node TCP address (host:port)")
    rm_parser.add_argument("--address", required=True, help="Reward address")
    rm_parser.add_argument("--workers", type=int, default=1, help="CPU worker processes")
    rm_parser.add_argument("--blocks", type=int, default=0, help="Blocks to mine (0 = continuous)")

    # status
    sub.add_parser("status", help="Show local chain status")

    # escrow (2-of-3 / M-of-N multisig)
    e_parser = sub.add_parser("escrow-new", help="Create an M-of-N multisig escrow address")
    e_parser.add_argument("--required", type=int, default=2, help="Required signatures (default: 2)")
    e_parser.add_argument("--pubkeys", nargs="+", required=True, help="Participant compressed pubkey hex strings")

    # htlc (atomic swap)
    h_parser = sub.add_parser("htlc-new", help="Create an HTLC atomic-swap address")
    h_parser.add_argument("--secret-hex", help="Optional preimage hex (if omitted, provide --hashlock)")
    h_parser.add_argument("--hashlock", help="128-char SHA-512 hashlock hex")
    h_parser.add_argument("--recipient-pubkey", required=True, help="Recipient compressed pubkey hex")
    h_parser.add_argument("--refund-pubkey", required=True, help="Refund compressed pubkey hex")
    h_parser.add_argument("--locktime", type=int, required=True, help="Block height after which refund is valid")

    # web (Web Wallet & Launchpad)
    web_parser = sub.add_parser("web", help="Launch the ANAXR Web Wallet & Launchpad UI")
    web_parser.add_argument("--host", default="127.0.0.1")
    web_parser.add_argument("--port", type=int, default=8080)

    # node (Binary TCP P2P + optional HTTP RPC)
    n_parser = sub.add_parser("node", help="Run a binary TCP P2P node (plus optional HTTP RPC)")
    n_parser.add_argument("--host", default="127.0.0.1")
    n_parser.add_argument("--port", type=int, default=8333, help="Binary TCP P2P port (default: 8333)")
    n_parser.add_argument("--rpc-port", type=int, default=0, help="Optional HTTP/JSON RPC port (0 = disabled)")
    n_parser.add_argument("--self-addr", default=None, help="Advertised host:port for TCP peer discovery")
    n_parser.add_argument("--peers", nargs="*", default=[], help="Seed TCP peers, e.g. 127.0.0.1:8334")
    n_parser.add_argument("--sync-interval", type=float, default=15.0, help="Background peer sync interval (sec)")

    args = parser.parse_args(argv)
    data_dir: Path = args.data_dir
    storage = ChainStorage(data_dir / "chain.db")
    wallet = WalletStore(data_dir / "wallet.json")
    params = MAINNET_PARAMS
    chain = storage.load_chain(params=params)
    ensure_mainnet_genesis(chain, storage=storage)

    if args.command == "wallet":
        if args.wallet_cmd == "new":
            created = wallet.create_address(label=args.label)
            print(f"Created {COIN_NAME} address: {created['address']} (label={created['label']!r})")
        elif args.wallet_cmd == "list":
            entries = wallet.list_addresses()
            if not entries:
                print("No addresses in wallet yet. Run `anaxr wallet new`.")
            for item in entries:
                bal = chain.balance_of(item["address"]) / COIN
                print(f"{item['address']}  |  {bal:.8f} {TICKER}  |  label={item['label']!r}")
        elif args.wallet_cmd == "balance":
            bal = chain.balance_of(args.address) / COIN
            print(f"{args.address}: {bal:.8f} {TICKER}")
        return 0

    if args.command == "send":
        amount_units = round(args.amount * COIN)
        fee_units = round(args.fee * COIN)
        tx = build_signed_transaction(chain, wallet, args.from_addr, args.to_addr, amount_units, fee_units)
        ok, err = chain.add_to_mempool(tx)
        if not ok:
            print(f"Failed: {err}")
            return 1
        storage.save_mempool(chain)
        print(f"Transaction accepted to mempool: {tx.txid()}")
        return 0

    if args.command == "mine":
        for i in range(args.blocks):
            res = mine_block(chain, reward_address=args.address, workers=args.workers)
            ok, err = chain.add_block(res.block)
            if not ok:
                print(f"Mined block rejected: {err}")
                return 1
            storage.save_block(chain.height, res.block)
            storage.save_mempool(chain)
            print(
                f"Mined block #{chain.height} | hash={res.block.block_hash()[:24]}... "
                f"| nonce={res.block.header.nonce} | {res.hashrate:,.0f} H/s ({i + 1}/{args.blocks})"
            )
        return 0

    if args.command == "miner":
        run_remote_miner(args.node, args.address, workers=args.workers, blocks=args.blocks)
        return 0

    if args.command == "status":
        max_target = bits_to_target(params.genesis_bits)
        tip_bits = chain.blocks[-1].header.bits if chain.blocks else params.genesis_bits
        print(f"Coin:       {COIN_NAME} ({TICKER}) [ANAXR-PoW: SHA-512 + BLAKE2b-8KB + SHA3-512]")
        print(f"Height:     {chain.height}")
        print(f"Difficulty: {bits_to_difficulty(tip_bits, max_target):.6f}")
        print(f"Minted:     {chain.total_minted / COIN:.8f} {TICKER}")
        print(f"UTXOs:      {len(chain.utxo_set)}")
        return 0

    if args.command == "escrow-new":
        script = make_multisig_script(args.required, args.pubkeys)
        addr = multisig_address(args.required, args.pubkeys)
        print(f"Escrow Address: {addr}")
        print(f"Redeem Script:  {script}")
        return 0

    if args.command == "htlc-new":
        if args.secret_hex:
            hashlock = sha512(bytes.fromhex(args.secret_hex)).hex()
        elif args.hashlock:
            hashlock = args.hashlock
        else:
            print("Provide either --secret-hex or --hashlock")
            return 1
        script = make_htlc_script(hashlock, args.recipient_pubkey, args.refund_pubkey, args.locktime)
        addr = htlc_address(hashlock, args.recipient_pubkey, args.refund_pubkey, args.locktime)
        print(f"HTLC Address:   {addr}")
        print(f"Hashlock:       {hashlock}")
        print(f"Redeem Script:  {script}")
        return 0

    if args.command == "web":
        app = WebLaunchpadApp(data_dir=data_dir, params=params)
        web_srv = make_web_server(app, host=args.host, port=args.port)
        print(f"{COIN_NAME} Web Wallet & Launchpad running at http://{args.host}:{args.port}")
        try:
            web_srv.serve_forever()
        except KeyboardInterrupt:
            web_srv.shutdown()
        return 0

    if args.command == "node":
        self_addr = args.self_addr or f"{args.host}:{args.port}"
        combined_peers = list(dict.fromkeys([*MAINNET_SEED_PEERS, *args.peers]))
        p2p_mgr = P2PManager(chain=chain, storage=storage, tcp_peers=combined_peers, self_tcp_addr=self_addr)
        p2p_mgr.discover_peers()
        p2p_mgr.sync_with_peers()
        p2p_mgr.start_background_sync(interval_sec=args.sync_interval)
        tcp_server = P2PTCPServer((args.host, args.port), p2p_mgr)

        rpc_server = None
        if args.rpc_port > 0:
            rpc_node = ANAXRNode(chain=chain, storage=storage)
            rpc_server = make_http_server(rpc_node, host=args.host, port=args.rpc_port, wallet=wallet)
            threading.Thread(target=rpc_server.serve_forever, daemon=True).start()
            print(f"{COIN_NAME} HTTP RPC listening on http://{args.host}:{args.rpc_port}")

        print(f"{COIN_NAME} binary TCP P2P node listening on {self_addr} (height={chain.height}, peers={len(p2p_mgr.tcp_peers)})")
        try:
            tcp_server.serve_forever()
        except KeyboardInterrupt:
            p2p_mgr.stop_background_sync()
            tcp_server.shutdown()
            if rpc_server is not None:
                rpc_server.shutdown()
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
