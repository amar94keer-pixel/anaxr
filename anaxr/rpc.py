"""Bitcoin-compatible JSON-RPC 2.0 handler for exchange & wallet integration."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from anaxr import COIN
from anaxr.models import bits_to_difficulty, bits_to_target
from anaxr.node import build_signed_transaction
from anaxr.storage import WalletStore

if TYPE_CHECKING:
    from anaxr.node import ANAXRNode


def handle_json_rpc(
    node: ANAXRNode,
    wallet: WalletStore | None,
    method: str,
    params: list[Any] | dict[str, Any] | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    """Execute a Bitcoin-style JSON-RPC method. Returns (result, error_obj)."""
    args: list[Any] = params if isinstance(params, list) else []
    kwargs: dict[str, Any] = params if isinstance(params, dict) else {}

    with node.lock:
        chain = node.chain
        if method == "getblockchaininfo":
            max_target = bits_to_target(chain.params.genesis_bits)
            tip_bits = chain.blocks[-1].header.bits if chain.blocks else chain.params.genesis_bits
            return {
                "chain": "anaxr-main",
                "blocks": chain.height,
                "headers": chain.height,
                "bestblockhash": chain.blocks[-1].block_hash() if chain.blocks else None,
                "difficulty": round(bits_to_difficulty(tip_bits, max_target), 6),
                "chainwork": hex(chain.total_work),
            }, None

        if method == "getblockcount":
            return chain.height, None

        if method == "getbestblockhash":
            return (chain.blocks[-1].block_hash() if chain.blocks else None), None

        if method == "getblockhash":
            height = int(args[0] if args else kwargs["height"])
            if height < 0 or height >= len(chain.blocks):
                return None, {"code": -8, "message": "Block height out of range"}
            return chain.blocks[height].block_hash(), None

        if method == "getblock":
            bhash = str(args[0] if args else kwargs["blockhash"])
            for h, blk in enumerate(chain.blocks):
                if blk.block_hash() == bhash:
                    return {
                        "hash": bhash,
                        "confirmations": len(chain.blocks) - h,
                        "height": h,
                        "version": blk.header.version,
                        "merkleroot": blk.header.merkle_root,
                        "time": blk.header.timestamp,
                        "nonce": blk.header.nonce,
                        "bits": hex(blk.header.bits),
                        "tx": [t.txid() for t in blk.transactions],
                    }, None
            return None, {"code": -5, "message": "Block not found"}

        if method == "getnetworkinfo":
            return {
                "version": 10000,
                "subversion": "/ANAXR:0.1.0/",
                "protocolversion": 1,
                "connections": len(node.peers),
            }, None

        if method == "getrawtransaction":
            txid = str(args[0] if args else kwargs["txid"])
            if txid in chain.mempool:
                tx = chain.mempool[txid]
                return {"txid": txid, "confirmations": 0, **tx.to_dict()}, None
            for h in range(len(chain.blocks) - 1, -1, -1):
                blk = chain.blocks[h]
                for tx in blk.transactions:
                    if tx.txid() == txid:
                        return {
                            "txid": txid,
                            "blockhash": blk.block_hash(),
                            "confirmations": len(chain.blocks) - h,
                            **tx.to_dict(),
                        }, None
            return None, {"code": -5, "message": "No such mempool or blockchain transaction"}

        if method == "getnewaddress":
            if wallet is None:
                return None, {"code": -4, "message": "Wallet not configured on node"}
            label = str(args[0] if args else kwargs.get("label", ""))
            return wallet.create_address(label=label)["address"], None

        if method == "getbalance":
            addr = args[0] if args else kwargs.get("address")
            if addr:
                return chain.balance_of(str(addr)) / COIN, None
            if wallet is None:
                return None, {"code": -4, "message": "Wallet not configured on node"}
            total = sum(chain.balance_of(w["address"]) for w in wallet.list_addresses())
            return total / COIN, None

        if method == "sendtoaddress":
            if wallet is None:
                return None, {"code": -4, "message": "Wallet not configured on node"}
            to_addr = str(args[0] if len(args) > 0 else kwargs["address"])
            amount_anx = float(args[1] if len(args) > 1 else kwargs["amount"])
            amount_units = round(amount_anx * COIN)
            # Pick first wallet address with enough balance
            sender = None
            for w in wallet.list_addresses():
                if chain.balance_of(w["address"]) >= amount_units + 1000:
                    sender = w["address"]
                    break
            if sender is None:
                return None, {"code": -6, "message": "Insufficient funds in node wallet"}
            tx = build_signed_transaction(chain, wallet, sender, to_addr, amount_units, fee=1000)
            ok, info = node.submit_transaction(tx, broadcast=True)
            if not ok:
                return None, {"code": -26, "message": info}
            return info, None

    return None, {"code": -32601, "message": f"Method not found: {method}"}
