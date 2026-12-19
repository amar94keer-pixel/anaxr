"""HTTP/JSON P2P+RPC node for ANAXR with peer gossip, batched headers-first sync, and escrow/HTLC builders."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from anaxr import COIN, COIN_NAME, TICKER
from anaxr.consensus import Blockchain
from anaxr.crypto import sign_digest
from anaxr.models import (
    Block,
    BlockHeader,
    Transaction,
    TxInput,
    TxOutput,
    bits_to_difficulty,
    bits_to_target,
    block_work,
)
from anaxr.storage import ChainStorage, WalletStore


def build_signed_transaction(
    chain: Blockchain,
    wallet: WalletStore,
    from_address: str,
    to_address: str,
    amount: int,
    fee: int = 1000,
) -> Transaction:
    """Construct and sign a standard P2PKH UTXO transaction spending from `from_address`."""
    if amount <= 0:
        raise ValueError("Amount must be positive")
    if fee < 0:
        raise ValueError("Fee cannot be negative")

    privkey, pubkey = wallet.get_key(from_address)
    utxos = chain.utxos_of(from_address)
    mempool_spent = {(inp.prev_txid, inp.prev_vout) for mtx in chain.mempool.values() for inp in mtx.inputs}
    available = [u for u in utxos if (u[0], u[1]) not in mempool_spent]

    selected: list[tuple[str, int, int]] = []
    gathered = 0
    needed = amount + fee
    for u in available:
        selected.append(u)
        gathered += u[2]
        if gathered >= needed:
            break

    if gathered < needed:
        raise ValueError(f"Insufficient balance: have {gathered / COIN:.8f} {TICKER}, need {needed / COIN:.8f} {TICKER}")

    inputs = [TxInput(prev_txid=txid, prev_vout=vout) for txid, vout, _ in selected]
    outputs = [TxOutput(amount=amount, address=to_address)]
    change = gathered - needed
    if change > 0:
        outputs.append(TxOutput(amount=change, address=from_address))

    tx = Transaction(inputs=inputs, outputs=outputs)
    for idx, inp in enumerate(tx.inputs):
        digest = tx.signing_digest(idx, from_address)
        inp.signature = sign_digest(privkey, digest)
        inp.pubkey = pubkey
    return tx


def build_multisig_spend_transaction(
    chain: Blockchain,
    escrow_address: str,
    redeem_script: str,
    signer_keys: list[tuple[str, str]],
    to_address: str,
    amount: int,
    fee: int = 1000,
    change_address: str | None = None,
) -> Transaction:
    """Spend UTXOs locked to a multisig escrow address using M `(privkey, pubkey)` pairs."""
    utxos = chain.utxos_of(escrow_address)
    if not utxos:
        raise ValueError(f"No UTXOs found for escrow address: {escrow_address}")
    total_in = sum(u[2] for u in utxos)
    if total_in < amount + fee:
        raise ValueError("Insufficient escrow balance")

    inputs = [TxInput(prev_txid=txid, prev_vout=vout, redeem_script=redeem_script) for txid, vout, _ in utxos]
    outputs = [TxOutput(amount=amount, address=to_address)]
    change = total_in - amount - fee
    if change > 0:
        outputs.append(TxOutput(amount=change, address=change_address or escrow_address))

    tx = Transaction(inputs=inputs, outputs=outputs)
    for idx, inp in enumerate(tx.inputs):
        digest = tx.signing_digest(idx, escrow_address)
        inp.pubkey = ",".join(pub for _, pub in signer_keys)
        inp.signature = ",".join(sign_digest(priv, digest) for priv, _ in signer_keys)
    return tx


def build_htlc_claim_transaction(
    chain: Blockchain,
    swap_address: str,
    redeem_script: str,
    secret_hex: str,
    recipient_privkey: str,
    recipient_pubkey: str,
    to_address: str,
    fee: int = 1000,
) -> Transaction:
    """Claim an HTLC atomic swap by revealing the SHA-512 preimage `secret_hex`."""
    utxos = chain.utxos_of(swap_address)
    if not utxos:
        raise ValueError(f"No UTXOs found for HTLC address: {swap_address}")
    total_in = sum(u[2] for u in utxos)
    if total_in <= fee:
        raise ValueError("HTLC balance too small to cover fee")

    inputs = [
        TxInput(prev_txid=txid, prev_vout=vout, redeem_script=redeem_script, secret=secret_hex)
        for txid, vout, _ in utxos
    ]
    tx = Transaction(inputs=inputs, outputs=[TxOutput(amount=total_in - fee, address=to_address)])
    for idx, inp in enumerate(tx.inputs):
        digest = tx.signing_digest(idx, swap_address)
        inp.pubkey = recipient_pubkey
        inp.signature = sign_digest(recipient_privkey, digest)
    return tx


def build_htlc_refund_transaction(
    chain: Blockchain,
    swap_address: str,
    redeem_script: str,
    refund_privkey: str,
    refund_pubkey: str,
    to_address: str,
    fee: int = 1000,
) -> Transaction:
    """Refund an expired HTLC atomic swap back to `to_address`."""
    utxos = chain.utxos_of(swap_address)
    if not utxos:
        raise ValueError(f"No UTXOs found for HTLC address: {swap_address}")
    total_in = sum(u[2] for u in utxos)
    if total_in <= fee:
        raise ValueError("HTLC balance too small to cover fee")

    inputs = [TxInput(prev_txid=txid, prev_vout=vout, redeem_script=redeem_script) for txid, vout, _ in utxos]
    tx = Transaction(inputs=inputs, outputs=[TxOutput(amount=total_in - fee, address=to_address)])
    for idx, inp in enumerate(tx.inputs):
        digest = tx.signing_digest(idx, swap_address)
        inp.pubkey = refund_pubkey
        inp.signature = sign_digest(refund_privkey, digest)
    return tx


def _post_json(url: str, payload: dict[str, Any], timeout: float = 3.0) -> dict[str, Any] | None:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None


def _get_json(url: str, timeout: float = 3.0) -> dict[str, Any] | None:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None


class ANAXRNode:
    """Thread-safe ANAXR node with peer gossip and batched headers-first sync."""

    def __init__(
        self,
        chain: Blockchain,
        storage: ChainStorage | None = None,
        peers: list[str] | None = None,
        self_url: str | None = None,
    ) -> None:
        self.chain = chain
        self.storage = storage
        self.self_url = self_url.rstrip("/") if self_url else None
        self.peers: set[str] = {p.rstrip("/") for p in (peers or []) if p.strip()}
        if self.self_url:
            self.peers.discard(self.self_url)
        self.lock = threading.RLock()
        self._stop_event = threading.Event()

    def status(self) -> dict[str, Any]:
        with self.lock:
            max_target = bits_to_target(self.chain.params.genesis_bits)
            tip_bits = self.chain.blocks[-1].header.bits if self.chain.blocks else self.chain.params.genesis_bits
            return {
                "coin": COIN_NAME,
                "ticker": TICKER,
                "hash_algorithm": "ANAXR-PoW (SHA-512 + 8KB BLAKE2b + SHA3-512)",
                "height": self.chain.height,
                "tip_hash": self.chain.blocks[-1].block_hash() if self.chain.blocks else None,
                "next_bits": hex(self.chain.next_bits()),
                "difficulty": round(bits_to_difficulty(tip_bits, max_target), 6),
                "total_work": str(self.chain.total_work),
                "total_minted_anx": self.chain.total_minted / COIN,
                "mempool_size": len(self.chain.mempool),
                "peers": sorted(self.peers),
            }

    def discover_peers(self) -> list[str]:
        """Gossip with known peers to discover new peers and announce `self_url`."""
        with self.lock:
            known = list(self.peers)
        discovered: set[str] = set()
        for peer in known:
            if self.self_url:
                _post_json(f"{peer}/peers/register", {"peers": [self.self_url]})
            data = _get_json(f"{peer}/peers")
            if data and isinstance(data.get("peers"), list):
                for p in data["peers"]:
                    url = str(p).rstrip("/")
                    if url and url != self.self_url:
                        discovered.add(url)
        with self.lock:
            self.peers.update(discovered)
            return sorted(self.peers)

    def submit_transaction(self, tx: Transaction, broadcast: bool = True) -> tuple[bool, str]:
        with self.lock:
            ok, err = self.chain.add_to_mempool(tx)
            if not ok:
                return False, err
            if self.storage is not None:
                self.storage.save_mempool(self.chain)
            peers_copy = list(self.peers)

        if broadcast and peers_copy:
            payload = tx.to_dict()
            for peer in peers_copy:
                threading.Thread(target=_post_json, args=(f"{peer}/tx", payload), daemon=True).start()
        return True, tx.txid()

    def submit_block(self, block: Block, broadcast: bool = True) -> tuple[bool, str]:
        with self.lock:
            ok, err = self.chain.add_block(block)
            if ok:
                if self.storage is not None:
                    self.storage.save_block(self.chain.height, block)
                    self.storage.save_mempool(self.chain)
                peers_copy = list(self.peers)
            else:
                peers_copy = list(self.peers)

        if not ok:
            if "prev_block_hash" in err and peers_copy:
                self.sync_with_peers()
            return False, err

        if broadcast and peers_copy:
            payload = block.to_dict()
            for peer in peers_copy:
                threading.Thread(target=_post_json, args=(f"{peer}/block", payload), daemon=True).start()
        return True, block.block_hash()

    def _fetch_headers(self, peer: str, start: int = 0, limit: int = 500) -> list[BlockHeader] | None:
        headers: list[BlockHeader] = []
        offset = start
        while True:
            data = _get_json(f"{peer}/headers?from={offset}&limit={limit}")
            if not data or "headers" not in data:
                return None
            batch = [BlockHeader.from_dict(h) for h in data["headers"]]
            headers.extend(batch)
            if len(batch) < limit:
                break
            offset += len(batch)
        return headers

    def _fetch_blocks_batched(self, peer: str, start: int, limit: int = 50) -> list[Block] | None:
        blocks: list[Block] = []
        offset = start
        while True:
            data = _get_json(f"{peer}/blocks?from={offset}&limit={limit}")
            if not data or "blocks" not in data:
                return None
            batch = [Block.from_dict(b) for b in data["blocks"]]
            blocks.extend(batch)
            if len(batch) < limit:
                break
            offset += len(batch)
        return blocks

    def sync_with_peers(self) -> bool:
        """Headers-first incremental sync with peers; adopts highest-work chain."""
        with self.lock:
            peers_copy = list(self.peers)

        replaced = False
        for peer in peers_copy:
            peer_status = _get_json(f"{peer}/status")
            if not peer_status:
                continue
            peer_height = int(peer_status.get("height", -1))
            if peer_height < 0:
                continue

            with self.lock:
                local_height = self.chain.height
                local_work = self.chain.total_work
                local_tip_hash = self.chain.blocks[-1].block_hash() if self.chain.blocks else None

            if peer_height == local_height and peer_status.get("tip_hash") == local_tip_hash:
                continue

            # Fast-path: peer extends our current tip
            if local_height >= 0 and peer_height > local_height:
                check = _get_json(f"{peer}/headers?from={local_height}&limit=1")
                if check and check.get("headers"):
                    peer_at_tip = BlockHeader.from_dict(check["headers"][0]).block_hash()
                    if peer_at_tip == local_tip_hash:
                        new_blocks = self._fetch_blocks_batched(peer, start=local_height + 1)
                        if new_blocks:
                            with self.lock:
                                all_ok = True
                                for blk in new_blocks:
                                    ok, _ = self.chain.add_block(blk)
                                    if ok and self.storage is not None:
                                        self.storage.save_block(self.chain.height, blk)
                                    elif not ok:
                                        all_ok = False
                                        break
                                if all_ok:
                                    if self.storage is not None:
                                        self.storage.save_mempool(self.chain)
                                    replaced = True
                            if replaced:
                                continue

            # General path: fetch headers to verify higher cumulative work before downloading blocks
            peer_headers = self._fetch_headers(peer, start=0)
            if not peer_headers:
                continue
            peer_work = sum(block_work(h.bits) for h in peer_headers)
            if peer_work <= local_work:
                continue

            # Find common ancestor to only download divergent suffix
            with self.lock:
                common = 0
                limit_idx = min(len(self.chain.blocks), len(peer_headers))
                while common < limit_idx and self.chain.blocks[common].block_hash() == peer_headers[common].block_hash():
                    common += 1
                prefix = list(self.chain.blocks[:common])

            suffix = self._fetch_blocks_batched(peer, start=common)
            if suffix is None:
                continue
            candidate = prefix + suffix
            with self.lock:
                ok, _ = self.chain.replace_chain(candidate)
                if ok:
                    replaced = True
                    if self.storage is not None:
                        self.storage.overwrite_chain(self.chain.blocks)
                        self.storage.save_mempool(self.chain)
        return replaced

    def start_background_sync(self, interval_sec: float = 15.0) -> threading.Thread:
        """Start daemon thread that periodically gossips peers and syncs blocks."""

        def _loop() -> None:
            while not self._stop_event.wait(interval_sec):
                self.discover_peers()
                self.sync_with_peers()

        t = threading.Thread(target=_loop, daemon=True)
        t.start()
        return t

    def stop_background_sync(self) -> None:
        self._stop_event.set()


def make_http_server(
    node: ANAXRNode,
    host: str = "127.0.0.1",
    port: int = 8333,
    wallet: WalletStore | None = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound to `node` (REST + Bitcoin-compatible JSON-RPC at POST /)."""
    from anaxr.rpc import handle_json_rpc

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/status":
                self._send_json(200, node.status())
            elif parsed.path == "/peers":
                with node.lock:
                    self._send_json(200, {"peers": sorted(node.peers)})
            elif parsed.path == "/headers":
                start = max(0, int(qs.get("from", ["0"])[0]))
                limit = max(1, min(2000, int(qs.get("limit", ["500"])[0])))
                with node.lock:
                    sliced = [b.header.to_dict() for b in node.chain.blocks[start : start + limit]]
                    total_h = node.chain.height
                self._send_json(200, {"headers": sliced, "total_height": total_h})
            elif parsed.path == "/blocks":
                start = max(0, int(qs.get("from", ["0"])[0]))
                limit = max(1, min(500, int(qs.get("limit", ["100"])[0])))
                with node.lock:
                    sliced = [b.to_dict() for b in node.chain.blocks[start : start + limit]]
                    total_h = node.chain.height
                self._send_json(200, {"blocks": sliced, "total_height": total_h})
            elif parsed.path == "/chain":
                with node.lock:
                    blocks = [b.to_dict() for b in node.chain.blocks]
                self._send_json(200, {"blocks": blocks})
            elif parsed.path.startswith("/balance/"):
                addr = parsed.path.split("/balance/", 1)[1]
                with node.lock:
                    bal = node.chain.balance_of(addr)
                self._send_json(200, {"address": addr, "balance_units": bal, "balance_anx": bal / COIN})
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            try:
                data = self._read_json()
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON"})
                return

            if self.path == "/":
                req_id = data.get("id")
                method = data.get("method")
                if not method:
                    self._send_json(400, {"jsonrpc": "2.0", "id": req_id, "result": None, "error": {"code": -32600, "message": "Missing method"}})
                    return
                result, err = handle_json_rpc(node, wallet, str(method), data.get("params"))
                self._send_json(200 if err is None else 400, {"jsonrpc": "2.0", "id": req_id, "result": result, "error": err})
            elif self.path == "/tx":
                tx = Transaction.from_dict(data)
                ok, info = node.submit_transaction(tx, broadcast=True)
                self._send_json(200 if ok else 400, {"ok": ok, "result": info})
            elif self.path == "/block":
                block = Block.from_dict(data)
                ok, info = node.submit_block(block, broadcast=True)
                self._send_json(200 if ok else 400, {"ok": ok, "result": info})
            elif self.path == "/peers/register":
                with node.lock:
                    for p in data.get("peers", []):
                        url = str(p).rstrip("/")
                        if url and url != node.self_url:
                            node.peers.add(url)
                    peers_list = sorted(node.peers)
                self._send_json(200, {"peers": peers_list})
            elif self.path == "/peers/sync":
                node.discover_peers()
                replaced = node.sync_with_peers()
                self._send_json(200, {"synced": replaced, "status": node.status()})
            else:
                self._send_json(404, {"error": "Not found"})

    return ThreadingHTTPServer((host, port), Handler)
