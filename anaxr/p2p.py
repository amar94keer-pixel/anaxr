"""Bitcoin-style binary TCP P2P wire protocol for ANAXR (double SHA-512 frame checksums)."""

from __future__ import annotations

import json
import socket
import socketserver
import struct
import threading
from typing import Any

from anaxr.consensus import Blockchain, compute_next_bits
from anaxr.crypto import hash512, is_valid_address
from anaxr.miner import build_candidate_block
from anaxr.models import ZERO_HASH_512, Block, BlockHeader, Transaction, bits_to_target, block_work
from anaxr.storage import ChainStorage

MAGIC = b"ANXR"
HEADER_STRUCT = struct.Struct("<4s12sI4s")  # 24 bytes: magic, command, length, checksum
MAX_PAYLOAD_BYTES = 16 * 1024 * 1024  # 16 MB safety cap
PROTOCOL_VERSION = 1


def encode_frame(command: str, payload: dict[str, Any] | None = None) -> bytes:
    """Encode a command and JSON payload into a 24-byte-header binary P2P frame."""
    cmd_bytes = command.encode("ascii")
    if len(cmd_bytes) > 12:
        raise ValueError(f"Command too long (max 12 bytes): {command!r}")
    body = json.dumps(payload or {}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) > MAX_PAYLOAD_BYTES:
        raise ValueError("Payload exceeds MAX_PAYLOAD_BYTES")
    checksum = hash512(body)[:4]
    header = HEADER_STRUCT.pack(MAGIC, cmd_bytes.ljust(12, b"\x00"), len(body), checksum)
    return header + body


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Peer closed TCP connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_frame(sock: socket.socket, command: str, payload: dict[str, Any] | None = None) -> None:
    """Send a binary P2P frame over a TCP socket."""
    sock.sendall(encode_frame(command, payload))


def recv_frame(sock: socket.socket) -> tuple[str, dict[str, Any]]:
    """Receive and verify a binary P2P frame from a TCP socket."""
    raw_header = _recv_exact(sock, HEADER_STRUCT.size)
    magic, raw_cmd, length, checksum = HEADER_STRUCT.unpack(raw_header)
    if magic != MAGIC:
        raise ValueError(f"Invalid network magic: {magic!r}")
    if length > MAX_PAYLOAD_BYTES:
        raise ValueError(f"Frame payload too large: {length}")
    body = _recv_exact(sock, length) if length > 0 else b"{}"
    if hash512(body)[:4] != checksum:
        raise ValueError("Invalid SHA-512 frame checksum")
    command = raw_cmd.rstrip(b"\x00").decode("ascii")
    payload = json.loads(body.decode("utf-8"))
    return command, payload


def _parse_host_port(addr: str) -> tuple[str, int]:
    host, port_str = addr.rsplit(":", 1)
    return host, int(port_str)


def tcp_rpc(addr: str, command: str, payload: dict[str, Any] | None = None, timeout: float = 5.0) -> tuple[str, dict[str, Any]] | None:
    """Connect to a TCP peer, perform version/verack handshake, send one command, and return response."""
    try:
        host, port = _parse_host_port(addr)
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            send_frame(sock, "version", {"version": PROTOCOL_VERSION})
            cmd, _ = recv_frame(sock)
            if cmd != "verack":
                return None
            send_frame(sock, command, payload)
            return recv_frame(sock)
    except (OSError, ValueError, ConnectionError, json.JSONDecodeError):
        return None


class P2PManager:
    """Manages ANAXR state, binary TCP peer gossip, and headers-first incremental sync."""

    def __init__(
        self,
        chain: Blockchain,
        storage: ChainStorage | None = None,
        tcp_peers: list[str] | None = None,
        self_tcp_addr: str | None = None,
    ) -> None:
        self.chain = chain
        self.storage = storage
        self.self_tcp_addr = self_tcp_addr
        self.tcp_peers: set[str] = {p.strip() for p in (tcp_peers or []) if p.strip()}
        if self.self_tcp_addr:
            self.tcp_peers.discard(self.self_tcp_addr)
        self.lock = threading.RLock()
        self._stop_event = threading.Event()

    def handle_command(self, command: str, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        """Process an inbound binary TCP frame and return (reply_command, reply_payload)."""
        if command == "version":
            listen_addr = payload.get("listen_addr")
            if listen_addr and listen_addr != self.self_tcp_addr:
                with self.lock:
                    self.tcp_peers.add(str(listen_addr))
            return "verack", {"version": PROTOCOL_VERSION, "height": self.chain.height}

        if command == "ping":
            return "pong", {"nonce": payload.get("nonce", 0)}

        if command == "getaddr":
            with self.lock:
                peers = sorted(self.tcp_peers)
            return "addr", {"peers": peers}

        if command == "addr":
            with self.lock:
                for p in payload.get("peers", []):
                    s = str(p).strip()
                    if s and s != self.self_tcp_addr:
                        self.tcp_peers.add(s)
            return "ack", {"ok": True}

        if command == "getheaders":
            start = max(0, int(payload.get("from", 0)))
            limit = max(1, min(2000, int(payload.get("limit", 500))))
            with self.lock:
                headers = [b.header.to_dict() for b in self.chain.blocks[start : start + limit]]
                total_h = self.chain.height
            return "headers", {"headers": headers, "total_height": total_h}

        if command == "getblocks":
            start = max(0, int(payload.get("from", 0)))
            limit = max(1, min(500, int(payload.get("limit", 100))))
            with self.lock:
                blocks = [b.to_dict() for b in self.chain.blocks[start : start + limit]]
                total_h = self.chain.height
            return "blocks", {"blocks": blocks, "total_height": total_h}

        if command == "getwork":
            reward_addr = str(payload.get("address", "")).strip()
            if not is_valid_address(reward_addr):
                return "reject", {"error": f"Invalid reward address: {reward_addr!r}"}
            with self.lock:
                candidate = build_candidate_block(self.chain, reward_address=reward_addr)
                height = len(self.chain.blocks)
            return "work", {"block": candidate.to_dict(), "height": height}

        if command == "tx":
            tx = Transaction.from_dict(payload)
            ok, info = self.submit_tx(tx, broadcast=True)
            return "ack", {"ok": ok, "result": info}

        if command == "block":
            block = Block.from_dict(payload)
            ok, info = self.submit_block(block, broadcast=True)
            return "ack", {"ok": ok, "result": info}

        return "reject", {"error": f"Unknown command: {command}"}

    def submit_tx(self, tx: Transaction, broadcast: bool = True) -> tuple[bool, str]:
        with self.lock:
            ok, err = self.chain.add_to_mempool(tx)
            if not ok:
                return False, err
            if self.storage is not None:
                self.storage.save_mempool(self.chain)
            peers_copy = list(self.tcp_peers)
        if broadcast and peers_copy:
            data = tx.to_dict()
            for peer in peers_copy:
                threading.Thread(target=tcp_rpc, args=(peer, "tx", data), daemon=True).start()
        return True, tx.txid()

    def submit_block(self, block: Block, broadcast: bool = True) -> tuple[bool, str]:
        bhash = block.block_hash()
        with self.lock:
            # Ignore already-known blocks to prevent P2P broadcast storms
            if any(b.block_hash() == bhash for b in self.chain.blocks):
                return True, bhash
            ok, err = self.chain.add_block(block)
            if ok:
                if self.storage is not None:
                    self.storage.save_block(self.chain.height, block)
                    self.storage.save_mempool(self.chain)
            peers_copy = list(self.tcp_peers)
        if not ok:
            if "prev_block_hash" in err and peers_copy:
                self.sync_with_peers()
            return False, err
        if broadcast and peers_copy:
            data = block.to_dict()
            for peer in peers_copy:
                threading.Thread(target=tcp_rpc, args=(peer, "block", data), daemon=True).start()
        return True, bhash

    def discover_peers(self) -> list[str]:
        with self.lock:
            known = list(self.tcp_peers)
        discovered: set[str] = set()
        for peer in known:
            if self.self_tcp_addr:
                tcp_rpc(peer, "addr", {"peers": [self.self_tcp_addr]})
            resp = tcp_rpc(peer, "getaddr")
            if resp and resp[0] == "addr":
                for p in resp[1].get("peers", []):
                    s = str(p).strip()
                    if s and s != self.self_tcp_addr:
                        discovered.add(s)
        with self.lock:
            self.tcp_peers.update(discovered)
            return sorted(self.tcp_peers)

    def _fetch_headers(self, peer: str, start: int = 0, limit: int = 500) -> list[BlockHeader] | None:
        headers: list[BlockHeader] = []
        offset = start
        while True:
            resp = tcp_rpc(peer, "getheaders", {"from": offset, "limit": limit})
            if not resp or resp[0] != "headers":
                return None
            batch = [BlockHeader.from_dict(h) for h in resp[1].get("headers", [])]
            headers.extend(batch)
            if len(batch) < limit:
                break
            offset += len(batch)
        return headers

    def _fetch_blocks(self, peer: str, start: int, limit: int = 50) -> list[Block] | None:
        blocks: list[Block] = []
        offset = start
        while True:
            resp = tcp_rpc(peer, "getblocks", {"from": offset, "limit": limit})
            if not resp or resp[0] != "blocks":
                return None
            batch = [Block.from_dict(b) for b in resp[1].get("blocks", [])]
            blocks.extend(batch)
            if len(batch) < limit:
                break
            offset += len(batch)
        return blocks

    def _validate_header_chain(self, headers: list[BlockHeader]) -> bool:
        """Verify header linkage, expected difficulty bits, and double SHA-512 PoW before downloading blocks."""
        if not headers:
            return False
        if self.chain.blocks and headers[0].block_hash() != self.chain.blocks[0].block_hash():
            return False
        prev_hash = ZERO_HASH_512
        for idx, hdr in enumerate(headers):
            if hdr.prev_block_hash != prev_hash:
                return False
            expected_bits = compute_next_bits(headers[:idx], self.chain.params)
            if hdr.bits != expected_bits:
                return False
            if int(hdr.pow_hash(), 16) > bits_to_target(hdr.bits):
                return False
            prev_hash = hdr.block_hash()
        return True

    def sync_with_peers(self) -> bool:
        """Headers-first incremental sync over binary TCP."""
        with self.lock:
            peers_copy = list(self.tcp_peers)
        replaced = False
        for peer in peers_copy:
            peer_headers = self._fetch_headers(peer, start=0)
            if not peer_headers or not self._validate_header_chain(peer_headers):
                continue
            peer_work = sum(block_work(h.bits) for h in peer_headers)
            with self.lock:
                local_work = self.chain.total_work
                local_height = self.chain.height
                local_tip = self.chain.blocks[-1].block_hash() if self.chain.blocks else None

            if peer_work <= local_work:
                continue

            # Fast-path: peer extends our tip
            if local_height >= 0 and len(peer_headers) > local_height + 1 and peer_headers[local_height].block_hash() == local_tip:
                new_blocks = self._fetch_blocks(peer, start=local_height + 1)
                if new_blocks:
                    with self.lock:
                        ok_all = True
                        for blk in new_blocks:
                            ok, _ = self.chain.add_block(blk)
                            if ok and self.storage is not None:
                                self.storage.save_block(self.chain.height, blk)
                            elif not ok:
                                ok_all = False
                                break
                        if ok_all:
                            if self.storage is not None:
                                self.storage.save_mempool(self.chain)
                            replaced = True
                            continue

            with self.lock:
                common = 0
                limit_idx = min(len(self.chain.blocks), len(peer_headers))
                while common < limit_idx and self.chain.blocks[common].block_hash() == peer_headers[common].block_hash():
                    common += 1
                prefix = list(self.chain.blocks[:common])

            suffix = self._fetch_blocks(peer, start=common)
            if suffix is None:
                continue
            with self.lock:
                ok, _ = self.chain.replace_chain(prefix + suffix)
                if ok:
                    replaced = True
                    if self.storage is not None:
                        self.storage.overwrite_chain(self.chain.blocks)
                        self.storage.save_mempool(self.chain)
        return replaced

    def start_background_sync(self, interval_sec: float = 15.0) -> threading.Thread:
        def _loop() -> None:
            while not self._stop_event.wait(interval_sec):
                self.discover_peers()
                self.sync_with_peers()

        t = threading.Thread(target=_loop, daemon=True)
        t.start()
        return t

    def stop_background_sync(self) -> None:
        self._stop_event.set()


class P2PTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """Multi-threaded raw TCP server for ANAXR's binary P2P wire protocol."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], manager: P2PManager) -> None:
        self.manager = manager

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock: socket.socket = self.request
                sock.settimeout(10.0)
                try:
                    while True:
                        cmd, payload = recv_frame(sock)
                        reply_cmd, reply_payload = manager.handle_command(cmd, payload)
                        send_frame(sock, reply_cmd, reply_payload)
                except (ConnectionError, TimeoutError, OSError, ValueError):
                    return

        super().__init__(server_address, _Handler)
