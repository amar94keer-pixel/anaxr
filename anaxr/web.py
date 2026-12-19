"""Built-in Web Wallet & Fair-Launch Launchpad UI for ANAXR (ANX)."""

from __future__ import annotations

import json
import os
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from anaxr import COIN, COIN_NAME, TICKER
from anaxr.consensus import ChainParams
from anaxr.crypto import htlc_address, make_htlc_script, make_multisig_script, multisig_address, sha512
from anaxr.mainnet import ensure_mainnet_genesis
from anaxr.miner import mine_block
from anaxr.models import bits_to_difficulty, bits_to_target
from anaxr.node import build_signed_transaction
from anaxr.storage import ChainStorage, WalletStore

_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>ANAXR (ANX) — Wallet &amp; Launchpad</title>
  <style>
    :root { --bg:#0b0f17; --card:#131a26; --border:#232f45; --text:#e6edf7; --muted:#8fa1bd; --accent:#4f8cff; --ok:#22c55e; --warn:#f59e0b; }
    * { box-sizing:border-box; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { margin:0; background:var(--bg); color:var(--text); }
    header { padding:20px 28px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
    .brand { font-size:20px; font-weight:700; letter-spacing:.5px; }
    .badge { background:#1b263b; color:var(--accent); padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; }
    main { max-width:1100px; margin:24px auto; padding:0 20px; display:grid; gap:20px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(210px, 1fr)); gap:14px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; }
    .label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.6px; }
    .val { font-size:22px; font-weight:700; margin-top:6px; }
    .two { display:grid; grid-template-columns:repeat(auto-fit, minmax(340px, 1fr)); gap:20px; }
    h2 { margin:0 0 12px; font-size:16px; }
    input, select { width:100%; padding:10px 12px; margin:6px 0 12px; background:#0d131d; border:1px solid var(--border); border-radius:8px; color:var(--text); }
    button { background:var(--accent); color:#fff; border:none; padding:10px 16px; border-radius:8px; font-weight:600; cursor:pointer; }
    button.sec { background:#1e293b; }
    button:disabled { opacity:.5; cursor:wait; }
    .row { display:flex; gap:10px; align-items:center; }
    .list { display:grid; gap:8px; max-height:260px; overflow:auto; }
    .item { background:#0d131d; border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-size:13px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break:break-all; }
    .progress { height:10px; background:#0d131d; border-radius:999px; overflow:hidden; margin-top:10px; border:1px solid var(--border); }
    .bar { height:100%; background:linear-gradient(90deg, #4f8cff, #22c55e); width:0%; transition:width .3s; }
    .msg { margin-top:10px; font-size:13px; color:var(--ok); }
    .err { color:#ef4444; }
  </style>
</head>
<body>
  <header>
    <div class="brand">ANAXR (ANX) <span class="badge">Fair-Launch PoW</span></div>
    <div class="badge">ANAXR-PoW: SHA-512 + 8KB BLAKE2b + SHA3-512</div>
  </header>

  <main>
    <section class="grid">
      <div class="card"><div class="label">Chain Height</div><div class="val" id="height">-</div></div>
      <div class="card"><div class="label">Difficulty</div><div class="val" id="diff">-</div></div>
      <div class="card"><div class="label">Minted Supply</div><div class="val" id="minted">-</div></div>
      <div class="card"><div class="label">Mempool Txs</div><div class="val" id="mempool">-</div></div>
    </section>

    <section class="card">
      <div class="row" style="justify-content:space-between">
        <div><strong>Launchpad Supply Cap</strong> <span style="color:var(--muted);font-size:13px">(21,000,000 ANX max • 50 ANX/block • 30s target)</span></div>
        <div id="pct" style="font-size:13px;color:var(--muted)">0%</div>
      </div>
      <div class="progress"><div class="bar" id="bar"></div></div>
    </section>

    <section class="two">
      <div class="card">
        <h2>My Wallets</h2>
        <div class="row" style="margin-bottom:12px">
          <input id="newLabel" placeholder="Wallet label (e.g. main)" style="margin:0" />
          <button onclick="createWallet()">+ New</button>
        </div>
        <div class="list" id="wallets"></div>
      </div>

      <div class="card">
        <h2>Send ANX</h2>
        <label class="label">From Address</label>
        <select id="fromAddr"></select>
        <label class="label">To Address</label>
        <input id="toAddr" placeholder="ANX recipient address" />
        <label class="label">Amount (ANX)</label>
        <input id="amount" type="number" step="0.0001" placeholder="10" />
        <button onclick="sendTx()">Send Transaction</button>
        <div class="msg" id="sendMsg"></div>
      </div>
    </section>

    <section class="two">
      <div class="card">
        <h2>1-Click Launchpad Miner</h2>
        <label class="label">Payout Address</label>
        <select id="mineAddr"></select>
        <label class="label">Blocks to Mine</label>
        <input id="mineBlocks" type="number" value="1" min="1" max="20" />
        <button id="mineBtn" onclick="mineNow()">Mine Blocks Now</button>
        <div class="msg" id="mineMsg"></div>
      </div>

      <div class="card">
        <h2>P2P Escrow (2-of-3) Generator</h2>
        <label class="label">3 Compressed Pubkeys (comma-separated)</label>
        <input id="escrowPubs" placeholder="pub1,pub2,pub3" />
        <button class="sec" onclick="makeEscrow()">Generate Escrow Address</button>
        <div class="msg mono" id="escrowMsg"></div>
      </div>
    </section>

    <section class="card">
      <h2>Recent Blocks</h2>
      <div class="list" id="blocks"></div>
    </section>
  </main>

  <script>
    async function api(path, body) {
      const opts = body ? { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body) } : {};
      const res = await fetch(path, opts);
      return await res.json();
    }
    async function refresh() {
      const d = await api('/api/overview');
      document.getElementById('height').textContent = d.height;
      document.getElementById('diff').textContent = d.difficulty;
      document.getElementById('minted').textContent = d.total_minted_anx.toFixed(2) + ' ANX';
      document.getElementById('mempool').textContent = d.mempool_size;
      const pct = Math.min(100, (d.total_minted_anx / 21000000) * 100);
      document.getElementById('pct').textContent = pct.toFixed(4) + '%';
      document.getElementById('bar').style.width = Math.max(0.5, pct) + '%';

      const wEl = document.getElementById('wallets');
      const fromEl = document.getElementById('fromAddr');
      const mineEl = document.getElementById('mineAddr');
      const prevFrom = fromEl.value, prevMine = mineEl.value;
      wEl.innerHTML = ''; fromEl.innerHTML = ''; mineEl.innerHTML = '';
      for (const w of d.wallets) {
        wEl.innerHTML += `<div class="item"><div><strong>${w.label || 'wallet'}</strong> — ${w.balance_anx.toFixed(4)} ANX</div><div class="mono" style="color:var(--muted)">${w.address}</div><div class="mono" style="font-size:11px;color:#64748b">pub: ${w.pubkey}</div></div>`;
        fromEl.innerHTML += `<option value="${w.address}">${w.label || 'wallet'} (${w.balance_anx.toFixed(2)} ANX)</option>`;
        mineEl.innerHTML += `<option value="${w.address}">${w.label || 'wallet'} (${w.address.slice(0,12)}...)</option>`;
      }
      if (prevFrom) fromEl.value = prevFrom;
      if (prevMine) mineEl.value = prevMine;

      const bEl = document.getElementById('blocks');
      bEl.innerHTML = d.recent_blocks.map(b => `<div class="item"><strong>Block #${b.height}</strong> • ${b.tx_count} tx(s) • nonce ${b.nonce}<div class="mono" style="color:var(--muted)">${b.hash}</div></div>`).join('');
    }
    async function createWallet() {
      await api('/api/wallet/new', { label: document.getElementById('newLabel').value });
      document.getElementById('newLabel').value = '';
      await refresh();
    }
    async function sendTx() {
      const msg = document.getElementById('sendMsg');
      const r = await api('/api/send', {
        from_address: document.getElementById('fromAddr').value,
        to_address: document.getElementById('toAddr').value.trim(),
        amount_anx: parseFloat(document.getElementById('amount').value)
      });
      msg.className = r.ok ? 'msg' : 'msg err';
      msg.textContent = r.ok ? 'Sent to mempool! TXID: ' + r.txid.slice(0, 24) + '...' : ('Error: ' + r.error);
      await refresh();
    }
    async function mineNow() {
      const btn = document.getElementById('mineBtn');
      const msg = document.getElementById('mineMsg');
      btn.disabled = true; msg.className = 'msg'; msg.textContent = 'Mining...';
      const r = await api('/api/mine', {
        address: document.getElementById('mineAddr').value,
        blocks: parseInt(document.getElementById('mineBlocks').value || '1', 10)
      });
      btn.disabled = false;
      msg.className = r.ok ? 'msg' : 'msg err';
      msg.textContent = r.ok ? `Mined ${r.mined} block(s) at ${Math.round(r.hashrate)} H/s!` : ('Error: ' + r.error);
      await refresh();
    }
    async function makeEscrow() {
      const pubs = document.getElementById('escrowPubs').value.split(',').map(s => s.trim()).filter(Boolean);
      const r = await api('/api/escrow/new', { required: 2, pubkeys: pubs });
      const msg = document.getElementById('escrowMsg');
      msg.className = r.ok ? 'msg mono' : 'msg err';
      msg.textContent = r.ok ? `Escrow: ${r.address}` : ('Error: ' + r.error);
    }
    refresh();
  </script>
</body>
</html>
"""


class WebLaunchpadApp:
    """Thread-safe backend for the ANAXR Web Wallet & Launchpad."""

    def __init__(self, data_dir: Path, params: ChainParams | None = None) -> None:
        self.data_dir = Path(data_dir)
        self.params = params or ChainParams()
        self.storage = ChainStorage(self.data_dir / "chain.db")
        self.wallet = WalletStore(self.data_dir / "wallet.json")
        self.chain = self.storage.load_chain(params=self.params)
        if params is None:
            ensure_mainnet_genesis(self.chain, storage=self.storage)
        self.lock = threading.RLock()
        if not self.wallet.list_addresses():
            self.wallet.create_address(label="default")

    def overview(self) -> dict[str, Any]:
        with self.lock:
            max_target = bits_to_target(self.params.genesis_bits)
            tip_bits = self.chain.blocks[-1].header.bits if self.chain.blocks else self.params.genesis_bits
            wallets = []
            for item in self.wallet.list_addresses():
                wallets.append(
                    {
                        "address": item["address"],
                        "label": item.get("label", ""),
                        "pubkey": item["pubkey"],
                        "balance_anx": self.chain.balance_of(item["address"]) / COIN,
                    }
                )
            recent = []
            start_h = max(0, len(self.chain.blocks) - 10)
            for idx in range(len(self.chain.blocks) - 1, start_h - 1, -1):
                blk = self.chain.blocks[idx]
                recent.append(
                    {
                        "height": idx,
                        "hash": blk.block_hash(),
                        "nonce": blk.header.nonce,
                        "tx_count": len(blk.transactions),
                    }
                )
            return {
                "coin": COIN_NAME,
                "ticker": TICKER,
                "height": self.chain.height,
                "difficulty": round(bits_to_difficulty(tip_bits, max_target), 6),
                "total_minted_anx": self.chain.total_minted / COIN,
                "mempool_size": len(self.chain.mempool),
                "wallets": wallets,
                "recent_blocks": recent,
            }

    def create_wallet(self, label: str = "") -> dict[str, str]:
        with self.lock:
            return self.wallet.create_address(label=label)

    def send(self, from_address: str, to_address: str, amount_anx: float, fee_anx: float = 0.0001) -> dict[str, Any]:
        with self.lock:
            tx = build_signed_transaction(
                self.chain,
                self.wallet,
                from_address,
                to_address,
                amount=round(amount_anx * COIN),
                fee=round(fee_anx * COIN),
            )
            ok, err = self.chain.add_to_mempool(tx)
            if not ok:
                return {"ok": False, "error": err}
            self.storage.save_mempool(self.chain)
            return {"ok": True, "txid": tx.txid()}

    def mine(self, address: str, blocks: int = 1, workers: int | None = None) -> dict[str, Any]:
        workers_count = workers or max(1, (os.cpu_count() or 2) // 2)
        last_rate = 0.0
        for _ in range(max(1, min(20, blocks))):
            with self.lock:
                res = mine_block(self.chain, reward_address=address, workers=workers_count)
                ok, err = self.chain.add_block(res.block)
                if not ok:
                    return {"ok": False, "error": err}
                self.storage.save_block(self.chain.height, res.block)
                self.storage.save_mempool(self.chain)
                last_rate = res.hashrate
        return {"ok": True, "mined": blocks, "hashrate": last_rate, "height": self.chain.height}


def make_web_server(app: WebLaunchpadApp, host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer serving the Web Wallet & Launchpad."""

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
            path = urllib.parse.urlparse(self.path).path
            if path == "/":
                body = _DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/overview":
                self._send_json(200, app.overview())
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            try:
                data = self._read_json()
                if self.path == "/api/wallet/new":
                    created = app.create_wallet(label=str(data.get("label", "")))
                    self._send_json(200, {"ok": True, **created})
                elif self.path == "/api/send":
                    res = app.send(
                        from_address=str(data["from_address"]),
                        to_address=str(data["to_address"]),
                        amount_anx=float(data["amount_anx"]),
                    )
                    self._send_json(200 if res["ok"] else 400, res)
                elif self.path == "/api/mine":
                    res = app.mine(
                        address=str(data["address"]),
                        blocks=int(data.get("blocks", 1)),
                    )
                    self._send_json(200 if res["ok"] else 400, res)
                elif self.path == "/api/escrow/new":
                    pubs = [str(p) for p in data.get("pubkeys", [])]
                    req = int(data.get("required", 2))
                    script = make_multisig_script(req, pubs)
                    addr = multisig_address(req, pubs)
                    self._send_json(200, {"ok": True, "address": addr, "redeem_script": script})
                else:
                    self._send_json(404, {"error": "Not found"})
            except (KeyError, ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})

    return ThreadingHTTPServer((host, port), Handler)
