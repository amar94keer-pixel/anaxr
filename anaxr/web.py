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
from anaxr.crypto import htlc_address, is_valid_address, make_htlc_script, make_multisig_script, multisig_address, sha512
from anaxr.mainnet import MAINNET_PARAMS, ensure_mainnet_genesis
from anaxr.miner import build_candidate_block, mine_candidate_block
from anaxr.models import Block, bits_to_difficulty, bits_to_target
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
        <div class="row">
          <button id="mineBtn" onclick="mineNow()">Mine on Server</button>
          <button id="mobBtn" class="sec" onclick="toggleMobileMine()">Mine on This Device (Mobile)</button>
        </div>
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

    // Pure-JS ANAXR-PoW for Mobile / Browser Mining (works on HTTP LAN)
    const M64 = 0xffffffffffffffffn;
    const rotr64 = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64;
    const rotl64 = (x, n) => ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;
    const SHA512_K = [0x428a2f98d728ae22n,0x7137449123ef65cdn,0xb5c0fbcfec4d3b2fn,0xe9b5dba58189dbbcn,0x3956c25bf348b538n,0x59f111f1b605d019n,0x923f82a4af194f9bn,0xab1c5ed5da6d8118n,0xd807aa98a3030242n,0x12835b0145706fben,0x243185be4ee4b28cn,0x550c7dc3d5ffb4e2n,0x72be5d74f27b896fn,0x80deb1fe3b1696b1n,0x9bdc06a725c71235n,0xc19bf174cf692694n,0xe49b69c19ef14ad2n,0xefbe4786384f25e3n,0x0fc19dc68b8cd5b5n,0x240ca1cc77ac9c65n,0x2de92c6f592b0275n,0x4a7484aa6ea6e483n,0x5cb0a9dcbd41fbd4n,0x76f988da831153b5n,0x983e5152ee66dfabn,0xa831c66d2db43210n,0xb00327c898fb213fn,0xbf597fc7beef0ee4n,0xc6e00bf33da88fc2n,0xd5a79147930aa725n,0x06ca6351e003826fn,0x142929670a0e6e70n,0x27b70a8546d22ffcn,0x2e1b21385c26c926n,0x4d2c6dfc5ac42aedn,0x53380d139d95b3dfn,0x650a73548baf63den,0x766a0abb3c77b2a8n,0x81c2c92e47edaee6n,0x92722c851482353bn,0xa2bfe8a14cf10364n,0xa81a664bbc423001n,0xc24b8b70d0f89791n,0xc76c51a30654be30n,0xd192e819d6ef5218n,0xd69906245565a910n,0xf40e35855771202an,0x106aa07032bbd1b8n,0x19a4c116b8d2d0c8n,0x1e376c085141ab53n,0x2748774cdf8eeb99n,0x34b0bcb5e19b48a8n,0x391c0cb3c5c95a63n,0x4ed8aa4ae3418acbn,0x5b9cca4f7763e373n,0x682e6ff3d6b2b8a3n,0x748f82ee5defb2fcn,0x78a5636f43172f60n,0x84c87814a1f0ab72n,0x8cc702081a6439ecn,0x90befffa23631e28n,0xa4506cebde82bde9n,0xbef9a3f7b2c67915n,0xc67178f2e372532bn,0xca273eceea26619cn,0xd186b8c721c0c207n,0xeada7dd6cde0eb1en,0xf57d4f7fee6ed178n,0x06f067aa72176fban,0x0a637dc5a2c898a6n,0x113f9804bef90daen,0x1b710b35131c471bn,0x28db77f523047d84n,0x32caab7b40c72493n,0x3c9ebe0a15c9bebcn,0x431d67c49c100d4cn,0x4cc5d4becb3e42b6n,0x597f299cfc657e2an,0x5fcb6fab3ad6faecn,0x6c44198c4a475817n];
    const SHA512_IV = [0x6a09e667f3bcc908n,0xbb67ae8584caa73bn,0x3c6ef372fe94f82bn,0xa54ff53a5f1d36f1n,0x510e527fade682d1n,0x9b05688c2b3e6c1fn,0x1f83d9abfb41bd6bn,0x5be0cd19137e2179n];
    function jsSha512(msg){const len=msg.length,padLen=((len+17+127)>>7)<<7,buf=new Uint8Array(padLen);buf.set(msg);buf[len]=0x80;const dv=new DataView(buf.buffer);dv.setBigUint64(padLen-8,BigInt(len)*8n,false);const H=SHA512_IV.slice(),W=new Array(80);for(let off=0;off<padLen;off+=128){for(let i=0;i<16;i++)W[i]=dv.getBigUint64(off+i*8,false);for(let i=16;i<80;i++){const s0=rotr64(W[i-15],1)^rotr64(W[i-15],8)^(W[i-15]>>7n),s1=rotr64(W[i-2],19)^rotr64(W[i-2],61)^(W[i-2]>>6n);W[i]=(W[i-16]+s0+W[i-7]+s1)&M64;}let[a,b,c,d,e,f,g,h]=H;for(let i=0;i<80;i++){const S1=rotr64(e,14)^rotr64(e,18)^rotr64(e,41),ch=(e&f)^((~e&M64)&g),t1=(h+S1+ch+SHA512_K[i]+W[i])&M64,S0=rotr64(a,28)^rotr64(a,34)^rotr64(a,39),maj=(a&b)^(a&c)^(b&c),t2=(S0+maj)&M64;h=g;g=f;f=e;e=(d+t1)&M64;d=c;c=b;b=a;a=(t1+t2)&M64;}H[0]=(H[0]+a)&M64;H[1]=(H[1]+b)&M64;H[2]=(H[2]+c)&M64;H[3]=(H[3]+d)&M64;H[4]=(H[4]+e)&M64;H[5]=(H[5]+f)&M64;H[6]=(H[6]+g)&M64;H[7]=(H[7]+h)&M64;}const out=new Uint8Array(64),odv=new DataView(out.buffer);for(let i=0;i<8;i++)odv.setBigUint64(i*8,H[i],false);return out;}
    const B2S=[[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],[11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],[9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],[12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],[6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3]];
    function jsBlake2b512(msg){const h=SHA512_IV.slice();h[0]^=0x01010040n;const blocks=Math.max(1,Math.ceil(msg.length/128)),padded=new Uint8Array(blocks*128);padded.set(msg);const dv=new DataView(padded.buffer),m=new Array(16);for(let b=0;b<blocks;b++){const last=b===blocks-1,t=last?BigInt(msg.length):BigInt((b+1)*128),v=h.concat(SHA512_IV);v[12]^=t&M64;v[13]^=t>>64n;if(last)v[14]^=M64;for(let i=0;i<16;i++)m[i]=dv.getBigUint64(b*128+i*8,true);const G=(a,b2,c,d,x,y)=>{v[a]=(v[a]+v[b2]+x)&M64;v[d]=rotr64(v[d]^v[a],32);v[c]=(v[c]+v[d])&M64;v[b2]=rotr64(v[b2]^v[c],24);v[a]=(v[a]+v[b2]+y)&M64;v[d]=rotr64(v[d]^v[a],16);v[c]=(v[c]+v[d])&M64;v[b2]=rotr64(v[b2]^v[c],63);};for(let r=0;r<12;r++){const s=B2S[r];G(0,4,8,12,m[s[0]],m[s[1]]);G(1,5,9,13,m[s[2]],m[s[3]]);G(2,6,10,14,m[s[4]],m[s[5]]);G(3,7,11,15,m[s[6]],m[s[7]]);G(0,5,10,15,m[s[8]],m[s[9]]);G(1,6,11,12,m[s[10]],m[s[11]]);G(2,7,8,13,m[s[12]],m[s[13]]);G(3,4,9,14,m[s[14]],m[s[15]]);}for(let i=0;i<8;i++)h[i]^=v[i]^v[i+8];}const out=new Uint8Array(64),odv=new DataView(out.buffer);for(let i=0;i<8;i++)odv.setBigUint64(i*8,h[i],true);return out;}
    const KRC=[0x0000000000000001n,0x0000000000008082n,0x800000000000808an,0x8000000080008000n,0x000000000000808bn,0x0000000080000001n,0x8000000080008081n,0x8000000000008009n,0x000000000000008an,0x0000000000000088n,0x0000000080008009n,0x000000008000000an,0x000000008000808bn,0x800000000000008bn,0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,0x8000000000000080n,0x000000000000800an,0x800000008000000an,0x8000000080008081n,0x8000000000008080n,0x0000000080000001n,0x8000000080008008n];
    const KROTC=[1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44];
    const KPILN=[10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1];
    function keccakF(st){const bc=new Array(5);for(let r=0;r<24;r++){for(let i=0;i<5;i++)bc[i]=st[i]^st[i+5]^st[i+10]^st[i+15]^st[i+20];for(let i=0;i<5;i++){const t=bc[(i+4)%5]^rotl64(bc[(i+1)%5],1);for(let j=0;j<25;j+=5)st[j+i]^=t;}let t=st[1];for(let i=0;i<24;i++){const j=KPILN[i],tmp=st[j];st[j]=rotl64(t,KROTC[i]);t=tmp;}for(let j=0;j<25;j+=5){for(let i=0;i<5;i++)bc[i]=st[j+i];for(let i=0;i<5;i++)st[j+i]^=(~bc[(i+1)%5]&M64)&bc[(i+2)%5];}st[0]^=KRC[r];}}
    function jsSha3_512(msg){const rate=72,st=new Array(25).fill(0n);let off=0;while(msg.length-off>=rate){const dv=new DataView(msg.buffer,msg.byteOffset+off,rate);for(let i=0;i<9;i++)st[i]^=dv.getBigUint64(i*8,true);keccakF(st);off+=rate;}const rem=new Uint8Array(rate);rem.set(msg.subarray(off));rem[msg.length-off]^=0x06;rem[rate-1]^=0x80;const dv=new DataView(rem.buffer);for(let i=0;i<9;i++)st[i]^=dv.getBigUint64(i*8,true);keccakF(st);const out=new Uint8Array(64),odv=new DataView(out.buffer);for(let i=0;i<8;i++)odv.setBigUint64(i*8,st[i],true);return out;}
    function concatU8(a,b){const o=new Uint8Array(a.length+b.length);o.set(a);o.set(b,a.length);return o;}
    function hexToU8(hex){const o=new Uint8Array(hex.length/2);for(let i=0;i<o.length;i++)o[i]=parseInt(hex.substr(i*2,2),16);return o;}
    function jsPowHash(hdr){const s0=jsSha512(hdr),pad=new Array(128),inp=new Uint8Array(66);let prev=s0;for(let i=0;i<128;i++){inp.set(prev);inp[64]=i&0xff;inp[65]=(i>>8)&0xff;prev=jsBlake2b512(inp);pad[i]=prev;}let acc=jsSha3_512(s0);for(let r=0;r<8;r++)acc=jsSha3_512(concatU8(acc,pad[acc[0]&127]));return jsBlake2b512(concatU8(acc,s0));}
    function leBytes(a,b){for(let i=0;i<64;i++){if(a[i]<b[i])return true;if(a[i]>b[i])return false;}return true;}

    let mobileMining = false;
    async function toggleMobileMine() {
      const btn = document.getElementById('mobBtn');
      const msg = document.getElementById('mineMsg');
      if (mobileMining) { mobileMining = false; btn.textContent = 'Mine on This Device (Mobile)'; return; }
      mobileMining = true; btn.textContent = 'Stop Mobile Miner';
      const addr = document.getElementById('mineAddr').value;
      let minedCount = 0;
      while (mobileMining) {
        const w = await api('/api/work?address=' + encodeURIComponent(addr));
        if (!w.ok) { msg.className = 'msg err'; msg.textContent = w.error; break; }
        const prefix = hexToU8(w.header_prefix_hex);
        const target = hexToU8(w.target_hex);
        const hdr = new Uint8Array(148); hdr.set(prefix);
        const dv = new DataView(hdr.buffer);
        let nonce = Math.floor(Math.random() * 1000000);
        const t0 = performance.now(); let hashes = 0; let found = false;
        while (mobileMining) {
          for (let k = 0; k < 20; k++) {
            dv.setBigUint64(140, BigInt(nonce), true);
            if (leBytes(jsPowHash(hdr), target)) { found = true; break; }
            nonce++; hashes++;
          }
          const dt = (performance.now() - t0) / 1000;
          msg.className = 'msg';
          msg.textContent = `Mobile mining #${w.height}... ${Math.round(hashes / Math.max(dt, 0.05))} H/s (mined: ${minedCount})`;
          if (found) break;
          await new Promise(r => setTimeout(r, 0));
        }
        if (found) {
          w.block.header.nonce = nonce;
          const sub = await api('/api/submit', { block: w.block });
          if (sub.ok) { minedCount++; msg.textContent = `Mobile mined block #${w.height}! (+50 ANX, total=${minedCount})`; await refresh(); }
        }
      }
      mobileMining = false; btn.textContent = 'Mine on This Device (Mobile)';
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
        self.params = params or MAINNET_PARAMS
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

    def get_work(self, address: str) -> dict[str, Any]:
        if not is_valid_address(address):
            return {"ok": False, "error": f"Invalid ANAXR address: {address}"}
        with self.lock:
            candidate = build_candidate_block(self.chain, reward_address=address)
            height = len(self.chain.blocks)
            target_hex = bits_to_target(candidate.header.bits).to_bytes(64, "big").hex()
            prefix_hex = candidate.header.serialize()[:-8].hex()
            return {
                "ok": True,
                "height": height,
                "block": candidate.to_dict(),
                "header_prefix_hex": prefix_hex,
                "target_hex": target_hex,
            }

    def submit_block(self, block_dict: dict[str, Any]) -> dict[str, Any]:
        block = Block.from_dict(block_dict)
        with self.lock:
            ok, err = self.chain.add_block(block)
            if not ok:
                return {"ok": False, "error": err}
            self.storage.save_block(self.chain.height, block)
            self.storage.save_mempool(self.chain)
            return {"ok": True, "height": self.chain.height, "hash": block.block_hash()}

    def mine(self, address: str, blocks: int = 1, workers: int | None = None) -> dict[str, Any]:
        last_rate = 0.0
        for _ in range(max(1, min(20, blocks))):
            with self.lock:
                candidate = build_candidate_block(self.chain, reward_address=address)
            # Mine without holding self.lock so /api/overview stays instant
            res = mine_candidate_block(candidate, workers=workers or 1)
            with self.lock:
                ok, err = self.chain.add_block(res.block)
                if not ok:
                    return {"ok": False, "error": err}
                self.storage.save_block(self.chain.height, res.block)
                self.storage.save_mempool(self.chain)
                last_rate = res.hashrate
        return {"ok": True, "mined": blocks, "hashrate": last_rate, "height": self.chain.height}


class _ReusableWebServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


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
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path == "/":
                body = _DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/overview":
                self._send_json(200, app.overview())
            elif path == "/api/work":
                qs = urllib.parse.parse_qs(parsed.query)
                addr = qs.get("address", [""])[0]
                res = app.get_work(addr)
                self._send_json(200 if res["ok"] else 400, res)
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
                elif self.path == "/api/submit":
                    res = app.submit_block(data["block"])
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

    return _ReusableWebServer((host, port), Handler)
