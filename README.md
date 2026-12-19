# ANAXR (`ANX`)

A Bitcoin-style Proof-of-Work cryptocurrency in Python 3.11 using **ANAXR-PoW** (`SHA-512 → 8 KB BLAKE2b-512 → SHA3-512`), `secp256k1` ECDSA signatures, UTXO transactions, dynamic 512-bit difficulty retargeting, binary TCP P2P networking, 2-of-3 multisig escrow, HTLC atomic swaps, and a built-in Web Wallet & Launchpad.

## Features
- **Proof-of-Work (`ANAXR-PoW`):** Multi-algorithm memory-mixed PoW (`SHA-512 → 8 KB BLAKE2b-512 scratchpad → SHA3-512`) over a 148-byte binary block header with 512-bit compact `bits` difficulty retargeting.
- **UTXO Ledger & Cryptography:** `secp256k1` deterministic ECDSA, Base58Check addresses, and double SHA-512 binary Merkle trees.
- **Binary TCP P2P Networking:** Length-prefixed `ANXR` frames on port `8333` with double SHA-512 checksums, peer gossip, headers-first incremental sync, and most-cumulative-work fork resolution.
- **P2P Trading Primitives:** M-of-N multisig escrow (`MULTISIG`) and SHA-512 Hash Time-Locked Contracts (`HTLC`) for atomic swaps.
- **Web Wallet & Launchpad:** Built-in browser UI (`anaxr web --port 8080`) for wallet management, 1-click mining, and escrow generation.
- **GitHub Pages Site:** Static landing page included in `docs/index.html` (enable in **Settings → Pages → Deploy from `main` / `/docs`**).

## Quick Start

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e . pytest

# Create wallets
.venv\Scripts\python.exe -m anaxr.cli wallet new --label miner
.venv\Scripts\python.exe -m anaxr.cli wallet new --label alice

# Mine blocks
.venv\Scripts\python.exe -m anaxr.cli mine --address <MINER_ADDR> --blocks 3

# Send ANX
.venv\Scripts\python.exe -m anaxr.cli send --from <MINER_ADDR> --to <ALICE_ADDR> --amount 10 --fee 0.01
.venv\Scripts\python.exe -m anaxr.cli mine --address <MINER_ADDR> --blocks 1

# Run a P2P node
.venv\Scripts\python.exe -m anaxr.cli node --port 8333
```

## Run Tests

```powershell
.venv\Scripts\python.exe -m pytest -v
```
