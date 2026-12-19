# ANAXR (`ANX`)

A Bitcoin-style Proof-of-Work cryptocurrency in Python 3.11 using **double SHA-512** hashing, `secp256k1` ECDSA signatures, UTXO transactions, dynamic 512-bit difficulty retargeting, P2P peer gossip with incremental headers-first sync, 2-of-3 multisig escrow, and HTLC atomic swaps.

## Features
- **Proof-of-Work:** Double SHA-512 (`hash512`) over a 148-byte binary block header with 512-bit compact `bits` difficulty retargeting.
- **UTXO Ledger & Cryptography:** `secp256k1` deterministic ECDSA, Base58Check addresses, and SHA-512 binary Merkle trees.
- **P2P Networking:** HTTP/JSON peer gossip (`/peers`), headers-first incremental batched sync (`/headers`, `/blocks`), and most-cumulative-work fork resolution.
- **P2P Trading Primitives:** M-of-N multisig escrow (`MULTISIG`) and SHA-512 Hash Time-Locked Contracts (`HTLC`) for atomic swaps.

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
