"""ANAXR (ANX) — A Bitcoin-style Proof-of-Work cryptocurrency using double SHA-512."""

COIN_NAME = "ANAXR"
TICKER = "ANX"
COIN = 100_000_000  # 1 ANX = 100,000,000 base units
ADDRESS_VERSION = 0x17  # Standard P2PKH ('A...') in Base58Check
MULTISIG_VERSION = 0x32  # 2-of-3 / M-of-N Escrow P2SH
HTLC_VERSION = 0x28  # Atomic Swap HTLC P2SH
