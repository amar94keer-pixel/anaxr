"""Interactive, beginner-friendly launcher for ANAXR (ANX)."""

from __future__ import annotations

import os
from pathlib import Path

from anaxr import COIN, COIN_NAME, TICKER
from anaxr.cli import _default_data_dir, main as cli_main
from anaxr.mainnet import MAINNET_PARAMS, ensure_mainnet_genesis
from anaxr.storage import ChainStorage, WalletStore


def _get_or_create_default_address(wallet: WalletStore) -> str:
    entries = wallet.list_addresses()
    if entries:
        return entries[0]["address"]
    created = wallet.create_address(label="my-wallet")
    print(f"\nCreated your first {COIN_NAME} wallet: {created['address']}")
    return created["address"]


def main() -> int:
    data_dir = _default_data_dir()
    workers = max(1, (os.cpu_count() or 2) // 2)

    while True:
        storage = ChainStorage(data_dir / "chain.db")
        wallet = WalletStore(data_dir / "wallet.json")
        chain = storage.load_chain(params=MAINNET_PARAMS)
        ensure_mainnet_genesis(chain, storage=storage)
        my_addr = _get_or_create_default_address(wallet)
        bal = chain.balance_of(my_addr) / COIN

        print("\n" + "=" * 52)
        print(f"  {COIN_NAME} ({TICKER}) Easy Launcher")
        print(f"  My Address: {my_addr}")
        print(f"  Balance:    {bal:.4f} {TICKER}   |   Chain Height: {chain.height}")
        print("=" * 52)
        print("  [1] Mine ANX (auto-saves to my wallet)")
        print("  [2] Create new wallet address")
        print("  [3] Send ANX")
        print("  [4] Start P2P Node (port 8333)")
        print("  [5] Show full status & all wallets")
        print("  [6] Open Web Wallet & Launchpad (http://127.0.0.1:8080)")
        print("  [0] Exit")

        choice = input("\nChoose an option (0-6): ").strip()
        if choice == "1":
            raw_blocks = input("How many blocks to mine? [default: 3]: ").strip()
            blocks = int(raw_blocks) if raw_blocks else 3
            cli_main(["--data-dir", str(data_dir), "mine", "--address", my_addr, "--blocks", str(blocks), "--workers", str(workers)])
        elif choice == "2":
            label = input("Wallet label (optional): ").strip()
            cli_main(["--data-dir", str(data_dir), "wallet", "new", "--label", label])
        elif choice == "3":
            to_addr = input("Recipient ANX address: ").strip()
            amount = input("Amount in ANX: ").strip()
            cli_main(["--data-dir", str(data_dir), "send", "--from", my_addr, "--to", to_addr, "--amount", amount])
            print("Tip: Mine 1 block (option 1) to confirm the transaction.")
        elif choice == "4":
            print("Starting ANAXR P2P node on port 8333 (press Ctrl+C to stop)...")
            cli_main(["--data-dir", str(data_dir), "node", "--port", "8333"])
        elif choice == "5":
            cli_main(["--data-dir", str(data_dir), "status"])
            print("\nWallets:")
            cli_main(["--data-dir", str(data_dir), "wallet", "list"])
        elif choice == "6":
            print("Open http://127.0.0.1:8080 in your browser (press Ctrl+C to stop)...")
            cli_main(["--data-dir", str(data_dir), "web", "--port", "8080"])
        elif choice == "0":
            return 0
        else:
            print("Please enter a number from 0 to 6.")


if __name__ == "__main__":
    raise SystemExit(main())
