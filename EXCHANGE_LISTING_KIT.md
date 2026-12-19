# ANAXR (`ANX`) — Free Exchange & DEX Launch Kit

## Path 1: Zero-Fee Decentralized Exchange (DEX) Launch (`wANX`)
Centralized exchanges require weeks of review and active volume. A DEX (Uniswap on Base/Polygon, or PancakeSwap on BNB Chain) has **$0 listing fee** and **no gatekeepers**:

1. Open [Remix IDE](https://remix.ethereum.org/) in your browser.
2. Paste `contracts/wANX.sol` (`WrappedANAXR`, symbol `wANX`, `8` decimals, `21,000,000` cap).
3. Compile with Solidity `0.8.20` and deploy to a low-fee network (e.g., **Base**, **Polygon**, or **BNB Smart Chain**) using MetaMask (only network gas required).
4. Lock an equivalent amount of native `ANX` in a public ANAXR escrow/custody address, call `mint(...)` with the `anxTxid`, and create a `wANX / USDC` (or `wANX / ETH`) pool on Uniswap/PancakeSwap.

---

## Path 2: Free / Community Centralized Exchanges (PoW-Friendly)
Before applying, make sure you have **at least 2 always-on public seed nodes** running `anaxr node --port 8333 --rpc-port 8332` on a cloud VPS (not `127.0.0.1`).

### Copy-Paste Exchange Application Details
- **Coin Name:** ANAXR
- **Ticker:** ANX
- **Consensus:** Proof-of-Work (`ANAXR-PoW`: `SHA-512 → 8 KB BLAKE2b-512 → SHA3-512`)
- **Max Supply:** `21,000,000 ANX` (`10,000,000 ANX` Genesis Treasury + `11,000,000 ANX` PoW Mineable)
- **Block Reward:** `50 ANX` (halving every `210,000` blocks)
- **Block Time:** `30 seconds` (retargeting every `10` blocks with 4x clamp + MTP)
- **Smallest Unit:** `1 ANX = 100,000,000` base units (`8` decimals)
- **Address Format:** Base58Check (`A...` P2PKH, `secp256k1` ECDSA)
- **GitHub Repository:** https://github.com/amar94keer-pixel/anaxr
- **Website:** https://amar94keer-pixel.github.io/anaxr/
- **P2P Port:** `8333` (Binary TCP wire protocol, magic `ANXR`)
- **JSON-RPC Port:** `8332` (Bitcoin-compatible JSON-RPC 2.0: `getblockchaininfo`, `getblockcount`, `getblockhash`, `getblock`, `getnewaddress`, `getbalance`, `sendtoaddress`, `getrawtransaction`)

### Where to Submit for Free / Community Listing
- **NonKYC.io** (supports free/low-cost PoW coin applications)
- **SafeTrade** (community-voted / PoW-friendly)
- **TradeOgre / Xeggex** (PoW altcoin focused—apply once you have active miners & community channels)
- **Free Price Trackers (after first exchange listing):** CoinPaprika, LiveCoinWatch, CoinGecko, CoinMarketCap
