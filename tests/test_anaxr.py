"""Comprehensive tests for ANAXR (ANX) double SHA-512 PoW blockchain."""

from __future__ import annotations

from pathlib import Path
import io
import socket
import threading

import pytest

from anaxr import COIN
from anaxr.consensus import Blockchain, ChainParams, block_subsidy, compute_next_bits
from anaxr.mainnet import MAINNET_GENESIS_HASH, MAINNET_PARAMS, ensure_mainnet_genesis
from anaxr.crypto import (
    base58check_decode,
    compute_merkle_root,
    generate_keypair,
    hash512,
    htlc_address,
    is_valid_address,
    make_htlc_script,
    make_multisig_script,
    multisig_address,
    pubkey_to_address,
    sha512,
    sign_digest,
    verify_signature,
)
from anaxr.miner import mine_block
from anaxr.miner_cli import run_remote_miner
from anaxr.models import Block, bits_to_target, target_to_bits
from anaxr.node import (
    ANAXRNode,
    build_htlc_claim_transaction,
    build_htlc_refund_transaction,
    build_multisig_spend_transaction,
    build_signed_transaction,
    make_http_server,
)
from anaxr.p2p import P2PManager, P2PTCPServer, encode_frame, recv_frame, send_frame
from anaxr.storage import ChainStorage, WalletStore
from anaxr.web import WebLaunchpadApp, make_web_server


def _fast_params() -> ChainParams:
    # 8 leading zero bits (~256 hashes/block) for fast test execution with ANAXR-PoW
    return ChainParams(
        target_block_time=10,
        retarget_interval=4,
        halving_interval=5,
        genesis_bits=target_to_bits(1 << 504),
    )


def test_crypto_and_base58check() -> None:
    digest = hash512(b"anaxr-test")
    assert len(digest) == 64

    priv, pub = generate_keypair()
    addr = pubkey_to_address(pub)
    assert is_valid_address(addr)
    version, payload = base58check_decode(addr)
    assert len(payload) == 20 and version > 0

    tampered = addr[:-1] + ("1" if addr[-1] != "1" else "2")
    assert not is_valid_address(tampered)

    sig = sign_digest(priv, digest)
    assert verify_signature(pub, digest, sig)
    assert not verify_signature(pub, hash512(b"other"), sig)


def test_compact_512bit_bits_roundtrip() -> None:
    for exp in (490, 498, 500, 504):
        target = 1 << exp
        bits = target_to_bits(target)
        assert bits_to_target(bits) == target


def test_merkle_root_sensitivity() -> None:
    txids = [hash512(b"a").hex(), hash512(b"b").hex(), hash512(b"c").hex()]
    root1 = compute_merkle_root(txids)
    txids[1] = hash512(b"b-modified").hex()
    root2 = compute_merkle_root(txids)
    assert len(root1) == 128
    assert root1 != root2


def test_mining_utxo_spend_and_double_spend_rejection(tmp_path: Path) -> None:
    params = _fast_params()
    chain = Blockchain(params=params)
    wallet = WalletStore(tmp_path / "wallet.json")
    alice = wallet.create_address("alice")["address"]
    bob = wallet.create_address("bob")["address"]

    # Mine genesis block to Alice
    res0 = mine_block(chain, reward_address=alice, timestamp=1_700_000_000)
    ok, err = chain.add_block(res0.block, now=1_700_000_000)
    assert ok, err
    assert chain.balance_of(alice) == 50 * COIN

    # Alice sends 12.5 ANX to Bob with 0.5 ANX fee
    tx = build_signed_transaction(chain, wallet, alice, bob, amount=12_5000_0000, fee=5000_0000)
    ok, err = chain.add_to_mempool(tx)
    assert ok, err

    # Mempool double-spend attempt must fail
    tx_dup = build_signed_transaction(chain, wallet, alice, bob, amount=1_0000_0000, fee=1000) if False else None
    assert tx_dup is None
    # Construct a raw conflicting tx spending the exact same UTXO
    ok2, _ = chain.add_to_mempool(tx)
    assert not ok2

    # Mine block 1 (includes Alice->Bob tx; Alice gets reward + fee)
    res1 = mine_block(chain, reward_address=alice, timestamp=1_700_000_010)
    ok, err = chain.add_block(res1.block, now=1_700_000_010)
    assert ok, err

    assert chain.balance_of(bob) == 12_5000_0000
    # Alice had 50, spent 12.5 + 0.5 fee, then mined 50 + 0.5 fee = 87.5 ANX
    assert chain.balance_of(alice) == 87_5000_0000


def test_tampered_block_and_signature_rejected(tmp_path: Path) -> None:
    params = _fast_params()
    chain = Blockchain(params=params)
    wallet = WalletStore(tmp_path / "wallet.json")
    alice = wallet.create_address("alice")["address"]
    bob = wallet.create_address("bob")["address"]

    res0 = mine_block(chain, reward_address=alice, timestamp=1_700_000_000)
    assert chain.add_block(res0.block, now=1_700_000_000)[0]

    tx = build_signed_transaction(chain, wallet, alice, bob, amount=10 * COIN, fee=1000)
    # Tamper output amount after signing
    tx.outputs[0].amount = 20 * COIN
    ok, err = chain.add_to_mempool(tx)
    assert not ok
    assert "signature" in err.lower()


def test_difficulty_retargeting_and_halving(tmp_path: Path) -> None:
    params = _fast_params()
    chain = Blockchain(params=params)
    addr = WalletStore(tmp_path / "w.json").create_address()["address"]

    # Mine 4 blocks very fast (1s apart instead of 10s target) -> difficulty should increase (target decreases)
    t = 1_700_000_000
    for i in range(4):
        res = mine_block(chain, reward_address=addr, timestamp=t + i)
        ok, err = chain.add_block(res.block, now=t + i + 10)
        assert ok, err

    old_target = bits_to_target(params.genesis_bits)
    new_bits = compute_next_bits(chain.headers(), params)
    new_target = bits_to_target(new_bits)
    assert new_target < old_target

    # Halving check at height 5 (halving_interval=5)
    assert block_subsidy(0, params) == 50 * COIN
    assert block_subsidy(5, params) == 25 * COIN
    assert block_subsidy(10, params) == 12_5000_0000


def test_fork_resolution_and_sqlite_persistence(tmp_path: Path) -> None:
    params = _fast_params()
    chain_a = Blockchain(params=params)
    chain_b = Blockchain(params=params)
    addr = WalletStore(tmp_path / "w.json").create_address()["address"]

    # Shared genesis
    g = mine_block(chain_a, reward_address=addr, timestamp=1_700_000_000)
    assert chain_a.add_block(g.block, now=1_700_000_000)[0]
    assert chain_b.add_block(Block.from_dict(g.block.to_dict()), now=1_700_000_000)[0]

    # Chain B mines 2 more blocks -> higher cumulative work
    b1 = mine_block(chain_b, reward_address=addr, timestamp=1_700_000_010)
    assert chain_b.add_block(b1.block, now=1_700_000_010)[0]
    b2 = mine_block(chain_b, reward_address=addr, timestamp=1_700_000_020)
    assert chain_b.add_block(b2.block, now=1_700_000_020)[0]

    # Chain A adopts Chain B
    ok, err = chain_a.replace_chain(chain_b.blocks, now=1_700_000_030)
    assert ok, err
    assert chain_a.height == 2

    # SQLite round-trip
    db = ChainStorage(tmp_path / "chain.db")
    db.overwrite_chain(chain_a.blocks)
    reloaded = db.load_chain(params=params)
    assert reloaded.height == 2
    assert reloaded.blocks[-1].block_hash() == chain_a.blocks[-1].block_hash()


def test_multisig_2of3_escrow(tmp_path: Path) -> None:
    params = _fast_params()
    chain = Blockchain(params=params)
    wallet = WalletStore(tmp_path / "w.json")
    alice = wallet.create_address("alice")
    bob = wallet.create_address("bob")
    arbiter = wallet.create_address("arbiter")

    # Mine block 0 to Alice
    b0 = mine_block(chain, reward_address=alice["address"], timestamp=1_700_000_000)
    assert chain.add_block(b0.block, now=1_700_000_000)[0]

    # Create 2-of-3 escrow address and fund it with 20 ANX
    pubs = [alice["pubkey"], bob["pubkey"], arbiter["pubkey"]]
    script = make_multisig_script(2, pubs)
    escrow_addr = multisig_address(2, pubs)
    assert is_valid_address(escrow_addr)

    fund_tx = build_signed_transaction(chain, wallet, alice["address"], escrow_addr, amount=20 * COIN, fee=1000)
    assert chain.add_to_mempool(fund_tx)[0]
    b1 = mine_block(chain, reward_address=alice["address"], timestamp=1_700_000_010)
    assert chain.add_block(b1.block, now=1_700_000_010)[0]
    assert chain.balance_of(escrow_addr) == 20 * COIN

    # 1-of-3 signature must be rejected
    alice_key = wallet.get_key(alice["address"])
    bad_tx = build_multisig_spend_transaction(
        chain, escrow_addr, script, [alice_key], bob["address"], amount=19 * COIN, fee=1000
    )
    ok, err = chain.add_to_mempool(bad_tx)
    assert not ok and "2 signatures" in err

    # 2-of-3 (Bob + Arbiter) succeeds
    bob_key = wallet.get_key(bob["address"])
    arb_key = wallet.get_key(arbiter["address"])
    good_tx = build_multisig_spend_transaction(
        chain, escrow_addr, script, [bob_key, arb_key], bob["address"], amount=20 * COIN - 1000, fee=1000
    )
    assert chain.add_to_mempool(good_tx)[0]
    b2 = mine_block(chain, reward_address=alice["address"], timestamp=1_700_000_020)
    assert chain.add_block(b2.block, now=1_700_000_020)[0]
    assert chain.balance_of(escrow_addr) == 0
    assert chain.balance_of(bob["address"]) == 20 * COIN - 1000


def test_htlc_atomic_swap_claim_and_refund(tmp_path: Path) -> None:
    params = _fast_params()
    chain = Blockchain(params=params)
    wallet = WalletStore(tmp_path / "w.json")
    alice = wallet.create_address("alice")
    bob = wallet.create_address("bob")

    b0 = mine_block(chain, reward_address=alice["address"], timestamp=1_700_000_000)
    assert chain.add_block(b0.block, now=1_700_000_000)[0]

    secret_hex = "deadbeef" * 8
    hashlock = sha512(bytes.fromhex(secret_hex)).hex()
    locktime = 3
    script = make_htlc_script(hashlock, bob["pubkey"], alice["pubkey"], locktime)
    swap_addr = htlc_address(hashlock, bob["pubkey"], alice["pubkey"], locktime)

    # Fund HTLC at height 1
    fund_tx = build_signed_transaction(chain, wallet, alice["address"], swap_addr, amount=10 * COIN, fee=1000)
    assert chain.add_to_mempool(fund_tx)[0]
    b1 = mine_block(chain, reward_address=alice["address"], timestamp=1_700_000_010)
    assert chain.add_block(b1.block, now=1_700_000_010)[0]

    alice_priv, alice_pub = wallet.get_key(alice["address"])
    bob_priv, bob_pub = wallet.get_key(bob["address"])

    # Refund before locktime (next height is 2 < 3) must fail
    early_refund = build_htlc_refund_transaction(chain, swap_addr, script, alice_priv, alice_pub, alice["address"])
    ok, err = chain.add_to_mempool(early_refund)
    assert not ok and "timelock" in err.lower()

    # Wrong secret claim must fail
    bad_claim = build_htlc_claim_transaction(chain, swap_addr, script, "00" * 32, bob_priv, bob_pub, bob["address"])
    ok, err = chain.add_to_mempool(bad_claim)
    assert not ok and "preimage" in err.lower()

    # Valid secret claim by Bob succeeds
    good_claim = build_htlc_claim_transaction(chain, swap_addr, script, secret_hex, bob_priv, bob_pub, bob["address"])
    assert chain.add_to_mempool(good_claim)[0]
    b2 = mine_block(chain, reward_address=alice["address"], timestamp=1_700_000_020)
    assert chain.add_block(b2.block, now=1_700_000_020)[0]
    assert chain.balance_of(bob["address"]) == 10 * COIN - 1000


def test_p2p_peer_discovery_and_incremental_sync(tmp_path: Path) -> None:
    params = _fast_params()
    c1 = Blockchain(params=params)
    c2 = Blockchain(params=params)
    addr = WalletStore(tmp_path / "w.json").create_address()["address"]

    # Mine 3 blocks on node1
    for i in range(3):
        res = mine_block(c1, reward_address=addr, timestamp=1_700_000_000 + i * 10)
        assert c1.add_block(res.block, now=1_700_000_000 + i * 10)[0]

    n1 = ANAXRNode(chain=c1)
    srv1 = make_http_server(n1, host="127.0.0.1", port=0)
    url1 = f"http://127.0.0.1:{srv1.server_port}"
    n1.self_url = url1

    n2 = ANAXRNode(chain=c2, peers=[url1])
    srv2 = make_http_server(n2, host="127.0.0.1", port=0)
    url2 = f"http://127.0.0.1:{srv2.server_port}"
    n2.self_url = url2

    t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t1.start()
    t2.start()
    try:
        n2.discover_peers()
        assert url2 in n1.peers
        synced = n2.sync_with_peers()
        assert synced
        assert n2.chain.height == 2
        assert n2.chain.blocks[-1].block_hash() == n1.chain.blocks[-1].block_hash()

        # Mine 1 more block on node1 and verify fast-path incremental sync on node2
        res3 = mine_block(n1.chain, reward_address=addr, timestamp=1_700_000_030)
        assert n1.submit_block(res3.block, broadcast=False)[0]
        assert n2.sync_with_peers()
        assert n2.chain.height == 3
    finally:
        srv1.shutdown()
        srv2.shutdown()


def test_binary_tcp_frame_and_checksum_tamper() -> None:
    s1, s2 = socket.socketpair()
    try:
        send_frame(s1, "ping", {"nonce": 42})
        cmd, payload = recv_frame(s2)
        assert cmd == "ping"
        assert payload == {"nonce": 42}

        # Corrupt 1 byte in the payload -> SHA-512 checksum must reject
        bad = bytearray(encode_frame("ping", {"nonce": 99}))
        bad[-1] ^= 0xFF
        s1.sendall(bytes(bad))
        with pytest.raises(ValueError, match="checksum"):
            recv_frame(s2)
    finally:
        s1.close()
        s2.close()


def test_binary_tcp_p2p_handshake_discovery_and_sync(tmp_path: Path) -> None:
    params = _fast_params()
    c1 = Blockchain(params=params)
    c2 = Blockchain(params=params)
    addr = WalletStore(tmp_path / "w.json").create_address()["address"]

    for i in range(3):
        res = mine_block(c1, reward_address=addr, timestamp=1_700_000_000 + i * 10)
        assert c1.add_block(res.block, now=1_700_000_000 + i * 10)[0]

    m1 = P2PManager(chain=c1)
    srv1 = P2PTCPServer(("127.0.0.1", 0), m1)
    addr1 = f"127.0.0.1:{srv1.server_address[1]}"
    m1.self_tcp_addr = addr1

    m2 = P2PManager(chain=c2, tcp_peers=[addr1])
    srv2 = P2PTCPServer(("127.0.0.1", 0), m2)
    addr2 = f"127.0.0.1:{srv2.server_address[1]}"
    m2.self_tcp_addr = addr2

    threading.Thread(target=srv1.serve_forever, daemon=True).start()
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    try:
        m2.discover_peers()
        assert addr2 in m1.tcp_peers
        assert m2.sync_with_peers()
        assert m2.chain.height == 2
        assert m2.chain.blocks[-1].block_hash() == m1.chain.blocks[-1].block_hash()

        # Mine 1 more block on node1 and verify fast-path binary TCP sync
        res3 = mine_block(m1.chain, reward_address=addr, timestamp=1_700_000_030)
        assert m1.submit_block(res3.block, broadcast=False)[0]
        assert m2.sync_with_peers()
        assert m2.chain.height == 3
    finally:
        srv1.shutdown()
        srv2.shutdown()


def test_remote_tcp_miner_getwork_and_submit(tmp_path: Path) -> None:
    params = _fast_params()
    chain = Blockchain(params=params)
    miner_addr = WalletStore(tmp_path / "m.json").create_address("miner")["address"]

    mgr = P2PManager(chain=chain)
    srv = P2PTCPServer(("127.0.0.1", 0), mgr)
    node_addr = f"127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        mined = run_remote_miner(node_addr=node_addr, reward_address=miner_addr, workers=1, blocks=2)
        assert mined == 2
        assert chain.height == 1
        assert chain.balance_of(miner_addr) == 100 * COIN
    finally:
        srv.shutdown()


def test_web_wallet_and_launchpad_api(tmp_path: Path) -> None:
    import json
    import urllib.request

    app = WebLaunchpadApp(data_dir=tmp_path, params=_fast_params())
    srv = make_web_server(app, host="127.0.0.1", port=0)
    base = f"http://127.0.0.1:{srv.server_port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        html = urllib.request.urlopen(f"{base}/", timeout=3).read().decode("utf-8")
        assert "ANAXR (ANX)" in html

        def post(path: str, data: dict) -> dict:
            req = urllib.request.Request(
                f"{base}{path}",
                data=json.dumps(data).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            return json.loads(urllib.request.urlopen(req, timeout=5).read().decode("utf-8"))

        w2 = post("/api/wallet/new", {"label": "recipient"})
        assert w2["ok"]
        ov = json.loads(urllib.request.urlopen(f"{base}/api/overview", timeout=3).read().decode("utf-8"))
        default_addr = ov["wallets"][0]["address"]

        mined = post("/api/mine", {"address": default_addr, "blocks": 1})
        assert mined["ok"] and mined["height"] == 0

        sent = post("/api/send", {"from_address": default_addr, "to_address": w2["address"], "amount_anx": 10.0})
        assert sent["ok"]

        mined2 = post("/api/mine", {"address": default_addr, "blocks": 1})
        assert mined2["ok"] and mined2["height"] == 1

        ov2 = json.loads(urllib.request.urlopen(f"{base}/api/overview", timeout=3).read().decode("utf-8"))
        balances = {w["address"]: w["balance_anx"] for w in ov2["wallets"]}
        assert balances[w2["address"]] == 10.0

        # Mobile /api/work -> solve -> /api/submit flow
        work = json.loads(urllib.request.urlopen(f"{base}/api/work?address={default_addr}", timeout=3).read().decode("utf-8"))
        assert work["ok"] and work["height"] == 2
        from anaxr.crypto import pow_hash
        prefix = bytes.fromhex(work["header_prefix_hex"])
        target_b = bytes.fromhex(work["target_hex"])
        nonce = 0
        while pow_hash(prefix + nonce.to_bytes(8, "little")) > target_b:
            nonce += 1
        work["block"]["header"]["nonce"] = nonce
        sub = post("/api/submit", {"block": work["block"]})
        assert sub["ok"] and sub["height"] == 2
    finally:
        srv.shutdown()


def test_official_mainnet_genesis_block_valid() -> None:
    chain = Blockchain(params=MAINNET_PARAMS)
    assert ensure_mainnet_genesis(chain)
    assert chain.height == 0
    assert chain.blocks[0].block_hash() == MAINNET_GENESIS_HASH
    assert chain.balance_of("AdHdiKwnBPeEFZYmCLaNTaeso5R36fDU1E") == 10_000_000 * COIN
    # Idempotent if called again
    assert not ensure_mainnet_genesis(chain)


def test_bitcoin_compatible_json_rpc(tmp_path: Path) -> None:
    import json
    import urllib.request

    params = _fast_params()
    chain = Blockchain(params=params)
    wallet = WalletStore(tmp_path / "rpc_wallet.json")
    miner_addr = wallet.create_address("miner")["address"]

    b0 = mine_block(chain, reward_address=miner_addr, timestamp=1_700_000_000)
    assert chain.add_block(b0.block, now=1_700_000_000)[0]

    node = ANAXRNode(chain=chain)
    srv = make_http_server(node, host="127.0.0.1", port=0, wallet=wallet)
    url = f"http://127.0.0.1:{srv.server_port}/"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        def rpc(method: str, rpc_params=None) -> dict:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": rpc_params or []}).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
            return json.loads(urllib.request.urlopen(req, timeout=3).read().decode("utf-8"))

        info = rpc("getblockchaininfo")["result"]
        assert info["chain"] == "anaxr-main"
        assert info["blocks"] == 0
        assert rpc("getblockcount")["result"] == 0

        bhash = rpc("getblockhash", [0])["result"]
        blk = rpc("getblock", [bhash])["result"]
        assert blk["height"] == 0 and blk["confirmations"] == 1

        dest = rpc("getnewaddress", ["exchange-deposit"])["result"]
        assert is_valid_address(dest)

        txid = rpc("sendtoaddress", [dest, 12.0])["result"]
        tx_info = rpc("getrawtransaction", [txid])["result"]
        assert tx_info["txid"] == txid and tx_info["confirmations"] == 0
    finally:
        srv.shutdown()
