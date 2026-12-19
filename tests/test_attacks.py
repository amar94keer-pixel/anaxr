"""Adversarial attack & recovery test suite for ANAXR (ANX)."""

from __future__ import annotations

import threading
from pathlib import Path

from anaxr import COIN
from anaxr.consensus import Blockchain, ChainParams, make_coinbase_tx
from anaxr.crypto import compute_merkle_root, sign_digest
from anaxr.miner import mine_block
from anaxr.models import ZERO_HASH_512, Block, BlockHeader, Transaction, TxInput, TxOutput, target_to_bits
from anaxr.node import build_signed_transaction
from anaxr.p2p import P2PManager, P2PTCPServer
from anaxr.storage import WalletStore


def _attack_params() -> ChainParams:
    return ChainParams(
        target_block_time=10,
        retarget_interval=4,
        halving_interval=10,
        genesis_bits=target_to_bits(1 << 504),
    )


def test_attack_intra_block_and_post_confirmation_double_spend(tmp_path: Path) -> None:
    """Attacker tries to spend the same UTXO twice in one block and again after confirmation."""
    params = _attack_params()
    chain = Blockchain(params=params)
    wallet = WalletStore(tmp_path / "w.json")
    alice = wallet.create_address("alice")["address"]
    bob = wallet.create_address("bob")["address"]
    eve = wallet.create_address("eve")["address"]

    b0 = mine_block(chain, reward_address=alice, timestamp=1_700_000_000)
    assert chain.add_block(b0.block, now=1_700_000_000)[0]

    tx1 = build_signed_transaction(chain, wallet, alice, bob, amount=30 * COIN, fee=1000)
    tx2 = build_signed_transaction(chain, wallet, alice, eve, amount=30 * COIN, fee=1000)

    # 1. Mempool rejects conflicting second spend
    assert chain.add_to_mempool(tx1)[0]
    ok_mem, _ = chain.add_to_mempool(tx2)
    assert not ok_mem

    # 2. Malicious miner forces both into a mined block -> consensus MUST reject block
    cb = make_coinbase_tx(height=1, reward_address=eve, amount=50 * COIN + 2000)
    txs = [cb, tx1, tx2]
    bad_hdr = BlockHeader(
        version=1,
        prev_block_hash=chain.blocks[-1].block_hash(),
        merkle_root=compute_merkle_root([t.txid() for t in txs]),
        timestamp=1_700_000_010,
        bits=chain.next_bits(),
        nonce=0,
    )
    bad_block = Block(header=bad_hdr, transactions=txs)
    target = 1 << 504
    while int(bad_block.header.pow_hash(), 16) > target:
        bad_block.header.nonce += 1

    ok_blk, err = chain.add_block(bad_block, now=1_700_000_010)
    assert not ok_blk and "missing or already spent" in err.lower()
    assert chain.height == 0

    # 3. Legitimate block mines tx1; replay of tx2 afterwards still fails
    b1 = mine_block(chain, reward_address=alice, timestamp=1_700_000_010)
    assert chain.add_block(b1.block, now=1_700_000_010)[0]
    assert not chain.add_to_mempool(tx2)[0]
    assert chain.balance_of(bob) == 30 * COIN
    assert chain.balance_of(eve) == 0


def test_attack_signature_forgery_and_pubkey_swap(tmp_path: Path) -> None:
    """Attacker tries to spend Alice's UTXO signed with Eve's private key."""
    params = _attack_params()
    chain = Blockchain(params=params)
    wallet = WalletStore(tmp_path / "w.json")
    alice = wallet.create_address("alice")["address"]
    eve = wallet.create_address("eve")["address"]
    eve_priv, eve_pub = wallet.get_key(eve)

    b0 = mine_block(chain, reward_address=alice, timestamp=1_700_000_000)
    assert chain.add_block(b0.block, now=1_700_000_000)[0]

    utxo_txid, utxo_vout, utxo_amt = chain.utxos_of(alice)[0]
    theft_tx = Transaction(
        inputs=[TxInput(prev_txid=utxo_txid, prev_vout=utxo_vout)],
        outputs=[TxOutput(amount=utxo_amt - 1000, address=eve)],
    )
    digest = theft_tx.signing_digest(0, alice)
    theft_tx.inputs[0].pubkey = eve_pub
    theft_tx.inputs[0].signature = sign_digest(eve_priv, digest)

    ok, err = chain.add_to_mempool(theft_tx)
    assert not ok and "does not match utxo address" in err.lower()
    assert chain.balance_of(eve) == 0


def test_attack_inflation_excess_coinbase_and_merkle_tamper(tmp_path: Path) -> None:
    """Attacker mines a block with inflated coinbase reward or tampered Merkle root."""
    params = _attack_params()
    chain = Blockchain(params=params)
    eve = WalletStore(tmp_path / "w.json").create_address("eve")["address"]

    # Inflated coinbase: 5000 ANX instead of 50 ANX
    cb = make_coinbase_tx(height=0, reward_address=eve, amount=5000 * COIN)
    hdr = BlockHeader(
        version=1,
        prev_block_hash=ZERO_HASH_512,
        merkle_root=compute_merkle_root([cb.txid()]),
        timestamp=1_700_000_000,
        bits=params.genesis_bits,
        nonce=0,
    )
    blk = Block(header=hdr, transactions=[cb])
    while int(blk.header.pow_hash(), 16) > (1 << 504):
        blk.header.nonce += 1

    ok, err = chain.add_block(blk, now=1_700_000_000)
    assert not ok and "exceeds subsidy" in err.lower()

    # Valid coinbase, but tampered Merkle root
    cb_ok = make_coinbase_tx(height=0, reward_address=eve, amount=50 * COIN)
    hdr2 = BlockHeader(
        version=1,
        prev_block_hash=ZERO_HASH_512,
        merkle_root="ff" * 64,
        timestamp=1_700_000_000,
        bits=params.genesis_bits,
        nonce=0,
    )
    blk2 = Block(header=hdr2, transactions=[cb_ok])
    while int(blk2.header.pow_hash(), 16) > (1 << 504):
        blk2.header.nonce += 1
    ok2, err2 = chain.add_block(blk2, now=1_700_000_000)
    assert not ok2 and "merkle" in err2.lower()


def test_attack_fake_work_header_dos_and_genesis_replacement(tmp_path: Path) -> None:
    """Malicious TCP peer serves fake high-work headers (invalid PoW) or a different genesis."""
    params = _attack_params()
    honest_chain = Blockchain(params=params)
    attacker_chain = Blockchain(params=params)

    honest_addr = WalletStore(tmp_path / "h.json").create_address()["address"]
    evil_addr = WalletStore(tmp_path / "e.json").create_address()["address"]

    # Honest chain mines 2 valid blocks
    for i in range(2):
        res = mine_block(honest_chain, reward_address=honest_addr, timestamp=1_700_000_000 + i * 10)
        assert honest_chain.add_block(res.block, now=1_700_000_000 + i * 10)[0]

    # Attacker builds a different genesis + fake easy-PoW / impossible-work headers
    g_evil = mine_block(attacker_chain, reward_address=evil_addr, timestamp=1_700_000_000)
    assert attacker_chain.add_block(g_evil.block, now=1_700_000_000)[0]
    for i in range(1, 5):
        cb = make_coinbase_tx(height=i, reward_address=evil_addr, amount=50 * COIN)
        fake_hdr = BlockHeader(
            version=1,
            prev_block_hash=attacker_chain.blocks[-1].block_hash(),
            merkle_root=compute_merkle_root([cb.txid()]),
            timestamp=1_700_000_000 + i * 10,
            bits=0x01000001,  # Astronomical fake difficulty with nonce=0 (invalid PoW)
            nonce=0,
        )
        attacker_chain.blocks.append(Block(header=fake_hdr, transactions=[cb]))

    evil_mgr = P2PManager(chain=attacker_chain)
    evil_srv = P2PTCPServer(("127.0.0.1", 0), evil_mgr)
    evil_addr_tcp = f"127.0.0.1:{evil_srv.server_address[1]}"

    honest_mgr = P2PManager(chain=honest_chain, tcp_peers=[evil_addr_tcp])
    threading.Thread(target=evil_srv.serve_forever, daemon=True).start()
    try:
        # Honest node MUST reject fake-work / wrong-genesis headers before downloading blocks
        replaced = honest_mgr.sync_with_peers()
        assert not replaced
        assert honest_mgr.chain.height == 1
        assert honest_mgr.chain.balance_of(honest_addr) == 100 * COIN
        assert honest_mgr.chain.balance_of(evil_addr) == 0
    finally:
        evil_srv.shutdown()


def test_attack_partition_and_recovery_to_honest_majority_chain(tmp_path: Path) -> None:
    """Victim node is on a minority fork, then reconnects to honest majority and recovers cleanly."""
    params = _attack_params()
    majority = Blockchain(params=params)
    victim = Blockchain(params=params)
    alice = WalletStore(tmp_path / "a.json").create_address()["address"]
    bob = WalletStore(tmp_path / "b.json").create_address()["address"]

    # Shared genesis
    g = mine_block(majority, reward_address=alice, timestamp=1_700_000_000)
    assert majority.add_block(g.block, now=1_700_000_000)[0]
    assert victim.add_block(Block.from_dict(g.block.to_dict()), now=1_700_000_000)[0]

    # Victim mines 1 block on isolated minority branch
    v1 = mine_block(victim, reward_address=bob, timestamp=1_700_000_015)
    assert victim.add_block(v1.block, now=1_700_000_015)[0]
    assert victim.balance_of(bob) == 50 * COIN

    # Honest majority mines 3 blocks (higher cumulative work)
    for i in range(1, 4):
        m = mine_block(majority, reward_address=alice, timestamp=1_700_000_000 + i * 10)
        assert majority.add_block(m.block, now=1_700_000_000 + i * 10)[0]

    maj_mgr = P2PManager(chain=majority)
    maj_srv = P2PTCPServer(("127.0.0.1", 0), maj_mgr)
    maj_addr = f"127.0.0.1:{maj_srv.server_address[1]}"
    vic_mgr = P2PManager(chain=victim, tcp_peers=[maj_addr])

    threading.Thread(target=maj_srv.serve_forever, daemon=True).start()
    try:
        assert vic_mgr.sync_with_peers()
        assert vic_mgr.chain.height == 3
        assert vic_mgr.chain.blocks[-1].block_hash() == majority.blocks[-1].block_hash()
        assert vic_mgr.chain.balance_of(alice) == 200 * COIN
        assert vic_mgr.chain.balance_of(bob) == 0
    finally:
        maj_srv.shutdown()
