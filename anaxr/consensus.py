"""Consensus rules, UTXO validation, halving, and 512-bit difficulty retargeting for ANAXR."""

from __future__ import annotations

import time
from dataclasses import dataclass

from anaxr import COIN, HTLC_VERSION, MULTISIG_VERSION
from anaxr.crypto import (
    address_type,
    compute_merkle_root,
    is_valid_address,
    pubkey_to_address,
    script_to_address,
    sha512,
    verify_signature,
)
from anaxr.models import (
    ZERO_HASH_512,
    Block,
    BlockHeader,
    Transaction,
    TxInput,
    TxOutput,
    bits_to_target,
    block_work,
    target_to_bits,
)

UTXOSet = dict[tuple[str, int], TxOutput]

# Genesis target: 2^500 (12 leading zero bits in 512-bit space for ANAXR-PoW)
DEFAULT_GENESIS_TARGET = 1 << 500
DEFAULT_GENESIS_BITS = target_to_bits(DEFAULT_GENESIS_TARGET)


@dataclass(frozen=True)
class ChainParams:
    """Configurable consensus parameters for an ANAXR network."""

    target_block_time: int = 30
    retarget_interval: int = 10
    initial_reward: int = 50 * COIN
    halving_interval: int = 210_000
    max_supply: int = 21_000_000 * COIN
    genesis_bits: int = DEFAULT_GENESIS_BITS
    genesis_timestamp: int = 1766159400  # 2025-12-19T15:50:00Z
    max_future_drift: int = 7200  # 2 hours
    genesis_premine: int = 0


def block_subsidy(height: int, params: ChainParams) -> int:
    """Return block subsidy in base units at `height`."""
    if height == 0 and params.genesis_premine > 0:
        return params.genesis_premine
    halvings = height // params.halving_interval
    if halvings >= 64:
        return 0
    return params.initial_reward >> halvings


def compute_next_bits(headers: list[BlockHeader], params: ChainParams) -> int:
    """Compute required compact `bits` for the next block after `headers`."""
    next_height = len(headers)
    if next_height == 0:
        return params.genesis_bits
    if next_height % params.retarget_interval != 0:
        return headers[-1].bits

    first = headers[next_height - params.retarget_interval]
    last = headers[-1]
    actual_timespan = max(1, last.timestamp - first.timestamp)
    expected_timespan = params.retarget_interval * params.target_block_time

    # Clamp adjustment to [0.25x, 4x] per retarget window (Bitcoin rule)
    min_span = max(1, expected_timespan // 4)
    max_span = expected_timespan * 4
    actual_timespan = max(min_span, min(max_span, actual_timespan))

    current_target = bits_to_target(last.bits)
    new_target = (current_target * actual_timespan) // expected_timespan
    max_target = bits_to_target(params.genesis_bits)
    new_target = max(1, min(max_target, new_target))
    return target_to_bits(new_target)


def make_coinbase_tx(height: int, reward_address: str, amount: int) -> Transaction:
    """Create a coinbase transaction encoding block height in prev_vout/pubkey."""
    if not is_valid_address(reward_address):
        raise ValueError(f"Invalid reward address: {reward_address}")
    coinbase_input = TxInput(
        prev_txid=ZERO_HASH_512,
        prev_vout=0xFFFFFFFF,
        signature=f"height:{height}",
        pubkey="ANAXR/SHA512",
    )
    return Transaction(inputs=[coinbase_input], outputs=[TxOutput(amount=amount, address=reward_address)])


def _verify_input_script(
    inp: TxInput,
    idx: int,
    utxo: TxOutput,
    tx: Transaction,
    current_height: int | None,
) -> tuple[bool, str]:
    """Verify P2PKH, M-of-N multisig escrow, or HTLC atomic-swap input script."""
    kind = address_type(utxo.address)
    digest = tx.signing_digest(idx, utxo.address)

    if kind == "p2pkh":
        if not inp.pubkey or not inp.signature:
            return False, f"Missing signature or pubkey on input {idx}"
        try:
            derived_addr = pubkey_to_address(inp.pubkey)
        except ValueError:
            return False, f"Malformed public key on input {idx}"
        if derived_addr != utxo.address:
            return False, f"Public key does not match UTXO address on input {idx}"
        if not verify_signature(inp.pubkey, digest, inp.signature):
            return False, f"Invalid ECDSA signature on input {idx}"
        return True, ""

    if kind == "multisig":
        if not inp.redeem_script.startswith("MULTISIG:"):
            return False, f"Missing MULTISIG redeem_script on input {idx}"
        if script_to_address(inp.redeem_script, MULTISIG_VERSION) != utxo.address:
            return False, f"Multisig redeem_script hash mismatch on input {idx}"
        try:
            _, req_str, pubs_str = inp.redeem_script.split(":", 2)
            required = int(req_str)
            allowed_pubs = pubs_str.split(",")
        except ValueError:
            return False, f"Malformed MULTISIG redeem_script on input {idx}"
        sigs = [s for s in inp.signature.split(",") if s]
        signers = [p for p in inp.pubkey.split(",") if p]
        if len(sigs) != len(signers) or len(sigs) < required:
            return False, f"Need at least {required} signatures on multisig input {idx}"
        used_pubs: set[str] = set()
        for pub, sig in zip(signers, sigs):
            if pub not in allowed_pubs or pub in used_pubs:
                return False, f"Invalid or duplicate signer on multisig input {idx}"
            if not verify_signature(pub, digest, sig):
                return False, f"Invalid multisig signature on input {idx}"
            used_pubs.add(pub)
        return True, ""

    if kind == "htlc":
        if not inp.redeem_script.startswith("HTLC:"):
            return False, f"Missing HTLC redeem_script on input {idx}"
        if script_to_address(inp.redeem_script, HTLC_VERSION) != utxo.address:
            return False, f"HTLC redeem_script hash mismatch on input {idx}"
        try:
            _, hashlock_hex, recipient_pub, refund_pub, locktime_str = inp.redeem_script.split(":", 4)
            locktime = int(locktime_str)
        except ValueError:
            return False, f"Malformed HTLC redeem_script on input {idx}"
        if inp.secret:
            try:
                secret_hash = sha512(bytes.fromhex(inp.secret)).hex()
            except ValueError:
                return False, f"Malformed HTLC secret hex on input {idx}"
            if secret_hash != hashlock_hex:
                return False, f"HTLC secret preimage does not match hashlock on input {idx}"
            if not verify_signature(recipient_pub, digest, inp.signature):
                return False, f"Invalid HTLC recipient signature on input {idx}"
            return True, ""
        # Refund path requires current_height >= locktime and refund_pub signature
        if current_height is not None and current_height < locktime:
            return False, f"HTLC timelock not yet expired (height {current_height} < {locktime})"
        if not verify_signature(refund_pub, digest, inp.signature):
            return False, f"Invalid HTLC refund signature on input {idx}"
        return True, ""

    return False, f"Unsupported address type on input {idx}"


def validate_transaction(
    tx: Transaction,
    utxo_set: UTXOSet,
    current_height: int | None = None,
) -> tuple[bool, int, str]:
    """Validate a non-coinbase transaction against `utxo_set`. Returns (ok, fee, err)."""
    if tx.is_coinbase():
        return False, 0, "Unexpected coinbase transaction"
    if not tx.inputs:
        return False, 0, "Transaction has no inputs"
    if not tx.outputs:
        return False, 0, "Transaction has no outputs"

    total_out = 0
    for out in tx.outputs:
        if out.amount <= 0:
            return False, 0, "Output amount must be positive"
        if not is_valid_address(out.address):
            return False, 0, f"Invalid output address: {out.address}"
        total_out += out.amount

    seen_outpoints: set[tuple[str, int]] = set()
    total_in = 0
    for idx, inp in enumerate(tx.inputs):
        outpoint = (inp.prev_txid, inp.prev_vout)
        if outpoint in seen_outpoints:
            return False, 0, "Duplicate input outpoint in transaction"
        seen_outpoints.add(outpoint)

        utxo = utxo_set.get(outpoint)
        if utxo is None:
            return False, 0, f"Missing or already spent UTXO: {outpoint[0][:16]}...:{outpoint[1]}"

        ok, err = _verify_input_script(inp, idx, utxo, tx, current_height)
        if not ok:
            return False, 0, err

        total_in += utxo.amount

    if total_in < total_out:
        return False, 0, f"Insufficient input value: {total_in} < {total_out}"

    return True, total_in - total_out, ""


def apply_transaction_to_utxo(tx: Transaction, utxo_set: UTXOSet) -> None:
    """Mutate `utxo_set` by removing spent inputs and adding created outputs."""
    if not tx.is_coinbase():
        for inp in tx.inputs:
            utxo_set.pop((inp.prev_txid, inp.prev_vout), None)
    txid = tx.txid()
    for vout, out in enumerate(tx.outputs):
        utxo_set[(txid, vout)] = out


def validate_block(
    block: Block,
    prev_header: BlockHeader | None,
    height: int,
    utxo_set: UTXOSet,
    params: ChainParams,
    expected_bits: int,
    total_minted: int,
    now: int | None = None,
) -> tuple[bool, UTXOSet, int, str]:
    """Validate a block and return (ok, new_utxo_set, new_total_minted, err)."""
    header = block.header
    current_time = int(time.time()) if now is None else now

    if prev_header is None:
        if height != 0:
            return False, utxo_set, total_minted, "Missing previous header for non-genesis block"
        if header.prev_block_hash != ZERO_HASH_512:
            return False, utxo_set, total_minted, "Genesis prev_block_hash must be zero"
    else:
        if header.prev_block_hash != prev_header.block_hash():
            return False, utxo_set, total_minted, "prev_block_hash does not match chain tip"
        if header.timestamp < prev_header.timestamp:
            return False, utxo_set, total_minted, "Block timestamp precedes previous block"

    if header.timestamp > current_time + params.max_future_drift:
        return False, utxo_set, total_minted, "Block timestamp too far in the future"

    if header.bits != expected_bits:
        return False, utxo_set, total_minted, f"Invalid bits: expected {expected_bits:#x}, got {header.bits:#x}"

    target = bits_to_target(header.bits)
    pow_hash_int = int(header.pow_hash(), 16)
    if pow_hash_int > target:
        return False, utxo_set, total_minted, "Proof-of-Work hash does not meet target"

    if not block.transactions:
        return False, utxo_set, total_minted, "Block must contain at least a coinbase transaction"

    coinbase = block.transactions[0]
    if not coinbase.is_coinbase():
        return False, utxo_set, total_minted, "First transaction must be coinbase"
    if not coinbase.outputs:
        return False, utxo_set, total_minted, "Coinbase must have at least one output"
    for out in coinbase.outputs:
        if out.amount < 0 or not is_valid_address(out.address):
            return False, utxo_set, total_minted, "Invalid coinbase output"

    txids = [tx.txid() for tx in block.transactions]
    if compute_merkle_root(txids) != header.merkle_root:
        return False, utxo_set, total_minted, "Invalid Merkle root"

    working_utxo = dict(utxo_set)
    total_fees = 0
    for tx in block.transactions[1:]:
        ok, fee, err = validate_transaction(tx, working_utxo, current_height=height)
        if not ok:
            return False, utxo_set, total_minted, f"Invalid transaction {tx.txid()[:16]}...: {err}"
        total_fees += fee
        apply_transaction_to_utxo(tx, working_utxo)

    subsidy = block_subsidy(height, params)
    coinbase_out_sum = sum(o.amount for o in coinbase.outputs)
    if coinbase_out_sum > subsidy + total_fees:
        return False, utxo_set, total_minted, "Coinbase output exceeds subsidy + fees"

    minted_this_block = max(0, coinbase_out_sum - total_fees)
    if total_minted + minted_this_block > params.max_supply:
        return False, utxo_set, total_minted, "Block exceeds maximum ANAXR supply"

    apply_transaction_to_utxo(coinbase, working_utxo)
    return True, working_utxo, total_minted + minted_this_block, ""


class Blockchain:
    """In-memory ANAXR chain state with UTXO tracking, mempool, and fork resolution."""

    def __init__(self, params: ChainParams | None = None) -> None:
        self.params = params or ChainParams()
        self.blocks: list[Block] = []
        self.utxo_set: UTXOSet = {}
        self.mempool: dict[str, Transaction] = {}
        self.total_work: int = 0
        self.total_minted: int = 0

    @property
    def height(self) -> int:
        return len(self.blocks) - 1

    def headers(self) -> list[BlockHeader]:
        return [b.header for b in self.blocks]

    def next_bits(self) -> int:
        return compute_next_bits(self.headers(), self.params)

    def add_block(self, block: Block, now: int | None = None) -> tuple[bool, str]:
        height = len(self.blocks)
        prev_header = self.blocks[-1].header if self.blocks else None
        if height > 0:
            # Median-Time-Past (MTP) of last 11 blocks prevents timestamp backdating for difficulty gaming
            recent_ts = sorted(b.header.timestamp for b in self.blocks[-11:])
            mtp = recent_ts[len(recent_ts) // 2]
            if block.header.timestamp < mtp:
                return False, "Block timestamp is below Median-Time-Past"
        expected_bits = self.next_bits()
        ok, new_utxo, new_minted, err = validate_block(
            block=block,
            prev_header=prev_header,
            height=height,
            utxo_set=self.utxo_set,
            params=self.params,
            expected_bits=expected_bits,
            total_minted=self.total_minted,
            now=now,
        )
        if not ok:
            return False, err

        self.blocks.append(block)
        self.utxo_set = new_utxo
        self.total_minted = new_minted
        self.total_work += block_work(block.header.bits)
        for tx in block.transactions[1:]:
            self.mempool.pop(tx.txid(), None)
        return True, ""

    def add_to_mempool(self, tx: Transaction) -> tuple[bool, str]:
        txid = tx.txid()
        if txid in self.mempool:
            return False, "Transaction already in mempool"
        next_height = len(self.blocks)
        ok, _, err = validate_transaction(tx, self.utxo_set, current_height=next_height)
        if not ok:
            return False, err
        # Prevent mempool double-spend against existing mempool transactions
        mempool_spent = {(inp.prev_txid, inp.prev_vout) for mtx in self.mempool.values() for inp in mtx.inputs}
        for inp in tx.inputs:
            if (inp.prev_txid, inp.prev_vout) in mempool_spent:
                return False, "Input already spent by a pending mempool transaction"
        self.mempool[txid] = tx
        return True, ""

    def balance_of(self, address: str) -> int:
        return sum(out.amount for out in self.utxo_set.values() if out.address == address)

    def utxos_of(self, address: str) -> list[tuple[str, int, int]]:
        """Return list of (txid, vout, amount) owned by `address`."""
        return [
            (txid, vout, out.amount)
            for (txid, vout), out in self.utxo_set.items()
            if out.address == address
        ]

    def replace_chain(self, candidate_blocks: list[Block], now: int | None = None) -> tuple[bool, str]:
        """Validate a full candidate chain and adopt it if its cumulative work is strictly higher."""
        if not candidate_blocks:
            return False, "Candidate chain is empty"

        if self.blocks and candidate_blocks[0].block_hash() != self.blocks[0].block_hash():
            return False, "Candidate chain has a different genesis block"

        temp = Blockchain(params=self.params)
        for blk in candidate_blocks:
            ok, err = temp.add_block(blk, now=now)
            if not ok:
                return False, f"Invalid candidate chain: {err}"

        if temp.total_work <= self.total_work:
            return False, "Candidate chain does not have strictly greater cumulative work"

        self.blocks = temp.blocks
        self.utxo_set = temp.utxo_set
        self.total_work = temp.total_work
        self.total_minted = temp.total_minted
        # Re-validate mempool against new UTXO set
        valid_mempool: dict[str, Transaction] = {}
        for txid, tx in self.mempool.items():
            ok, _, _ = validate_transaction(tx, self.utxo_set)
            if ok:
                valid_mempool[txid] = tx
        self.mempool = valid_mempool
        return True, ""
