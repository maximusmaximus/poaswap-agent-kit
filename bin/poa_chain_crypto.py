#!/usr/bin/env python3
"""
poa_chain_crypto.py — Zero-Bloat Self-Custody Solana (Ed25519/v0/SPL-ATA) &
EVM (secp256k1/Keccak-256/EIP-55/RLP/EIP-1559/EIP-191) Cryptographic Primitives.

Uses only Python stdlib + `cryptography` (Ed25519) + `Crypto.Hash.keccak` (Keccak-256).
Every signature is cryptographically self-verified against the derived public address
before returning (fail-closed). Zero network calls.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import struct
from typing import Any, Dict, List, Optional, Tuple, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:
    from Crypto.Hash import keccak as _pycrypto_keccak  # type: ignore
except Exception:
    _pycrypto_keccak = None

from poa_crypto import b58decode, b58encode

# ── Solana Constants & Pure-Math Ed25519 Curve Check (RFC 8032) ──────────────

SOL_SYSTEM_PROGRAM = b"\x00" * 32
SOL_COMPUTE_BUDGET_PROGRAM = b58decode("ComputeBudget111111111111111111111111111111", expected_len=32)
SOL_TOKEN_PROGRAM = b58decode("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", expected_len=32)
SOL_ATA_PROGRAM = b58decode("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", expected_len=32)
SOL_SYSVAR_RECENT_BLOCKHASHES = b58decode("SysvarRecentB1ockHashes11111111111111111111", expected_len=32)
SOL_SYSVAR_RENT = b58decode("SysvarRent111111111111111111111111111111111", expected_len=32)
SOL_NONCE_ACCOUNT_SPACE = 80
SOL_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"

_ED25519_P = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P


def _ed25519_is_on_curve(point_bytes: bytes) -> bool:
    """Exact RFC 8032 decompression check: returns True iff 32-byte point lies on Ed25519 curve."""
    if len(point_bytes) != 32:
        return False
    # Decode y in little-endian, clearing top sign bit
    raw = bytearray(point_bytes)
    sign_bit = (raw[31] >> 7) & 1
    raw[31] &= 0x7F
    y = int.from_bytes(raw, "little")
    if y >= _ED25519_P:
        return False
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    if v == 0:
        return False
    # Check if x^2 = u / v has a square root mod p (p = 5 mod 8)
    v3 = (v * v * v) % _ED25519_P
    v7 = (v3 * v3 * v) % _ED25519_P
    x = (u * v3 * pow((u * v7) % _ED25519_P, (_ED25519_P - 5) // 8, _ED25519_P)) % _ED25519_P
    vx2 = (v * x * x) % _ED25519_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _ED25519_P:
        x = (x * pow(2, (_ED25519_P - 1) // 4, _ED25519_P)) % _ED25519_P
    else:
        return False
    if x == 0 and sign_bit == 1:
        return False
    return True


def sol_find_program_address(seeds: List[bytes], program_id: bytes) -> Tuple[bytes, int]:
    """Derive exact Solana Program Derived Address (PDA) off the Ed25519 curve."""
    for bump in range(255, -1, -1):
        h = hashlib.sha256()
        for s in seeds:
            h.update(s)
        h.update(bytes([bump]))
        h.update(program_id)
        h.update(b"ProgramDerivedAddress")
        cand = h.digest()
        if not _ed25519_is_on_curve(cand):
            return cand, bump
    raise ValueError("Unable to find valid off-curve Solana PDA")


def sol_associated_token_address(owner_b58: str, mint_b58: str, token_program: bytes = SOL_TOKEN_PROGRAM) -> str:
    """Derive canonical Associated Token Account (ATA) address for an owner & SPL mint."""
    owner = b58decode(owner_b58, expected_len=32)
    mint = b58decode(mint_b58, expected_len=32)
    pda, _ = sol_find_program_address([owner, token_program, mint], SOL_ATA_PROGRAM)
    return b58encode(pda)


def sol_generate_keypair(seed: Optional[bytes] = None) -> Dict[str, Any]:
    """Generate offline Solana Ed25519 keypair (compatible with solana-keygen 64-byte format)."""
    seed_b = bytes(seed) if seed is not None else secrets.token_bytes(32)
    if len(seed_b) != 32:
        raise ValueError("Solana Ed25519 seed must be 32 bytes")
    priv = Ed25519PrivateKey.from_private_bytes(seed_b)
    pub_b = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "chain": "solana",
        "address": b58encode(pub_b),
        "pubkey": b58encode(pub_b),
        "privkey_b58": b58encode(seed_b),
        "keypair_64_b58": b58encode(seed_b + pub_b),
    }


def sol_keypair_from_secret(secret_str: str) -> Dict[str, Any]:
    """Import Solana keypair from 32-byte seed Base58, 64-byte keypair Base58, or JSON byte array."""
    s = secret_str.strip()
    if s.startswith("[") and s.endswith("]"):
        import json
        arr = json.loads(s)
        if not isinstance(arr, list) or len(arr) not in (32, 64):
            raise ValueError("Solana JSON keypair must be array of 32 or 64 ints")
        raw = bytes(int(x) for x in arr)
        return sol_generate_keypair(raw[:32])
    raw = b58decode(s)
    if len(raw) not in (32, 64):
        raise ValueError(f"Solana Base58 secret must decode to 32 or 64 bytes, got {len(raw)}")
    return sol_generate_keypair(raw[:32])


def sol_sign_bytes(seed_b58: str, payload: bytes) -> bytes:
    seed_b = b58decode(seed_b58, expected_len=32)
    priv = Ed25519PrivateKey.from_private_bytes(seed_b)
    sig = priv.sign(payload)
    priv.public_key().verify(sig, payload)
    return sig


def sol_verify_bytes(address_b58: str, payload: bytes, sig_bytes: bytes) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(b58decode(address_b58, expected_len=32))
        pub.verify(sig_bytes, payload)
        return True
    except Exception:
        return False


def _compact_u16(n: int) -> bytes:
    out = bytearray()
    rem = int(n)
    while True:
        elem = rem & 0x7F
        rem >>= 7
        if rem == 0:
            out.append(elem)
            break
        out.append(elem | 0x80)
    return bytes(out)


def sol_compile_and_sign_v0(
    *,
    fee_payer_seed_b58: str,
    recent_blockhash_b58: str,
    instructions: List[Dict[str, Any]],
) -> Tuple[bytes, str, bytes]:
    """
    Compile and sign an exact Solana v0 VersionedTransaction with 1 signer (fee_payer)
    and N instructions (ideal for single SOL transfers, atomic multi-recipient SOL batches,
    and SPL ATA-create + TransferChecked atomic transfers!).

    Each instruction dict:
      {"program_id": bytes(32), "accounts": [(bytes(32), is_signer, is_writable), ...], "data": bytes}

    Returns `(signed_tx_bytes, signature_b58, message_bytes)`.
    """
    kp = sol_generate_keypair(b58decode(fee_payer_seed_b58, expected_len=32))
    payer = b58decode(kp["address"], expected_len=32)
    bh = b58decode(recent_blockhash_b58, expected_len=32)
    if not instructions:
        raise ValueError("Solana transaction requires at least 1 instruction")

    # Aggregate account permissions across all instructions
    meta: Dict[bytes, List[bool]] = {payer: [True, True]}  # [is_signer, is_writable]
    for ix in instructions:
        pid = bytes(ix["program_id"])
        if len(pid) != 32:
            raise ValueError("Invalid Solana program_id length")
        meta.setdefault(pid, [False, False])
        for acc_bytes, is_s, is_w in ix["accounts"]:
            ab = bytes(acc_bytes)
            if len(ab) != 32:
                raise ValueError("Invalid Solana account key length")
            if is_s and ab != payer:
                raise ValueError("Multi-signer Solana transactions are not supported by single-wallet signer")
            cur = meta.setdefault(ab, [False, False])
            cur[0] = cur[0] or bool(is_s)
            cur[1] = cur[1] or bool(is_w)

    # Canonical Solana account ordering:
    # 1) writable signers (payer first)
    # 2) readonly signers (none here)
    # 3) writable non-signers
    # 4) readonly non-signers
    w_signers = [payer]
    ro_signers: List[bytes] = []
    w_nonsigners = [k for k, (s, w) in meta.items() if not s and w]
    ro_nonsigners = [k for k, (s, w) in meta.items() if not s and not w]
    account_keys = w_signers + ro_signers + w_nonsigners + ro_nonsigners
    idx_map = {k: i for i, k in enumerate(account_keys)}

    compiled_ixs = bytearray()
    compiled_ixs.extend(_compact_u16(len(instructions)))
    for ix in instructions:
        pid_idx = idx_map[bytes(ix["program_id"])]
        acc_indices = bytes(idx_map[bytes(ab)] for ab, _, _ in ix["accounts"])
        data_b = bytes(ix["data"])
        compiled_ixs.append(pid_idx)
        compiled_ixs.extend(_compact_u16(len(acc_indices)))
        compiled_ixs.extend(acc_indices)
        compiled_ixs.extend(_compact_u16(len(data_b)))
        compiled_ixs.extend(data_b)

    message = b"".join(
        [
            bytes([0x80]),  # v0 prefix
            bytes([len(w_signers) + len(ro_signers), len(ro_signers), len(ro_nonsigners)]),
            _compact_u16(len(account_keys)),
            b"".join(account_keys),
            bh,
            bytes(compiled_ixs),
            _compact_u16(0),  # 0 address table lookups
        ]
    )
    sig = sol_sign_bytes(fee_payer_seed_b58, message)
    if not sol_verify_bytes(kp["address"], message, sig):
        raise RuntimeError("SOL_SELF_VERIFY_FAILED")
    tx_bytes = _compact_u16(1) + sig + message
    return tx_bytes, b58encode(sig), message


def sol_ix_transfer(from_b58: str, to_b58: str, lamports: int) -> Dict[str, Any]:
    if lamports <= 0:
        raise ValueError("lamports must be > 0")
    return {
        "program_id": SOL_SYSTEM_PROGRAM,
        "accounts": [
            (b58decode(from_b58, expected_len=32), True, True),
            (b58decode(to_b58, expected_len=32), False, True),
        ],
        "data": struct.pack("<IQ", 2, int(lamports)),
    }


def sol_ix_set_compute_unit_limit(units: int) -> Dict[str, Any]:
    """
    ComputeBudgetProgram::SetComputeUnitLimit (opcode 2, 0 extra lamports fee).
    Used when re-signing a durable-nonce payment after a prior voided hold so the
    Solana transaction signature (`ref`) is guaranteed fresh without advancing the nonce on-chain.
    """
    u = max(50_000, min(1_400_000, int(units)))
    return {
        "program_id": SOL_COMPUTE_BUDGET_PROGRAM,
        "accounts": [],
        "data": struct.pack("<BI", 2, u),
    }


def sol_derive_with_seed_address(base_b58: str, seed: str, owner: bytes = SOL_SYSTEM_PROGRAM) -> str:
    """Deterministic Solana `createWithSeed` address = SHA-256(base || seed_utf8 || owner)."""
    base_32 = b58decode(base_b58, expected_len=32)
    seed_b = str(seed).encode("utf-8")
    if not seed_b or len(seed_b) > 32:
        raise ValueError("Solana createWithSeed seed must be 1..32 UTF-8 bytes")
    if len(owner) != 32:
        raise ValueError("owner pubkey must be 32 bytes")
    return b58encode(hashlib.sha256(base_32 + seed_b + owner).digest())


def sol_ix_create_account_with_seed(
    from_b58: str,
    new_account_b58: str,
    base_b58: str,
    seed: str,
    lamports: int,
    space: int = SOL_NONCE_ACCOUNT_SPACE,
    owner: bytes = SOL_SYSTEM_PROGRAM,
) -> Dict[str, Any]:
    """SystemProgram::CreateAccountWithSeed (opcode 3) — needs only 1 signer when base == from."""
    from_32 = b58decode(from_b58, expected_len=32)
    new_32 = b58decode(new_account_b58, expected_len=32)
    base_32 = b58decode(base_b58, expected_len=32)
    seed_b = str(seed).encode("utf-8")
    accounts = [(from_32, True, True), (new_32, False, True)]
    if base_32 != from_32:
        accounts.append((base_32, True, False))
    return {
        "program_id": SOL_SYSTEM_PROGRAM,
        "accounts": accounts,
        "data": struct.pack("<I", 3) + base_32 + struct.pack("<Q", len(seed_b)) + seed_b + struct.pack("<QQ", int(lamports), int(space)) + owner,
    }


def sol_ix_initialize_nonce_account(nonce_acc_b58: str, authority_b58: str) -> Dict[str, Any]:
    """SystemProgram::InitializeNonceAccount (opcode 6)."""
    return {
        "program_id": SOL_SYSTEM_PROGRAM,
        "accounts": [
            (b58decode(nonce_acc_b58, expected_len=32), False, True),
            (SOL_SYSVAR_RECENT_BLOCKHASHES, False, False),
            (SOL_SYSVAR_RENT, False, False),
        ],
        "data": struct.pack("<I", 6) + b58decode(authority_b58, expected_len=32),
    }


def sol_ix_advance_nonce_account(nonce_acc_b58: str, authority_b58: str) -> Dict[str, Any]:
    """SystemProgram::AdvanceNonceAccount (opcode 4) — MUST be instruction #0 of durable-nonce tx."""
    return {
        "program_id": SOL_SYSTEM_PROGRAM,
        "accounts": [
            (b58decode(nonce_acc_b58, expected_len=32), False, True),
            (SOL_SYSVAR_RECENT_BLOCKHASHES, False, False),
            (b58decode(authority_b58, expected_len=32), True, False),
        ],
        "data": struct.pack("<I", 4),
    }


def sol_ix_withdraw_nonce_account(nonce_acc_b58: str, to_b58: str, authority_b58: str, lamports: int) -> Dict[str, Any]:
    """SystemProgram::WithdrawNonceAccount (opcode 5) — reclaims rent-exempt SOL from durable nonce account."""
    if lamports <= 0:
        raise ValueError("lamports must be > 0")
    return {
        "program_id": SOL_SYSTEM_PROGRAM,
        "accounts": [
            (b58decode(nonce_acc_b58, expected_len=32), False, True),
            (b58decode(to_b58, expected_len=32), False, True),
            (SOL_SYSVAR_RECENT_BLOCKHASHES, False, False),
            (SOL_SYSVAR_RENT, False, False),
            (b58decode(authority_b58, expected_len=32), True, False),
        ],
        "data": struct.pack("<IQ", 5, int(lamports)),
    }


def sol_parse_nonce_account(raw_bytes: bytes) -> Dict[str, Any]:
    """Decode an 80-byte on-chain Solana NonceAccount into version, state, authority, and durable nonce hash."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) < SOL_NONCE_ACCOUNT_SPACE:
        raise ValueError(f"Expected >= {SOL_NONCE_ACCOUNT_SPACE} bytes for Solana NonceAccount")
    version, state = struct.unpack_from("<II", raw_bytes, 0)
    authority = b58encode(bytes(raw_bytes[8:40]))
    nonce_hash = b58encode(bytes(raw_bytes[40:72]))
    lamports_per_sig = struct.unpack_from("<Q", raw_bytes, 72)[0]
    return {
        "version": int(version),
        "state": int(state),
        "initialized": int(state) == 1,
        "authority": authority,
        "nonce_hash": nonce_hash,
        "lamports_per_signature": int(lamports_per_sig),
    }


def sol_ix_create_ata_idempotent(payer_b58: str, owner_b58: str, mint_b58: str) -> Dict[str, Any]:
    """Associated Token Account Program CreateIdempotent (instruction byte = 1)."""
    ata_b58 = sol_associated_token_address(owner_b58, mint_b58)
    return {
        "program_id": SOL_ATA_PROGRAM,
        "accounts": [
            (b58decode(payer_b58, expected_len=32), True, True),
            (b58decode(ata_b58, expected_len=32), False, True),
            (b58decode(owner_b58, expected_len=32), False, False),
            (b58decode(mint_b58, expected_len=32), False, False),
            (SOL_SYSTEM_PROGRAM, False, False),
            (SOL_TOKEN_PROGRAM, False, False),
        ],
        "data": bytes([1]),
    }


def sol_ix_spl_transfer_checked(
    *,
    owner_b58: str,
    dest_owner_b58: str,
    mint_b58: str,
    amount_atomic: int,
    decimals: int,
) -> Dict[str, Any]:
    """SPL Token TransferChecked (instruction opcode = 12)."""
    if amount_atomic <= 0:
        raise ValueError("SPL token amount must be > 0")
    src_ata = sol_associated_token_address(owner_b58, mint_b58)
    dst_ata = sol_associated_token_address(dest_owner_b58, mint_b58)
    return {
        "program_id": SOL_TOKEN_PROGRAM,
        "accounts": [
            (b58decode(src_ata, expected_len=32), False, True),
            (b58decode(mint_b58, expected_len=32), False, False),
            (b58decode(dst_ata, expected_len=32), False, True),
            (b58decode(owner_b58, expected_len=32), True, False),
        ],
        "data": struct.pack("<BQB", 12, int(amount_atomic), int(decimals)),
    }


# ── EVM Constants & Pure-Python Keccak-256 + secp256k1 RFC 6979 + RLP ────────

_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP_G = (_SECP_GX, _SECP_GY)

EVM_CHAINS: Dict[str, Dict[str, Any]] = {
    "base": {
        "name": "Base",
        "chain_id": 8453,
        "rpc": "https://mainnet.base.org",
        "explorer": "https://basescan.org/tx/",
        "usdc": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
    "ethereum": {
        "name": "Ethereum",
        "chain_id": 1,
        "rpc": "https://ethereum-rpc.publicnode.com",
        "explorer": "https://etherscan.io/tx/",
        "usdc": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    },
}


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256 (original Keccak padding 0x01, NOT NIST SHA3-256!)."""
    if _pycrypto_keccak is not None:
        k = _pycrypto_keccak.new(digest_bits=256)
        k.update(data)
        return k.digest()
    raise RuntimeError("PyCryptodome (Crypto.Hash.keccak) is required for Ethereum Keccak-256")


def _ec_add(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _SECP_P == 0:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP_P, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _ec_mul(k: int, pt: Optional[Tuple[int, int]] = _SECP_G) -> Optional[Tuple[int, int]]:
    k %= _SECP_N
    res: Optional[Tuple[int, int]] = None
    addend = pt
    while k > 0:
        if k & 1:
            res = _ec_add(res, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return res


def evm_checksum_address(addr: str) -> str:
    """EIP-55 mixed-case checksummed 0x address."""
    s = (addr or "").strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    if not re.match(r"^[0-9a-fA-F]{40}$", s):
        raise ValueError(f"Invalid EVM address: {addr!r}")
    low = s.lower()
    h = keccak256(low.encode("ascii")).hex()
    out = "0x" + "".join(ch.upper() if int(h[i], 16) >= 8 else ch for i, ch in enumerate(low))
    return out


def evm_address_from_privkey(priv_hex: str) -> str:
    clean = priv_hex.strip()
    if clean.startswith(("0x", "0X")):
        clean = clean[2:]
    if not re.match(r"^[0-9a-fA-F]{64}$", clean):
        raise ValueError("EVM private key must be 32 bytes (64 hex chars)")
    d = int(clean, 16)
    if not (1 <= d < _SECP_N):
        raise ValueError("EVM private key out of secp256k1 scalar bounds")
    pt = _ec_mul(d)
    assert pt is not None
    pub64 = pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    raw_addr = keccak256(pub64)[12:].hex()
    return evm_checksum_address(raw_addr)


def evm_generate_keypair(priv_bytes: Optional[bytes] = None) -> Dict[str, Any]:
    while True:
        raw = bytes(priv_bytes) if priv_bytes is not None else secrets.token_bytes(32)
        if len(raw) != 32:
            raise ValueError("EVM private key must be 32 bytes")
        d = int.from_bytes(raw, "big")
        if 1 <= d < _SECP_N:
            break
        if priv_bytes is not None:
            raise ValueError("EVM private key out of bounds")
    priv_hex = raw.hex()
    return {
        "chain": "evm",
        "address": evm_address_from_privkey(priv_hex),
        "privkey_hex": "0x" + priv_hex,
    }


def _rfc6979_k(priv_int: int, msg_hash32: bytes) -> int:
    """Deterministic RFC 6979 nonce generation (SHA-256) so signing never reuses k."""
    x = priv_int.to_bytes(32, "big")
    h1 = msg_hash32
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _SECP_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def evm_ecrecover(msg_hash32: bytes, r: int, s: int, y_parity: int) -> str:
    """Recover EIP-55 EVM address from (msg_hash32, r, s, y_parity in {0,1})."""
    if not (1 <= r < _SECP_N and 1 <= s < _SECP_N and y_parity in (0, 1)):
        raise ValueError("Invalid ECDSA signature components")
    x = r
    alpha = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    beta = pow(alpha, (_SECP_P + 1) // 4, _SECP_P)
    y = beta if (beta & 1) == y_parity else (_SECP_P - beta)
    R = (x, y)
    z = int.from_bytes(msg_hash32, "big") % _SECP_N
    r_inv = pow(r, _SECP_N - 2, _SECP_N)
    u1 = (-z * r_inv) % _SECP_N
    u2 = (s * r_inv) % _SECP_N
    Q = _ec_add(_ec_mul(u1, _SECP_G), _ec_mul(u2, R))
    if Q is None:
        raise ValueError("Recovered point at infinity")
    pub64 = Q[0].to_bytes(32, "big") + Q[1].to_bytes(32, "big")
    return evm_checksum_address(keccak256(pub64)[12:].hex())


def evm_sign_hash(priv_hex: str, msg_hash32: bytes) -> Tuple[int, int, int]:
    """Sign 32-byte digest with EIP-2 low-S normalization and self-verify ecrecover."""
    if len(msg_hash32) != 32:
        raise ValueError("msg_hash32 must be 32 bytes")
    expected_addr = evm_address_from_privkey(priv_hex)
    clean = priv_hex.strip()[2:] if priv_hex.strip().startswith(("0x", "0X")) else priv_hex.strip()
    d = int(clean, 16)
    z = int.from_bytes(msg_hash32, "big") % _SECP_N
    k = _rfc6979_k(d, msg_hash32)
    R = _ec_mul(k, _SECP_G)
    assert R is not None
    r = R[0] % _SECP_N
    y_parity = R[1] & 1
    s = (pow(k, _SECP_N - 2, _SECP_N) * (z + r * d)) % _SECP_N
    if s > _SECP_N // 2:
        s = _SECP_N - s
        y_parity ^= 1
    if evm_ecrecover(msg_hash32, r, s, y_parity) != expected_addr:
        raise RuntimeError("EVM_ECRECOVER_SELF_VERIFY_FAILED")
    return r, s, y_parity


def evm_personal_sign(priv_hex: str, message_utf8: str) -> str:
    """EIP-191 personal_sign returning 0x-prefixed 65-byte (r||s||v) hex signature."""
    raw = message_utf8.encode("utf-8")
    prefix = f"\x19Ethereum Signed Message:\n{len(raw)}".encode("ascii")
    digest = keccak256(prefix + raw)
    r, s, y_parity = evm_sign_hash(priv_hex, digest)
    v = 27 + y_parity
    return "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + bytes([v]).hex()


def evm_verify_personal_sign(address: str, message_utf8: str, sig_hex: str) -> bool:
    try:
        clean = sig_hex.strip()[2:] if sig_hex.strip().startswith(("0x", "0X")) else sig_hex.strip()
        raw_sig = bytes.fromhex(clean)
        if len(raw_sig) != 65:
            return False
        r = int.from_bytes(raw_sig[0:32], "big")
        s = int.from_bytes(raw_sig[32:64], "big")
        v = raw_sig[64]
        y_parity = v - 27 if v in (27, 28) else v
        raw = message_utf8.encode("utf-8")
        prefix = f"\x19Ethereum Signed Message:\n{len(raw)}".encode("ascii")
        digest = keccak256(prefix + raw)
        return evm_ecrecover(digest, r, s, y_parity) == evm_checksum_address(address)
    except Exception:
        return False


def rlp_encode(item: Union[bytes, int, List[Any]]) -> bytes:
    """Canonical Ethereum RLP encoder for bytes, non-negative ints, and lists."""
    if isinstance(item, int):
        if item < 0:
            raise ValueError("RLP cannot encode negative integer")
        data = b"" if item == 0 else item.to_bytes((item.bit_length() + 7) // 8, "big")
        return rlp_encode(data)
    if isinstance(item, (bytes, bytearray)):
        b = bytes(item)
        if len(b) == 1 and b[0] < 0x80:
            return b
        if len(b) <= 55:
            return bytes([0x80 + len(b)]) + b
        len_b = len(b).to_bytes((len(b).bit_length() + 7) // 8, "big")
        return bytes([0xB7 + len(len_b)]) + len_b + b
    if isinstance(item, list):
        payload = b"".join(rlp_encode(x) for x in item)
        if len(payload) <= 55:
            return bytes([0xC0 + len(payload)]) + payload
        len_b = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
        return bytes([0xF7 + len(len_b)]) + len_b + payload
    raise TypeError(f"Unsupported RLP type: {type(item).__name__}")


def evm_encode_erc20_transfer(to_address: str, amount_atomic: int) -> bytes:
    """Encode standard ERC-20 `transfer(address,uint256)` calldata (selector 0xa9059cbb)."""
    if amount_atomic <= 0:
        raise ValueError("ERC-20 transfer amount must be > 0")
    to_hex = evm_checksum_address(to_address)[2:].lower()
    return bytes.fromhex("a9059cbb") + bytes(12) + bytes.fromhex(to_hex) + int(amount_atomic).to_bytes(32, "big")


def evm_sign_eip1559_tx(
    priv_hex: str,
    *,
    chain_id: int,
    nonce: int,
    max_priority_fee_wei: int,
    max_fee_wei: int,
    gas_limit: int,
    to_address: str,
    value_wei: int,
    data: bytes = b"",
) -> Tuple[str, str]:
    """
    Build and sign an EIP-1559 Type-2 Ethereum/Base transaction.
    Returns `(raw_tx_0x_hex, tx_hash_0x_hex)`.
    """
    to_bytes = bytes.fromhex(evm_checksum_address(to_address)[2:])
    unsigned_fields = [
        int(chain_id),
        int(nonce),
        int(max_priority_fee_wei),
        int(max_fee_wei),
        int(gas_limit),
        to_bytes,
        int(value_wei),
        bytes(data),
        [],  # accessList
    ]
    signing_payload = b"\x02" + rlp_encode(unsigned_fields)
    sig_hash = keccak256(signing_payload)
    r, s, y_parity = evm_sign_hash(priv_hex, sig_hash)
    signed_fields = unsigned_fields + [int(y_parity), int(r), int(s)]
    raw_tx = b"\x02" + rlp_encode(signed_fields)
    tx_hash = "0x" + keccak256(raw_tx).hex()
    return "0x" + raw_tx.hex(), tx_hash
