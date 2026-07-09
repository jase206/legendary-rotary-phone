#!/usr/bin/env python3
"""Recover an Ethereum address from a signed message or message hash.

Examples:
  python recover_address.py \
    --message "hello" \
    --signature 0x...

  python recover_address.py \
    --message-hash 0x<32-byte-hash> \
    --signature 0x...
"""

from __future__ import annotations

import argparse
import sys

from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import to_hex


def _normalize_signature(signature: str) -> bytes:
    sig = signature.lower().strip()
    if sig.startswith("0x"):
        sig = sig[2:]
    if len(sig) != 130:
        raise ValueError("Signature must be 65 bytes (130 hex chars).")
    return bytes.fromhex(sig)


def recover_from_message(message: str, signature: bytes) -> str:
    encoded = encode_defunct(text=message)
    return Account.recover_message(encoded, signature=signature)


def recover_from_hash(message_hash_hex: str, signature: bytes) -> str:
    msg_hash = message_hash_hex.lower().strip()
    if msg_hash.startswith("0x"):
        msg_hash = msg_hash[2:]
    if len(msg_hash) != 64:
        raise ValueError("Message hash must be 32 bytes (64 hex chars).")

    msg_hash_bytes = bytes.fromhex(msg_hash)
    return Account._recover_hash(msg_hash_bytes, signature=signature)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Recover Ethereum address from ECDSA signature."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--message", help="Original UTF-8 message used for signing")
    source.add_argument(
        "--message-hash",
        help="32-byte Keccak hash hex string (0x-prefixed or plain)",
    )
    parser.add_argument(
        "--signature",
        required=True,
        help="65-byte signature hex (r||s||v), 0x-prefixed or plain",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        signature = _normalize_signature(args.signature)
        if args.message is not None:
            address = recover_from_message(args.message, signature)
            print(f"Recovered address: {address}")
            print("Mode: personal_sign / EIP-191 message")
        else:
            address = recover_from_hash(args.message_hash, signature)
            print(f"Recovered address: {address}")
            print(f"Recovered from digest: {to_hex(bytes.fromhex(args.message_hash.removeprefix('0x')))}")
            print("Mode: raw digest recovery")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
