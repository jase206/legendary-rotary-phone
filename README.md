# Ethereum Signature Address Recovery

This repository includes a small CLI tool that recovers an Ethereum wallet address from a signature.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Recover from a signed plain-text message (`personal_sign` / EIP-191):

```bash
python recover_address.py \
  --message "hello world" \
  --signature 0x<rsv_signature_hex>
```

Recover from a raw 32-byte hash digest:

```bash
python recover_address.py \
  --message-hash 0x<32_byte_hash> \
  --signature 0x<rsv_signature_hex>
```

The script prints the recovered `0x...` Ethereum address.
