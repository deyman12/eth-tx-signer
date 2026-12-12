"""ETH Tx Signer CLI: offline transaction signing.

EIP-1559 (default) or legacy EIP-155 with --legacy.
Private key via hidden input; signed raw transaction
hex out, ready to broadcast.
"""
import argparse
import getpass
import secrets
import sys

from eth_tx_signer._keccak import keccak256
from eth_tx_signer._secp import N, point_mul


def rlp(item) -> bytes:
    if isinstance(item, int):
        if item == 0:
            return rlp(b"")
        return rlp(item.to_bytes(
            (item.bit_length() + 7) // 8, "big"))
    if isinstance(item, list):
        payload = b"".join(rlp(x) for x in item)
        if len(payload) < 56:
            return bytes([0xC0 + len(payload)]) + payload
        length = len(payload).to_bytes(
            (len(payload).bit_length() + 7) // 8, "big")
        return bytes([0xF7 + len(length)]) + length + payload
    if len(item) == 1 and item[0] < 0x80:
        return item
    if len(item) < 56:
        return bytes([0x80 + len(item)]) + item
    length = len(item).to_bytes(
        (len(item).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(length)]) + length + item


def sender_address(secret: int) -> str:
    x, y = point_mul(secret)
    raw = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return "0x" + keccak256(raw)[-20:].hex()


def _sign(secret: int, digest: bytes):
    z = int.from_bytes(digest, "big")
    while True:
        k = secrets.randbelow(N - 1) + 1
        point = point_mul(k)
        r = point[0] % N
        if r == 0:
            continue
        s = pow(k, -1, N) * (z + r * secret) % N
        if s == 0:
            continue
        parity = point[1] & 1
        if s > N // 2:
            s = N - s
            parity ^= 1
        return r, s, parity


def sign_1559(secret, chain_id, nonce, priority_gwei,
              max_fee_gwei, gas, to, value_wei, data=b""):
    fields = [chain_id, nonce,
              int(priority_gwei * 10 ** 9),
              int(max_fee_gwei * 10 ** 9), gas,
              bytes.fromhex(to.removeprefix("0x")),
              value_wei, data, []]
    digest = keccak256(b"\x02" + rlp(fields))
    r, s, parity = _sign(secret, digest)
    signed = b"\x02" + rlp(fields + [parity, r, s])
    return "0x" + signed.hex()


def sign_legacy(secret, chain_id, nonce, gas_price_gwei,
                gas, to, value_wei, data=b""):
    fields = [nonce, int(gas_price_gwei * 10 ** 9), gas,
              bytes.fromhex(to.removeprefix("0x")),
              value_wei, data, chain_id, 0, 0]
    digest = keccak256(rlp(fields))
    r, s, parity = _sign(secret, digest)
    v = chain_id * 2 + 35 + parity
    signed = rlp(fields[:6] + [v, r, s])
    return "0x" + signed.hex()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="eth-tx-signer")
    parser.add_argument("--chain-id", type=int, default=1)
    parser.add_argument("--nonce", type=int, required=True)
    parser.add_argument("--to", required=True)
    parser.add_argument("--value-eth", type=float,
                        default=0)
    parser.add_argument("--gas", type=int, default=21000)
    parser.add_argument("--data", default="",
                        help="calldata hex")
    parser.add_argument("--max-fee-gwei", type=float,
                        default=30)
    parser.add_argument("--priority-gwei", type=float,
                        default=1)
    parser.add_argument("--legacy", action="store_true")
    parser.add_argument("--gas-price-gwei", type=float,
                        default=20)
    args = parser.parse_args(argv)
    key_hex = getpass.getpass(
        "Private key (hex, hidden): ").strip()
    try:
        secret = int(key_hex.removeprefix("0x"), 16)
        assert 0 < secret < N
        data = bytes.fromhex(args.data.removeprefix("0x"))
    except (ValueError, AssertionError):
        print("bad private key or calldata",
              file=sys.stderr)
        return 1
    value_wei = int(args.value_eth * 10 ** 18)
    print(f"sender: {sender_address(secret)}",
          file=sys.stderr)
    if args.legacy:
        print(sign_legacy(secret, args.chain_id,
                          args.nonce,
                          args.gas_price_gwei, args.gas,
                          args.to, value_wei, data))
    else:
        print(sign_1559(secret, args.chain_id, args.nonce,
                        args.priority_gwei,
                        args.max_fee_gwei, args.gas,
                        args.to, value_wei, data))
    print("verify sender, recipient, value, and chain "
          "before broadcasting", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
