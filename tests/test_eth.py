import sys
sys.path.insert(0, "src")
from eth_tx_signer.cli import (rlp, sender_address,
                               sign_1559, sign_legacy)


def test_rlp_vectors():
    assert rlp(b"dog") == bytes.fromhex("83646f67")
    assert rlp(1024) == bytes.fromhex("820400")
    assert rlp([]) == bytes.fromhex("c0")
    assert rlp([[], [[]], [[], [[]]]]) == \
        bytes.fromhex("c7c0c1c0c3c0c1c0")


def test_sender_and_sign():
    # key 1 address is a known constant
    assert sender_address(1) == \
        "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    tx = sign_1559(1, 1, 0, 1, 30, 21000,
                   "0x3535353535353535353535353535353535353535",
                   10 ** 17)
    assert tx.startswith("0x02")
    legacy = sign_legacy(1, 1, 0, 20, 21000,
                         "0x3535353535353535353535353535353535353535",
                         10 ** 17)
    assert legacy.startswith("0xf8")


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
