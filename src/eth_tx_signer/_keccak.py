"""Keccak-256 (Ethereum variant)."""
_RC = [0x0000000000000001, 0x0000000000008082,
       0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001,
       0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088,
       0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B,
       0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080,
       0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080,
       0x0000000080000001, 0x8000000080008008]
_RHO = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25,
        39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
_MASK = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x


def _keccak_f(state):
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10]
             ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1)
             for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(
                    state[x + 5 * y], _RHO[x + 5 * y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y] & _MASK)
                    & b[(x + 2) % 5 + 5 * y])
        state[0] ^= rc
    return state


def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088 bits
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(
                block[i * 8:(i + 1) * 8], "little")
        _keccak_f(state)
    out = b""
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) < 32:
            _keccak_f(state)
    return out[:32]


# ---------------- secp256k1 chains ----------------
