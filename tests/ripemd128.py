"""RIPEMD-128 (Antoon Bosselaers reference algorithm, 64 steps)."""

RL = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
]
RL2 = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
]
SL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
]
SL2 = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
]
KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC]
KL2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x00000000]
MASK = 0xFFFFFFFF


def rol(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK


def f(j, x, y, z):
    nx, ny, nz = (~x) & MASK, (~y) & MASK, (~z) & MASK
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | (nx & z)
    if j < 48:
        return (x | ny) ^ z
    return (x & z) | (y & nz)


def step(a, b, c, d, x, k, s, j):
    a = rol((a + f(j, b, c, d) + x + k) & MASK, s)
    return d, a, b, c  # next macro uses (d,a,b,c)


def ripemd128(data: bytes) -> bytes:
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    msg = bytearray(data)
    bitlen = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += bitlen.to_bytes(8, 'little')
    for off in range(0, len(msg), 64):
        x = [int.from_bytes(msg[off + i * 4:off + i * 4 + 4], 'little') for i in range(16)]
        a, b, c, d = h
        aa, bb, cc, dd = h
        for j in range(64):
            a, b, c, d = step(a, b, c, d, x[RL[j]], KL[j // 16], SL[j], j)
            aa, bb, cc, dd = step(aa, bb, cc, dd, x[RL2[j]], KL2[j // 16], SL2[j], 63 - j)
        h = [(h[1] + c + dd) & MASK,
             (h[2] + d + aa) & MASK,
             (h[3] + a + bb) & MASK,
             (h[0] + b + cc) & MASK]
    return b''.join(v.to_bytes(4, 'little') for v in h)


if __name__ == '__main__':
    for s, expect in [(b'', b'cdf26213a150dc3ecb610f18f6b38b46'),
                      (b'a', b'86be7afa339d0fc7cfc785e72f578d33'),
                      (b'abc', b'c4c1336ff96c22f3e9e5d50af164f7c3')]:
        got = ripemd128(s).hex()
        print(repr(s), got, 'OK' if got == expect.hex() else 'FAIL expected ' + expect.hex())
