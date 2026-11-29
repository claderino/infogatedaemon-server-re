import sys
sys.path.insert(0, r'C:\serverside_re\infogate\tests')
from ripemd128 import ripemd128

H = 16
DBLEN = 128 - H - 1  # 111


def mgf1(seed, n, mode='raw'):
    out = b''
    ctr = 0
    while len(out) < n:
        h = ripemd128(seed + ctr.to_bytes(4, 'little'))
        if mode == 'wordrev':
            h = b''.join(h[i:i+4][::-1] for i in range(0, len(h), 4))
        elif mode == 'allrev':
            h = h[::-1]
        out += h
        ctr += 1
    return out[:n]


def decode(em, hmode='raw', emmode='raw'):
    e = em
    if emmode == 'rev':
        e = em[::-1]
    elif emmode == 'wordrev':
        e = b''.join(em[i:i+4][::-1] for i in range(0, len(em), 4))
    masked_seed, masked_db = e[1:1+H], e[1+H:]
    seed = bytes(a ^ b for a, b in zip(masked_seed, mgf1(masked_db, H, hmode)))
    db = bytes(a ^ b for a, b in zip(masked_db, mgf1(seed, DBLEN, hmode)))
    lhash = db[:H]
    rest = db[H:]
    i = 0
    while i < len(rest) and rest[i] == 0:
        i += 1
    return lhash, rest[i:i+1], rest[i+1:], seed


raw = open(r'D:\bruh\.tmp\rsa_key.txt', 'rb').read().replace(b'\r', b'').replace(b'\n', b' ').split()
N = int(''.join(c for c in raw[0].decode() if c in '0123456789abcdef'), 16)
d = int(''.join(c for c in raw[1].decode() if c in '0123456789abcdef'), 16)
lines = open(r'D:\bruh\artifacts\gamed_7801_session_50020_keyed.log').read().splitlines()
for i, line in enumerate(lines):
    p = line.split()
    if len(p) >= 3 and p[1] == 'C>S' and p[2] == '258':
        hello = bytes.fromhex(lines[i+1].strip())[2:]
        break
blocks = [pow(int.from_bytes(hello[i*128:(i+1)*128], 'big'), d, N).to_bytes(128, 'big')
          for i in range(2)]
for emmode in ('raw', 'rev', 'wordrev'):
    for hmode in ('raw', 'wordrev', 'allrev'):
        for bi, em in enumerate(blocks):
            lh, sep, msg, seed = decode(em, hmode, emmode)
            print(emmode, hmode, bi, 'sep', sep.hex(), 'lh', lh.hex(), 'msg0', msg[:16].hex())
