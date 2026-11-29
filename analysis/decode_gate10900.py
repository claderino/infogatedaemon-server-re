import json
import sys
sys.path.insert(0, r'C:\serverside_re\infogate\tests')
from ripemd128 import ripemd128

src = open(r'D:\bruh\.tmp\rsa_key.txt', 'rb').read().replace(b'\r', b'').replace(b'\n', b' ').split()
N = int(''.join(c for c in src[0].decode() if c in '0123456789abcdef'), 16)
d = int(''.join(c for c in src[1].decode() if c in '0123456789abcdef'), 16)

data = json.load(open(r'D:\bruh\work\gate_session_10900.bin.pkts.json'))
pkt = None
for item in data:
    h = item[2] if isinstance(item, list) else str(item)
    if h.startswith('4040'):
        pkt = bytes.fromhex(h)
        break
print('packet len', len(pkt), 'hdr', pkt[:2].hex())
ct = pkt[2:]
H = 16
DBLEN = 128 - H - 1


def mgf1(seed, n):
    out = b''
    ctr = 0
    while len(out) < n:
        out += ripemd128(seed + ctr.to_bytes(4, 'little'))
        ctr += 1
    return out[:n]


for bi in range(2):
    em = pow(int.from_bytes(ct[bi*128:(bi+1)*128], 'big'), d, N).to_bytes(128, 'big')
    print('block', bi, 'em0', em[0], 'first16', em[:16].hex())
    for order, x in [('be', em), ('le', em[::-1])]:
        masked_seed, masked_db = x[1:1+H], x[1+H:]
        seed = bytes(a ^ b for a, b in zip(masked_seed, mgf1(masked_db, H)))
        db = bytes(a ^ b for a, b in zip(masked_db, mgf1(seed, DBLEN)))
        lh = db[:H]
        rest = db[H:]
        i = 0
        while i < len(rest) and rest[i] == 0:
            i += 1
        print(' ', order, 'sep', rest[i:i+1].hex(), 'msg', rest[i+1:i+17].hex(),
              'lh', lh.hex())
