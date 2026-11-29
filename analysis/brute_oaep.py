import json
import sys
sys.path.insert(0, r'C:\serverside_re\infogate\tests')
from ripemd128 import ripemd128

src = open(r'D:\bruh\.tmp\rsa_key.txt', 'rb').read().replace(b'\r', b'').replace(b'\n', b' ').split()
N = int(''.join(c for c in src[0].decode() if c in '0123456789abcdef'), 16)
d = int(''.join(c for c in src[1].decode() if c in '0123456789abcdef'), 16)
data = json.load(open(r'D:\bruh\work\gate_session_10900.bin.pkts.json'))
pkt = next(bytes.fromhex(i[2]) for i in data if i[2].startswith('4040'))
ct = pkt[2:]
em = pow(int.from_bytes(ct[:128], 'big'), d, N).to_bytes(128, 'big')
print('EM', em.hex())

LABELS = {'z16': bytes(16), 'empty': b'', 'z32': bytes(32)}
HASH = {name: ripemd128(lbl) for name, lbl in LABELS.items()}


def mgf1(seed, n, cstart, cend, order):
    out = b''
    ctr = cstart
    while len(out) < n:
        cb = ctr.to_bytes(4, 'little' if cend == 'le' else 'big')
        data = seed + cb if order == 'seed_first' else cb + seed
        out += ripemd128(data)
        ctr += 1
    return out[:n]


for emmode, x in [('be', em), ('le', em[::-1])]:
    for so in range(0, 4):
        for slen in (16, 8):
            for cstart in (0, 1):
                for cend in ('le', 'be'):
                    for order in ('seed_first', 'counter_first'):
                        seed_mask_src = x[so:so+slen]
                        db = x[so+slen:]
                        seed = bytes(a ^ b for a, b in zip(seed_mask_src, mgf1(db, slen, cstart, cend, order)))
                        plain_db = bytes(a ^ b for a, b in zip(db, mgf1(seed, len(db), cstart, cend, order)))
                        # find 0x01 separator after zeros, or hash prefix at start
                        i = 0
                        while i < len(plain_db) and plain_db[i] == 0:
                            i += 1
                        if i < len(plain_db) and plain_db[i] == 1:
                            msg = plain_db[i+1:]
                            if b'\x01\x00\x0d\x00' in msg or b'\x01\x00\x02\x00' in msg or b'\x08\x00\x00\x00' in msg[:32]:
                                print('STRUCT HIT', emmode, 'seedoff', so, 'slen', slen, 'cstart', cstart,
                                      'cend', cend, order, 'msg', msg[:32].hex())
                            lh = plain_db[:i] if i == 16 else plain_db[16:16+16]
                            hit = [k for k, v in HASH.items() if v == lh or v == lh[:16]]
                            if hit:
                                print('HASH HIT', emmode, 'seedoff', so, 'slen', slen, 'cstart', cstart,
                                      'cend', cend, order, 'label', hit, 'msg', msg[:16].hex())
