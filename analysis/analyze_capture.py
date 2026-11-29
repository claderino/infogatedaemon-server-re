import re

src = open(r'D:\bruh\.tmp\bf.py', encoding='utf-8').read()
s = re.search(r"ct = h\('([^']+)'", src).group(1)
s = ''.join(c for c in s if c in '0123456789abcdefABCDEF')
print('ciphertext hex length', len(s))
raw = open(r'D:\bruh\.tmp\rsa_key.txt', 'rb').read().replace(b'\r', b'').replace(b'\n', b' ').split()
N = int(''.join(c for c in raw[0].decode() if c in '0123456789abcdef'), 16)
d = int(''.join(c for c in raw[1].decode() if c in '0123456789abcdef'), 16)
ct = bytes.fromhex(s)
m = pow(int.from_bytes(ct, 'big'), d, N).to_bytes(128, 'big')
print('m[0:4]', m[:4].hex(), 'm[64:80]', m[64:80].hex(),
      'm[64:128]==range64', m[64:128] == bytes(range(64)))
for off in range(0, 128, 16):
    print('%03x' % off, m[off:off+16].hex(' '))
