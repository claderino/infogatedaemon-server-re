#!/usr/bin/env python3
"""Craft an enc-code 4 handshake hello for the private InfoGate oracle.

Usage: python handshake_probe.py <port> <hexfile-of-inner-plaintext> <outdir> [label]
The inner plaintext is RSA-OAEP encrypted with the daemon's fixed 1024-bit key
(recovered P,Q,e) using RIPEMD-128 MGF1 and a 16-byte zero label, then wrapped
in an enc-code 4 envelope.
"""
import os
import socket
import struct
import sys
import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ripemd128 import ripemd128

RAW = r'C:\serverside_re\infogate\analysis\mem\image.raw'
BASE = 0x7ff72fba0000
P_OFF = 0x7ff72fbeec94 - BASE
Q_OFF = 0x7ff72fbeed18 - BASE
raw = open(RAW, 'rb').read()
KEY_ENDIAN = sys.argv[6] if len(sys.argv) > 6 else 'little'
p = int.from_bytes(raw[P_OFF:P_OFF + 128], KEY_ENDIAN)
q = int.from_bytes(raw[Q_OFF:Q_OFF + 128], KEY_ENDIAN)
if os.environ.get('INFOGATE_RSA_PRIMES') == '1':
    N = p * q
else:
    # The constructor passes two 128-byte big ints; the first is the 1024-bit modulus,
    # the second is the private exponent (not two primes).
    N = p
if os.environ.get('INFOGATE_N64') == '1':
    N = int.from_bytes(raw[P_OFF:P_OFF + 64], KEY_ENDIAN)
E = int(os.environ.get('INFOGATE_E', '65537'))
LABEL = bytes.fromhex(sys.argv[4]) if len(sys.argv) > 4 else bytes(16)
HASH_LEN = 16
HASH_MODE = os.environ.get('INFOGATE_HASH_MODE', 'raw')


def h128(data):
    d = ripemd128(data)
    if HASH_MODE == 'wordrev':
        return b''.join(d[i:i + 4][::-1] for i in range(0, len(d), 4))
    if HASH_MODE == 'allrev':
        return d[::-1]
    return d


def mgf1(seed, length):
    out = bytearray()
    counter = int(os.environ.get('INFOGATE_MGF_START', '0'))
    order = os.environ.get('INFOGATE_MGF_ORDER', 'seed_first')
    cend = os.environ.get('INFOGATE_MGF_ENDIAN', 'little')
    while len(out) < length:
        cb = struct.pack(('<I' if cend == 'little' else '>I'), counter)
        data = seed + cb if order == 'seed_first' else cb + seed
        out += h128(data)
        counter += 1
    return bytes(out[:length])


N_BYTES = (N.bit_length() + 7) // 8


def oaep_encrypt(msg, n_bytes=N_BYTES):
    em_len = ((N.bit_length() + 7) // 8 + 3) & ~3
    h = LABEL if os.environ.get('INFOGATE_LABEL_RAW') == '1' else h128(LABEL)
    db = h + bytes(em_len - len(msg) - 2 * HASH_LEN - 2) + b'\x01' + msg
    for nonce in range(256):
        seed = bytes(((i + nonce) % 256) + 1 for i in range(16))  # deterministic
        db_mask = mgf1(seed, em_len - HASH_LEN - 1)
        masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
        seed_mask = mgf1(masked_db, HASH_LEN)
        masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
        em = b'\x00' + masked_seed + masked_db
        em_endian = os.environ.get('INFOGATE_EM_ENDIAN', 'big')
        m = int.from_bytes(em, em_endian)
        if m < N:
            c = pow(m, E, N)
            endian = sys.argv[5] if len(sys.argv) > 5 else 'big'
            return c.to_bytes(n_bytes, endian)
    raise RuntimeError('OAEP encoding never below modulus')


def envelope(payload):
    assert len(payload) % 4 == 0
    return struct.pack('<H', (4 << 12) | (len(payload) // 4)) + payload


port = int(sys.argv[1])
hexfile = sys.argv[2]
outdir = sys.argv[3]
os.makedirs(outdir, exist_ok=True)
inner = bytes.fromhex(open(hexfile).read().replace(' ', '').replace('\n', ''))
cipher = oaep_encrypt(inner)
wire = envelope(cipher)
logname = os.path.join(outdir, 'handshake_%s.jsonl' % os.path.basename(hexfile).replace('.txt', ''))
log = open(logname, 'a', buffering=1)
log.write('{"event":"inner","hex":"%s","len":%d}\n' % (inner.hex(), len(inner)))
log.write('{"event":"cipher","hex":"%s"}\n' % cipher.hex())
log.write('{"event":"wire","hex":"%s"}\n' % wire.hex())
s = socket.create_connection(('127.0.0.1', port), timeout=3)
s.settimeout(0.5)
s.sendall(wire)
deadline = datetime.datetime.now() + datetime.timedelta(seconds=2)
while datetime.datetime.now() < deadline:
    try:
        r = s.recv(65536)
        if not r:
            break
        log.write('{"event":"recv","hex":"%s"}\n' % r.hex())
    except socket.timeout:
        pass
s.close()
print('sent', len(wire), 'bytes; log', logname)
