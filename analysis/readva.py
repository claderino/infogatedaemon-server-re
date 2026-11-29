#!/usr/bin/env python3
"""Print bytes / strings from the dumped flat image at virtual addresses.
Usage: python readva.py <hex VA> [length]
"""
import sys

BASE = 0x7ff72fba0000
raw = open(r'C:\serverside_re\infogate\analysis\mem\image.raw', 'rb').read()
va = int(sys.argv[1], 0)
n = int(sys.argv[2], 0) if len(sys.argv) > 2 else 128
off = va - BASE
b = raw[off:off + n]
print('va=%#x off=%#x len=%d' % (va, off, len(b)))
print('hex:', b.hex(' '))
print('ascii:', repr(b.decode('latin1')))
try:
    print('utf16:', repr(b.decode('utf-16-le')))
except Exception:
    pass
