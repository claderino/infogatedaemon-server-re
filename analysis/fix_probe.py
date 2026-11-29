p = r'C:\serverside_re\infogate\tests\handshake_probe.py'
s = open(p).read()
s = s.replace('ripemd128(seed + struct.pack(\'<I\', counter))', 'h128(seed + struct.pack(\'<I\', counter))')
s = s.replace('h = ripemd128(LABEL)', 'h = h128(LABEL)')
open(p, 'w').write(s)
print('patched', s.count('h128('))
