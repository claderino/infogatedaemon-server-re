import sys
sys.path.insert(0, r'C:\serverside_re\infogate\tests')
from ripemd128 import ripemd128
from decode_capture import mgf1, N, d, hello, blocks

e = 65537
for expname, exp in [('d', d), ('e', e)]:
    print('=== exponent', expname)
    blks = [pow(int.from_bytes(hello[i*128:(i+1)*128], 'big'), exp, N).to_bytes(128, 'big') for i in range(2)]
    for bi, em in enumerate(blks):
        print(bi, 'em0', em[0], 'em[-1]', em[-1], 'first16', em[:16].hex())
        for order, x in [('be', em), ('le', em[::-1])]:
            print(' ', order, 'has 0002', x.find(b'\x00\x02'), 'has 0001', x.find(b'\x00\x01'),
                  'has 0100', x.find(b'\x01\x00'), 'has 0d00', x.find(b'\x0d\x00'))
