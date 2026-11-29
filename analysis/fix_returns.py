import os
p = r'C:\serverside_re\infogate\src\InfoGate\Handlers.cpp'
s = open(p, encoding='utf-8').read().split('\n')
out = []
changed = 0
for i, line in enumerate(s):
    if 'return false;' in line and i > 0:
        prev = '\n'.join(s[max(0, i-6):i])
        if 'SendFmt(s, "hE"' in prev or 'SendFmt(s, "hh"' in prev:
            line = line.replace('return false;', 'return true;')
            changed += 1
    out.append(line)
open(p, 'w', encoding='utf-8').write('\n'.join(out))
print('changed', changed)
