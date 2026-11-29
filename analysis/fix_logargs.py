import re
import os

base = r'C:\serverside_re\infogate\src\InfoGate'
for name in ('Handlers.cpp', 'InfoGateDaemon.cpp'):
    path = os.path.join(base, name)
    s = open(path, encoding='utf-8').read()
    s2 = re.sub(r'(kTag(?:Client|Lobby|Ranking|Manage)|L"session"|L"idlewatcher"|kTag), L"[^"]+", ', r'\1, ', s)
    s2 = s2.replace('kTag, kFunc, ', 'kTag, ')
    open(path, 'w', encoding='utf-8').write(s2)
    print(name, 'changed', s != s2)
