import os
base = r'C:\serverside_re\infogate\src\InfoGate'
for name in ('Handlers.cpp', 'InfoGateDaemon.cpp'):
    path = os.path.join(base, name)
    s = open(path, encoding='utf-8').read()
    s2 = s.replace('blood::LogWrite(', 'blood::LogWriteT(')
    open(path, 'w', encoding='utf-8').write(s2)
    print(name, 'replaced', s.count('blood::LogWrite('))
