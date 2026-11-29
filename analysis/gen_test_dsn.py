import os
import struct

for d in (r'C:\serverside_re\infogate\analysis\orun',
          r'C:\serverside_re\infogate\analysis\our_run'):
    game = 'DRIVER={ODBC Driver 17 for SQL Server};SERVER=localhost\\SQLEXPRESS;DATABASE=BlGame01_RE;Trusted_Connection=yes;'.encode()
    mgmt = 'DRIVER={ODBC Driver 17 for SQL Server};SERVER=localhost\\SQLEXPRESS;DATABASE=ManagementDB;Trusted_Connection=yes;'.encode()
    for name, text, cluster in (('game_dsn.dat', game, 7801), ('mgmt_dsn.dat', mgmt, 1)):
        blob = struct.pack('<4I', len(text) + 15, 1, cluster, len(text) - 1) + text
        open(os.path.join(d, name), 'wb').write(blob)
        print(d, name, len(blob))
