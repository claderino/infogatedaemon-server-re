#!/usr/bin/env python3
"""Raw TCP probe for the InfoGate client port.

Usage: python probe_client.py <port> <hexfile> <outdir> [label]
Sends each non-comment hex line, logs replies as hex. Keeps socket open for
a few seconds after the last send to collect async replies.
"""
import socket
import sys
import time
import os
import datetime

port = int(sys.argv[1])
hexfile = sys.argv[2]
outdir = sys.argv[3]
label = sys.argv[4] if len(sys.argv) > 4 else 'probe'
os.makedirs(outdir, exist_ok=True)
out = open(os.path.join(outdir, label + '.jsonl'), 'a', buffering=1)


def stamp():
    return datetime.datetime.now().strftime('%H:%M:%S.%f')


s = socket.create_connection(('127.0.0.1', port), timeout=3)
s.settimeout(0.4)
out.write('{"event":"connect","port":%d,"time":"%s"}\n' % (port, stamp()))
for line in open(hexfile):
    line = line.strip()
    if not line or line.startswith('#'):
        continue
    if line.startswith('SLEEP:'):
        time.sleep(float(line[6:]))
        continue
    data = bytes.fromhex(line.replace(' ', ''))
    s.sendall(data)
    out.write('{"event":"send","hex":"%s","time":"%s"}\n' % (data.hex(), stamp()))
    deadline = time.time() + 0.7
    while time.time() < deadline:
        try:
            r = s.recv(65536)
            if not r:
                out.write('{"event":"eof","time":"%s"}\n' % stamp())
                s.close()
                sys.exit(0)
            out.write('{"event":"recv","hex":"%s","time":"%s"}\n' % (r.hex(), stamp()))
        except socket.timeout:
            pass
time.sleep(1.0)
deadline = time.time() + 1.0
while time.time() < deadline:
    try:
        r = s.recv(65536)
        if not r:
            break
        out.write('{"event":"recv_late","hex":"%s","time":"%s"}\n' % (r.hex(), stamp()))
    except socket.timeout:
        pass
s.close()
