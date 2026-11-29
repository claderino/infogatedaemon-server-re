#!/usr/bin/env python3
"""Minimal TCP fake peer for InfoGate differential runs.

Usage: python fake_peer.py <port> <name> <outdir> [reply_hex_file]

Holds the connection open, logs every recv as hex (with a timestamp) to
<outdir>/<name>.hex, and optionally sends the raw bytes from reply_hex_file
(one hex blob per line; lines starting with '#' are comments, 'DELAY:<ms>' sets
a delay before the next line). Peer never closes the socket on timeout.
"""
import socket
import sys
import time
import datetime
import os

port = int(sys.argv[1])
name = sys.argv[2]
outdir = sys.argv[3]
reply_file = sys.argv[4] if len(sys.argv) > 4 else None
os.makedirs(outdir, exist_ok=True)
log = open(os.path.join(outdir, name + '.hex'), 'a', buffering=1)


def stamp():
    return datetime.datetime.now().strftime('%H:%M:%S.%f')


def replies():
    if not reply_file or not os.path.exists(reply_file):
        return []
    out = []
    for line in open(reply_file):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('DELAY:'):
            out.append(('delay', int(line[6:])))
        else:
            out.append(('data', bytes.fromhex(line.replace(' ', ''))))
    return out


s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', port))
s.listen(5)
log.write('%s LISTEN %d\n' % (stamp(), port))
while True:
    try:
        c, a = s.accept()
    except OSError:
        break
    log.write('%s ACCEPT %s:%d\n' % (stamp(), a[0], a[1]))
    c.settimeout(0.5)
    script = replies()
    idx = 0
    while True:
        try:
            data = c.recv(65536)
            if not data:
                log.write('%s EOF\n' % stamp())
                break
            log.write('%s RECV %s\n' % (stamp(), data.hex(' ')))
        except socket.timeout:
            pass
        except OSError:
            break
        while idx < len(script) and script[idx][0] == 'delay':
            time.sleep(script[idx][1] / 1000.0)
            idx += 1
        if idx < len(script):
            blob = script[idx][1]
            idx += 1
            try:
                c.sendall(blob)
                log.write('%s SEND %s\n' % (stamp(), blob.hex(' ')))
            except OSError:
                break
    c.close()
