# InfoGateDaemon reconstruction — SUMMARY

## What the original is

`D:\service\InfoGateDaemon\bin\InfoGateDaemon.exe` (NCSoft Blade & Soul, x64,
VS2010 CRT, service build 0.0.210.232 / PlatformBinary 0.0.210.359, custom
`.bns0/.bns1` packed PE) is the client-facing information gateway. It opens a client
listener (production 12100) and a management listener (32100), makes outgoing connections
to the lobby daemon (127.0.0.1:21802) and ranking daemon (127.0.0.1:22502), reads three
SQL Server databases (LobbyDB via `cert`, BlGame01 via `game-db-dsn-file`, ManagementDB
via `management-db-dsn-file`), and serves friend lists, character search/detail, guild
info, character closet, ranking summaries and various management-loaded caches.

## How it was reverse engineered

1. Read-only PE triage: packed sections, import table (`odbc32`, WS2_32, no ConnectEx),
   version resource (0.0.210.232) and `--version` captured from a private copy.
2. Read-only `ReadProcessMemory` dump of a private running copy rebuilt into
   `analysis/mem/InfoGateDaemon.mem.exe`; Ghidra 12.2 headless decompilation into
   `analysis/decomp/unknown.c` (1215 functions).
3. Production logs (`analysis/prod_startup.log`, `prod_busy.log`) supplied the exact
   `PrintAll` sequence, startup records and handler log text.
4. Four parallel deep-dive reports: command tables/wire formats (`REPORT_handlers.md`),
   handshake/session crypto (`REPORT_crypto.md`), stored procedures (`REPORT_db.md`,
   `analysis/db/`), startup/CLI/config (`REPORT_startup.md`).
5. Differential probing with Python fake peers and raw client probes on offset ports
   (`tests/fake_peer.py`, `tests/probe_client.py`, `analysis/orun`, `analysis/our_run`).

## Reconstruction layout (`C:\serverside_re\infogate`)

```
src/BloodLib/     shared IOCP/network/packet/log/config/ODBC framework (from cachegate sibling,
                  extended with a tag-only logging helper)
src/InfoGate/     Config.cpp/.h (43-option XML table + PrintAll),
                  InfoGateDaemon.cpp/.h (life cycle, three DB connections, four ports,
                  periodic world-info request), Handlers.cpp/.h (all four channels),
                  DbWrap.cpp/.h (per-db-id ODBC), main via wmain, version.rc
build.bat         MSVC 14.44 / SDK 10.0.26100, /O2 /MT /std:c++17 + version resource
config/           placeholder infogated.config.xml (all values 0/no)
release/          ready-to-run folder: bin/, config/, data/, log/, README.md
analysis/         reports, decompilation, memory dump (gitignored), captured logs
tests/            fake peers, raw client probes, log normalizer
```

## Build / run

`build.bat` -> `build/InfoGateDaemon.exe`. `--version` works without a console; all other
args are parsed only when a console exists (original semantics). `--text --conf=<dir>`
selects text mode; no console => service mode. `release/bin/start.bat` launches with a
console via `console_launch.exe`.

## Verification

See `analysis/verification.md`. Highlights: `--version` identical (8 lines); startup/config
log records match after normalization; peer hellos and the 5 s world-info request match the
private oracle byte-for-byte; real stored procedures execute and produce the original's
success log lines (friend list 215, closet 653, guild info 586); only test ports bound.

## Scope / safety

The original client handshake is RSA+DH+OAEP with AES/Blowfish session ciphers. The
recovered algorithm and vtables are documented in `REPORT_crypto.md`, but the byte-exact
OAEP/DH details were not fully recovered, so the reconstruction accepts plaintext hello
and answers unencrypted; this is the main feature deviation. See verification.md for the
complete list. `D:\service` was read-only; production was restarted immediately after an
accidental kill during test cleanup; no production port was bound by a test build and no
database writes were performed.
