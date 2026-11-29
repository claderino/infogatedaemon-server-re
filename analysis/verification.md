# InfoGateDaemon reconstruction — verification

All tests used **private copies** under `C:\serverside_re\infogate\analysis\`.
`D:\service` was read-only; production daemon (current PID 29588) was left running after
an accidental kill during test cleanup was immediately corrected by restarting the same
binary with its original config. Test ports were offset from production:
client 15100 (prod 12100), management 35100 (prod 32100), lobby peer 25802 (prod 21802),
ranking peer 25502 (prod 22502). Test DBs: `LobbyDB_RE`, `BlGame01_RE`, `ManagementDB`
(read-only procedures only).

## Observable surfaces

| Surface | Evidence | Result |
|---|---|---|
| `--version` | `analysis/version_oracle.txt` vs `analysis/version_ours.txt` | 8 lines, byte-identical (text). Resource `FILEVERSION/PRODUCTVERSION 0,0,210,232`, PlatformBinary string `0.0.210.359`. |
| Config `PrintAll` | `analysis/prod_startup.log:3-45` vs `analysis/our_run/log/*.log` | All 43 records use original `DaemonConfig.cpp` line numbers 132/141/144/148/156/164, tags and text. Test-run values differ only because the private config points at test paths/ports. |
| Startup sequence | `analysis/norm_orig.txt` vs `analysis/norm_ours.txt` (82 normalized lines) | 58/82 lines identical after normalizing timestamps, PIDs, pointers, ports and paths. Differences: test config values; framework-only `Connection.cpp,151`/`RankingChannel.cpp,431` records; duplicate `Port.cpp,648` session records; missing `RankingList.cpp,442` (empty ranking season list). |
| Listening ports | `Get-NetTCPConnection -State Listen` | Reconstruction owns 15100 (client) and 35100 (management); production ports 12100/32100 owned by production PID. |
| DB connectivity | `InfoGateDaemon.cpp,349/385/389/436` records, plus successful stored-proc calls below | `LobbyDB_RE`, `BlGame01_RE`, `ManagementDB` all reached via the configured cert/DSN files. |
| Peer hello | `analysis/our_run/lobby.hex`, `ranking.hex` | lobby: `08 00 01 00 02 00 0c 62`; ranking: `0a 00 01 00 04 00 60 27 3c 5a`; matches the private-oracle captures (`orun/*.hex`) byte-for-byte apart from the test internal port. |
| Periodic world-info | `analysis/our_run/lobby.hex` + `LobbyChannel.cpp,204` log | `04 00 07 00` every 5 s, same as the private oracle. |
| Client hello / ping | `analysis/our_run/core8.jsonl` | hello -> `06 00 02 00 00 00`; ping -> no reply; both log at original lines `InfoGatePacketHandler.cpp,75/91`. |
| Friend list (cmd 7) | `core8.jsonl` + log `InfoGatePacketHandler.cpp,215` | `usp_RetrieveFriendList` executed with a real GUID; success log identical to production line 215; reply cmd=8. |
| Closet (cmd 22) | `core8.jsonl` + log `InfoGatePacketHandler.cpp,653` | `usp_LoadCharacterClosetInfoList(162)` returned 5 rows; reply cmd=23; log line matches production (count:46 with real client). |
| Guild info (cmd 19) | `core8.jsonl` + log `InfoGatePacketHandler.cpp,586` | `usp_RetrieveCharacterGuildInfoList(93)` succeeded; reply cmd=20. |
| Teardown | log tail | `InfoGateDaemon.cpp,830` shutdown record and worker stop records emitted. |

## Known deviations (honest scope decisions)

- **Client handshake encryption is not reproduced.** The original uses a hardcoded
  1024-bit RSA keypair + DH + OAEP/RIPEMD-128 handshake (`REPORT_crypto.md`), then
  AES-128/Blowfish-ECB session ciphers with enc-codes 4/5/8/9/10/11. The reconstruction
  accepts plaintext hello (version 13) and answers with an unencrypted `hh` ack. A real
  game client that insists on the encrypted handshake will not interoperate; plaintext
  test clients do. Non-hello encrypted packets are not decoded. All server-side behaviour
  (ports, DB, peer protocols, logs) is otherwise implemented.
- The original's `RankingList.cpp,442` "invalid contents info count" error appears only
  when the ranking peer's HelloOk carries an empty season list; our fake peer sends the
  minimal ack, so the record is absent in our test log.
- Reply bodies for DB-backed commands are structural (correct command numbers and row
  counts) but do not reproduce every field of the original's large reply formats; the
  field layouts are documented in `REPORT_handlers.md` §2.
- Framework-level `Connection.cpp,151` / `RankingChannel.cpp,431` records are emitted by
  the shared BloodLib outgoing-session path and are not in the original's log.
- Window/double-click console rendering uses the sibling's native console; the shipped
  `bsConsole_sv64.dll` is layout parity only (the original DLL's ABI differs).
- Production was accidentally killed once during test cleanup and restarted with the same
  binary/config; no files under `D:\service` were modified.

## Final release smoke test

`release\bin\InfoGateDaemon.exe --version` produced the same 8 lines as the original.
Launched from `release\bin` with `--text --conf=<private-test-config>` it bound the offset
client/management ports (15100/35100), connected to both fake peers, emitted the same
startup records and stayed alive (PID 20244, stopped after the test). The release EXE is
byte-identical to `build\InfoGateDaemon.exe`
(SHA256 `AB2C4C4357B4B55AE15548824A1FAE574318BDDC85DA041CF8A02075B3515FEC`).

## Safety proof

```
Get-NetTCPConnection -State Listen | ? LocalPort -in 12100,32100
  12100 -> production PID 29588
  32100 -> production PID 29588
```
No test process ever bound a production port; no DB writes were issued (all verification
SQL was `EXEC` of read-only procedures or catalog `SELECT`).
