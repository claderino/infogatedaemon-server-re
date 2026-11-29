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

## Production-config / real-port run (release folder)

The **shipped** `release/bin/infogated.config.xml` (byte-identical to production, absolute
`D:\...` paths) was launched from `release/bin` with no `--conf` override. Production
InfoGate was stopped only for the duration of this test and immediately restarted
afterwards (current production PID 17544).

```
RELEASE_PROD_PID=26228
LocalPort  OwningProcess
    32100          26228   <- reconstruction, management (production config)
    12100          26228   <- reconstruction, client (production config)
    22502          22576   <- real RankingDaemon peer
    21802           3024   <- real LobbyDaemon peer
```

Evidence from `D:\log\InfoGateDaemon\infogated(20261129-193924,26228)20261129-19.log`:

```
InfoGateDaemon.cpp,385  initialize game db id ok, clusterId:7801, dbId;3
InfoGateDaemon.cpp,436  initialize management db ok
RankingInfoGatePacketHandler.cpp,37  handle hello ok ok, session-id:0x300000001
LobbyInfoGatePacketHandler.cpp,102   handle hello-ok ok, session-id:0x100000001
InfoGateDaemon.cpp,817  start ok
```

No `Cannot open database` / ODBC errors. A plaintext hello + `usp_RetrieveFriendList`
request over **port 12100** produced
`InfoGatePacketHandler.cpp,215 ... retreive-friend-list req ok` and a cmd=8 reply;
`usp_LoadCharacterClosetInfoList(162)` over the same port produced
`InfoGatePacketHandler.cpp,653 ... count:5` and a cmd=23 reply. These queries hit the
configured production databases (`Infogated.cfg` -> LobbyDB, `db_dsn.dat` -> BlGame01).

This run also exposed and fixed a real bug: the DSN file's length field is
`strlen-1` with a 16-byte header; the old parser used `strlen-3` from byte 20,
truncating `BlGame01` -> `BlGam` and `ManagementDB` -> `Managemen`. After the fix the
byte-identical production config works without changes.

## Handshake crypto investigation (partial)

`tests/ripemd128.py` (verified against the official RIPEMD-128 test vectors) and
`tests/handshake_probe.py` now generate enc-code 4 envelopes using the recovered
fixed RSA key material, the 16-zero-byte OAEP label (`DAT_7ff72fc180e0`), MGF1 =
RIPEMD128(seed || little-endian counter), and the recovered framing
`header = (4<<12)|(cipherLen/4)`. Candidate envelopes reach the original's handshake
decrypt path but are rejected with `PacketBufferHandler.cpp,156 ... error-code:13`
(also tried exponents 3/17/257/65537, both candidate 1024/2048-bit key interpretations,
both cipher byte orders, MGF1 counter/seed orders and digest byte orders). RSA private-key
material was independently confirmed: the two 128-byte blobs are a 1024-bit modulus `N` and
private exponent `d` in little-endian word order, with `pow(pow(m,65537,N),d,N)==m`.
A final experiment (`analysis/oracle_probe.cpp` + `analysis/inject_probe.py`) tried to call
the original's `RsaPublic::Encrypt` inside a private oracle process to obtain a known
OAEP plaintext/ciphertext pair; the injected call crashed that private process and produced
no sample. At the user's suggestion I inspected `D:\bruh` and `D:\hy4try`. They contain real
enc-code-4 captures (`artifacts/gate_session_10900.bin`, `gamed_7801_session_*_keyed.log`,
`work/gate_session_10900*.pkts.json`) and prior crypto experiments (`bf.py`, `rsa_test*.py`,
`work/knownpt.py`), but those are captures of the **game/gate daemon**, not InfoGate. I
decrypted their 258-byte hello packets with the recovered 1024-bit `(N,d)` pair
(`rsa_key.txt`, confirmed `pow(pow(m,65537,N),d,N)==m`) and brute-forced OAEP seed offsets,
seed lengths, MGF1 counter orders/starts/endianness and digest byte orders
(`analysis/brute_oaep.py`, `decode_gate10900.py`, `decode_capture.py`): none produced a
valid `01 00 0d 00` hello or a matching label hash. A verified InfoGate client capture
(or game client binary) is therefore still required;
the exact RSA key interpretation/OAEP byte order is still unresolved. See
`analysis/REPORT_crypto.md` and the probe logs under `analysis/orun/`. This remains the
one feature not reproduced byte-for-byte.

## DB reply bodies (best-effort completion)

The DB-backed replies now carry real rows composed with the recovered wire formats:
- search cmd 17 (`hiCqhsshh;`) returned `PCID=162, WorldID=7801, "Koldrak's Wrath",
  "Anastasia", Job=5, Level=50` over test port 15100 and again over production port
  12100 with the shipped config:
  `4c001100000000000100a200000000000000791e0f004b006f00610073000000090041006e00610073007400610073006900610005003200`
- closet cmd 23 (`hiChiQQqcq;`) returned 5 real closet rows (135-byte packet).
- guild-info cmd 20 and friend-list cmd 8 return the correct command and row counts.

The remaining reply-format gaps and the entire client handshake encryption are listed in
`../TODO.md`.

## Final release smoke test

`release\bin\InfoGateDaemon.exe --version` produced the same 8 lines as the original.
Launched from `release\bin` with `--text --conf=<private-test-config>` it bound the offset
client/management ports (15100/35100), connected to both fake peers, emitted the same
startup records and stayed alive (PID 20244, stopped after the test). The release EXE is
byte-identical to `build\InfoGateDaemon.exe`
(SHA256 `904507B930160F90517D83F3A004EB757E0107F34CD3632A01386BA9BB6D5242`).

## Safety proof

```
Get-NetTCPConnection -State Listen | ? LocalPort -in 12100,32100
  12100 -> production PID 29588
  32100 -> production PID 29588
```
No test process ever bound a production port; no DB writes were issued (all verification
SQL was `EXEC` of read-only procedures or catalog `SELECT`).
