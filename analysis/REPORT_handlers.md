# REPORT — InfoGateDaemon packet command tables & wire formats (all 4 channels)

Target: `D:\service\InfoGateDaemon\bin\InfoGateDaemon.exe`
Evidence (read-only):
- in-memory flat image `analysis/mem/image.raw` / `InfoGateDaemon.mem.exe`, image base `0x7ff72fba0000`
- Ghidra decompile `analysis/decomp/unknown.c` (line numbers below are from this file)
- helper `analysis/readva.py`

Log-level mapping (confirmed against `prod_startup.log` / `prod_busy.log`):
`0=(error)`, `1=(debug)`, `3=(notice)`. Wide log formats below are copied verbatim from the
decompilation (including trailing spaces where present).

Packet framing (all channels): wire = `[u16 length][ ...fields... ]`. Every format string
starts with `h` = command; the dispatcher reads `cmd = *(u16*)(packet->buffer + 2)`.
Type legend: `h`=u16, `c`=u8, `i`=u32, `q`=u64, `Q`=u16 (u16 flag/enum), `o`=16-byte GUID,
`s`=u16 charCount + UTF-16LE, `b`=u8, `E`=u16 error/fail code, `C`=u16 repeat count,
`K`=u64 (opaque), `;`=end of `C` repeat block, `r`=raw.

---

## 1. Command tables (from the dumped image)

All four dispatch tables are **runtime-populated** (live values captured in the dump).
`cmd` is the raw u16 at packet offset +2; the slot index is the **cmd value itself** in
every channel except management (see below). Strides differ per channel.

| Channel | Dispatcher (RVA / decomp lines) | Table VA | Stride | cmd range | derivation |
|---|---|---|---|---|---|
| client (game) | `sub_04FE0` 0x4fe0, L2721-2785 | not-auth `0x7ff72fc164c0`, auth `0x7ff72fc16650` | **8** (qword per cmd) | 0..0x30 (48) | `slot = cmd` |
| lobby | `sub_0B470` 0xb470, L6764-6805 | `0x7ff72fc16420` | **8** | 1..9 | `slot = cmd` (slot 1 unused/NULL) |
| ranking (internal) | `sub_0FB60` 0xfb60, L9535-9576 | `0x7ff72fc16360` | **8** | 1..10 | `slot = cmd` |
| management | `sub_0E470` 0xe470, L8671-8753 | `0x7ff72fc167e0` | **0x10** | 1..6 | `slot = cmd`; entry = `{fn ptr @+0, flag1 @+8, flag2 @+9}` |

Note: sibling reconstructions used stride 0x30 with `cmd=1+3k` (lobby) / `cmd=slot+1`
(ranking); **this binary does not** — all slot VAs above are direct `cmd*stride` from the
table base (proved by the dispatcher expressions `&DAT_... + cmd*8` / `cmd*0x10`).

### 1.1 Client tables

Not-auth (`0x7ff72fc164c0`): cmd 1 → 0x79d0, cmd 3 → 0x7d20, cmd 6 → 0x7ce0; all other
slots 0. Authed (`0x7ff72fc16650`): cmd 7,10,13,16,19,22,25,28,31,34,37,40,46 →
0x8440,0x8890,0x8ae0,0x8f80,0x93e0,0x9c10,0x9f90,0xa160,0xa3a0,0xa5c0,0xa8a0,0xa9f0,0xab40.
cmd 6 (ping) is additionally short-circuited for authed sessions at L2758-2763.

### 1.2 Lobby table (`0x7ff72fc16420`)

slot/cmd 2→0xd570, 3→0xd920, 5→0xd990, 6→0xde10, 8→0xdfe0, 9→0xe2f0 (others NULL).

### 1.3 Ranking table (`0x7ff72fc16360`)

cmd 2→0xfc00, 3→0xfd00, 4→0xfdc0, 6→0xff00, 7→0x100f0, 9→0x101c0, 10→0x105e0.

### 1.4 Management table (`0x7ff72fc167e0`, stride 0x10)

| cmd | fn RVA | +8 flag | +9 flag |
|---|---|---|---|
| 1 | 0x7060 | 0 | 0 |
| 4 | 0x71c0 | 1 | 0 |
| 5 | 0x7540 | 1 | 0 |
| 6 | 0x78a0 | 1 | 0 |

Dispatch semantics (L8706-8747): `off = cmd*0x10`; `fn = [base+off]`; if `+8==0` → call
`fn(session,packet)` with `[management]` begin/end logs (lines 0x4a/0x4c). If `+8!=0` and
`+9==0` → call with `[manage]` logs (0x5f/0x61). If both set → call `FUN_7ff72fba6f20` to
build a sub-session, then call with the sub-session and release it (logs 0x57/0x59).
In the dump flags are `{0,0}` for cmd 1 and `{1,0}` for cmds 4,5,6 (the `[manage]` path).

---

## 2. Format-string VA index (all literals present in the image)

Decompose formats: `hhb`@0x7ff72fbf29f0, `hqo`@0x7ff72fbf2de4, `hs`@0x7ff72fbf3930,
`hqs`@0x7ff72fbf3c04, `hQhss`@0x7ff72fbf403c, `hCqh;`@0x7ff72fbf454c,
`hqh`@0x7ff72fbf4a14, `hc`@0x7ff72fbf4ee8, `hccc`@0x7ff72fbf5284,
`hcq`@0x7ff72fbf572c, `hcciq`@0x7ff72fbf5bbc, `hhQ`@0x7ff72fbf6620,
`h`@0x7ff72fbf1f28, `hhh`@0x7ff72fbf1ce8, `hh`@0x7ff72fbf1e08,
`hqqo`@0x7ff72fbf31c4, `hqqE`@0x7ff72fbf99b4, `hCo;`@0x7ff72fbf35c4,
`hCi;`@0x7ff72fbf23ec, `hCis;`@0x7ff72fbf2140, `hiChhQ;`@0x7ff72fbf8fe8,
`hccE`@0x7ff72fbfc0d4, `hoE`@0x7ff72fbfc924, `hocciqss`@0x7ff72fbfc310
(and 0x7ff72fc01458), `hiccqCicshqsqqq;`@0x7ff72fbfbf68.

Reply/send formats: `hb`@0x7ff72fbf2be8, `hqqo`@0x7ff72fbf31c4,
`hso`@0x7ff72fc0069c, `hE`@0x7ff72fbf6a08, `hh`@0x7ff72fbf1e08,
`hK`@0x7ff72fbffd10, `hCo;`@0x7ff72fbf35c4,
`hiCoQCqhsshhq;;`@0x7ff72fc000a0 (friend-list ok, cmd 8),
`hiqshbqsCc;`@0x7ff72fc007c8 (char-detail ok, cmd 14),
`hiCqhsshh;`@0x7ff72fc00a28 (search-char ok, cmd 17),
`hiCqqsCc;;`@0x7ff72fc00c80 (guild-info ok, cmd 20),
`hiChiQQqcq;`@0x7ff72fc00f18 (closet ok, cmd 23).

Fail-reply command numbers: for client cmd `n`, fail reply cmd = `n+2`
(e.g. 7→9, 10→12, 13→15, 16→18, 19→21, 22→24, 25→27, 28→30, 31→33, 34→36,
37→39, 40→42, 46→48). The "hh"/"hE" helpers that emit these are at
0x15b00,0x16270,0x16a70,0x170a0,0x17680,0x17b50,0x17d50,0x17f60,0x18420,
0x18740,0x18a50,0x18c50 (each composes `FUN_7ff72fbbbac0(pkt,fmt,cmd,code)`).

---

## 3. CLIENT channel — implementation table

| cmd | RVA / decomp | Name | Decompose fmt (VA) | Fields | Reply (success / fail) | Complexity |
|---|---|---|---|---|---|---|
| 1 | 0x79d0 L4357-4489 | hello | `hhb` (0x...29f0) | h cmd=1; h version (must 0xd=13); b handshake byte | `hb` (0x...2be8) cmd=2, one u8; no fail reply on mismatch (closes/sets state 4) | simple (session/handshake state) |
| 3 | 0x7d20 L4510-4799 | auth-token-req | `hqo` (0x...2de4) | h cmd=3; q cli-key(u64); o infogate-token(GUID) | no direct success reply to client; handler composes `hqqo` (0x...31c4) **cmd=4** as the *outgoing lobby auth-token request* (FUN_7ff72fbbbac0 at L4678, then sent to the lobby session at L4732-4738); fail → client `hh` (0x...1e08) cmd=5 (L4650/4700/4728/4790) | stateful (user-session create/bind, compose auth-token to lobby) |
| 6 | 0x7ce0 L4490-4509 | ping | none | — | none (log only) | simple |
| 7 | 0x8440 L4800-4973 | retrieve-friend-list | `hCo;` (0x...35c4; PacketUtil desc 0x...29b0) | h cmd=7; C user-id count; o GUID×count | ok `hiCoQCqhsshhq;;` cmd=8; fail `hh` cmd=9 | DB (FUN_7ff72fbab680 / FUN_7ff72fbb5d00) |
| 10 | 0x8890 L4974-5092 | get-user-id-by-character-name | `hs` (0x...3930) | h cmd=10; s name | ok `hso` (0x...69c) cmd=11: `[s name][o user-id]`; fail `hE` cmd=12 | DB |
| 13 | 0x8ae0 L5093-5284 | retrieve-character-detail | `hqs` (0x...3c04) | h cmd=13; q pc-id; s name | ok `hiqshbqsCc;` cmd=14; fail `hE` cmd=15 | DB |
| 16 | 0x8f80 L5285-5519 | search-character-list | `hQhss` (0x...403c) | h cmd=16; Q search-type; h world-id; s search-string; s paging-key | ok `hiCqhsshh;` cmd=17; fail `hE` cmd=18 | DB |
| 19 | 0x93e0 L5520-5864 | retrieve-character-guild-info-list | `hCqh;` (0x...454c; desc 0x...29b0) | h cmd=19; C key-count; per key q pc-id + h world-id | ok `hiCqqsCc;;` cmd=20; fail `hE` cmd=21 | DB |
| 22 | 0x9c10 L5865-5960 | load-character-closet-info-list | `hqh` (0x...4a14) | h cmd=22; q pc-id; h world-id | ok `hiChiQQqcq;` cmd=23; fail `hE` cmd=24 | DB |
| 25 | 0x9f90 L5961-6014 | retrieve-current-ranking-list-summary | `hc` (0x...4ee8) | h cmd=25; c seasonContentsType | ok precomposed `hK` (0x...fd10) cmd=4 (ranking mgr); fail `hh` cmd=27 (0x1b), codes 2/... | ranking state |
| 28 | 0xa160 L6015-6101 | retrieve-current-ranking-list | `hccc` (0x...5284) | h cmd=28; c seasonContentsType; c job; c page-number | success from ranking mgr (precomposed); fail `hh` cmd=30 (0x1e) | ranking state / forwarded |
| 31 | 0xa3a0 L6102-6178 | retrieve-guild-member-ranking-info-list | `hcq` (0x...572c) | h cmd=31; c seasonContentsType; q guild-id | success from ranking mgr; fail `hh` cmd=33 (0x21) | ranking state / forwarded |
| 34 | 0xa5c0 L6179-6279 | retrieve-time-attack-best-record | `hcciq` (0x...5bbc; desc 0x...2970) | h cmd=34; c seasonContentsType; c job; i rankingPerJob; q guildMemberPcId | forwarded to ranking (FUN_7ff72fbaf5f0); fail `hh` cmd=36 (0x24) | ranking / forwarded |
| 37 | 0xa8a0 L6280-6326 | load-chat-spam-filter-list | `h` (0x...1f28) | h cmd=37 | fail `hE` cmd=39 (0x27) | simple/state (config flags only; no DB) |
| 40 | 0xa9f0 L6327-6372 | load-game-tv-schedule | `h` (0x...1f28) | h cmd=40 | fail `hE` cmd=42 (0x2a) | simple/state (config flags only) |
| 46 | 0xab40 L6373-6485 | retrieve-open-guild-recommend-list | `hhQ` (0x...6620) | h cmd=46; h worldId; Q faction | ok precomposed list; fail `hE` cmd=48 (0x30) | state (precomputed recommend list) |

### 3.1 Verbatim CLIENT logs

All file `InfoGatePacketHandler.cpp` except where noted.

- 0x79d0 hello: `0,(error),0x22` `"[client], handle hello req fail; decompose fail, session-id:0x%I64X, packet-version:%d"`;
  `0,0x29` `"[client], handle hello req fail; packet version mismatch, required-packet-version:%d, session-id:0x%I64X, packet-version:%d"`;
  `0,0x35` `"[client], handle hello req fail; invalid handshake param, session-id:0x%I64X, packet-version:%d"`;
  `0,0x45` `"[client], handle hello req fail; setup handshake param fail, session-id:0x%I64X, packet-version:%d"`.
- 0x7d20 auth-token-req: `0,0x6a` `"[client], handle auth-token-req fail; decompose fail, session-id:0x%I64X, cli-key:0x%I64X, infogate-token:%08X-%04X-%04X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X"`;
  `0,0x71` same prefix `"bind session fail, ..."`; `0,0x79` `"set user as 'wait auth' fail, ..."`;
  `0,0x83` `"compose auth-token packet fail, ..."`; `0,0x8c` `"send auth-token req fail, ..."`;
  `1,0x93` `"[client], handle auth-token-req ok, user-session-id:0x%I64X, session-id:0x%I64X, cli-key:0x%I64X, infogate-token:%08X-%04X-%04X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X"`.
  Also `0,(error),UserSession.cpp,0x17` `"[user], id overflow"`.
- 0x7ce0 ping: `1,0x5b` `"[client], handle ping-req ok, session-id:0x%I64X"`.
- 0x8440 friend-list: `0,0xb5` `"[client], handle retreive-friend-list req fail; decompose fail, user-session-id:0x%I64X, user-id-count:%d"`;
  `0,0xac` `"[client], handle retreive-friend-list req fail; too many user-id, user-session-id:0x%I64X, user-id-count:%d"`;
  `0,0xc1` `"[client], handle retreive-friend-list req fail; db error, error:%s, dbrtn:%d, user-session-id:0x%I64X, user-id-count:%d"`;
  `1,0xd7` `"[client], handle retreive-friend-list req ok, user-session-id:0x%I64X, user-id-count:%d"`.
- 0x8890 get-user-id: `0,0xf0` `"[client], handle get-user-id-by-character-name-req fail; decompose fail, user-session-id:0x%I64X, character-name:%s"`;
  `0,0xfb` `"[client], handle get-user-id-by-character-name-req fail; retrieve fail, error:%s, dbrtn:%d, user-session-id:0x%I64X, character-name:%s"`;
  `1,0x114` `"[client], handle get-user-id-by-character-name-req ok, user-session-id:0x%I64X, character-name:%s"`.
- 0x8ae0 character-detail: `0,299` `"[client], handle retrieve character detail req fail; decompose fail, user-session-id:0x%I64X, pc-id:0x%I64X, character-name:%s"`;
  `0,0x143` `"[client], handle retrieve character detail req fail; retrieve fail, error:%s, dbrtn:%d, user-session-id:0x%I64X, pc-id:0x%I64X, character-name:%s"`;
  `0,0x164` `"[client], handle retrieve character detail req fail; db error, error:%s, dbrtn:%d, user-session-id:0x%I64X, pc-id:0x%I64X, character-name:%s"`;
  `1,0x17a` `"[client], handle retrieve character detail req ok, user-session-id:0x%I64X, pc-id:0x%I64X, character-name:%s"`.
- 0x8f80 search-character: `0,0x191` `"[client], handle search character list req fail; decompose fail, user-session-id:0x%I64X, search-type:%d, world-id:%d, search-string:%s, paging-key:%s"`;
  `0,0x198` `"... insufficient search string length, ..."`; `0,0x1a2` `"... retrieve fail, error:%s, dbrtn:%d, ..."`;
  `1,0x1b9` `"[client], handle search character list req ok, user-session-id:0x%I64X, search-type:%d, world-id:%d, search-string:%s, paging-key:%s"`.
- 0x93e0 guild-info: `0,0x1d5` `"[client], handle retreive-character-guild-info-list req fail; invalid request key count, user-session-id:0x%I64X, key-count:%d"`;
  `0,0x1de` `"... decompose fail, ..."`; `0,0x1e5` `"... invalid world id, ..."`;
  `0,0x22d` `"... db error, error:%s, dbrtn:%d, ..."`;
  `1,0x24a` `"[client], handle retrieve character guild info list req ok, user-session-id:0x%I64X, key-count:%d"`.
- 0x9c10 closet: `0,0x25e` `"[client], handle load-character-closet-info-list req fail; decompose fail, user-session-id:0x%I64X, pc-id:0x%I64X, world-id:%d"`;
  `0,0x265` `"... invalid world id, ..."`; `0,0x277` `"... db error, error:%s, dbrtn:%d, ..."`;
  `1,0x28d` `"[client], handle load-character-closet-info-list req ok, user-session-id:0x%I64X, pc-id:0x%I64X, world-id:%d, count:%d"`.
- 0x9f90 ranking-summary: `0,0x299` `"[client], handle retrieve-current-ranking-list-summary req fail, disable ranking, "`;
  `0,0x2a8` `"... decompose fail, user-session-id:0x%I64X, seasonContentsType:%d"`;
  `0,0x2b5` `"... service not available, user-session-id:0x%I64X, seasonContentsType:%d"`;
  `1,0x2b9` `"[client], handle retrieve-current-ranking-list-summary req ok, user-session-id:0x%I64X, seasonContentsType:%d"`.
- 0xa160 ranking-list: `0,0x2c5` `"[client], handle handle retrieve-current-ranking-list req fail, disable ranking, "`;
  `0,0x2e4` `"[client], handle retrieve-current-ranking-list req fail; failed to resaponse current ranking list in ranking list mgr, user-session-id:0x%I64X, session-contents-type:%d, job:%d, page-number:%d"`.
- 0xa3a0 guild-rank: `0,0x2f3` `"[client], handle retrieve-guild-member-ranking-info-list req fail, disable ranking, "`;
  `0,0x311` `"[client], handle retrieve-guild-member-ranking-info-list req fail; failed to resaponse current ranking list in ranking list mgr, user-session-id:0x%I64X, session-contents-type:%d, guild-id:0x%I64X"`.
- 0xa5c0 time-attack: `0,800` `"[client], handle retrieve-time-attack-best-record req fail, disable ranking, "`;
  `0,0x331` `"[client], handle retrieve-time-attack-best-record req fail; decompose fail, user-id:%08X-%04X-%04X-%02X%02X-%02X%02X-%02X%02X%02X%02X, session-contents-type:%d, job:%d, rankingPerJob:%d, guildMemberPcId:0x%I64X"`;
  `0,0x338` `"[client], handle retrieve-guild-member-ranking-info-list req fail; invalid param, user-id:..."`;
  `0,0x344` `"[client], handle retrieve-guild-member-ranking-info-list req fail; send to ranking, user-id:..."`.
- 0xa8a0 chat-spam: `0,0x353` `"[client], handle load-chat-spam-filter-list req fail, disable management, "`;
  `0,0x35a` `"[client], handle load-chat-spam-filter-list req fail, no load chat spam filter, "`;
  `0,0x366` `"[client], handle load-chat-spam-filter-list req fail; decompose fail, user-session-id:0x%I64X"`;
  `1,0x36d` `"[client], handle load-chat-spam-filter-list req ok, user-session-id:0x%I64X"`.
- 0xa9f0 game-tv: `0,0x379` `"[client], handle load-game-tv-schedule req fail, disable management, "`;
  `0,0x380` `"[client], handle load-game-tv-schedule req fail, no load game tv schedule, "`;
  `0,0x38c` `"[client], handle load-game-tv-schedule req fail; decompose fail, user-session-id:0x%I64X"`;
  `1,0x393` `"[client], handle load-game-tv-schedule req ok, user-session-id:0x%I64X"`.
- 0xab40 guild-recommend: `0,0x3a7` `"[client], handle retrieve-open-guild-recommend-list req fail; decompose fail, user-session-id:0x%I64X, worldId:%d, faction:%d"`;
  `0,0x3ae` `"... invalid faction, ..."`; `0,0x3c1` `"... no such list, ..."`;
  `1,0x3b3` and `1,0x3bd` both `"[client], handle retrieve-open-guild-recommend-list req ok, user-session-id:0x%I64X, worldId:%d, faction:%d"`.

Generic CLIENT dispatcher logs (file `InfoGateDaemon.cpp`): `0,0x62`
`"[client], handle packet failed; cmd out of range, cmd:%d, session-id:0x%I64X"`;
`0,0x80` `"... authed handler not exists, cmd:%d, ..."`;
`0,0x6e` `"... not-authed handler not exists, cmd:%d, ..."`.

---

## 4. LOBBY channel — implementation table

These handlers process *notifications from the lobby daemon*; they do not reply.
All log file `LobbyInfoGatePacketHandler.cpp`.

| cmd | RVA / decomp | Name | Decompose fmt (VA) | Fields | Complexity |
|---|---|---|---|---|---|
| 2 | 0xd570 L8021-8181 | hello-ok | `hiChhQ;` (0x...8fe8, fragment via FUN_7ff72fba1520) | h cmd=2; i field; C world count; per entry h worldId, h worldClusterId, Q usable | state (world-id map update) |
| 3 | 0xd920 L8182-8207 | hello-fail | none (trivial, 97 bytes) | — | simple |
| 5 | 0xd990 L8208-8383 | auth-token-ok | `hqqo` (0x...31c4) | h cmd=5; q user-session-id; q cli-key; o user-id GUID | state (user auth success) |
| 6 | 0xde10 L8384-8440 | auth-token-fail | `hqqE` (0x...99b4) | h cmd=6; q user-session-id; q cli-key; E reason | state |
| 8 | 0xdfe0 L8441-8575 | get-world-info-list-ok | `hiChhQ;` (0x...8fe8, fragment) | same as cmd 2 | state (world-id map update) |
| 9 | 0xe2f0 L8576-8609 | get-world-info-list-fail | `hh` (0x...1e08) | h cmd=9; h reason | simple |

Verbatim LOBBY logs:
- 0xd570: `0,0x20` `"[lobby], handle hello-ok fail; concatenate fragment packet fail, session-id:0x%I64X"`;
  `0,0x31` `"[lobby] handle hello-ok fail, invalid world count; worldInfoCount:%d"`;
  `1,0x4e` `"[lobby] handle hello-ok, decompose world info ok, worldId:%d, worldClusterId:%d, usable:%d"`;
  `0,0x45` `"[lobby], handle hello-ok fail; decompose fail, session-id:0x%I64X"`;
  `0,0x56` `"[lobby] handle hello-ok fail, update world db id map fail; worldInfoCount:%d"`;
  `0,0x3b` `"[lobby] handle hello-ok fail, world info array memory allocation fail; worldInfoCount:%d"`;
  `1,0x66` `"[lobby], handle hello-ok ok, session-id:0x%I64X"`.
- 0xd920: `1,0x6d` `"[lobby], handle hello-fail ok, session-id:0x%I64X"`.
- 0xd990: `0,0x7d` `"[lobby], handle auth-token-ok fail; decompose fail, session-id:0x%I64X, user-session-id:0x%I64X, cli-key:0x%I64X, user-id:%08X-%04X-%04X-%02X%02X-%02X%02X-%02X%02X%02X%02X"`;
  `0,0x84` `"... user-session not found, ..."`; `0,0x8b` `"... proc auth success fail, error:%s, ..."`;
  `1,0xa3` `"[lobby], handle auth-token-ok ok, user-session-id:0x%I64X, session-id:0x%I64X, user-session-id:0x%I64X, cli-key:0x%I64X, user-id:%08X-%04X-%04X-%02X%02X-%02X%02X-%02X%02X%02X%02X"`.
- 0xde10: `0,0xb8` `"[lobby], handle auth-token-fail fail; decompose fail, session-id:0x%I64X, user-session-id:0x%I64X, cli-key:0x%I64X, reason:%d"`;
  `0,0xbf` `"... no such user session, ..."`; `1,0xd1` `"[lobby], handle auth-token-fail ok, session-id:0x%I64X, user-session-id:0x%I64X, cli-key:0x%I64X, reason:%d"`.
- 0xdfe0: `0,0xe8` `"[lobby], handle get-world-info-list-ok fail; concatenate fragment packet fail, session-id:0x%I64X"`;
  `0,0x105` `"[lobby], handle get-world-info-list-ok fail; decompose fail, session-id:0x%I64X"`;
  `0,0x117` `"[lobby] handle hello-ok, update world db id map fail; worldInfoCount:%d"`;
  `0,0xfb` `"[lobby] handle hello-ok, update world db id map fail; memory allocation fail, worldInfoCount:%d"`;
  `1,0x125` `"[lobby], handle get-world-info-list-ok ok, session-id:0x%I64X"`.
- 0xe2f0: `0,0x133` `"[lobby], handle get-world-info-list-fail fail; decompose fail, session-id:0x%I64X, reason:%d"`;
  `1,0x137` `"[lobby], handle get-world-info-list-fail ok, session-id:0x%I64X, reason:%d"`.

Dispatcher logs (file `LobbyChannel.cpp`): `0,0x81`
`"[lobby], handle packet fail; cmd out of range, cmd:%d, session-id:0x%I64X"`;
`0,0x86` `"[lobby], handle packet fail; handler not exists, cmd:%d, session-id:0x%I64X"`.

---

## 5. RANKING (internal) channel — implementation table

Notifications/results from the ranking daemon; no reply to ranking. Log file
`RankingInfoGatePacketHandler.cpp`.

| cmd | RVA / decomp | Name | Decompose fmt (VA) | Fields | Complexity |
|---|---|---|---|---|---|
| 2 | 0xfc00 L9580-9627 | hello-ok | fragment; internal `FUN_7ff72fbb1b10` (no literal fmt) | — | simple/state (set ranking-ready flag; send retrieve-list req) |
| 3 | 0xfd00 L9628-9659 | hello-fail | `hh` (0x...1e08) | h cmd=3; h failReason | simple/state (clear flag) |
| 4 | 0xfdc0 L9660-9718 | changed-ranking-list-noti | `hcq` (0x...572c) | h cmd=4; c contentsType; q changedTime | state (ranking list mgr update) |
| 6 | 0xff00 L9719-9808 | retrieve-ranking-list-ok | `hiccqCicshqsqqq;` (0x...bf68, fragment) | h cmd=6; i; c; c; q; C count; repeated 9 fields | state (ranking list mgr) |
| 7 | 0x100f0 L9809-9840 | retrieve-ranking-list-fail | `hccE` (0x...c0d4) | h cmd=7; c seasonContentsType; c rankingListIndex; E failReason | state |
| 9 | 0x101c0 L9841-10011 | retrieve-time-attack-best-record-ok | `hocciqss` (0x...c310, direct literal at L9917) | h cmd=9; o tid GUID; c season; c job; i rankingPerJob; q guildMemberPcId; s rankerName; s bestRecord | state (deliver to user session) |
| 10 | 0x105e0 L10012-10058 | retrieve-time-attack-best-record-fail | `hoE` (0x...c924) | h cmd=10; o tid GUID; E failReason | simple/state |

Verbatim RANKING logs:
- 0xfc00: `0,0x1a` `"== CRASH == [ranking], handle hello ok, failed to get ranking list mgr,"`;
  `0,0x20` `"[ranking], handle hello ok, decompose fail, session-id:0x%I64X"`;
  `1,0x25` `"[ranking], handle hello ok ok, session-id:0x%I64X"`;
  `0,0x29` `"[ranking], handle hello ok, failed to send retrieve ranking list req, session-id:0x%I64X"`.
- 0xfd00: `0,0x3d` `"[ranking], handle hello fail, decompose fail, session-id:0x%I64X, failReason:%d"`;
  `1,0x42` `"[ranking], handle hello fail, recv ok, session-id:0x%I64X, failReason:%d"`.
- 0xfdc0: `1,0x59` `"[ranking], handle changed ranking list nofi, recv ok, session-id:0x%I64X, contentsType:%d, changedTime:0x%I64X"`;
  `0,0x55` same with `"decompose fail"`; `0,0x5d` `"== CRASH == [ranking], handle changed ranking list noti, failed to get ranking list mgr,"`;
  `0,99` `"[ranking], handle changed ranking list noti, failed to send retrieve ranking list req, session-id:0x%I64X, contentsType:%d, changedTime:0x%I64X"`.
- 0xff00: `0,0x7b` `"[ranking], handle retrieve ranking list ok; concatenate fragment packet fail, session-id:0x%I64X"`;
  `0,0x87` `"== CRASH == [ranking], handle retrieve ranking list ok; failed to get ranking list mgr,"`;
  `0,0x8d` `"[ranking], handle retrieve ranking list ok; decompose fail, session-id:0x%I64X, "`.
- 0x100f0: `0,0xa4` `"[ranking], handle retrieve ranking list fail, decompose fail, session-id:0x%I64X, seasonContentsType:%d, rankingListIndex:%d, failReason:%d"`;
  `1,0xa8` `"[ranking], handle retrieve ranking list fail, recv ok, session-id:0x%I64X, seasonContentsType:%d, rankingListIndex:%d, failReason:%d"`.
- 0x101c0: `0,199` `"[ranking], handle retrieve time attack best record ok, decompose fail, session-id:0x%I64X, user-id:%08X-%04X-%04X-%02X%02X-%02X%02X-%02X%02X%02X%02X, seasonContentsType:%d, job:%d, rankingPerJob:%d, guildMemberPcId:0x%I64X, rankerName:%s, bestRecord:%s"`;
  `1,0xcb` same with `"recv ok"`; `0,0xd4` same with `"failed to find user session"`.
- 0x105e0: `0,0xea` `"[ranking], handle retrieve time attack best record fail, decompose fail, session-id:0x%I64X, tid:0x%I64X, failReason:%d"`;
  `1,0xee` `"[ranking], handle retrieve time attack best record fail, recv ok, session-id:0x%I64X, tid:0x%I64X, failReason:%d"`.

Dispatcher logs (file `RankingChannel.cpp`): `0,0x9f`
`"[ranking], handle packet fail; cmd out of range, cmd:%d, session-id:0x%I64X"`;
`0,0xa4` `"[ranking], handle packet fail; handler not exists, cmd:%d, session-id:0x%I64X"`.

---

## 6. MANAGEMENT channel — implementation table

Log file `InfoGateManagementPacketHandler.cpp`.

| cmd | RVA / decomp | Name | Decompose fmt (VA) | Fields | Reply | Complexity |
|---|---|---|---|---|---|---|
| 1 | 0x7060 L4003-4055 | hello-req | `hhh` (0x...1ce8) | h cmd=1; h mgt-wid; h packet-version (must 2) | ok `h` (0x...1f28) cmd=2; fail `hh` (0x...1e08) cmd=3, codes 1/7 | simple |
| 4 | 0x71c0 L4056-4177 | add-chat-spam-filter-list notify | `hCis;` (0x...2140; desc 0x...29b0) | h cmd=4; C filter-count; per: i id + s filter string | none | state (filter cache/config) |
| 5 | 0x7540 L4178-4296 | delete-chat-spam-filter-list notify | `hCi;` (0x...23ec) | h cmd=5; C filter-count; per: i id | none | state |
| 6 | 0x78a0 L4297-4343 | update-game-tv-schedule notify | `h` (0x...1f28) | h cmd=6 | none | state (schedule cache) |

Verbatim MANAGEMENT logs:
- 0x7060: `0,0x1d` `"[management], handle hello-req fail; decompose fail, session-id:0x%I64X, mgt-wid:%d, packet-version:%d"`;
  `3,0x2b` `"[management], handle hello-req ok, session-id:0x%I64X, mgt-wid:%d, packet-version:%d"`;
  `0,0x24` `"[management], handle hello-req fail; packet version mismatch, required-packet-version:%d, session-id:0x%I64X, mgt-wid:%d, packet-version:%d"`.
- 0x71c0: `0,0x39` `"[management], handle add-chat-spam-filter-list notify fail; disable management, "`;
  `0,0x3f` `"[management], handle add-chat-spam-filter-list notify fail; no load chat spam filter, "`;
  `0,0x4f` `"[management], handle add-chat-spam-filter-list notify fail; invalid request filter count, session-id:0x%I64X, filter-count:%d"`;
  `0,0x59` `"[management], handle add-chat-spam-filter-list notify fail; decompose fail, session-id:0x%I64X, filter-count:%d"`;
  `1,0x6a` `"[management], handle add-chat-spam-filter-list notify ok; session-id:0x%I64X, filter-count:%d"`.
- 0x7540: `0,0x76` `"[management], handle add-chat-spam-filter-list notify fail; disable management, "`;
  `0,0x7c` `"[management], handle add-chat-spam-filter-list notify fail; no load chat spam filter, "`;
  `0,0x8b` `"[management], handle delete-chat-spam-filter-list notify fail; invalid request filter count, session-id:0x%I64X, filter-count:%d"`;
  `0,0x95` `"[management], handle delete-chat-spam-filter-list notify fail; decompose fail, session-id:0x%I64X, filter-count:%d"`;
  `1,0xa6` `"[management], handle delete-chat-spam-filter-list notify ok; session-id:0x%I64X, filter-count:%d"`.
- 0x78a0: `0,0xc3` `"[management], handle update game tv schedule notify, decompose fail, session-id:0x%I64X"`;
  `1,0xca` `"[management], handle update game tv schedule notify ok; session-id:0x%I64X"`.

Dispatcher logs (file `ManagementSessionHandler.cpp`): `0,0x2d`
`"== CRASH == [management], handle packet failed; invalid parameter"`;
`0,0x33` `"[management], handle packet failed; invalid packet size, size:%d, session-id:0x%I64X"`;
`0,0x3b` `"[management], handle packet failed; invalid packet command, cmd:%d, session-id:0x%I64X"`;
`0,0x42` `"[management], handle packet failed; handler not exists, cmd:%d, session-id:0x%I64X"`;
`1,0x4a`/`1,0x4c` `"[management], handle begin/end, cmd:%d, session-id:0x%I64X"`;
`1,0x5f`/`1,0x61` `"[manage], handle begin/end, cmd:%d, session-id:0x%I64X"`;
`1,0x57`/`1,0x59` `"[management], handle begin/end, cmd:%d, session-id:0x%I64X"`.

---

## 7. Evidence & notable byte dumps

- Dispatcher cmd reads: L2734 (`client`: `*(ushort*)(*(longlong*)(param_3+8)+2)`),
  L6774 (lobby), L8692/8699 (management: size at `((short*)buf)[0]-2`, cmd at `[1]`),
  L9545 (ranking).
- Client tables (dump `python readva.py <va> 0x190`): nonzero qwords exactly as listed in §1.1.
- Lobby table `python readva.py 0x7ff72fc16420 0x60`: slots 2,3,5,6,8,9 set.
- Ranking table `python readva.py 0x7ff72fc16360 0x60`: slots 2,3,4,6,7,9,10 set.
- Management table `python readva.py 0x7ff72fc167e0 0x60`: fn@cmd*0x10, flags@+8/+9.
- Format literal byte dumps (verified): `hhb`@0x7ff72fbf29f0 = `68 68 62 00`;
  `hqo`@0x7ff72fbf2de4 = `68 71 6f 00`; `hCo;`@0x7ff72fbf35c4 = `68 43 6f 3b 00`;
  `hCqh;`@0x7ff72fbf454c = `68 43 71 68 3b 00`; `hQhss`@0x7ff72fbf403c = `68 51 68 73 73 00`;
  `hcciq`@0x7ff72fbf5bbc = `68 63 63 69 71 00`; `hiChhQ;`@0x7ff72fbf8fe8 =
  `68 69 43 68 68 51 3b 00`; `hiccqCicshqsqqq;`@0x7ff72fbfbf68 =
  `68 69 63 63 71 43 69 63 73 68 71 73 71 71 71 3b 00`;
  `hocciqss`@0x7ff72fbfc310 = `68 6f 63 63 69 71 73 73 00`;
  `hso`@0x7ff72fc0069c = `68 73 6f 00`.
- Handler line numbers verified against production logs, e.g. `InfoGatePacketHandler.cpp,91,(debug)`
  = 0x5b ping; `...,147` = 0x93 auth-token ok; `...,653` = 0x28d closet ok;
  `...,877` = 0x36d chat-spam ok; `...,896` = 0x380 game-tv no-load;
  `...,947/957` = 0x3b3/0x3bd guild-recommend ok; `LobbyInfoGatePacketHandler.cpp,163` = 0xa3.

## 8. Caveats / unverified

- `b` value of the hello reply `hb` (cmd 2) comes from an unset varargs slot (likely 0).
- `Q` and `K` are treated as u16/u64 respectively by the format engine; exact semantic names
  are inferred from the log field labels.
- Success packets for client cmds 25/28/31/46 (ranking/recommend lists) are *precomposed* by
  ranking/statistics managers; only their format strings and cmd numbers were recoverable here.
- Direct-literal format strings (`hCqh;`, `hQhss`, `hcciq`, `hiChhQ;`, `hiccqCicshqsqqq;`,
  `hocciqss`, `hCis;`) are emitted as inline immediates in the decompilation; their VAs were
  recovered by scanning the image for the NUL-terminated ASCII strings.
