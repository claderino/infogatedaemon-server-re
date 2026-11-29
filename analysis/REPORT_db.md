# InfoGateDaemon DB usage — reverse-engineering report

Scope: `D:\service\InfoGateDaemon\bin\InfoGateDaemon.exe` (decompiled in `decomp/unknown.c`,
~50k lines; function index `functions.tsv`). Read-only inspection of
`LobbyDB_RE`, `BlGame01_RE`, `ManagementDB` on `localhost\SQLEXPRESS` via SQLCMD `-E`.
No writes to any DB, no writes to `D:\service`. Detailed per-proc evidence in
`db/procs.md`; catalog/schema in `db/schema.md`; exported definitions in `db/procs/*.sql`.

## 1. Exact SQL text issued by the daemon

All DB access uses the ODBC escape-call form prepared through `FUN_7ff72fbc5670`
(`SQLPrepare`) and executed with `FUN_7ff72fbc5860` (`SQLExecute`) / `FUN_7ff72fbc58e0`
(`SQLFetch`). No raw `SELECT`/`INSERT`/`UPDATE` statements exist in the binary. Nine distinct
procedure names appear (18 literal occurrences):

| # | ODBC SQL text (exact literal, including spacing) | Decomp line(s) | DB |
|---|---|---|---|
| 1 | `{?=CALL dbo.usp_RetrieveCharacterGuildInfoList(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)}` | 1741, 1744 | BlGame01_RE |
| 2 | `{?=CALL dbo.usp_LoadCharacterClosetInfoList(?)}` | 1967, 1969 | BlGame01_RE |
| 3 | `{?=CALL dbo.usp_RetrieveOpenGuildRecommendList(?, ?, ?, ?)}` | 2246, 2249 | BlGame01_RE |
| 4 | `{?=CALL dbo.usp_RetrieveFriendList( ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)}` | 6925, 6929 | LobbyDB_RE |
| 5 | `{?=CALL dbo.usp_RetrieveCharacterInfo(?)}` | 7274, 7276 | LobbyDB_RE |
| 6 | `{?=CALL dbo.usp_RetrieveCharacterDetail(?, ?)}` | 7503, 7506 | LobbyDB_RE |
| 7 | `{?=CALL dbo.usp_SearchCharacterInWorld(?, ?, ?, ?, ?)}` / `{?=CALL dbo.usp_SearchCharacter(?, ?, ?, ?)}` | 7751 / 7753 | LobbyDB_RE |
| 8 | `{?=CALL dbo.usp_LoadChatSpamFilterString}` | 8806, 8808 | ManagementDB |
| 9 | `{?=CALL dbo.usp_LoadGameTVSchedule}` | 9008, 9010 | ManagementDB |

Note: #4 contains a literal space after `(` and between each comma and `?`; #8 and #9 have **no**
parentheses at all. Preserve these strings byte-for-byte when reconstructing.

Ordinal 1 of every call is the procedure return code, bound with `InputOutputType =
SQL_RETURN_VALUE`, `ValueType = SQL_C_LONG`. Inputs are ordinals 2..N (`SQL_PARAM_INPUT`),
unused GUID/PCID slots are bound as NULL (`SQL_NULL_DATA = -1`). Result columns are bound with
`SQLBindCol` as: `SQL_C_SBIGINT`/`SQL_C_UBIGINT` for bigint, `SQL_C_GUID` for uniqueidentifier,
`SQL_C_WCHAR` (33/129/257 wchar buffers) for nvarchar, `SQL_C_TYPE_TIMESTAMP` (93) for datetime,
`SQL_C_BINARY` (512-byte buffer) for `ShowcaseData`.

## 2. Tables referenced (via proc bodies, not as binary literals)

| Proc (decomp line) | Tables (source line in `db/procs/*.sql`) |
|---|---|
| usp_RetrieveCharacterGuildInfoList (1741) | `dbo.GuildMember` (89), `dbo.Guild` (90), `dbo.GuildUniform` (91) |
| usp_LoadCharacterClosetInfoList (1967) | `dbo.Closet` (31) |
| usp_RetrieveOpenGuildRecommendList (2246) | `dbo.Guild` (47), `dbo.GuildMember` (49), `dbo.CreatureProperty` (52) |
| usp_RetrieveFriendList (6925) | `dbo.GameAccount` (111), `dbo.[Character]` (125), `dbo.GameWorld` (134) |
| usp_RetrieveCharacterInfo (7274) | `dbo.[Character]` (35) |
| usp_RetrieveCharacterDetail (7503) | `dbo.[Character]` (43, 66), `dbo.CharacterData` (52, 75) |
| usp_SearchCharacter / InWorld (7751, 7753) | `dbo.[Character]` (57, 95, 133), `dbo.GameWorld` (68, 106, 144) |
| usp_LoadChatSpamFilterString (8806) | `dbo.ChatSpamFilterString` (24) |
| usp_LoadGameTVSchedule (9008) | `dbo.GameTVSchedule` (24) |

`usp_LogError` / `usp_PrintError` appear only inside CATCH blocks of the procedures; the daemon
never calls them directly. Do not emit them from the reconstruction (they write to error logs).

## 3. Handler → DB call map

| Handler in decomp | Log string / client request | DB call(s) |
|---|---|---|
| `FUN_7ff72fba8440` (sub_08440) | `retreive-friend-list` (4872, 4910, 4937) | usp_RetrieveFriendList up to 30 GUIDs |
| `FUN_7ff72fba8890` (sub_08890) | `get-user-id-by-character-name-req` (5043) | usp_RetrieveCharacterInfo (LobbyDB) |
| `FUN_7ff72fba8ae0` (sub_08AE0) | `retrieve character detail req` (5184) | usp_RetrieveCharacterDetail, then usp_RetrieveCharacterGuildInfoList for the returned PCID (5229) |
| `FUN_7ff72fba8f80` (sub_08F80) | `search character list req` (5403) | usp_SearchCharacter or usp_SearchCharacterInWorld depending on whether world-id is present |
| `FUN_7ff72fba93e0` (sub_093E0) | `retreive-character-guild-info-list` (5617) | usp_RetrieveCharacterGuildInfoList with 1..10 PCIDs |
| `FUN_7ff72fba9c10` (sub_09C10) | `load-character-closet-info-list` (5901) | usp_LoadCharacterClosetInfoList(@PCID) |
| `FUN_7ff72fba21b0` (sub_021B0) | chat-spam-filter loader (880, 3745) | usp_LoadChatSpamFilterString (periodic refresh) |
| `FUN_7ff72fba4850` (sub_04850) | game-tv-schedule loader (2504, 3868) | usp_LoadGameTVSchedule (periodic refresh) |
| `FUN_7ff72fbb4640` (sub_14640) | open-guild-recommend loader (12433, 3892) | usp_RetrieveOpenGuildRecommendList (periodic refresh) |

Log strings that name the DB-backed operations (exact text, decomp lines):
`[gamedb], retrieve character guild info list fail` (1736/1746/1769/1848/1868/1895),
`[gamedb], load closet fail` (1963/1971/1998/2121/2136/2169),
`[gamedb], retrieve open guild recommend list fail` (2242/2251/2282/2366/2378/2405),
`[managementdb], load chat spam filter list fail` (8802/8810/8829/8856/8882/8939),
`[managementdb], load game tv schedule fail` (9004/9012/9037/9118/9180/9237),
`[lobbydbrep], retrieve friend list fail` (6931/6959/7061/7074),
`[lobbydbrep], retrieve character-info fail` (7250/7269/7278/7302/7353/7371),
`[lobbydbrep], retrieve character detail fail` (7507/7580),
`[lobbydbrep], search character fail` (7758/7795), plus client handlers
`retreive-friend-list` (4872), `search character list` (5403),
`retreive-character-guild-info-list` (5617), `load-character-closet-info-list` (5901),
`retrieve-open-guild-recommend-list` (6403), `load-chat-spam-filter-list` (6291),
`load-game-tv-schedule` (6338).

Handlers with **no** SQL call: `load-chat-spam-filter-list`, `load-game-tv-schedule`,
`retrieve-open-guild-recommend-list` (they read the in-memory manager loaded by the three loaders);
all ranking requests (`retrieve-current-ranking-list*`, `retrieve-guild-member-ranking-info-list`,
`retrieve-time-attack-best-record`) which are forwarded to the ranking service; and the management
notify handlers (`add-/delete-chat-spam-filter-list`, `update game tv schedule`) which mutate only
in-memory state.

## 4. Connection targets

`oracle_bin/infogated.config.xml` names `D:\service\DBConfig\db_dsn.dat` (game DB) and
`D:\service\DBConfig\managementd_db_dsn.dat` (management DB). The captured copies in `orun/`
resolve to `DRIVER={ODBC Driver 17 for SQL Server};SERVER=localhost\SQLEXPRESS;DATABASE=BlGame01_RE;...`
and `...DATABASE=ManagementDB;...` (Trusted_Connection, no credentials). Lobby-side functions
are in `LobbyDB.cpp`; the corresponding test DB is `LobbyDB_RE`.

## 5. Verification performed

Every procedure was executed with valid sample parameters via SQLCMD `-E` (see `db/procs.md`
for exact calls and output snippets). Row counts: guild-info 2, closet 5, open-guild-recommend 0
(test DB has no `GuildType=2`), friend-list 11, character-info 1, character-detail 1 per mode,
search 1, spam-filter 0, TV-schedule 0. The two zero-row ManagementDB procs execute cleanly;
the empty tables mean only column-shape (not row payload) could be verified for them.

## 6. Reconstruction checklist

1. Keep the exact ODBC escape strings above, including spacing/no-parentheses quirks.
2. Bind return code as `SQL_RETURN_VALUE`/`SQL_C_LONG`; treat non-zero as DB error (daemon logs
   `dbrtn:%d` and returns failure).
3. Pass unused slots of the 10-PCID and 30-GUID calls as explicit NULL; the server-side procs
   filter them with `WHERE PCID IS NOT NULL` / `WHERE GameAccountID IS NOT NULL`.
4. Fetch all rows in a loop until `SQLFetch` returns `SQL_NO_DATA`; the daemon copies each row
   into a fixed-size struct (friend row 0xb0 bytes, guild row 0x70 bytes at 31 columns).
5. Do not implement the CATCH-path `usp_LogError` calls — read-only reconstruction only.
