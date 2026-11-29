# InfoGateDaemon stored procedures — parameters, results, verified sample calls

All calls were issued read-only (`EXEC` of SELECT-only procedures / `SELECT` of catalogs) with
`SQLCMD.EXE -S localhost\SQLEXPRESS -E -d <db>`. No writes were performed. Definitions are in `procs/`.

ODBC convention observed in the decompilation (`FUN_7ff72fbc5720` = `SQLBindParameter` wrapper,
`FUN_7ff72fbc5670` = prepare, `FUN_7ff72fbc5860` = `SQLExecute`, `FUN_7ff72fbc58e0` = `SQLFetch`):
ordinal 1 is always the procedure return value bound as `SQL_C_LONG` with input/output type
`SQL_RETURN_VALUE`; input parameters are ordinals 2..N with `SQL_PARAM_INPUT`. NULL inputs are
passed as `SQL_NULL_DATA` (-1). Timestamps are fetched with `SQL_C_TYPE_TIMESTAMP`, strings with
`SQL_C_WCHAR` (33/129/257 wchar buffers), `bigint` with `SQL_C_SBIGINT`/`SQL_C_UBIGINT`.

---

## 1. dbo.usp_RetrieveCharacterGuildInfoList — BlGame01_RE

- Decomp: `unknown.c:1741`, `1744` (function `FUN_7ff72fba3410` / `sub_03410`, `GameDB.cpp:0x115`).
- Exact ODBC SQL: `{?=CALL dbo.usp_RetrieveCharacterGuildInfoList(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)}`
- Parameters (ordinal → name / SQL type / direction):
  - 1: return value, int, OUTPUT/SQL_RETURN_VALUE
  - 2–11: `@PCID1..@PCID10 bigint`, INPUT; only the first N are supplied, the rest bound NULL.
- Result columns (31): `PCID bigint`, `GuildID bigint`, `GuildName nvarchar(32)`,
  `UniformParam1..UniformParam28 smallint`.
- Joins: `GuildMember` → `Guild` → `GuildUniform` (LEFT OUTER LOOP JOIN, `READUNCOMMITTED`).

Sample call:
```sql
EXEC dbo.usp_RetrieveCharacterGuildInfoList @PCID1=93, @PCID2=86;
```
Verified output (snippet):
```
PCID GuildID GuildName UniformParam1 ... UniformParam28
93   5       Myst      NULL          ... NULL
86   4       ??????????????????? NULL ... NULL
```

---

## 2. dbo.usp_LoadCharacterClosetInfoList — BlGame01_RE

- Decomp: `unknown.c:1967`, `1969` (`FUN_7ff72fba3ad0` / `sub_03AD0`, `GameDB.cpp:0x195`).
- Exact ODBC SQL: `{?=CALL dbo.usp_LoadCharacterClosetInfoList(?)}`
- Parameters: 1 = return int; 2 = `@PCID bigint` INPUT.
- Result columns (7): `ClosetGroupID smallint`, `ItemDataID int`, `Used bit`, `Locked bit`,
  `LockExpirationTime bigint`, `TimeLimitType smallint`, `TimeLimitExpirationTime bigint`.
- Filter: `PCID = @PCID AND ClosetState = 2`.

Sample call:
```sql
EXEC dbo.usp_LoadCharacterClosetInfoList @PCID=162;
```
Verified output (snippet):
```
ClosetGroupID ItemDataID Used Locked LockExpirationTime TimeLimitType TimeLimitExpirationTime
455           90455      1    0     0                 1             0
456           90456      1    0     0                 1             0
10000         910000     1    0     0                 1             0
```

---

## 3. dbo.usp_RetrieveOpenGuildRecommendList — BlGame01_RE

- Decomp: `unknown.c:2246`, `2249` (`FUN_7ff72fba4190` / `sub_04190`, `GameDB.cpp:0x209`).
- Exact ODBC SQL: `{?=CALL dbo.usp_RetrieveOpenGuildRecommendList(?, ?, ?, ?)}`
- Parameters: 1 = return int; 2 = `@Faction tinyint`; 3 = `@ListCount smallint`;
  4 = `@SearchDay smallint`; 5 = `@MaxMemberCount smallint` (all INPUT, all must be > 0).
- Result columns (3): `GuildID bigint`, `GuildName nvarchar(32)`, `GuildMemberCount int`.
- Logic: `GuildType = 2 AND Faction = @Faction`, group by GuildID, `HAVING COUNT(*) < @MaxMemberCount`,
  ordered by activity (`logout_time >= now-@SearchDay days`) then name; `TOP(@ListCount)`.

Sample call:
```sql
EXEC dbo.usp_RetrieveOpenGuildRecommendList @Faction=1, @ListCount=10, @SearchDay=7, @MaxMemberCount=100;
```
Verified output:
```
GuildID GuildName GuildMemberCount
------- --------- ----------------
```
(0 rows — the test DB currently has only `GuildType=1` guilds; the call itself succeeds with return 0.
The loader keeps the last successfully loaded list, so an empty result is handled gracefully.)

---

## 4. dbo.usp_RetrieveFriendList — LobbyDB_RE

- Decomp: `unknown.c:6925`, `6929` (`FUN_7ff72fbab680` / `sub_0B680`, `LobbyDB.cpp`).
- Exact ODBC SQL (note the literal spaces after `(` and before `)`):
  `{?=CALL dbo.usp_RetrieveFriendList( ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)}`
- Parameters: 1 = return int; 2–31 = `@GameAccountID_1..@GameAccountID_30 uniqueidentifier`
  INPUT; only #1 is mandatory, unused slots bound NULL (`SQL_NULL_DATA`).
- Result columns (8): `GameAccountID uniqueidentifier`, `PCID bigint`, `WorldID smallint`,
  `WorldName nvarchar(16)`, `Job smallint`, `Level smallint`, `CharacterName nvarchar(32)`,
  `LastPlayEndTime datetime`.

Sample call:
```sql
EXEC dbo.usp_RetrieveFriendList
  @GameAccountID_1='91372F6E-512B-45CE-A784-C5C01CD5A59B',
  @GameAccountID_2='D87396EE-BA4A-489D-8068-3DC1115CA07B',
  @GameAccountID_3='5A8BE610-9279-4535-8A70-3EFB42CD0FE8';
```
Verified output (first 5 of 11 rows):
```
GameAccountID                        PCID WorldID WorldName Job Level CharacterName LastPlayEndTime
91372F6E-512B-45CE-A784-C5C01CD5A59B 3    7802    NULL     8   45    Lyn           2017-05-02 15:33:58.053
91372F6E-512B-45CE-A784-C5C01CD5A59B 19   7802    NULL     1   24    Mystery       2017-05-01 15:18:09.763
91372F6E-512B-45CE-A784-C5C01CD5A59B 29   7802    NULL     3   9     ???????????   2017-04-28 15:33:42.047
D87396EE-BA4A-489D-8068-3DC1115CA07B 4    7802    NULL     8   1     Mango         2017-04-25 13:03:03.893
D87396EE-BA4A-489D-8068-3DC1115CA07B 7    7802    NULL     3   45    Mahou         2017-05-02 17:03:43.030
```

---

## 5. dbo.usp_RetrieveCharacterInfo — LobbyDB_RE (used by InfoGateDaemon)

- Decomp: `unknown.c:7274`, `7276` (`FUN_7ff72fbabfa0` / `sub_0BFA0`, `LobbyDB.cpp:0xb4`).
- Exact ODBC SQL: `{?=CALL dbo.usp_RetrieveCharacterInfo(?)}`
- Parameters: 1 = return int; 2 = `@CharacterName nvarchar(32)` INPUT.
- Result columns (5): `PCID bigint`, `GameAccountID uniqueidentifier`, `WorldID smallint`,
  `RegistrationTime datetime`, `LastPlayEndTime datetime`.
- Filter: `CharacterName = @CharacterName AND CharacterState IN (2,3,4,5)`.

Sample call:
```sql
EXEC dbo.usp_RetrieveCharacterInfo @CharacterName=N'Anastasia';
```
Verified output:
```
PCID GameAccountID                        WorldID RegistrationTime        LastPlayEndTime
162  BA18E574-9C5C-4F51-A637-7E7E9057D860 7801    2020-05-14 18:54:27.497 2026-11-26 21:04:01.730
```

### Same name in BlGame01_RE (not called by the decompiled path)
`procs/BlGame01_RE__usp_RetrieveCharacterInfo.sql`: `@CharacterName nvarchar(32)` →
`pcid bigint, world_id smallint` from `CreatureProperty WHERE name=@CharacterName AND deletion=0`.
Verified: `EXEC dbo.usp_RetrieveCharacterInfo @CharacterName=N'Lynb';` → `93  7801`.

---

## 6. dbo.usp_RetrieveCharacterDetail — LobbyDB_RE

- Decomp: `unknown.c:7503`, `7506` (`FUN_7ff72fbac580` / `sub_0C580`, `LobbyDB.cpp:0x14a`).
- Exact ODBC SQL: `{?=CALL dbo.usp_RetrieveCharacterDetail(?, ?)}`
- Parameters: 1 = return int; 2 = `@PCID bigint` (when lookup key is a PCID);
  3 = `@CharacterName nvarchar(32)` (when lookup key is a name). Exactly one must be non-NULL.
- Result columns (4): `PCID bigint`, `WorldId smallint`, `Level smallint`, `ShowcaseData varbinary(4096)`.
  The daemon binds column 4 as `SQL_C_BINARY` with a 512-byte buffer (truncates longer showcase blobs).

Sample calls (both modes verified):
```sql
EXEC dbo.usp_RetrieveCharacterDetail @PCID=21, @CharacterName=NULL;
EXEC dbo.usp_RetrieveCharacterDetail @PCID=NULL, @CharacterName=N'Anastasia';
```
Verified output (snippet, binary abbreviated):
```
PCID WorldId Level ShowcaseData
21   7801    4     0x25011F006363634E637373647777776364...
162  7801    50    0x2D011F006363634E637373647777776364...
```

---

## 7. dbo.usp_SearchCharacter / dbo.usp_SearchCharacterInWorld — LobbyDB_RE

- Decomp: `unknown.c:7753` (`usp_SearchCharacter`) and `7751` (`usp_SearchCharacterInWorld`)
  in `FUN_7ff72fbacbc0` / `sub_0CBC0`, `LobbyDB.cpp:0x1ea`.
- Exact ODBC SQL:
  - `{?=CALL dbo.usp_SearchCharacter(?, ?, ?, ?)}`
  - `{?=CALL dbo.usp_SearchCharacterInWorld(?, ?, ?, ?, ?)}`
- Parameters: 1 = return int; 2 = `@SearchCount int`; 3 = `@SearchType tinyint`
  (1=first page, 2=next, 3=previous); 4 = `@SearchString nvarchar(32)`;
  5 = `@PagingKey nvarchar(32)` (NULL for type 1); 6 (InWorld only) = `@WorldID smallint`.
- Result columns (6): `PCID bigint`, `WorldID smallint`, `WorldName nvarchar(16)`,
  `Job smallint`, `Level smallint`, `CharacterName nvarchar(32)`.
  `GameWorld` is INNER JOINed, so characters in worlds absent from GameWorld are filtered out.

Sample calls:
```sql
EXEC dbo.usp_SearchCharacter @SearchCount=10, @SearchType=1, @SearchString=N'Anas', @PagingKey=N'';
EXEC dbo.usp_SearchCharacterInWorld @SearchCount=10, @SearchType=1, @SearchString=N'Anas', @PagingKey=N'', @WorldID=7801;
```
Verified output (both):
```
PCID WorldID WorldName         Job Level CharacterName
162  7801    Koldrak's Wrath   5   50    Anastasia
```

---

## 8. dbo.usp_LoadChatSpamFilterString — ManagementDB

- Decomp: `unknown.c:8806`, `8808` (`FUN_7ff72fbae750` / `sub_0E750`, `ManagementDB.cpp:0x19`).
- Exact ODBC SQL (no parentheses): `{?=CALL dbo.usp_LoadChatSpamFilterString}`
- Parameters: 1 = return int only (no input parameters).
- Result columns (2): `FilterStringID int`, `FilterString nvarchar(128)` (daemon buffer 129 wchar).
- Filter: `DeletionTime IS NULL`.

Sample call:
```sql
EXEC dbo.usp_LoadChatSpamFilterString;
```
Verified output:
```
FilterStringID FilterString
-------------- ------------
```
(0 rows in test DB.)

---

## 9. dbo.usp_LoadGameTVSchedule — ManagementDB

- Decomp: `unknown.c:9008`, `9010` (`FUN_7ff72fbaec50` / `sub_04850`, `ManagementDB.cpp:0x87`).
- Exact ODBC SQL (no parentheses): `{?=CALL dbo.usp_LoadGameTVSchedule}`
- Parameters: 1 = return int only.
- Result columns (9): `Url nvarchar(256)`, `StartTime1 datetime`, `EndTime1 datetime`,
  `StartTime2 datetime`, `EndTime2 datetime`, `StartTime3 datetime`, `EndTime3 datetime`,
  `StartTime4 datetime`, `EndTime4 datetime`.

Sample call:
```sql
EXEC dbo.usp_LoadGameTVSchedule;
```
Verified output:
```
Url StartTime1 EndTime1 StartTime2 EndTime2 StartTime3 EndTime3 StartTime4 EndTime4
--- ---------- -------- ---------- -------- ---------- -------- ---------- --------
```
(0 rows in test DB.)
