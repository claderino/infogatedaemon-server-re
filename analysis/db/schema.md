# InfoGateDaemon — referenced DB schema (read-only survey)

Surveyed with SQLCMD `-E` against `localhost\SQLEXPRESS`. DBs: `LobbyDB_RE`, `BlGame01_RE`, `ManagementDB`.
Sources: `sys.objects`, `sys.procedures`, `sys.parameters`, `sys.sql_modules`, `INFORMATION_SCHEMA.COLUMNS`.
All objects below are `USER_TABLE` in schema `dbo`. Only columns consumed by the nine stored procedures are listed in full for wide tables.

## LobbyDB_RE (lobby DB, "LobbyDB.cpp" / `[lobbydbrep]`)

### dbo.GameAccount (9 columns)
| Column | Type | Nullable |
|---|---|---|
| GameAccountID | uniqueidentifier | no |
| GameAccountName | nvarchar(64) | yes |
| GameAccountRight | tinyint | no |
| RepresentativePCID | bigint | yes |
| RegistrationTime | datetime | no |
| LastLoginTime | datetime | no |
| LastLogoutTime | datetime | yes |
| LastAccessIPv4Address | nchar(15) | yes |
| BotScore | int | no |

### dbo.Character (18 columns)
| Column | Type | Nullable |
|---|---|---|
| PCID | bigint | no |
| GameAccountID | uniqueidentifier | no |
| SlotID | uniqueidentifier | yes |
| WorldID | smallint | no |
| Job | smallint | yes |
| Level | smallint | yes |
| CharacterName | nvarchar(32) | no |
| PureCharacterName | nvarchar(32) | no |
| CharacterRight | tinyint | no |
| CharacterState | tinyint | no |
| RegistrationTime | datetime | no |
| LastStateUpdateTime | datetime | no |
| DeletionDelayTime | datetime | yes |
| LastPlayStartTime | datetime | yes |
| LastPlayEndTime | datetime | yes |
| LastPlayIPv4Address | nchar(15) | yes |
| IsJumpingCharacter | bit | no |
| CreationLevel | smallint | yes |

Active-state filter used by the procs: `CharacterState IN (2,3,4,5)`.

### dbo.GameWorld (12 columns)
| Column | Type | Nullable |
|---|---|---|
| WorldID | smallint | no |
| WorldClusterID | smallint | no |
| WorldName | nvarchar(16) | no |
| WorldType, PlayType | tinyint | no |
| Usable, Enterable, CharacterCreationLimit, CharacterOfNewAccountCreationLimit, BrandNew, Recommendation | bit | no |
| Crowdedness | tinyint | no |

### dbo.CharacterData (2 columns)
| Column | Type | Nullable |
|---|---|---|
| PCID | bigint | no |
| ShowcaseData | varbinary(4096) | no |

## BlGame01_RE (game DB, "GameDB.cpp" / `[gamedb]`)

### dbo.GuildMember (4 columns)
`PCID bigint NOT NULL`, `GuildID bigint NOT NULL`, `Grade tinyint NOT NULL`, `RegistrationTime datetime NOT NULL`.

### dbo.Guild (20 columns)
Relevant: `GuildID bigint NOT NULL`, `Faction tinyint NOT NULL`, `GuildName nvarchar(32) NOT NULL`, `UniformID bigint NULL`, `GuildType tinyint NOT NULL`, `GuildLeaderPCID bigint NOT NULL`, `GuildLevel tinyint NOT NULL`.
Other columns: NotificationMessage nvarchar(120), 4 grade-authority int, RegistrationTime datetime, UniformUpdateLimitTime datetime, PartyBattleFlagBearerPCID bigint, PartyBattleFlagBearerChangeLimitTime datetime, EmblemType tinyint, EmblemID bigint, BanishMemberCount tinyint, BanishMemberCountLastUpdateTime datetime.

### dbo.GuildUniform (93 columns)
Relevant: `UniformID bigint NOT NULL`, `GuildID bigint NOT NULL`, `UniformParam1..UniformParam28 smallint NOT NULL` (28 columns selected by usp_RetrieveCharacterGuildInfoList).
Also present (not selected): `BaseParam1..28`, `UniformRecipeID1..28`, `UniformName nvarchar(64)`, `CraftStartTime/EndTime`, `UniformState tinyint`, `IsFree bit`, `RegistrationTime`, `LastStateUpdateTime`.

### dbo.Closet (10 columns)
| Column | Type | Nullable |
|---|---|---|
| PCID | bigint | no |
| ClosetGroupID | smallint | no |
| ItemInstanceID | bigint | no |
| ItemDataID | int | no |
| Used | bit | no |
| Locked | bit | no |
| LockExpirationTime | bigint | no |
| TimeLimitType | smallint | no |
| TimeLimitExpirationTime | bigint | no |
| ClosetState | tinyint | no |

`usp_LoadCharacterClosetInfoList` filters `PCID = @PCID AND ClosetState = 2`.

### dbo.CreatureProperty (143 columns)
Relevant: `pcid bigint NOT NULL`, `name nvarchar(32) NOT NULL`, `world_id smallint NOT NULL`, `deletion bit NOT NULL`, `faction smallint NOT NULL`, `logout_time bigint NOT NULL`, `game_account_id uniqueidentifier NOT NULL`, `level smallint NOT NULL`, `job smallint NOT NULL`.
Other 134 columns (appearance1..92, stats, currency, quest/property blobs, etc.) are not referenced by these procs.

## ManagementDB ("ManagementDB.cpp" / `[managementdb]`)

### dbo.ChatSpamFilterString (5 columns)
`FilterStringID int NOT NULL`, `FilterString nvarchar(128) NOT NULL`, `RegistrationTime datetime NOT NULL`, `DeletionTime datetime NULL`, `LastExportationTime datetime NULL`.
`usp_LoadChatSpamFilterString` returns rows where `DeletionTime IS NULL`. Test DB currently has 0 such rows.

### dbo.GameTVSchedule (9 columns)
`Url nvarchar(256) NOT NULL`, `StartTime1/EndTime1/.../StartTime4/EndTime4 datetime NULL` (8 datetime columns).
Test DB currently has 0 rows.

## Procedure inventory (location per DB)

| Procedure | LobbyDB_RE | BlGame01_RE | ManagementDB |
|---|---|---|---|
| usp_RetrieveFriendList | yes | – | – |
| usp_RetrieveCharacterInfo | yes | yes | – |
| usp_RetrieveCharacterDetail | yes | – | – |
| usp_SearchCharacter | yes | – | – |
| usp_SearchCharacterInWorld | yes | – | – |
| usp_RetrieveCharacterGuildInfoList | – | yes | – |
| usp_LoadCharacterClosetInfoList | – | yes | – |
| usp_RetrieveOpenGuildRecommendList | – | yes | – |
| usp_LoadChatSpamFilterString | – | – | yes |
| usp_LoadGameTVSchedule | – | – | yes |

Note: `usp_RetrieveCharacterInfo` exists in both LobbyDB_RE and BlGame01_RE with different result shapes; the decompiled call site (`LobbyDB.cpp:0xb4`, line 7274) uses the LobbyDB_RE version. The BlGame01_RE version is included in `procs/` for completeness.

Definitions exported to `procs/<DB>__<proc>.sql`.
