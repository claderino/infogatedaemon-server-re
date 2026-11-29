# InfoGateDaemon — startup / CLI / config / logging reconstruction spec

Read-only investigation. Sources:

- Target: `D:\service\InfoGateDaemon\bin\InfoGateDaemon.exe`, image base `0x7ff72fba0000`.
- Decompilation: `analysis/decomp/unknown.c` (line numbers below are **decomp file lines**); function table `analysis/functions.tsv`; flat image `analysis/mem/image.raw` read through `analysis/readva.py`.
- Production config: `D:\service\InfoGateDaemon\bin\infogated.config.xml`.
- Production startup log: `analysis/prod_startup.log` (first 82 lines are the complete startup; remainder is the 5 s world-info loop).
- Version oracle: `analysis/version_oracle.txt`.
- Sibling framework sources: `C:\serverside_re\lobby\src\BloodLib\Daemon.cpp`, `DaemonConfig.cpp`, `Log.cpp`, `LogFile.cpp`, `XmlReader.h`; `C:\serverside_re\ranking\RankingDaemon\src\BloodLib\*` (same semantics; line numbers in the logs are the *original* source lines).

Log record encoding (sibling `LogFile.cpp:154-179`): `yyyy/mm/dd-hh:mm:ss.mmm,<file-base>,<line>,(<level>),<message...>`, CRLF. The file field is `_wsplitpath_s`-derived basename+extension, which is why decomp literals such as `L"source\\Daemon.cpp"` and `L"source\\DaemonConfig.cpp"` appear as `Daemon.cpp` / `DaemonConfig.cpp` in the log. Level ids (sibling `Log.cpp:50-55`): `0=error, 1=debug, 2=trace, 3=notice`. Every message begins with its own `[tag]` inside the format string.

---

## 1. `--version` output and version resources

### 1.1 Exact output (`analysis/version_oracle.txt`, verified byte-for-byte)

```
Blade&Soul InfoGate Daemon
InfoGateDaemon service 0.0.210.232 / PlatformBinary server 0.0.210.359
packet lobby-infogate 2.0
packet infogate 13.0
packet ranking-infogate 4.0
packet infogate-management 2.0
lib xmlreader 13.0
security cert 6.0
```

### 1.2 Where each value comes from

| Output value | Source in binary | Evidence |
|---|---|---|
| `Blade&Soul InfoGate Daemon` (line 1) | `GetDescription()` vtable slot `+0x20` (also used for the `daemon:` field of the `Starting`/`start`/`stop` records; the `[tag]` is `GetLogTag()` at `+0x10`, and `GetName()` at `+0x18` supplies the `InfoGateDaemon` version string). Wide string at VA `0x7ff72fbefcc8`. | decomp `22858-22859` calls `(*DAT_...+0x20)()` then `wprintf(&DAT_7ff72fc05d58, ...)`; `DAT_7ff72fc05d58` = `L"%s\n"` (image VA `0x7ff72fc05d58`). |
| `InfoGateDaemon` | `GetName()` vtable slot `+0x18`; wide string at VA `0x7ff72fbe53b0`. | decomp `22861-22863`. |
| `service` | literal. | decomp `22863`. |
| `0.0.210.232` (service) | `Daemon::Version()` — read at startup from **PE VS_FIXEDFILEINFO dwFileVersionMS/LS** via `GetFileVersionInfoW` + `VerQueryValueW(L"\\")` (sibling `Daemon.cpp:147-167`), formatted `%d.%d.%d.%d` from HIWORD/LOWORD of MS and LS. | Sibling `Daemon.cpp:127` default `L"0.0.210.472"` is overwritten by `readVersion()`; image VS_FIXEDFILEINFO at VA `0x7ff7300a20c8` below. |
| `0.0.210.359` (PlatformBinary) | **Hard-coded wide literal** `L"0.0.210.359"` at VA `0x7ff72fc05d60`; NOT a PE resource. Also used by the XmlReader version-check failure log. | decomp `22862`, `24765`; literal at image VA `0x7ff72fc05d60`. |
| packet versions `2 / 13 / 4 / 2` | literal `wprintf` calls. | decomp `2908-2911`. |
| `lib xmlreader 13.0` | required XmlReader version const `L"13"` at VA `0x7ff72fbf02c4`; printed as `%s.0`. | decomp `2912`, `24690`; `XmlReader.h:117` `kXmlReaderRequiredVersion = L"13"`. |
| `security cert 6.0` | literal `wprintf(L"security cert %d.0\n", 6)` (truncated in decomp by `halt_baddata()` at `2913-2914`; present in oracle). | `version_oracle.txt:8`; reconstruction `src/BloodLib/Daemon.cpp:413`. |

### 1.3 PE resource fields that must match

`VS_FIXEDFILEINFO` in the dumped image at VA `0x7ff7300a20c8`:

```
dwSignature      = 0xfeef04bd
dwStrucVersion   = 0x00010000
dwFileVersionMS  = 0x00000000     -> HIWORD 0,  LOWORD 0
dwFileVersionLS  = 0x00d200e8     -> HIWORD 210, LOWORD 232
dwProductVersionMS = 0x00000000
dwProductVersionLS = 0x00d200e8   -> 0.0.210.232 as well
dwFileFlagsMask  = 0x0000003f ; dwFileFlags = 0
dwFileOS         = 0x00040004 (VOS__WINDOWS32)
dwFileType       = 0x00000001 (VFT_APP) ; dwFileSubtype = 0
```

**Implementation requirement:** set both `FileVersion` and `ProductVersion` to `0.0.210.232` (`MS=0x00000000, LS=0x00d200e8`). `Version()` must format from `dwFileVersionMS/LS`, not from a hard-coded string. Separately, keep the two constants `0.0.210.359` (PlatformBinary server) and `13` (XmlReader) as literals; they are independent of the PE version resource. A reconstructed build whose resource says anything other than `0.0.210.232` will print a wrong `--version` line 2 and a wrong `Daemon.cpp,483/530` log line.

---

## 2. Exact config option table

### 2.1 Definition table recovered from the image

The binary has a 43-entry `XmlConfigDef[]` at VA `0x7ff72fc16870` (field layout `offset:qword, name:wchar*, type:i32, flags:i32, default:void*, description:wchar*`, 0x28-byte stride; see sibling `XmlReader.h:88-95`). It is iterated by the printer at decomp `24801-24881` (`plVar2 = &DAT_7ff72fc16878`, end guard `0x7ff72fc16f2f`). Decoded entries (offset = byte offset in packed config):

Type codes: `0` = group header, `1` = int (`%d`, log line 141), `4` = bool (`yes`/`no`, log line 144), `5` = IPv4 (`IpToWideString` or `N/A`, log line 148), `6/7` = wide string (`%s` / `N/A`, log line 156), `8` = ANSI string converted with `CP_ACP` (`%s` / `N/A`, log line 164). `flags=1` means required.

| # | XML `name=` | off | type | C type | binary default | shipped XML | PrintAll record (file, line, level, tag, format) |
|---|---|---|---|---|---|---|---|
| H1 | — | -1 | 0 | header | — | `==== path ====` | `DaemonConfig.cpp,132,(debug),[config], ==== %s ====` |
| 1 | `root-path` | 0x00 | 7 | wide string | NULL/empty (required) | `D:\Service\InfoGateDaemon\` | `DaemonConfig.cpp,156,(debug),[config], root-path : %s` |
| 2 | `log-path` | 0x08 | 7 | wide string | NULL/empty (required) | `D:\log\InfoGateDaemon\` | `DaemonConfig.cpp,156,(debug),[config], log-path : %s` |
| H2 | — | -1 | 0 | header | — | `==== certification ====` | `DaemonConfig.cpp,132,(debug),[config], ==== %s ====` |
| 3 | `cert` | 0x20 | 8 | ANSI string | NULL/empty (required) | `D:\service\DBConfig\Infogated.cfg` | `DaemonConfig.cpp,164,(debug),[config], cert : %s` |
| 4 | `game-db-dsn-file` | 0x28 | 8 | ANSI string | NULL/empty (required) | `D:\service\DBConfig\db_dsn.dat` | `DaemonConfig.cpp,164,(debug),[config], game-db-dsn-file : %s` |
| 5 | `management-db-dsn-file` | 0x30 | 8 | ANSI string | NULL/empty | `D:\service\DBConfig\managementd_db_dsn.dat` | `DaemonConfig.cpp,164,(debug),[config], management-db-dsn-file : %s` |
| H3 | — | -1 | 0 | header | — | `==== system configuration ====` | `DaemonConfig.cpp,132,(debug),[config], ==== %s ====` |
| 6 | `server-id` | 0x38 | 1 | int | 0 | 10080 | `DaemonConfig.cpp,141,(debug),[config], server-id : %d` |
| 7 | `worker-thread` | 0x3c | 1 | int | 0 | 0 | `DaemonConfig.cpp,141,(debug),[config], worker-thread : %d` |
| 8 | `dump-type` | 0x40 | 1 | int | **1** | 2 | `DaemonConfig.cpp,141,(debug),[config], dump-type : %d` |
| 9 | `timer-interval` | 0x44 | 1 | int | **500** | 1000 | `DaemonConfig.cpp,141,(debug),[config], timer-interval : %d` |
| 10 | `timer-max-time` | 0x48 | 1 | int | 20 | 20 | `DaemonConfig.cpp,141,(debug),[config], timer-max-time : %d` |
| 11 | `max-lobby-session-count` | 0x4c | 1 | int | 0 | 50000 | `DaemonConfig.cpp,141,(debug),[config], max-lobby-session-count : %d` |
| 12 | `max-ranking-session-count` | 0x50 | 1 | int | 0 | 0 | `DaemonConfig.cpp,141,(debug),[config], max-ranking-session-count : %d` |
| 13 | `max-management-session-count` | 0x54 | 1 | int | 0 | 0 | `DaemonConfig.cpp,141,(debug),[config], max-management-session-count : %d` |
| 14 | `max-client-session-count` | 0x58 | 1 | int | 0 | 200000 | `DaemonConfig.cpp,141,(debug),[config], max-client-session-count : %d` |
| 15 | `client-sesison-hash-count` | 0x5c | 1 | int | 0 | 0 | `DaemonConfig.cpp,141,(debug),[config], client-sesison-hash-count : %d` |
| 16 | `search-character-count` | 0x60 | 1 | int | 50 | 50 | `DaemonConfig.cpp,141,(debug),[config], search-character-count : %d` |
| 17 | `search-character-minimum-search-string-length` | 0x64 | 1 | int | 2 | 2 | `DaemonConfig.cpp,141,(debug),[config], search-character-minimum-search-string-length : %d` |
| 18 | `world-info-request-interval` | 0x68 | 1 | int | 5000 | 5000 | `DaemonConfig.cpp,141,(debug),[config], world-info-request-interval : %d` |
| 19 | `world-id-range-min` | 0x6c | 1 | int | 0 | 1 | `DaemonConfig.cpp,141,(debug),[config], world-id-range-min : %d` |
| 20 | `world-id-range-max` | 0x70 | 1 | int | 0 | 9999 | `DaemonConfig.cpp,141,(debug),[config], world-id-range-max : %d` |
| 21 | `retrieve-character-guild-info-db-timeout` | 0x74 | 1 | int | 10 | 10 | `DaemonConfig.cpp,141,(debug),[config], retrieve-character-guild-info-db-timeout : %d` |
| 22 | `chat-spam-filter-load-interval` | 0x78 | 1 | int | 600000 | 600000 | `DaemonConfig.cpp,141,(debug),[config], chat-spam-filter-load-interval : %d` |
| 23 | `game-tv-schedule-load-interval` | 0x7c | 1 | int | **600000** | 0 (disable) | `DaemonConfig.cpp,141,(debug),[config], game-tv-schedule-load-interval : %d` |
| 24 | `open-guild-recommend-count` | 0x80 | 1 | int | 100 | 100 | `DaemonConfig.cpp,141,(debug),[config], open-guild-recommend-count : %d` |
| 25 | `open-guild-recommend-search-day` | 0x84 | 1 | int | 2 | 2 | `DaemonConfig.cpp,141,(debug),[config], open-guild-recommend-search-day : %d` |
| 26 | `open-guild-recommend-member-limit-count` | 0x88 | 1 | int | 60 (description says 70) | 60 | `DaemonConfig.cpp,141,(debug),[config], open-guild-recommend-member-limit-count : %d` |
| 27 | `open-guild-recommend-load-interval` | 0x8c | 1 | int | 600 | 600 | `DaemonConfig.cpp,141,(debug),[config], open-guild-recommend-load-interval : %d` |
| H4 | — | -1 | 0 | header | — | `==== network configuration ====` | `DaemonConfig.cpp,132,(debug),[config], ==== %s ====` |
| 28 | `internal-port` | 0x90 | 1 | int | 22100 | 22100 | `DaemonConfig.cpp,141,(debug),[config], internal-port : %d` |
| 29 | `lobby-address` | 0x94 | 5 | IPv4 | `127.0.0.1` (wide string at VA `0x7ff72fbe8000`) | 127.0.0.1 | `DaemonConfig.cpp,148,(debug),[config], lobby-address : %s` |
| 30 | `lobby-port` | 0x98 | 1 | int | 21802 | 21802 | `DaemonConfig.cpp,141,(debug),[config], lobby-port : %d` |
| 31 | `ranking-enable` | 0x9c | 4 | bool | **no (0)** | yes | `DaemonConfig.cpp,144,(debug),[config], ranking-enable : yes|no` |
| 32 | `ranking-address` | 0xa0 | 5 | IPv4 | `127.0.0.1` | 127.0.0.1 | `DaemonConfig.cpp,148,(debug),[config], ranking-address : %s` |
| 33 | `ranking-port` | 0xa4 | 1 | int | **12520 (`0x30e8`)** | 22502 | `DaemonConfig.cpp,141,(debug),[config], ranking-port : %d` |
| 34 | `management-enable` | 0xa8 | 4 | bool | **no (0)** | yes | `DaemonConfig.cpp,144,(debug),[config], management-enable : yes|no` |
| 35 | `management-port` | 0xac | 1 | int | 32100 | 32100 | `DaemonConfig.cpp,141,(debug),[config], management-port : %d` |
| 36 | `client-port` | 0xb0 | 1 | int | 12100 | 12100 | `DaemonConfig.cpp,141,(debug),[config], client-port : %d` |
| 37 | `max-idle-time-enable` | 0xb4 | 4 | bool | **yes (1, required)** | yes | `DaemonConfig.cpp,144,(debug),[config], max-idle-time-enable : yes|no` |
| 38 | `disconnect-after-idle-time` | 0xb5 | 4 | bool | **no (0)** | yes | `DaemonConfig.cpp,144,(debug),[config], disconnect-after-idle-time : yes|no` |
| 39 | `max-idle-time` | 0xb8 | 1 | int | **300 (`0x12c`)** | 70 | `DaemonConfig.cpp,141,(debug),[config], max-idle-time : %d` |

**No extra options:** the binary table contains exactly the 39 typed names present in the shipped XML (plus 4 group headers). There is no hidden 40th option. Note the misspelling `client-sesison-hash-count` is in both the XML and the binary — preserve it.

### 2.2 Printer implementation evidence

decomp `24781-24882` is `DaemonConfig::PrintAll()`; key switch:

```
24808: FUN_7ff72fbbf710(1,L"source\\DaemonConfig.cpp",0x84);        // header, "[%s], ==== %s ===="
24813-24817: case 1: uVar4 = 0x8d; ...   // "[%s], %s : %d"
24828-24835: case 4: uVar4 = 0x90; (nonzero ? L"yes" : L"no")   // log 144
24836-24845: case 5: uVar4 = 0x94; (0 ? "N/A" : IpToWideString) // log 148
24846-24854: case 6/7: uVar4 = 0x9c; (null/empty ? "N/A" : wide text) // log 156
24855-24868: case 8: uVar4 = 0xa4; MultiByteToWideChar(CP_ACP,...) // log 164
24875: FUN_7ff72fbbf710(1,L"source\\DaemonConfig.cpp",uVar4);
```

Format literals verified in image: `[%s], ==== %s ====` @ `0x7ff72fc07064`, `[%s], %s : %d` @ `0x7ff72fc0708c`, `[%s], %s : %s` @ `0x7ff72fc07104`, `yes`/`no` @ `0x7ff72fc070e8/0x7ff72fc070f0`, `N/A` @ `0x7ff72fc07118`. The `tag` argument is `L"config"` (`24806`, `24874`). Production log lines 3-45 match this table order and formatting exactly.

### 2.3 Config file resolution / loading

- Filename `L"infogated.config.xml"`; if `PathFileExistsW(L"infogated.config.xml")` fails **or** `daemon->configPath[0]==0`, use the bare name; else `L"%s\\%s"` with `configPath` (decomp `24668-24674`). Default `configPath` is the EXE directory (set by `Daemon::ctor` and `DaemonMain` via `GetModuleFileNameW`/`PathRemoveFileSpecW`/`PathAddBackslashW`, decomp `22873-22876`). `--conf=<dir>` overrides it.
- Loads `XmlReader_sv64.dll`, checks `GetInterfaceVersion()` against `L"13"`, creates `IXmlReader` (`Init(NULL,NULL,0)`) and `IXmlConfigReader`, calls `SetDefinitions(table, 0x2b /* 43 entries */, malloc-compatible allocator, packed-size)` (`24730`: `(**(*plVar11+8))(plVar11,&DAT_7ff72fc16870,0x2b,&LAB_7ff72fbc60b0)`), then `LoadConfig(file, GetLogTag() /* "infogated" */, 0)` (`24732`). Evidence: decomp `24675-24744`, `2950-2953`; sibling `DaemonConfig.cpp:39-148`. **The loader itself does not print; `PrintAll()` is a separate call — see §3.2.**
- Error records (all level 0, tag `[config]`, `DaemonConfig.cpp`): `38 cannot load xml reader library, file: %s`; `42 xml reader check version failed, file: %s, required: %s, loaded: %s, platform binary:%d` (loaded value `L"0.0.210.359"`, required `L"13"`, platform arg `0`); `48 xml reader library initialize failed.`; `58 cannot create xml config, file: %s`; `64 xml config library initialize failed, file: %s, error: %s`; `73 cannot load config, file: %s, error: %s`. Each is followed by `Sleep(5000)` and failure. (decomp `24677-24775`; sibling `DaemonConfig.cpp:53-139`.)

---

## 3. Exact startup log sequence (Daemon.cpp,483 → 530)

### 3.1 Verbatim production sequence (`prod_startup.log:1-82`)

```
2026/11/29-10:34:39.456,Daemon.cpp,483,(debug),[infogated], Starting, daemon: Blade&Soul InfoGate Daemon, version: 0.0.210.232, desc: Blade&Soul InfoGate Daemon
2026/11/29-10:34:39.456,Daemon.cpp,484,(debug),[infogated], Network Configuration, daemon: Blade&Soul InfoGate Daemon, hostname: WIN-TCL813L8OKK, public: 0.0.0.0, internal: 172.17.86.194
2026/11/29-10:34:39.456,DaemonConfig.cpp,132,(debug),[config], ==== path ====
2026/11/29-10:34:39.456,DaemonConfig.cpp,156,(debug),[config], root-path : D:\Service\InfoGateDaemon\
2026/11/29-10:34:39.456,DaemonConfig.cpp,156,(debug),[config], log-path : D:\log\InfoGateDaemon\
2026/11/29-10:34:39.456,DaemonConfig.cpp,132,(debug),[config], ==== certification ====
2026/11/29-10:34:39.456,DaemonConfig.cpp,164,(debug),[config], cert : D:\service\DBConfig\Infogated.cfg
2026/11/29-10:34:39.456,DaemonConfig.cpp,164,(debug),[config], game-db-dsn-file : D:\service\DBConfig\db_dsn.dat
2026/11/29-10:34:39.456,DaemonConfig.cpp,164,(debug),[config], management-db-dsn-file : D:\service\DBConfig\managementd_db_dsn.dat
2026/11/29-10:34:39.456,DaemonConfig.cpp,132,(debug),[config], ==== system configuration ====
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], server-id : 10080
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], worker-thread : 0
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], dump-type : 2
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], timer-interval : 1000
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], timer-max-time : 20
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], max-lobby-session-count : 50000
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], max-ranking-session-count : 0
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], max-management-session-count : 0
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], max-client-session-count : 200000
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], client-sesison-hash-count : 0
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], search-character-count : 50
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], search-character-minimum-search-string-length : 2
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], world-info-request-interval : 5000
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], world-id-range-min : 1
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], world-id-range-max : 9999
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], retrieve-character-guild-info-db-timeout : 10
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], chat-spam-filter-load-interval : 600000
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], game-tv-schedule-load-interval : 0
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], open-guild-recommend-count : 100
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], open-guild-recommend-search-day : 2
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], open-guild-recommend-member-limit-count : 60
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], open-guild-recommend-load-interval : 600
2026/11/29-10:34:39.456,DaemonConfig.cpp,132,(debug),[config], ==== network configuration ====
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], internal-port : 22100
2026/11/29-10:34:39.456,DaemonConfig.cpp,148,(debug),[config], lobby-address : 127.0.0.1
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], lobby-port : 21802
2026/11/29-10:34:39.456,DaemonConfig.cpp,144,(debug),[config], ranking-enable : yes
2026/11/29-10:34:39.456,DaemonConfig.cpp,148,(debug),[config], ranking-address : 127.0.0.1
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], ranking-port : 22502
2026/11/29-10:34:39.456,DaemonConfig.cpp,144,(debug),[config], management-enable : yes
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], management-port : 32100
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], client-port : 12100
2026/11/29-10:34:39.456,DaemonConfig.cpp,144,(debug),[config], max-idle-time-enable : yes
2026/11/29-10:34:39.456,DaemonConfig.cpp,144,(debug),[config], disconnect-after-idle-time : yes
2026/11/29-10:34:39.456,DaemonConfig.cpp,141,(debug),[config], max-idle-time : 70
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,349,(notice),[infogate], initialize Lobby db rep ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,385,(notice),[infogate], initialize game db id ok, clusterId:7801, dbId;3
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,389,(notice),[infogate], initialize all game db ok, count:1
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,436,(notice),[infogate], initialize management db ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,450,(notice),[infogate], initialize user-session-manager ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,460,(notice),[infogate], initialize world info requestor ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,479,(notice),[infogate], initialize chat spam filter manager ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,489,(notice),[infogate], initialize chat spam filter loader ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,499,(notice),[infogate], initialize game tv schedule manager ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,509,(notice),[infogate], initialize game tv schedule loader ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,519,(notice),[infogate], initialize open guild recommend manager ok
2026/11/29-10:34:39.458,InfoGateDaemon.cpp,529,(notice),[infogate], initialize open guild recommend loader ok
2026/11/29-10:34:40.461,InfoGateDaemon.cpp,572,(notice),[infogate], setup ranking port ok
2026/11/29-10:34:40.461,InfoGateDaemon.cpp,595,(notice),[infogate], setup lobby port ok
2026/11/29-10:34:40.463,InfoGateDaemon.cpp,619,(notice),[infogate], setup management port ok
2026/11/29-10:34:40.696,InfoGateDaemon.cpp,647,(notice),[infogate], setup client port ok
2026/11/29-10:34:40.696,IdleWatcher.cpp,70,(debug),[idlewatcher], idle state table created, port: 2, max count: 200001, max idle time: 70
2026/11/29-10:34:40.696,InfoGateDaemon.cpp,659,(notice),[infogate], setup network max-idle-time ok
2026/11/29-10:34:40.696,InfoGateDaemon.cpp,663,(notice),[infogate], init network ok
2026/11/29-10:34:40.696,Port.cpp,648,(debug),[session], created, port-id:3, session-id:300000001, session:00000000690C0000
2026/11/29-10:34:40.696,RankingChannel.cpp,100,(debug),[ranking], connected, session-id:0x300000001
2026/11/29-10:34:40.696,RankingChannel.cpp,146,(debug),[ranking], send hello req ok, session-id:0x300000001
2026/11/29-10:34:40.696,Session.cpp,431,(debug),[session], connect to, port id: 3, id:300000001, this:00000000690C0000, ip:127.0.0.1, port:22502
2026/11/29-10:34:40.697,IdleWatcher.cpp,226,(debug),[idlewatcher], idle watcher start
2026/11/29-10:34:40.697,RankingList.cpp,442,(error),[ranking-list-manager], DecomposeHelloOk, invalid contents info count, 
2026/11/29-10:34:40.697,RankingInfoGatePacketHandler.cpp,37,(debug),[ranking], handle hello ok ok, session-id:0x300000001
2026/11/29-10:34:40.697,InfoGateDaemon.cpp,706,(notice),[infogate], start ranking port ok
2026/11/29-10:34:40.697,Port.cpp,648,(debug),[session], created, port-id:1, session-id:100000001, session:0000000069110000
2026/11/29-10:34:40.697,LobbyChannel.cpp,71,(debug),[lobby], connected, session-id:0x100000001
2026/11/29-10:34:40.697,LobbyChannel.cpp,116,(debug),[lobby], send hello req ok, session-id:0x100000001
2026/11/29-10:34:40.697,Session.cpp,431,(debug),[session], connect to, port id: 1, id:100000001, this:0000000069110000, ip:127.0.0.1, port:21802
2026/11/29-10:34:40.698,LobbyInfoGatePacketHandler.cpp,78,(debug),[lobby] handle hello-ok, decompose world info ok, worldId:7801, worldClusterId:7801, usable:1
2026/11/29-10:34:40.698,GameDB.cpp,153,(notice),[gamedb] set db id by world id, added world, id:7801, dbId:3
2026/11/29-10:34:40.698,LobbyInfoGatePacketHandler.cpp,102,(debug),[lobby], handle hello-ok ok, session-id:0x100000001
2026/11/29-10:34:40.698,InfoGateDaemon.cpp,745,(notice),[infogate], start lobby port ok
2026/11/29-10:34:40.802,InfoGateDaemon.cpp,817,(notice),[infogate], start ok
2026/11/29-10:34:40.802,Daemon.cpp,530,(debug),[infogated], start, daemon: Blade&Soul InfoGate Daemon, version: 0.0.210.232, loading time: 1391
```

### 3.2 De-compiled record sources (exact format strings)

All are `FUN_7ff72fbbf710(level, file, line, format, ...)` (decomp `20478-20495`, the binary `LogWrite`). Levels: `1=debug`, `3=notice`, `0=error`.

| Log record | decomp evidence | exact format |
|---|---|---|
| `Daemon.cpp,483,(debug),[infogated]` | `23283-23285`, `L"source\\Daemon.cpp",0x1e3` | `[%s], Starting, daemon: %s, version: %s, desc: %s` |
| `Daemon.cpp,484,(debug),[infogated]` | `23291-23293`, `0x1e4` | `[%s], Network Configuration, daemon: %s, hostname: %s, public: %s, internal: %s` |
| `InfoGateDaemon.cpp,349,(notice),[infogate]` | `3128`, `0x15d` | `[infogate], initialize Lobby db rep ok` |
| `InfoGateDaemon.cpp,385,(notice),[infogate]` | `3177`, `0x181` (format recovered from image VA `0x7ff72fbf0738`) | `[infogate], initialize game db id ok, clusterId:%d, dbId;%d` — **literal semicolon** after `dbId` |
| `InfoGateDaemon.cpp,389,(notice),[infogate]` | `3183-3184`, `0x185` | `[infogate], initialize all game db ok, count:%d` |
| `InfoGateDaemon.cpp,436,(notice),[infogate]` | `3228`, `0x1b4` | `[infogate], initialize management db ok` |
| `InfoGateDaemon.cpp,450,(notice),[infogate]` | `3258-3259`, `0x1c2` | `[infogate], initialize user-session-manager ok` |
| `InfoGateDaemon.cpp,460,(notice),[infogate]` | `3291-3292`, `0x1cc` | `[infogate], initialize world info requestor ok` |
| `InfoGateDaemon.cpp,479,(notice),[infogate]` | `3326-3327`, `0x1df` | `[infogate], initialize chat spam filter manager ok` |
| `InfoGateDaemon.cpp,489,(notice),[infogate]` | `3359-3360`, `0x1e9` | `[infogate], initialize chat spam filter loader ok` |
| `InfoGateDaemon.cpp,499,(notice),[infogate]` | `3379-3380`, literal `499` | `[infogate], initialize game tv schedule manager ok` |
| `InfoGateDaemon.cpp,509,(notice),[infogate]` | `3412-3413`, `0x1fd` | `[infogate], initialize game tv schedule loader ok` |
| `InfoGateDaemon.cpp,519,(notice),[infogate]` | `3432-3433`, `0x207` | `[infogate], initialize open guild recommend manager ok` |
| `InfoGateDaemon.cpp,529,(notice),[infogate]` | `3458-3459`, `0x211` | `[infogate], initialize open guild recommend loader ok` |
| `InfoGateDaemon.cpp,572,(notice),[infogate]` | `3541`, `0x23c` | `[infogate], setup ranking port ok` |
| `InfoGateDaemon.cpp,595,(notice),[infogate]` | `3573`, `0x253` | `[infogate], setup lobby port ok` |
| `InfoGateDaemon.cpp,619,(notice),[infogate]` | `3600`, `0x26b` | `[infogate], setup management port ok` (fail form has a trailing `.`: `setup management port fail.`, `3596`) |
| `InfoGateDaemon.cpp,647,(notice),[infogate]` | `3625`, `0x287` | `[infogate], setup client port ok` |
| `IdleWatcher.cpp,70,(debug),[idlewatcher]` | `28358-28360`, `0x46` | `[idlewatcher], idle state table created, port: %d, max count: %d, max idle time: %d` |
| `InfoGateDaemon.cpp,659,(notice),[infogate]` | `3636-3637`, `0x293` | `[infogate], setup network max-idle-time ok` |
| `InfoGateDaemon.cpp,663,(notice),[infogate]` | `3639`, `0x297` | `[infogate], init network ok` |
| `InfoGateDaemon.cpp,706,(notice),[infogate]` | `3695`, `0x2c2` | `[infogate], start ranking port ok` |
| `InfoGateDaemon.cpp,745,(notice),[infogate]` | `3724`, `0x2e9` | `[infogate], start lobby port ok` |
| `InfoGateDaemon.cpp,817,(notice),[infogate]` | `3763`, `0x331` | `[infogate], start ok` |
| `Daemon.cpp,530,(debug),[infogated]` | `23382-23384`, `0x212` | `[%s], start, daemon: %s, version: %s, loading time: %I64d` |

Sibling `Daemon.cpp:295-356` confirms the control flow: `initLog()` → `selectNetworkAddresses()` → records 483/484 → `initialize()` → timer queue (`timer-interval`, `timer-max-time`) → `DelayedRelease(1000,10000)` → `Network::Initialize(worker-thread)` → `initNetwork()` → `onStart()` → state 4 → record 530 → pipe console/perf counters → `timerLoop()`. Important ordering detail: `initLog()` loads the XML into the packed config (`decomp 2950-2953`, `FUN_7ff72fbc5ce0`) but **does not print it**; `PrintAll()` (`FUN_7ff72fbc60d0`) is called at decomp `3079`, i.e. inside `initialize()` after records 483/484, and again on reload at `3936`. That is exactly why the production log shows config lines 3-45 between `Daemon.cpp,484` and `InfoGateDaemon.cpp,349`.

Failure records in the same window (level 0 unless noted), from decomp/sibling:

- `Daemon.cpp,487` `[%s], log initialize failed, daemon: %s` (sibling 0x1e7; decomp `23275-23276`).
- `Daemon.cpp,494` `[%s], initialize error, daemon: %s` (decomp `23298-23299`, `0x1ee`).
- `Daemon.cpp,515` `[%s], network initialize error, daemon: %s` (sibling 0x203; both `Network::Initialize` failure and `initNetwork()` failure).
- `Daemon.cpp,522` `[%s], onStart fail, daemon: %s` (decomp `23354-23355`, `0x20a`).
- `InfoGateDaemon.cpp` init failures use the `pwVar15`/`uVar14` pairs at `3124-3469` (e.g. `0x15a initialize lobby db rep fail`, `0x1a2 cannot load management db dsn, error:%d`, `0x1b1 initialize management db fail`, `0x1bf initialize user-session-manager fail`, `0x1c9 initialize world info requestor fail`, `0x1d3 initialize ranking list manager fail`, `0x1dc initialize chat spam filter manager fail`, `0x1e6 initialize chat spam filter loader fail`, `0x1f0 initialize game tv schedule manager fail`, `0x1fa initialize game tv schedule loader fail`, `0x204 initialize open guild recommend manager fail`, `0x20e initialize open guild recommend loader fail`).

---

## 4. CLI semantics vs sibling `blood::DaemonMain`

Binary entry = decomp `FUN_7ff72fbc2fd0` (`sub_22FD0`, lines `22802-22941`). Sibling = `lobby/src/BloodLib/Daemon.cpp:407-479` (ranking identical).

| Option | Binary behaviour | Sibling behaviour | Difference |
|---|---|---|---|
| `--version` | First pass over **all** argv (`22854-22872`), case-insensitive `_wcsicmp`. Emits the 8 lines via `wprintf`, then `exit(0)`. Never opens console, never loads config. | Same (`Daemon.cpp:435-443`) but calls virtual `PrintVersion()` then `exit(0)`. | None semantically; binary's `PrintVersion()` is `FUN_7ff72fba5400` (`2905-2914`) and is non-virtual in the reconstruction sense. |
| default config path | `GetModuleFileNameW` → `PathRemoveFileSpecW` → `PathAddBackslashW` → `SetConfigPath` (`22873-22876`). | Same (`444-448`). | None. |
| run mode default | `g_runMode = GetConsoleWindow() ? 2 : 0` (`22877-22883`). Args parsed **only if** a console window exists. | Same (`449-450`). | None. |
| `--help` | `FUN_7ff72fbc2d70` prints usage and itself calls `exit(1)` (`22722-22740`); main then returns unreachable. | `PrintUsage()` prints and returns; `DaemonMain` returns 1 (`407-423`, `452-454`). | Behaviour equal (exit code 1), structural difference: binary exits inside printer. |
| `--text` | sets run mode 1 (`22895-22898`). | same (`455-456`). | None. |
| `--window` | sets run mode 2 (`22900-22903`). | same (`457-458`). | None. |
| `--window-exitcmd` | **Listed in usage text (`22729-22730`) but NOT handled by parser** — falls through to `--conf` check, then to usage+exit(1). | Also listed in usage but not parsed (`413-416`, parser `451-472`). | None, but flag is a no-op/advertised-only; do not implement. |
| `--install [postfix] [confdir]` | `FUN_7ff72fbd2270(argv[i+1], argv[i+2])` then `exit(0)`; guarded by `iVar7 < argc` where `iVar7=i+2`, i.e. second arg passed only when `argc > i+2` (`22905-22912`). | `InstallService(daemon, i+1<argc?argv[i+1]:NULL, i+2<argc?argv[i+2]:NULL)`, returns 0 (`459-462`). | Binary passes no daemon argument (uses global) and reads `argv[i+1]` unconditionally (NULL at `argv[argc]`); effective result identical. |
| `--uninstall [postfix]` | `FUN_7ff72fbd24f0(argv[i+1])` then `exit(0)` (`22913-22920`). | `UninstallService(daemon, i+1<argc?...:NULL)` (`463-465`). | Same effective behaviour; no arity guard in binary (relies on `argv[argc]==NULL`). |
| `--conf=<path>` | `_wcsnicmp(argv[i], L"--conf", 6)==0`; `SetConfigPath(argv[i] + 2 + 6*2)` = `argv[i]+7` (`22921-22929`). Matches only `--conf...` prefix, without requiring `=`. | Same (`466-467`, `argv[i]+7`). | None. Note `--configFoo` would also be accepted by the 6-char prefix check. |
| unknown option | usage + exit(1) (`22922-22926`). | usage + return 1 (`468-470`). | Same observable code. |
| start call | `FUN_7ff72fbc3620(console, g_runMode != 0)` (`22938-22939`); inside `23084-23097`, `param_2==0` → service wrapper (`FUN_7ff72fbc4340`), else `run()` directly. | `Daemon_Start(console, g_runMode == 0)` → `start(console, asService)` (`474-476`). | Same semantics (binary's second arg means "interactive"). Console failures print `[%s], cannot open console, daemon: %s` (`23103`, `0x143`) / `[%s], cannot start, daemon: %s` (`23093`). |
| exit | after start returns, `AlertSender_Shutdown()` (sibling `477`) then `ok ? 0 : 1`. | same. | None. |

---

## 5. Network setup details

Config-driven ports (decomp `FUN_7ff72fba61f0`, `3485-3647`, `initNetwork()`):

- `FUN_7ff72fbc7f70(config->workerThread @ +0x3c)` → `Network::Initialize` (`3501`).
- Ranking: enabled when `config+0x9c` true; session count arg = `max-ranking-session-count(+0x50) < 1 ? 0 : count+1` (`3529-3536`); `FUN_7ff72fbc83a0(3, 0, 2, ...)` → port id **3**, address from `+0x94` (`ranking-address`), port `+0xa4` (`ranking-port`) used later in `connect to`.
- Lobby: always set up; count = `max-lobby-session-count(+0x4c) < 1 ? 0 : count+1` → **50001** in production; `FUN_7ff72fbc83a0(1, 0, 2, ...)` → port id **1**, address `+0x94`, port `+0x98` = 21802.
- Management: only if `config+0xa8` true; `FUN_7ff72fbc83a0(4, *(u16*)(+0xac), 2, ...)` → port id **4**, port `+0xac` = 32100; count from `+0x54` (0 → 0).
- Client: `FUN_7ff72fbc83a0(2, *(u16*)(+0xb0), 0, ...)` → port id **2**, port `+0xb0` = 12100; count from `+0x58` → **200001**.
- Idle watcher: created only when `max-idle-time-enable (+0xb4)` true; call `FUN_7ff72fbc87e0(disconnect-after-idle-time (+0xb5), max-idle-time (+0xb8))` (`3626-3637`). Record `IdleWatcher.cpp,70` prints `port: 2, max count: 200001, max idle time: 70`. `FUN_7ff72fbcb2f0` (`28330-28362`) allocates `(count/4)+0x20` bytes and stores threshold `maxIdleTime*1000` ms; `FUN_7ff72fbcb610` (`28447-28470`) logs `IdleWatcher.cpp,226 [idlewatcher], idle watcher start` and runs with a 5000 ms wait. Idle close record: `IdleWatcher.cpp,181 (0xb5) [idlewatcher], close idle session, id: 0x%I64X, last recv: %I64d, current: %I64d` (`28420-28428`; tag/format at image VA `0x7ff72fc0849e`).
- `internal-port` (22100) is present in the typed config (`+0x90`) but is not used as one of the four `setup ... port` listener calls above.

`onStart()` (`FUN_7ff72fba6670`, `3651-3788`): opens ranking port 3 then `FUN_7ff72fbc2a20(port,3,ranking-address,ranking-port)` and sends hello; waits up to **5000 ms** for hello (`3684-3689`); then lobby port 1 analogously (`3697-3724`), starts the world-info requestor timer if `world-info-request-interval > 0`, chat-spam-filter loader if interval > 0 and management enabled, then client port 2 (`3761-3764`). Session records come from:

- `Port.cpp,648 (0x288)` `[session], created, port-id:%u, session-id:%I64x, session:%p` (format at image VA `0x7ff72fc08986`).
- `Session.cpp,431 (0x1af)` `[session], connect to, port id: %u, id:%I64x, this:%p, ip:%s, port:%d` (image VA `0x7ff72fc03c16`).
- `RankingChannel.cpp,100/146`, `LobbyChannel.cpp,71/116` connected / send hello req ok, format `0x%I64X` session ids.
- Hello-ok handlers: `RankingInfoGatePacketHandler.cpp,37`, `LobbyInfoGatePacketHandler.cpp,78/102`.

Network addresses from record 484: `hostname: WIN-TCL813L8OKK, public: 0.0.0.0, internal: 172.17.86.194`, produced by sibling `selectNetworkAddresses()` (`Daemon.cpp:213-266`: skip loopback/multicast/169.254, prefer 10./172.16-31./192.168., set public to 0 when a private address exists).

---

## 6. Teardown / shutdown records

`Daemon::run()` tail (decomp `23399-23440`; sibling `Daemon.cpp:357-369`):

```
23399: LogWrite(1, "source\\Daemon.cpp", 0x21a,
                L"[%s], stop, daemon: %s, version: %s", GetLogTag(), GetDescription(), Version());
23404: console->Print(1, L"[%s], stopping, daemon: %s, version: %s", ...);
       SetState(2); StopPerfCounters(); StopPipeConsole(); shutdown();
       Network::Instance()->Finalize();
       delayedRelease->FlushAll(); delete timers; TheLog()->FlushAndStop();
       SetState(1); application[0]=1;
```

Exact records:

| Record | Level | Tag | Format |
|---|---|---|---|
| `Daemon.cpp,538` | debug | `[infogated]` (GetLogTag) | `[%s], stop, daemon: %s, version: %s` — daemon field uses **GetDescription()**, version from PE resource |
| console only | debug | `[infogated]` | `[%s], stopping, daemon: %s, version: %s` (Console::Print, not file log) |

`InfoGateDaemon::shutdown()` (`FUN_7ff72fba6a60`, decomp `3794-3915`) closes ports 3, 4, 2, 1 (`FUN_7ff72fbc8750` at `3802-3808`), tears down user-session-manager, world-info requestor, chat-spam-filter manager/loader, game-tv manager/loader, open-guild manager/loader, ranking list manager, DB maps, and finally:

```
3914: FUN_7ff72fbbf710(3, L"InfoGateDaemon.cpp", 0x373, L"[infogate], shutdown ok");
```

i.e. `InfoGateDaemon.cpp,883,(notice),[infogate], shutdown ok`.

Sub-record "stopped" lines emitted inside shutdown (all level `1=debug`):

| File, line | Tag / format | evidence |
|---|---|---|
| `LobbyChannel.cpp,185 (0xb9)` | `[lobby-world-info-requestor], stopped, uptime:%I64d` | `3819-3821` |
| `ChatSpamFilter.cpp,311 (0x137)` | `[chat-spam-filter-loader], stopped, uptime:%I64d` | `3843-3845` |
| `GameTVSchedule.cpp,228 (0xe4)` | `[game-tv-schedule-loader], stopped, uptime:%I64d` | `3867-3869` |
| `OpenGuildRecommend.cpp,65 (0x41)` | `[open-guild-recommend-loader], stopped, uptime:%I64d` | `3891-3893` |

`uptime` = `GetTickCount64() - daemon.baseTick` (decomp `3818`, `3842`, etc.). Other frame records: reload `InfoGateDaemon.cpp,890 (0x37a) [infogate], reload ok` (`3938`); reload failure `Daemon.cpp,362 (0x16a) [%s], reload failed; not running` (`23125`); cooldown failure `Daemon.cpp,399 [%s], cooldown failed; not running` (`23172`).

Neither `prod_startup.log` nor `prod_busy.log` contains a shutdown (the process was not stopped during capture), so the shutdown records above are derived from the decompilation, not observed.

---

## 7. Implementation checklist (verbatim-critical items)

1. `--version`: exactly 8 lines as in §1.1; `0.0.210.232` must come from `VS_FIXEDFILEINFO.dwFileVersionMS/LS`; `0.0.210.359`, `13`, packet versions 2/13/4/2, cert 6 are literals.
2. Config: 43 definition entries (39 options + 4 headers) in the order/defaults/types of §2.1; log lines 132/141/144/148/156/164 with `[config]` tag and exact `%d`/`yes|no`/dotted-IP/`%s` rendering, including "N/A" for null/empty and `yes`/`no` lowercase. Keep typo `client-sesison-hash-count`.
3. Startup record order and formats: §3, including the semicolon in `dbId;%d`, the missing comma in `[lobby] handle hello-ok...`, and the trailing period in `setup management port fail.`
4. CLI: parse args only when `GetConsoleWindow()!=NULL`; `--version` is the sole pre-console option; `--conf=<path>` = `argv[i]+7`; `--window-exitcmd` is advertised but unhandled.
5. Network: port ids 1=lobby, 2=client, 3=ranking, 4=management; session table sizes = configured max + 1; idle table for port 2 only; 5000 ms hello wait; `network initialize` worker count = `worker-thread`.
6. Teardown: `Daemon.cpp,538` stop (debug) + console `stopping`, loader `stopped, uptime` debug lines, `InfoGateDaemon.cpp,883` shutdown ok (notice), then log flush/stop.
