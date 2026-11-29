# InfoGateDaemon release (reconstructed build)

Drop-in replacement for the production install `D:\service\InfoGateDaemon\bin`
(NCSoft Blade & Soul Information Gate Daemon, x64, service build 0.0.210.232).

## Layout

```
release/
  bin/
    InfoGateDaemon.exe         <- reconstructed C++17 build (see ../src)
    infogated.config.xml       <- BYTE-IDENTICAL copy of the production config
    csauth3.cfg                <- BYTE-IDENTICAL copy of the production GameGuard config
    bsConsole_sv64.dll, XmlReader_sv64.dll, dbghelp.dll, GeoData_sv64.dll,
    ggauth64_53.dll, ncguardserver64.dll, StsMsgSrv64.dll  <- production companion DLLs
    console_launch.exe         <- AllocConsole wrapper (the daemon needs a console)
    start.bat                  <- start.bat [--conf=<dir>]
  config/                      <- place alternate configuration files here
  data/                        <- unused (all data comes from SQL Server)
  log/                         <- daemon writes logs here when pointed at a private config
```

## Run

```bat
cd C:\serverside_re\infogate\release\bin
start.bat                       :: production config (client 12100, internal 22100, manage 32100)
start.bat --conf=<dir>          :: custom config dir (e.g. tests on offset ports)
InfoGateDaemon.exe --version    :: prints the component/version table in any mode
```

The daemon reads `<conf>\infogated.config.xml`, loads the raw ODBC connection string from
`cert`, the game DB DSN from `game-db-dsn-file` and the management DB DSN from
`management-db-dsn-file`; opens the client (12100) and management (32100) listeners; makes
outgoing connections to lobby (`lobby-address:lobby-port`) and ranking
(`ranking-address:ranking-port`); and periodically requests the world-info list. Client
service requests (friend list, character search/detail, guild info, closet, ranking) are
served from the configured SQL Server databases.

See `../analysis/verification.md` for the differential test results and known deviations.

## Safety

The shipped config uses the original absolute `D:\...` paths, so it self-locates only in the
production layout. For local testing use a private config with offset ports (see
`../../tests/`); never point a test instance at the production ports
12100 / 22100 / 32100 / 21802 / 22502. No credentials are stored in this repository.
