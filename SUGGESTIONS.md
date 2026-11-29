# SUGGESTIONS — general techniques from the InfoGateDaemon reconstruction

Reuse the *techniques* below for any sibling NCSoft Blade & Soul daemon in
`D:\service\<Module>\bin`; re-derive the module-specific values.

---

## 1. Before opening a decompiler

- **Check binary identity first** (`Get-FileHash D:\service\<Mod>\bin\*.exe` across siblings).
  A byte-identical EXE means you can copy a sibling's whole tree (fix include paths and
  re-verify every claim). InfoGate was unique, but its framework was not.
- **Pick the right framework by feature, not by name.** `cachegate/src/BloodLib` has both
  listen ports and outgoing sessions; `ranking/.../BloodLib` has the ODBC pool; `lobby` has
  peer connectors. Copy one, adjust `SOURCE_FILE`/log helpers, and build before writing
  application code — a broken framework wastes hours later.
- **Production logs are the cheapest oracle.** Copy a few hourly files from
  `D:\log\<Module>\` read-only *before* deep RE. They give the exact config `PrintAll`
  order, original file/line/level/tag strings, which commands are actually used, and the
  periodic timers. `prod_busy.log` told us which client handlers mattered (friend list,
  closet, guild info, search) before we ever looked at a handler table.

## 2. Safe black-box oracle

- Work from a **private copy** in `<module>\analysis\oracle_bin`, never from `D:\service`.
  Rewrite the config: root/log paths into the private dir, `worker-thread=1`,
  `dump-type=0`, every port offset by ~1000, cert/DSN to `*_RE` test DBs with
  Driver 17 + `Trusted_Connection=yes` (no credentials in git).
- **Fake peers must hold the socket open.** Ignore `socket.timeout` and keep looping;
  a peer that closes after one reply makes the daemon reconnect every 5 s and pollutes
  the log with `Session.cpp` noise. `tests/fake_peer.py` is reusable verbatim.
- Start daemons with `Start-Process -WindowStyle Hidden -RedirectStandardOutput/Error`.
  A plain `& exe` from this harness has no console, so the original silently takes
  service mode and exits. `--version` is the only option parsed before console creation.
- **Check who owns a port before using it.** `Get-NetTCPConnection -State Listen`.
  We collided with another agent's test daemon on a "free" port; use a distinctive offset.
- **Kill test processes by `ExecutablePath`, never by name substring.** `*infogate*`
  also matches `D:\service\InfoGateDaemon\bin\...` — we killed production once this way.
  Filter `ExecutablePath -like 'C:\serverside_re\*'`, then restart production immediately.

## 3. Unpacking and command tables

- Packed exes have `.text` raw size 0 and `.bns0/.bns1` sections. Dump a **running private
  copy** read-only (`OpenProcess(VM_READ|QUERY_INFORMATION)` + `ReadProcessMemory`,
  `analysis/dump_process.py`) and rebuild a PE with all section raw data = memory pages.
- Ghidra headless: retarget a sibling's `run_ghidra.ps1`, `ApplyNames.java`,
  `ExportDecomp.java`; set `JAVA_HOME` to `_tools/jdk25`. 1215 functions took minutes.
- **Command tables are runtime-populated.** Scan the dumped image for qword pointers to
  decompiled handler RVAs; the cluster address is the table, and the dispatcher decomp
  reveals the stride and cmd derivation. This binary used direct `cmd*stride` (8 for
  client/lobby/ranking, 0x10 with flag bytes for management) — siblings used different
  formulas, so always derive it.
- `analysis/readva.py <hexVA> [len]` (print bytes at a VA from `image.raw`) is the fastest
  way to read format strings, vtables and embedded constants found in decompilation.

## 4. Logging fidelity (the biggest time saver)

- Preserve the original `__FILE__` base name, line, level, tag and full wide format verbatim
  in every log call; normalized log diffs then become a precise oracle.
- **LogWrite varargs trap:** in this framework `LogWrite(level,file,line,fmt,tag,func,...)`
  builds its va_list at `&tag`. For a format beginning `[%s]`, the tag consumes that slot and
  the *first real field lands in the declared `func` slot* — passing a function-name string
  there shifts every later `%d`/`%I64X` into garbage. Either pass `(tag, realArg1, ...)` with
  casts, or add a tag-only helper (`LogWriteT` in `src/BloodLib/Log.cpp`) that starts the
  va_list after `tag`. Formats without `[%s]` do consume two metadata varargs.
- `%I64d`/`%I64X` need a 64-bit argument on x64; passing an `int` prints pointer garbage.
- `PrintAll` must be called **after** the log media are registered, and (here) inside
  `initialize()`, not `initLog()` — the original emits `Daemon.cpp,483/484` first.

## 5. Wire protocol / packets

- Framing is `[u16 size incl. itself][u16 cmd][fields...]`, max 4000, LE. `Q`/`c` are u8
  in this field mini-language (but `Q` was u16 in the *reply* formats — check both).
- `Packet_GetCommand` reads `buffer->fields[0..1]`; a received body starts at `Fields()`,
  is `size-2` bytes long, and `Packet_Decompose` also starts at `Fields()`. Starting the
  cursor at `Fields()+2` silently parses version 0 from a valid hello.
- **Check SendFmt arity against its format.** `SendFmt(s,"hb",2,0)` crashed because `b`
  needs (pointer, length). Prefer a minimal valid format (`hh`) until the real blob is known.
- For runtime-composed replies with many rows, build a format string plus a vector of
  8-byte slots and call `Session::SendPacket(s, fmt, va_list)` with a va_list pointing at
  the slot array. This reproduces the original's `C...;` repeat formats without huge
  switch statements (`SendSlots` in `src/InfoGate/Handlers.cpp`).
- Never hand-type multi-field hex. Build packets with `struct.pack('<HH...')` in Python
  probes and with format strings in C++; wrong lengths silently get dropped or close the
  session.

## 6. ODBC details that cost time

- `{?=CALL dbo.usp_X(?,...)}` binds ordinal **1** as `SQL_RETURN_VALUE`/`SQL_C_LONG`;
  forgetting it yields SQLSTATE 07002.
- `uniqueidentifier` params must be bound `SQL_C_GUID`/`SQL_GUID`; use `IIDFromString` on a
  **braced** GUID string. Unused slots are `SQL_NULL_DATA`.
- `bigint` slots must be bound `SQL_C_SBIGINT`/`SQL_BIGINT`; nvarchar gives error 8114 or
  "invalid parameter". Driver 17 rejects nvarchar passed to either type.
- DSN `.dat` layout: `u32 total, u32 count, u32 id, u32 (strlen-1)`, string at byte 16.
  A wrong header offset truncated `BlGame01` to `BlGam` and `ManagementDB` to `Managemen`.
- Read-only verification: `sqlcmd -S localhost\SQLEXPRESS -E -d <db>` with `EXEC` of
  SELECT-only procs; copy results into `analysis/db/procs.md`.

## 7. Crypto: what worked and what did not

- **Recover the key before guessing padding.** Two 128-byte blobs were a 1024-bit `(N,d)`
  pair, not two primes; `pow(pow(m,65537,N),d,N)==m` proved it. Miller–Rabin on the blobs
  showed they were composite, which was the tell.
- Fixed OAEP label = 16 zero bytes (`DAT_...` in .data), MGF1 = RIPEMD-128(seed ||
  little-endian counter), 64 compression steps (RIPEMD-**128**, not the 160 variant —
  using 80 steps fails all test vectors). Validate any hash implementation against
  official vectors before blaming the padding.
- Enc-code framing: plain header `h & 0x3fff` bytes; encrypted `(code<<12)|(words)` with
  4 bits code + 12 bits length-in-4-byte-words. Codes 4/5 handshake, 8/9/10/11 session.
- Direct injection of a DLL to call original functions by RVA is fragile: our first
  attempt crashed the private process. Get object construction/vtable layout exactly
  right from decomp, or skip it.
- **Do not burn a whole session on OAEP byte order without a known-good capture.** Search
  `D:\bruh`, `D:\hy4try` and sibling `analysis/` dirs for captures first, then ask for a
  verified packet for *this* daemon. Document the deviation honestly in `verification.md`
  and `TODO.md`.

## 8. Build / delivery

- `build.bat`: MSVC 14.44, SDK 10.0.26100, `/O2 /MT /std:c++17`, compile to objects,
  compile `version.rc` with `rc.exe` (needs `include`, `um`, `shared`), link once.
  Kill running test EXEs before rebuild or LNK1104 hits.
- Version resource matters: `FILEVERSION/PRODUCTVERSION 0,0,210,232` drives the `--version`
  line and `Daemon.cpp,483/530`; PlatformBinary `0.0.210.359` is a hardcoded literal.
- Release layout siblings expect: `release/bin` (rebuilt EXE, byte-identical production
  config, companion DLLs, `console_launch.exe`, `start.bat`), `config/`, `data/`, `log/`,
  `README.md`. Commit the reconstructed EXE; gitignore original binary copies, memory
  dumps, decompilation and test logs.
- Push with `gh repo create <owner>/<module>-server-re --public --source=. --remote=origin
  --push`, then verify with `git ls-remote origin HEAD`, not just the local commit.
- Finally: write `TODO.md`. A precise list of remaining gaps is more useful to the next
  agent than a claim of completeness.
