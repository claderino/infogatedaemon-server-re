# SUGGESTIONS — lessons from the InfoGateDaemon reconstruction

Reuse these with the next NCSoft daemon; values are module-specific, techniques general.

1. **Check hashes first.** `InfoGateDaemon.exe` was unique among siblings, but its
   *framework* is the same as `cachegate`/`ranking`. Copy `src/BloodLib` from the sibling
   that has the features you need (cachegate: both listening ports and outgoing sessions;
   ranking: DB helpers). Do not re-implement IOCP for each module.

2. **Production logs are the cheapest oracle.** `D:\log\<Module>\` contains complete
   `PrintAll`, startup and per-request records with original file/line/level/tag. Copy a
   few hourly files read-only before opening Ghidra; they tell you which options exist,
   what the config printer emits, and which handlers are actually used.

3. **Private copy + fake peers is mandatory.** Rewrite the config so root/log paths point
   into the working dir, `worker-thread=1`, `dump-type=0`, every port offset by +1000,
   and cert/DSN point at test DBs (`*_RE`, Driver 17 + Trusted_Connection). Fake peers must
   hold sockets open, otherwise the daemon reconnects every 5 s and pollutes the log.
   Hello bytes captured from the peer socket reveal field widths instantly.

4. **LogWrite convention trap.** In this framework `LogWrite(level,file,line,fmt,tag,func,...)`
   builds the va_list at `&tag`. A format beginning `[%s]` consumes the *tag* slot, so the
   **first real numeric argument lands in the declared `func` slot** — you cannot pass a
   `wchar_t*` function name there without corrupting every later field. Either pass
   `(tag, realArg1, realArg2, ...)` with casts, or add a tag-only helper (`LogWriteT` here)
   that starts the va_list after `tag`. Formats *without* `[%s]` do consume two metadata
   varargs and should keep `(tag, func, args...)`.

5. **ODBC escape calls need the return parameter.** `{?=CALL dbo.usp_X(?,...)}` binds
   ordinal 1 as `SQL_RETURN_VALUE`/`SQL_C_LONG`; forgetting it gives SQLSTATE 07002.
   Bind `uniqueidentifier` params as `SQL_C_GUID`/`SQL_GUID` with `IIDFromString` on a
   braced GUID string; bind unused slots as `SQL_NULL_DATA` (the procs filter them).
   Driver 17 rejects nvarchar passed to a uniqueidentifier/bigint parameter with error 8114
   or "invalid parameter".

6. **Packet cursor offset.** `Packet_GetCommand` reads `buffer->fields[0..1]`. The body
   starts at `Fields()` (not `Fields()+2`) and is `size-2` bytes long. Getting this wrong
   silently parses version 0 from a valid hello.

7. **Compose format arguments count.** `Session::SendFmt(s,"hb",2,0)` crashes (the `b`
   field wants a pointer *and* a length). For an unencrypted ack prefer `hh`. Verify every
   SendFmt call's arity against its format string before blaming the network.

8. **Build hygiene.** Kill test daemons by *path* (`ExecutablePath -like 'C:\serverside_re\*'`),
   never by name alone — a substring like `*infogate*` also matches the production
   `D:\service\InfoGateDaemon` process. Link fails with LNK1104 while a test exe is running.

9. **Command tables are runtime-populated.** Scan the dumped image for qword pointers to
   decompiled handler RVAs; this binary used direct `cmd*stride` indexing (client/lobby/
   ranking stride 8, management stride 0x10 with flag bytes), unlike siblings' `cmd=1+3k`.

10. **Crypto scope.** The client handshake is RSA(DH)+OAEP/RIPEMD-128 with AES/Blowfish
    session ciphers. Unless the OAEP label/MGF1 byte order and DH prime generation are
    fully recovered, document the plaintext-fallback deviation honestly instead of
    pretending real-client compatibility. `REPORT_crypto.md` has every vtable and VA.
