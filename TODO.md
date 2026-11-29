# TODO — remaining work for true byte-for-byte InfoGate equivalence

The reconstruction now builds, runs with the shipped production config on the real ports,
reaches the real DBs and peers, and returns DB-backed replies composed with the recovered
wire formats (friend list, character search, closet, guild info). The items below are the
remaining gaps, in priority order.

## 1. Client handshake / session encryption (main blocker)

The original uses a 1024-bit fixed RSA key `(N,d)` (little-endian word order in the image;
`pow(pow(m,65537,N),d,N)==m` verified), RSA-OAEP with a 16-byte zero label, RIPEMD-128
MGF1, a DH exchange yielding a 16-byte session key, then AES-128-ECB / Blowfish-ECB
session ciphers with a two-slot key rotation and enc-codes 4/5 (handshake), 8/9/10/11
(session), 12/14 (broadcast).

Current state: **plaintext-only hello** (version 13) with an unencrypted `hh` ack.
Crafted enc-code-4 envelopes reach the original's decrypt path but return
`PacketBufferHandler.cpp,156 ... error-code:13`.

Need, in order:
1. Obtain a *verified* InfoGate client capture: first C->S packet after connecting to
   client port 12100 (258 bytes, header `4040`) and the matching daemon hello reply.
   The captures in `D:\bruh` / `D:\hy4try` are for the game/gate daemon and do not decode
   with the recovered `(N,d)` pair under any OAEP variant tried (`analysis/brute_oaep.py`).
2. Resolve the exact OAEP byte order / seed-DB split and the DH blob layout
   (`SetupKey` reads `[u32 modulusLen][modulus][DH public]`).
3. Implement in `src/InfoGate/Crypto.*`: bignum RSA-OAEP, RIPEMD-128, DH, AES-128-ECB,
   Blowfish-ECB, slot rotation, and the receive-path enc-code dispatcher with the
   original's exact error logs (`PacketBufferHandler.cpp,139/151/156/...`).
4. Differentially verify against a private copy: same hello ciphertext -> byte-identical
   hello reply; same encrypted command -> byte-identical world reply.
5. Wire encryption into `ClientMgr::PacketHandler` and remove the plaintext fallback only
   after both builds agree.

## 2. Remaining reply-body fidelity

Implemented with recovered formats: cmd 8 friend list (`hiCoQCqhsshhq;;` simplified for
0 nested rows), cmd 11 user-id, cmd 14 character detail, cmd 17 search
(`hiCqhsshh;`), cmd 20 guild info (`hiCqqsCc;;` simplified), cmd 23 closet
(`hiChiQQqcq;`). Still to do:
- full nested `C...;;` repeat blocks for friend list and guild info (uniform params);
- exact UTF-16 string counts / GUID byte order for every field;
- ranking replies (cmd 25/28/31/34) from live ranking state rather than minimal acks;
- management-loaded caches (chat spam filter, game TV schedule, guild recommendations)
  are currently only loaded from DB at startup in the original; our build logs the
  original "no load ..." failures and does not expose the lists.

## 3. Log parity

Startup/config records match after normalization, but 24/82 lines still differ in a
private test run: framework-only `Connection.cpp,151` / `RankingChannel.cpp,431`
records, duplicate `Port.cpp,648` session records, and the absent
`RankingList.cpp,442` empty-season-list error. Trim or reproduce these per call site.

## 4. Window / console

`bsConsole_sv64.dll` is shipped for layout parity; the native console is used because the
original DLL's `EnqueueLogRecord` ABI differs. Compare title/controls/log rows of a
real double-click run with the original.

## 5. Safety / process handling

`D:\service` is read-only. Production InfoGate was stopped twice for release tests and
restarted each time (last production PID 27768). Always kill test processes by
`ExecutablePath -like 'C:\serverside_re\*'`, never by name substring (`*infogate*`
also matches production). Never bind production ports without stopping/restoring the
production daemon.
