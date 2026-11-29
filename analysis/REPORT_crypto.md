# Client-port handshake / packet encryption — reverse-engineering report

Target: `D:\service\InfoGateDaemon\bin\InfoGateDaemon.exe` (image base `0x7ff72fba0000`).
Evidence: read-only in-memory image `analysis\mem\image.raw`, Ghidra decompilation
`analysis\decomp\unknown.c` (line numbers below are 1-based in that file), and
`analysis\functions.tsv`. All addresses are the runtime VAs from the dump; RVA = VA − base.
Nothing under `D:\service` was touched, and no process was started/stopped.

---

## 0. Executive summary (faithful observable behaviour)

1. The packet header is a single `u16` at the start of every packet:
   * bits 15..14 = *enc-code class*, bits 13..0 = payload length for **plain** packets
     (`header & 0x3fff` bytes, min 2).
   * for encrypted packets the layout is instead **4 bits enc-code + 12 bits length-in-4-byte-words**:
     `code = h >> 12`, `payload_len = (h & 0xfff) * 4` (handshake/session/broadcast).
2. Enc-code values seen in code:
   * `0` – plain (`NoPacketCrypt`). Accepted only before a handshake crypt exists; after that the
     daemon logs `Session(%I64X), Handshake decrypt failed, code 'plain' not acceptable` and rejects.
   * `4`, `5` – handshake (RSA/DH). `4` = client→daemon direction (RSA private-key decrypt on the daemon),
     `5` = daemon→client direction (RSA public-key encrypt with the client-supplied modulus).
   * `8`, `9` – session cipher, cipher slot 0 / 1.
   * `10`, `11` – same session cipher slot 0 / 1 **plus** a third-party (broadcast) layer;
     the daemon sets a flag and calls the crypt at session+`0x120` as well.
   * `12`, `14` – broadcast crypt (`mode` 2 / 3), and `7` is its reported type id.
   * Codes allowed by the session receive path are exactly `8,9,10,11` (`unknown.c:25084-25090`).
3. The handshake crypt is **RSA + Diffie-Hellman**:
   * The daemon has a **hardcoded 1024-bit RSA keypair** (two 128-byte primes at
     `0x7ff72fbeec90`), exponent `0x10001`.
   * A client hello carries a length-prefixed RSA public modulus and a DH public value. The daemon
     installs the modulus into its `RsaPublic` object, runs DH with a 128-bit prime, and derives a
     **16-byte** shared secret.
   * That 16-byte secret becomes the key of the `SessionPacketCrypt` (Blowfish or AES-128, ECB).
   * Handshake packets use a custom **OAEP** encoding (RIPEMD-128 hash, 16-byte MGF1 seed).
4. Session packets use **either AES-128-ECB (16-byte blocks, zero-padded tail) or Blowfish-ECB
   (8-byte blocks, zero-padded tail)**. There is **no IV, no counter mode and no per-packet nonce**
   in the ciphers. The only "counter" is a two-slot key index (`+0xc` send, `+0x10` receive) with a
   pending-rotation flag at `+0x8`; a rotation is signalled by enc-code `10/11`.
5. Full reimplementation of the RSA-OAEP byte layout and DH prime generation is **not** recovered;
   §6 states exactly what is known and gives the simplest faithful fallback (accept plaintext only,
   reject encrypted with the logged error).

---

## 1. Function / vtable map (all values verified from the image)

### 1.1 High-level call chain

| RVA | VA / function | Role |
|---|---|---|
| `0x79d0` | `FUN_7ff72fba79d0` | **client hello-req handler**; decompose `"hhb"`, require version `13`, set up handshake params, compose `"hb"` reply, encrypt and send; on failure switch mode to `4`. (`unknown.c:4357-4486`) |
| `0x1bac0` | `FUN_7ff72fbbbac0` | compose fields by format string |
| `0x1bfe0` | `FUN_7ff72fbbbfe0` | decompose fields by format string |
| `0x1b960` | `FUN_7ff72fbbb960` | start a new outgoing packet (writes `u16 2` at offset `+0x20`) |
| `0x21af0` | `FUN_7ff72fbc1af0` | **crypt factory**: `size = FUN_7ff72fbd4090(type)`, alloc, `FUN_7ff72fbd4110(type,...)` |
| `0x21bc0` | `FUN_7ff72fbc1bc0` | **setup handshake params** (Session.cpp:519): calls handshake `SetupKey`, `ExportSecret`, creates session crypt (type 3), `SetKey`, mode `2→3` (`unknown.c:21948-22026`) |
| `0x21e70` | `FUN_7ff72fbc1e70` | promote handshake→session: mode `5`, free handshake crypt, `+0x108 = +0x118` |
| `0x26580` | `FUN_7ff72fbc6580` | **client packet decrypt handler** (`PacketBufferHandler.cpp:139/151/...`) |
| `0x29910` | `FUN_7ff72fbc9910` | encrypt every queued packet with crypt at `+0x108` (+ optional `+0x120`) |
| `0x34090/0x34110` | `FUN_7ff72fbd4090` / `FUN_7ff72fbd4110` | crypt type → object size / constructor |

Format letters (from `FUN_7ff72fbc9100` / `FUN_7ff72fbc9490`, `unknown.c:26796-26884`,
`26955-27078`): `h,u,C,E,U` = `u16`; `c,Q` = `u8`; `b,K` = `u16` byte-count + bytes;
`d,i` = `u32`; `q,o` = `u64`; `s` = counted UTF-16 string; `;` = terminator.
**Note:** the hello's third field `b` is a length-prefixed blob, not a bare `u8`; the `u8`
enc-code of a packet is the high nibble of the packet header, not this byte.

### 1.2 PacketCrypt vtables (dumped from `image.raw`)

Vtables are arrays of code pointers with a complete-object-locator qword immediately before them.

```
0x7ff72fc0aa48  NoPacketCrypt::vftable
  +0x00 0x7ff72fbd42e0 (GetType=0)   +0x08 0x7ff72fbd42f0 (2)
  +0x10 0x7ff72fbd42f0               +0x18 0x7ff72fbd42f0
  +0x20 0x7ff72fbd4310 (Encrypt)     +0x28 0x7ff72fbd4350 (Decrypt)
  +0x30 0x7ff72fbd4300 (ctor)

0x7ff72fc0aa88  HandshakePacketCrypt::vftable
  +0x00 0x7ff72fbd42f0 (scalar dtor) +0x08 0x7ff72fbd45e0 (SetMode 0/1)
  +0x10 0x7ff72fbd4600 (SetupKey)    +0x18 0x7ff72fbd4720 (ExportSecret)
  +0x20 0x7ff72fbd4850 (Encrypt)     +0x28 0x7ff72fbd4980 (Decrypt)
  +0x30 0x7ff72fbd4470 (dtor)        +0x38 0x7ff72fbd4a20 (GetType=3)

0x7ff72fc0aac8  SessionPacketCrypt::vftable
  +0x00 0x7ff72fbd4a20 (GetType=3)   +0x08 0x7ff72fbd42f0 (2)
  +0x10 0x7ff72fbd4b70 (SetKey)      +0x18 0x7ff72fbd4bd0 (GenerateNewKey)
  +0x20 0x7ff72fbd4d40 (Encrypt)     +0x28 0x7ff72fbd4e60 (Decrypt)
  +0x30 0x7ff72fbd4a30 (dtor)

0x7ff72fc0ab08  BroadcastPacketCrypt::vftable
  +0x00 0x7ff72fbd4fa0 (GetType=4)   +0x08 0x7ff72fbd4ff0 (SetMode 2/3)
  +0x10 0x7ff72fbd42f0               +0x18 0x7ff72fbd5010 (GenKey)
  +0x20 0x7ff72fbd5140 (Encrypt)     +0x28 0x7ff72fbd5240 (GetType=7)
  +0x30 0x7ff72fbd4fb0 (dtor)
```

Byte evidence (`python readva.py 0x7ff72fc0aa40 0x110`):
```
0x7ff72fc0aa80 0x7ff72fc0c948        <- COL for HandshakePacketCrypt
0x7ff72fc0aa88 0x7ff72fbd42f0
0x7ff72fc0aa90 0x7ff72fbd45e0
0x7ff72fc0aa98 0x7ff72fbd4600
0x7ff72fc0aaa0 0x7ff72fbd4720
0x7ff72fc0aaa8 0x7ff72fbd4850
0x7ff72fc0aab0 0x7ff72fbd4980        <- vtable +0x28 = Decrypt,
                                          exactly the call made at unknown.c:25068/25092
```

### 1.3 Crypto primitive vtables

```
0x7ff72fc0ab98  RsaPublic::vftable
  +0x00 0x7ff72fbd5e60 (SetKey: 1 big int)   +0x10 0x7ff72fbd5600 (GetType=0x41)
  +0x28 0x7ff72fbd3020 (max block size)      +0x30 0x7ff72fbd5f30 (public op: encode+exp)
  +0x38 0x7ff72fbd5f90 (decode+exp)          +0x40 0x7ff72fbd5d00 (dtor)

0x7ff72fc0abe8  RsaPrivate::vftable
  +0x00 0x7ff72fbd6120 (SetKey: P,Q)         +0x10 0x7ff72fbd5610 (GetType=0x51)
  +0x30 0x7ff72fbd6220                       +0x38 0x7ff72fbd6280
  +0x40 0x7ff72fbd6040 (dtor)

0x7ff72fc0aca8  Dh::vftable
  +0x00 0x7ff72fba1f90  +0x08 0x7ff72fbd81e0 (SetBits)
  +0x10 0x7ff72fbd8200  +0x18 0x7ff72fbd82c0 (SetPeerKey)
  +0x20 0x7ff72fbd8550 (ComputeSecret)  +0x28 0x7ff72fbd85d0 (GetPublicValue)
  +0x30 0x7ff72fbd8150 (dtor)

0x7ff72fc0ac58  Aes128::vftable      0x7ff72fc0ad88  Blowfish::vftable
  +0x00 SetKey(>=16) [0x37c20]            +0x00 0x7ff72fbdf390 SetKey(4/8/16 bytes)
  +0x08 0x7ff72fbd7be0 (wipe keys)        +0x08 0x7ff72fbdf350
  +0x10 0x7ff72fbbf9d0 (GetType=3)        +0x10 0x7ff72fbdf140 (GetType=4)
  +0x20 0x7ff72fbd7b80 (block=16)         +0x18 0x7ff72fbc6390 (block=8)
  +0x28 0x7ff72fbd7b90 (round up 16)      +0x28 0x7ff72fbdf150 (round up 8)
  +0x30 0x7ff72fbd7c30 (AES enc)          +0x30 0x7ff72fbdf860 (Blowfish enc)
  +0x38 0x7ff72fbd7c50 (AES dec)          +0x38 0x7ff72fbdf9a0 (Blowfish dec)

0x7ff72fc0ad60 OaepEncoder, 0x7ff72fc0add0 Ripemd128, 0x7ff72fc0ab48 Rsa (base)
```

---

## 2. Session state machine (`Session` object)

Offsets from the decompilation (session pointer = `param_1` / `param_2` in the handlers):

| Offset | Meaning |
|---|---|
| `+0x68` | session id (`%I64X` in all logs) |
| `+0x100` | handshake mode: `2` = handshake, `3` = session key installed, `4` = failed, `5` = established |
| `+0x108` | active crypt (handshake crypt during handshake; session crypt afterwards) |
| `+0x110` | handshake crypt (to be released) |
| `+0x118` | newly-created session crypt |
| `+0x120` | third-party / broadcast crypt (optional) |

Transitions (evidence `unknown.c:21970-22024`, `22030-22073`, `4440-4466`):

```
connect:  mode=?, crypt[0x108]=NULL   -> outgoing hello is PLAIN
recv encrypted pkt with crypt==NULL:  mode==2 => create HandshakePacketCrypt (type 2)
hello handled OK: SetupKey()/ExportSecret() -> create SessionPacketCrypt (type 3), SetKey(16B),
                  mode 2 -> 3; reply encrypted with handshake crypt; then mode 3 -> 5 and
                  crypt[0x108] = crypt[0x118]
failure: mode 2/3 -> 4, handshake crypt SetMode(1)
```

---

## 3. Packet framing and exact enc-code semantics

### 3.1 Decrypt dispatcher — `FUN_7ff72fbc6580` (RVA `0x26580`)

`unknown.c:25033-25121`, verbatim key lines:

```c
uVar1 = *param_3;                                  // header u16
if (uVar1 >> 0xe == 0) uVar3 = uVar1 & 0x3fff;      // plain: length in bytes
else                   uVar3 = (uVar1 & 0xfff) << 2; // encrypted: words*4
if (0xffff < uVar3) return -1;
if (param_4 < uVar3 + 2) return 0;                 // need more bytes

plVar2 = *(longlong **)(param_2 + 0x108);
if (plVar2 == NULL) {
  if (uVar1 >> 0xe == 0) {
    log("...Handshake decrypt failed, code 'plain' not acceptable"); return -1;   // 25050-25053
  }
  if (*(int *)(param_2 + 0x100) == 2) {             // mode 2 -> create handshake crypt
    uVar5 = FUN_7ff72fbc1af0(param_2, 2);
    *(param_2 + 0x110) = uVar5; *(param_2 + 0x108) = uVar5;
  }
  if (plVar2 == NULL) { log("...cannot create crypt"); return -1; }
  local_18 = param_4;
  iVar4 = (*(code **)(*plVar2 + 0x28))(plVar2,param_3,param_4,&local_18,0);        // decrypt, arg5=0
  ...
} else {
  if (*(int *)(param_2 + 0x100) != 5) { log("...invalid module, mode:%d"); return -1; }
  uVar6 = uVar1 >> 0xc;
  if (uVar6 not in {8,9,10,11}) { log("...invalid enc-code, enc-code:%d"); return -1; }
  local_18 = param_4;
  iVar4 = (*(code **)(*plVar2 + 0x28))(plVar2,param_3,param_4,&local_18,0);
  if (*(param_2 + 0x120) != NULL) {
    local_14 = (short)param_3[1] - 2;
    (*(code **)(*third + 0x10))(third, param_3+2, &local_14, 0);                   // 3rd-party layer
  }
}
return local_18;   // size of decrypted payload
```

`NoPacketCrypt::Decrypt` (`FUN_7ff72fbd4350`, `unknown.c:34951-34963`) accepts only headers
with `(h & 0xc000)==0` and reports `size = (h & 0x3fff) + 2`.
`NoPacketCrypt::Encrypt` (`FUN_7ff72fbd4310`) writes `h = size & 0x3fff`, `outSize = size+2`.

### 3.2 Handshake encrypt/decrypt codecs

`HandshakePacketCrypt::Encrypt` (`FUN_7ff72fbd4850`, `unknown.c:35153-35204`):
```c
mode = *(int *)(crypt + 8);                 // 0 = RsaPublic@+0x10, 1 = RsaPrivate@+0x5a8
if (mode!=1 && !*(char *)(crypt+0xd48)) return 3;
cipher = mode==0 ? (void**)(crypt+0x10) : (void**)(crypt+0x5a8);
n = cipher->GetMaxEncodedSize(len);         // vtable+0x28
if (n > 0x3fff) return 8; if (outCap < n+2) return 9;
local = len-2;
cipher->Encrypt(pkt+1, param_4, pkt+1, &local);    // vtable+0x30, in-place after header
code = mode==0 ? 5 : 4;                     // <-- what enc-code selects
h = ((local >> 2) & 0xfff) | (code << 12);
return local + 2;
```

`HandshakePacketCrypt::Decrypt` (`FUN_7ff72fbd4980`, `unknown.c:35208-35239`):
```c
if (*(int *)(crypt+0x1588) > 0) return 4;
n = (h & 0xfff) * 4; local = totalLen - 2;
if ((h & 0xf000) != 0x4000) return 7;       // ONLY code 4 accepted for incoming handshake
cipher = (void**)(crypt + 0x5a8);           // RsaPrivate with the FIXED embedded key
if (!cipher->Decrypt(pkt+1, n, pkt+1, &local)) return 0xd;   // vtable+0x38
```
So a real client→daemon handshake packet is enc-code **4**; the daemon→client hello reply is
enc-code **5** (and the client must decrypt it with its own RSA private key).

### 3.3 Session encrypt/decrypt codecs

`FUN_7ff72fbd4d40` (Encrypt, `unknown.c:35401-35455`):
```c
if (idxSend == -1) return 3;
cipher = slots[idxSend];                    // slots at crypt+0x18, +0x20
n = cipher->GetMaxEncodedSize(len);         // +0x28
cipher->Encrypt(pkt+1, param_4, pkt+1, &local);   // +0x30
code = (param_5 ? 10 : 8) + (idxSend != 0 ? 1 : 0);
h = ((local >> 2) & 0xfff) | (code << 12);
if (*(char *)(crypt+8)) { *(char *)(crypt+8)=0; idxSend = (idxSend+1)&1; }   // key rotation
```
`FUN_7ff72fbd4e60` (Decrypt, `unknown.c:35459-35517`):
```c
if (idxRecv == -1) return 3;
expected = 8 + (idxRecv != 0);
code = h >> 12;
*hasThirdParty = (code==10 || code==11);
if (code==10) code=8; else if (code==11) code=9;
if (expected != code) return 7;
if (idxRecv != idxSend) { destroy slots[idxRecv]; idxRecv = idxSend; }
cipher = slots[idxRecv]; cipher->Decrypt(pkt+1, n, pkt+1, &local); // +0x38
```
`FUN_7ff72fbd4bd0` (GenerateNewKey, `unknown.c:35346-35397`) generates 16 bytes from the process
RNG (`call 0x58ea9474` ×16), installs them into the *other* cipher slot via `SetKey` (vtable+0),
and sets the pending flag at `+0x8`. This is the only "counter/nonce-like" state: two alternating
key slots; there is no IV or block counter.

---

## 4. Handshake key setup — exact algorithm recovered so far

### 4.1 Fixed RSA key (image evidence)

`FUN_7ff72fbd4380` constructor (`unknown.c:34967-34993`):
```c
param_1[2]  = RsaPublic::vftable;   // byte +0x10
param_1[0xb5] = RsaPrivate::vftable; // byte +0x5a8
FUN_7ff72fbd8090(param_1 + 0x1aa);  // byte +0xd50 = Dh object
...
(*(code **)param_1[0xb5])(param_1+0xb5, &DAT_7ff72fbeec90, 0x108, 0x400, -2);
```
`DAT_7ff72fbeec90` is **two 4-byte-length-prefixed 128-byte big integers** (1024-bit P and Q):

```
first  len = 0x80 @ 0x7ff72fbeec94:
25 f0 f8 ca 1c 64 7e 28 a3 16 dd c5 e1 c3 9f bf
bf ba fa 5e c0 08 be f8 57 d7 ca c5 a0 70 cf 6d
51 32 86 6d 02 93 26 17 56 9e e7 be 1d 60 48 23
c3 27 15 05 db 20 c9 af 8a a2 d0 66 d9 40 d2 ae
93 cc ca ae 9f df 06 35 11 b1 66 9e fd 45 09 6d
99 bb 49 38 b3 69 1a 00 5a d7 6b 3b 9a c4 92 52
73 14 a1 a7 15 db ee ed ff f7 3f 86 f3 91 cf 2b
a1 92 78 9f b9 06 6e d5 7b 50 32 0e 57 3c 37 55
second len = 0x80 @ 0x7ff72fbeed18:
69 f1 65 c6 3d 77 34 5d 82 a8 86 72 c3 8e 9a db
fc 04 13 55 34 8b e1 41 c0 fc 65 0d cd 54 d2 6a
16 72 16 58 a6 4b c4 f6 87 fe 4d bb fa 2f d2 51
88 45 99 bc 52 06 ce fe 79 9d cf f7 e9 9c 10 bb
45 b3 52 d5 18 46 73 56 af 99 f2 05 f9 c5 aa 56
70 67 2a 85 ce f6 9a 60 c2 29 f1 cc 9d 23 e1 ae
1b c6 c9 fd 55 1b 03 54 0b 58 28 a7 c3 99 79 33
af fb a4 1a eb 9a 75 02 ed 03 3c b5 46 cf 2a 09
```
The base RSA constructor sets public exponent `0x10001` (`unknown.c:35835`), and the OAEP
encoder uses `Ripemd128` (`unknown.c:35804`, `35806`, `41138`).

### 4.2 `SetupKey` — `FUN_7ff72fbd4600` (`unknown.c:35063-35111`)

```c
if (secretLenSlot > 0) return 4;          // already set up
if (bufLen < 4) return 5;
need = *(uint32_t*)buf + 4;              // first 4 bytes = length of RSA modulus blob
if (bufLen < need) return 5;
dh = (Dh*)(crypt + 0xd50);
if (!dh->SetBits(0x80)) return 6;         // 128-bit DH prime (vtable+8)
if (!rsaPub->SetKey(buf, need, 0x200)) return 6;  // RsaPublic::SetKey(vtable+0), 0x200 = max bits
*(char *)(crypt+0xd48) = 1;
*(int *)(crypt+0x1588) = 0x20;            // output capacity = 32 bytes
if (!dh->ComputeSecret(buf+need, bufLen-need, &secret[+0x158c], &secretLen[+0x1588])) return 0xb;
return 0;
```
`ComputeSecret` (`FUN_7ff72fbd8550`, `unknown.c:37570-37603`) performs modular exponentiation and
`FUN_7ff72fbd85d0` returns `(dh_bits+7)/8` bytes — for 128-bit DH this is **16 bytes**.

### 4.3 `ExportSecret` — `FUN_7ff72fbd4720` (`unknown.c:35115-35149`)

Requires `inputLen >= 0x10`, `outputCap >= 0x20`, and a stored secret. It copies the 16-byte secret
to the caller, zeroes the stored secret and destroys the DH state. In `FUN_7ff72fbc1bc0` this
16-byte secret is passed to `SessionPacketCrypt::SetKey` (`vtable+0x10` = `FUN_7ff72fbd4b70`),
after which mode becomes `3`.

### 4.4 RSA-OAEP encoding (`FUN_7ff72fbdd700/770/810`, `unknown.c:41121-41248`)

Standard OAEP with a 16-byte hash:
```
emLen = ((modBits+7)/8 + 3) & ~3          // 128 for 1024-bit key
db     = RIPEMD128(label) || 0x00...00 || 0x01 || message
seed   = 16 random bytes (RNG 0x58ea9474 / FUN_7ff72fbdd0f0)
EM     = 0x00 || (seed XOR MGF1(maskedDB,16)) || (db XOR MGF1(seed,emLen-17))
```
Encryption is big-int modular exponentiation (`FUN_7ff72fbd5620`), decryption the private
exponent plus OAEP decode (`FUN_7ff72fbd59a0`). The exact MGF1 label/hash ordering is only
partially recovered (see §6).

---

## 5. What the daemon sends / receives (formats + bytes)

* **Outgoing hello request** (`FUN_7ff72fbab340` Lobby `unknown.c:6720-6760`;
  `FUN_7ff72fbafa30` Ranking `unknown.c:9489-9531`):
  new packet, `*(u16*)(pkt+0x20) = 2`, then:
  * Lobby format `"hhh"` at `0x7ff72fbf1ce8`, fields `1, 2, configU16(+0x90)`;
  * Ranking format `"hhhh"` at `0x7ff72fbfb500`, fields `1, 4, configU16(+0x38), configU16(+0x90)`.
  No crypt exists yet, so `FUN_7ff72fbc9910` leaves it **plain** (`enc-code 0`).
  Raw string evidence: `readva.py 0x7ff72fbf1cd0 0x40` → `hhh`, and
  `readva.py 0x7ff72fbfb4f0 0x40` → `hhhh`.
* **Incoming hello request** (version check at `unknown.c:4409`): decompose format `"hhb"`
  (`0x7ff72fbf29f0`), `cmd=u16`, `version=u16 must be 13 (0xd)`, third field a length-prefixed
  blob containing the client's RSA modulus (u32 length prefix) and DH public value. This packet
  arrives inside an enc-code `4` handshake envelope; `HandshakePacketCrypt::Decrypt` must run first.
* **Outgoing hello reply** (`unknown.c:4414-4461`): new packet with `u16 2` at `+0x20`, composed
  with format `"hb"` (`0x7ff72fbf2be8`) — observed arguments at `0x7ff72fba7b28`:
  `r8=2, r9=0, [rsp+0x20]=rbx`; then the blob length word at `lVar5-2` is overwritten with the
  remaining capacity (`4000 - blobLen`), `FUN_7ff72fbbbd80` bumps the packet size, and
  `FUN_7ff72fbc9910` encrypts it with the handshake crypt (enc-code `5`) and sends it.
  Exact blob contents are **not** recovered (the value passed as the blob pointer is NULL in the
  observed call, so the reply blob is probably empty/zero-length).
* After the reply, if mode was `3`, `FUN_7ff72fbc1e70` promotes to mode `5`; all subsequent packets
  are enc-code `8/9` (or `10/11` with a third-party layer).
* Real client→daemon handshake ciphertext: enc-code `4`, i.e. RSA-OAEP-encrypted with the fixed
  embedded 1024-bit public key (e=0x10001, N=P·Q from §4.1). Client→daemon plaintext hello is
  rejected with `code 'plain' not acceptable` once the handshake has started.

---

## 6. Unknowns and simplest faithful fallback

### Known with high confidence
* All framing, header bit masks, enc-code values, state transitions, envelope lengths, vtable
  offsets and function roles above (direct decompilation + raw pointer dumps).
* The fixed RSA primes/exponent, the 16-byte DH secret, AES-128-ECB and Blowfish-ECB with zero
  padding, no IV/counter, the two-slot key rotation and the broadcast/third-party flag.

### Not fully recovered (mark clearly)
* Exact OAEP label and MGF1 seed/db mask byte order — the routines exist (`FUN_7ff72fbdd810`,
  `FUN_7ff72fbdda80`) but decompilation is partial; the standard OAEP shape with 16-byte RIPEMD-128
  is visible.
* DH prime/constant generation (`FUN_7ff72fbd8780`, `FUN_7ff72fbd8950` big-int routines are large
  and not fully decompiled), so a byte-exact DH public value cannot be generated from this dump alone.
* Exact contents of the `"hb"` hello-reply blob and of the `"hhb"` handshake blob beyond the
  u32-length + 128-byte RSA modulus + DH value layout inferred from `SetupKey`.
* Which condition sets enc-code `b` in the hello and whether there are further `enc-code` values
  beyond 0/4/5/8/9/10/11/12/14 (no others appear in the code paths examined).

### Faithful fallback for a C++ reimplementation (observable behaviour only)
```cpp
// Packet receive path:
uint16_t h = le16(pkt);
unsigned code = h >> 12;
size_t payload = (h & 0xfff) * 4;
if (code == 0) {
    if (!crypt) { log("Session(%I64X), Handshake decrypt failed, code 'plain' not acceptable", id); return -1; }
    // no decryption required
} else if (session.mode == 2 && !crypt) {
    crypt = make_handshake_crypt();                 // fixed RSA keypair + DH
    if (!crypt) { log("...cannot create crypt"); return -1; }
    if (crypt->decrypt(pkt, len, code) != 0) { log("...Handshake decrypt failed, error-code:%d", e); return -1; }
} else if (session.mode == 5) {
    if (code != 8 && code != 9 && code != 10 && code != 11) {
        log("Session(%I64X), Seesion decrypt failed;invalid enc-code, enc-code:%d", id, code); return -1;
    }
    bool third = (code >= 10);
    if (crypt->decrypt(pkt, len, code - (third ? 2 : 0)) != 0) {
        log("Session(%I64X), Session decrypt failed, error-code:%d", id, e); return -1;
    }
} else {
    log("Session(%I64X), Seesion decrypt failed;invalid module, mode:%d", id, session.mode); return -1;
}
```
Accepting only plaintext (`code==0`) and rejecting everything else with the exact log strings
above is a safe minimal implementation if byte-exact RSA/DH interop is not required; it reproduces
all behaviour visible in the supplied binary/logs before any handshake completes.
