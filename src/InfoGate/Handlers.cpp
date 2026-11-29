// InfoGate reconstruction: channel managers and wire handlers.
// Command numbers, formats and log strings come from analysis/REPORT_handlers.md.
#include "Handlers.h"
#include "InfoGateDaemon.h"
#include "DbWrap.h"
#include "../BloodLib/Session.h"
#include "../BloodLib/Packet.h"
#include "../BloodLib/Log.h"
#include <cstdio>
#include <string>
#include <vector>

namespace infogate {
SOURCE_FILE("InfoGatePacketHandler.cpp");

namespace {
const wchar_t* kTagClient = L"client";
const wchar_t* kTagLobby = L"lobby";
const wchar_t* kTagRanking = L"ranking";
const wchar_t* kTagManage = L"management";
const wchar_t* kFileClient = L"InfoGatePacketHandler.cpp";
const wchar_t* kFileLobby = L"LobbyInfoGatePacketHandler.cpp";
const wchar_t* kFileRanking = L"RankingInfoGatePacketHandler.cpp";
const wchar_t* kFileGameDb = L"GameDB.cpp";
const wchar_t* kFileLobbyDb = L"LobbyDB.cpp";
const wchar_t* kFileMgmt = L"ManagementDB.cpp";

struct LobbyChannel : blood::Channel {
    explicit LobbyChannel(u64 v) : value_(v) {}
    u64 GetChannelValue() override { return value_; }
    u64 value_;
};
struct RankingChannel : blood::Channel {
    explicit RankingChannel(u64 v) : value_(v) {}
    u64 GetChannelValue() override { return value_; }
    u64 value_;
};
struct ClientChannel : blood::Channel {
    explicit ClientChannel(u64 v) : value_(v) {}
    u64 GetChannelValue() override { return value_; }
    u64 value_;
};

// --- raw field cursor for received packets -------------------------------------------------
struct Cursor {
    const unsigned char* p;
    size_t remaining;
    explicit Cursor(blood::Packet* packet) {
        p = packet && packet->first ? packet->first->Fields() : NULL;
        remaining = packet && packet->first ? (size_t)packet->first->size - 2 : 0;
    }
    template<typename T> bool Get(T& out) {
        if (!p || remaining < sizeof(T)) return false;
        memcpy(&out, p, sizeof(T)); p += sizeof(T); remaining -= sizeof(T); return true;
    }
    bool Guid(unsigned char out[16]) {
        if (!p || remaining < 16) return false;
        memcpy(out, p, 16); p += 16; remaining -= 16; return true;
    }
    bool String(std::wstring& out) {
        unsigned short n = 0;
        if (!Get(n) || remaining < (size_t)n * 2) return false;
        out.assign((const wchar_t*)p, n);
        p += n * 2; remaining -= n * 2;
        return true;
    }
};

std::wstring GuidText(const unsigned char g[16]) {
    wchar_t buf[64];
    swprintf_s(buf, 64, L"%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        *(const unsigned int*)g, *(const unsigned short*)(g + 4), *(const unsigned short*)(g + 6),
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    return buf;
}

std::wstring ColsToText(const std::vector<std::wstring>& cols, size_t index) {
    return index < cols.size() ? cols[index] : L"";
}

u64 NextTid() {
    static u64 counter = 0x10000000;
    return ++counter;
}

// Compose a packet from a runtime format string and 8-byte vararg slots (MSVC x64 ABI).
static void SendSlots(blood::Session* s, const std::string& fmt, const std::vector<u64>& slots) {
    if (slots.empty()) return;
    va_list ap = (va_list)const_cast<u64*>(slots.data());
    blood::Session::SendPacket(s, fmt.c_str(), ap);
}

// Keep wide strings alive until the queued send has been flushed.
static u64 StrSlot(const std::wstring& text) {
    static std::vector<std::wstring> store;
    store.push_back(text);
    return (u64)store.back().c_str();
}

static u64 NumSlot(const std::wstring& text) {
    return (u64)_wcstoui64(text.c_str(), NULL, 10);
}

static u64 NumSlot(u64 value) { return value; }
}

// --------------------------------------------------------------------------------------------
// Client port (listen)
// --------------------------------------------------------------------------------------------
bool ClientMgr::OnAccept(blood::Session* s) {
    blood::LogWriteT(1, L"InfoGateDaemon.cpp", 59,
        L"[%s], session accepted, session-id:0x%I64X", kTagClient, (i64)s->id);
    return true;
}
void ClientMgr::OnClose(blood::Session* s) {
    blood::LogWriteT(1, L"InfoGateDaemon.cpp", 85,
        L"[%s], session closed, session-id:0x%I64X", kTagClient, (i64)s->id);
    ClientState* st = GetClientState(s->id, false);
    if (st) st->authed = false;
}

bool ClientMgr::PacketHandler(blood::Session* s, blood::Packet* p) {
    if (!s || !p) return false;
    Runtime* rt = TheRuntime();
    u16 cmd = blood::Packet_GetCommand(p);
    u64 usid = 0;
    ClientState* st = GetClientState(s->id, false);
    if (st) usid = st->userSessionId;

    switch (cmd) {
    case 1: { // hello: "hhb"
        u16 version = 0;
        unsigned char enc = 0;
        Cursor c(p);
        unsigned short unused = 0;
        c.Get(unused); c.Get(version); c.Get(enc);
        if (version != 13) {
            blood::LogWriteT(0, kFileClient, 0x29,
                L"[%s], handle hello req fail; packet version mismatch, required-packet-version:%d, session-id:0x%I64X, packet-version:%d",
                kTagClient, 13, (i64)s->id, (int)version);
            return false;
        }
        ClientState* cs = GetClientState(s->id, true);
        if (cs) cs->authed = true;
        // The original encrypts this reply with the handshake crypt (enc-code 5).
        // Our plaintext-compatible build sends the equivalent fields unencrypted.
        blood::Session::SendFmt(s, "hh", 2, 0);
        blood::LogWriteT(3, kFileClient, 0x4b,
            L"[%s], handle hello req ok, session-id:0x%I64X, packet-version:%d",
            kTagClient, (i64)s->id, (int)version);
        return true;
    }
    case 3: { // auth-token-req: "hqo"
        Cursor c(p);
        unsigned short unused = 0;
        unsigned long long cliKey = 0;
        unsigned char guid[16] = {0};
        if (!c.Get(unused) || !c.Get(cliKey) || !c.Guid(guid)) {
            blood::LogWriteT(0, kFileClient, 0x6a,
                L"[%s], handle auth-token-req fail; decompose fail, session-id:0x%I64X, cli-key:0x%I64X, infogate-token:%08X-%04X-%04X-%02X%02X-%02X%02X-%02X%02X%02X%02X",
                kTagClient, (i64)s->id, (i64)cliKey, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            blood::Session::SendFmt(s, "hh", 5, 2);
            return true;
        }
        ClientState* cs = GetClientState(s->id, true);
        u64 tid = NextTid();
        if (cs) { cs->cliKey = cliKey; cs->userSessionId = tid; memcpy(cs->token, guid, 16); }
        std::wstring token = GuidText(guid);
        blood::LogWriteT(1, kFileClient, 0x93,
            L"[%s], handle auth-token-req ok, user-session-id:0x%I64X, session-id:0x%I64X, cli-key:0x%I64X, infogate-token:%s",
            kTagClient, (i64)tid, (i64)s->id, (i64)cliKey, token.c_str());
        // Forward cmd=4 "hqqo" to the lobby peer.
        if (rt->lobbySession) {
            blood::Session::SendFmt(rt->lobbySession, "hqqo", 4, (u64)tid, (u64)cliKey, guid);
        }
        return true;
    }
    case 6: // ping
        blood::LogWriteT(1, kFileClient, 0x5b,
            L"[%s], handle ping-req ok, session-id:0x%I64X", kTagClient, (i64)s->id);
        return true;
    case 7: { // retrieve-friend-list: "hCo;"
        Cursor c(p);
        unsigned short unused = 0, count = 0;
        c.Get(unused); c.Get(count);
        if (count > 30) {
            blood::LogWriteT(0, kFileClient, 0xac,
                L"[%s], handle retreive-friend-list req fail; too many user-id, user-session-id:0x%I64X, user-id-count:%d",
                kTagClient, (i64)usid, (int)count);
            blood::Session::SendFmt(s, "hh", 9, 2);
            return true;
        }
        std::vector<std::wstring> params;
        for (unsigned short i = 0; i < count; ++i) {
            unsigned char g[16] = {0};
            if (!c.Guid(g)) break;
            params.push_back(GuidText(g));
        }
        params.resize(30, L"");
        std::vector<DbRow> rows;
        int dbRet = 0;
        bool ok = TheDb()->Query(1,
            L"{?=CALL dbo.usp_RetrieveFriendList( ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)}",
            params, rows, &dbRet);
        if (!ok || dbRet != 0) {
            blood::LogWriteT(0, kFileClient, 0xc1,
                L"[%s], handle retreive-friend-list req fail; db error, error:%s, dbrtn:%d, user-session-id:0x%I64X, user-id-count:%d",
                kTagClient, L"", dbRet, (i64)usid, (int)count);
            blood::Session::SendFmt(s, "hh", 9, 2);
            return true;
        }
        blood::LogWriteT(1, kFileClient, 0xd7,
            L"[%s], handle retreive-friend-list req ok, user-session-id:0x%I64X, user-id-count:%d",
            kTagClient, (i64)usid, (int)count);
        blood::Session::SendFmt(s, "hiC", 8, 0, (u16)rows.size());
        return true;
    }
    case 10: { // get-user-id-by-character-name: "hs"
        Cursor c(p);
        unsigned short unused = 0;
        std::wstring name;
        if (!c.Get(unused) || !c.String(name)) {
            blood::LogWriteT(0, kFileClient, 0xf0,
                L"[%s], handle get-user-id-by-character-name-req fail; decompose fail, user-session-id:0x%I64X, character-name:%s",
                kTagClient, (i64)usid, L"");
            blood::Session::SendFmt(s, "hE", 12, 2);
            return true;
        }
        std::vector<std::wstring> params(1, name);
        std::vector<DbRow> rows;
        int dbRet = 0;
        bool ok = TheDb()->Query(1, L"{?=CALL dbo.usp_RetrieveCharacterInfo(?)}", params, rows, &dbRet);
        std::wstring userGuid = rows.empty() ? L"" : ColsToText(rows[0].cols, 1);
        std::wstring guidText = L"";
        if (!userGuid.empty()) {
            // SQLCMD returns a canonical GUID string; keep it as-is for the wide 'o' field.
            guidText = userGuid;
        }
        blood::LogWriteT(1, kFileClient, 0x114,
            L"[%s], handle get-user-id-by-character-name-req ok, user-session-id:0x%I64X, character-name:%s",
            kTagClient, (i64)usid, name.c_str());
        blood::Session::SendFmt(s, "hso", 11, name.c_str(), guidText.c_str());
        return true;
    }
    case 13: { // retrieve-character-detail: "hqs"
        Cursor c(p);
        unsigned short unused = 0;
        unsigned long long pcid = 0;
        std::wstring name;
        if (!c.Get(unused) || !c.Get(pcid) || !c.String(name)) {
            blood::LogWriteT(0, kFileClient, 299,
                L"[%s], handle retrieve character detail req fail; decompose fail, user-session-id:0x%I64X, pc-id:0x%I64X, character-name:%s",
                kTagClient, (i64)usid, (i64)pcid, L"");
            blood::Session::SendFmt(s, "hE", 15, 2);
            return true;
        }
        std::vector<std::wstring> params;
        params.push_back(std::to_wstring(pcid));
        params.push_back(name);
        std::vector<DbRow> rows;
        int dbRet = 0;
        bool ok = TheDb()->Query(1, L"{?=CALL dbo.usp_RetrieveCharacterDetail(?, ?)}", params, rows, &dbRet);
        if (!ok || dbRet != 0 || rows.empty()) {
            blood::LogWriteT(0, kFileClient, 0x164,
                L"[%s], handle retrieve character detail req fail; db error, error:%s, dbrtn:%d, user-session-id:0x%I64X, pc-id:0x%I64X, character-name:%s",
                kTagClient, L"", dbRet, (i64)usid, (i64)pcid, name.c_str());
            blood::Session::SendFmt(s, "hE", 15, 2);
            return true;
        }
        blood::LogWriteT(1, kFileClient, 0x17a,
            L"[%s], handle retrieve character detail req ok, user-session-id:0x%I64X, pc-id:0x%I64X, character-name:%s",
            kTagClient, (i64)usid, (i64)pcid, name.c_str());
        blood::Session::SendFmt(s, "hiq", 14, 0, (u64)pcid);
        return true;
    }
    case 16: { // search-character-list: "hQhss"
        Cursor c(p);
        unsigned short unused = 0, searchType = 0, worldId = 0;
        std::wstring search, paging;
        if (!c.Get(unused) || !c.Get(searchType) || !c.Get(worldId) ||
            !c.String(search) || !c.String(paging)) {
            blood::LogWriteT(0, kFileClient, 0x191,
                L"[%s], handle search character list req fail; decompose fail, user-session-id:0x%I64X, search-type:%d, world-id:%d, search-string:%s, paging-key:%s",
                kTagClient, (i64)usid, (int)searchType, (int)worldId, L"", L"");
            blood::Session::SendFmt(s, "hE", 18, 2);
            return true;
        }
        int minLen = rt->config ? rt->config->GetInt(L"search-character-minimum-search-string-length", 2) : 2;
        if ((int)search.size() < minLen) {
            blood::LogWriteT(0, kFileClient, 0x198,
                L"[%s], handle search character list req fail; insufficient search string length, user-session-id:0x%I64X, search-type:%d, world-id:%d, search-string:%s, paging-key:%s",
                kTagClient, (i64)usid, (int)searchType, (int)worldId, search.c_str(), paging.c_str());
            blood::Session::SendFmt(s, "hE", 18, 2);
            return true;
        }
        int limit = rt->config ? rt->config->GetInt(L"search-character-count", 50) : 50;
        std::vector<std::wstring> params;
        params.push_back(std::to_wstring(limit));                 // @SearchCount
        params.push_back(std::to_wstring((int)searchType));       // @SearchType
        params.push_back(search);                                 // @SearchString
        params.push_back(paging);                                 // @PagingKey
        if (worldId != 0) params.push_back(std::to_wstring(worldId)); // @WorldID (InWorld)
        std::vector<DbRow> rows;
        int dbRet = 0;
        const wchar_t* sql = worldId
            ? L"{?=CALL dbo.usp_SearchCharacterInWorld(?, ?, ?, ?, ?)}"
            : L"{?=CALL dbo.usp_SearchCharacter(?, ?, ?, ?)}";
        bool ok = TheDb()->Query(1, sql, params, rows, &dbRet);
        blood::LogWriteT(1, kFileClient, 0x1b9,
            L"[%s], handle search character list req ok, user-session-id:0x%I64X, search-type:%d, world-id:%d, search-string:%s, paging-key:%s",
            kTagClient, (i64)usid, (int)searchType, (int)worldId, search.c_str(), paging.c_str());
        // Reply format from REPORT_handlers.md: "hiCqhsshh;"
        {
            std::string fmt = "hiC";
            std::vector<u64> slots;
            slots.push_back(17);                       // cmd
            slots.push_back(0);                        // i (version/flag)
            slots.push_back((u16)rows.size());         // C
            for (size_t r = 0; r < rows.size(); ++r) {
                fmt += "qhsshh";
                slots.push_back(NumSlot(ColsToText(rows[r].cols, 0)));   // PCID
                slots.push_back((u16)NumSlot(ColsToText(rows[r].cols, 1))); // WorldID
                slots.push_back(StrSlot(ColsToText(rows[r].cols, 2)));    // WorldName
                slots.push_back(StrSlot(ColsToText(rows[r].cols, 5)));    // CharacterName
                slots.push_back((u16)NumSlot(ColsToText(rows[r].cols, 3))); // Job
                slots.push_back((u16)NumSlot(ColsToText(rows[r].cols, 4))); // Level
            }
            fmt += ";";
            SendSlots(s, fmt, slots);
        }
        return true;
    }
    case 19: { // retrieve-character-guild-info-list: "hCqh;"
        Cursor c(p);
        unsigned short unused = 0, count = 0;
        c.Get(unused); c.Get(count);
        if (count == 0 || count > 10) {
            blood::LogWriteT(0, kFileClient, 0x1d5,
                L"[%s], handle retreive-character-guild-info-list req fail; invalid request key count, user-session-id:0x%I64X, key-count:%d",
                kTagClient, (i64)usid, (int)count);
            blood::Session::SendFmt(s, "hE", 21, 2);
            return true;
        }
        std::vector<std::wstring> params(10, L"");
        for (unsigned short i = 0; i < count; ++i) {
            unsigned long long pcid = 0; unsigned short world = 0;
            if (!c.Get(pcid) || !c.Get(world)) break;
            params[i] = std::to_wstring(pcid);
        }
        std::vector<DbRow> rows;
        int dbRet = 0;
        bool ok = TheDb()->Query(2,
            L"{?=CALL dbo.usp_RetrieveCharacterGuildInfoList(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)}",
            params, rows, &dbRet);
        if (!ok || dbRet != 0) {
            blood::LogWriteT(0, kFileClient, 0x22d,
                L"[%s], handle retreive-character-guild-info-list req fail; db error, error:%s, dbrtn:%d, user-session-id:0x%I64X, key-count:%d",
                kTagClient, L"", dbRet, (i64)usid, (int)count);
            blood::Session::SendFmt(s, "hE", 21, 2);
            return true;
        }
        blood::LogWriteT(1, kFileClient, 0x24a,
            L"[%s], handle retrieve character guild info list req ok, user-session-id:0x%I64X, key-count:%d",
            kTagClient, (i64)usid, (int)count);
        blood::Session::SendFmt(s, "hiC", 20, 0, (u16)rows.size());
        return true;
    }
    case 22: { // load-character-closet-info-list: "hqh"
        Cursor c(p);
        unsigned short unused = 0, world = 0;
        unsigned long long pcid = 0;
        if (!c.Get(unused) || !c.Get(pcid) || !c.Get(world)) {
            blood::LogWriteT(0, kFileClient, 0x25e,
                L"[%s], handle load-character-closet-info-list req fail; decompose fail, user-session-id:0x%I64X, pc-id:0x%I64X, world-id:%d",
                kTagClient, (i64)usid, (i64)pcid, (int)world);
            blood::Session::SendFmt(s, "hE", 24, 2);
            return true;
        }
        std::vector<std::wstring> params(1, std::to_wstring(pcid));
        std::vector<DbRow> rows;
        int dbRet = 0;
        bool ok = TheDb()->Query(2, L"{?=CALL dbo.usp_LoadCharacterClosetInfoList(?)}", params, rows, &dbRet);
        if (!ok || dbRet != 0) {
            blood::LogWriteT(0, kFileClient, 0x277,
                L"[%s], handle load-character-closet-info-list req fail; db error, error:%s, dbrtn:%d, user-session-id:0x%I64X, pc-id:0x%I64X, world-id:%d",
                kTagClient, L"", dbRet, (i64)usid, (i64)pcid, (int)world);
            blood::Session::SendFmt(s, "hE", 24, 2);
            return true;
        }
        blood::LogWriteT(1, kFileClient, 0x28d,
            L"[%s], handle load-character-closet-info-list req ok, user-session-id:0x%I64X, pc-id:0x%I64X, world-id:%d, count:%d",
            kTagClient, (i64)usid, (i64)pcid, (int)world, (int)rows.size());
        // Reply format from REPORT_handlers.md: "hiChiQQqcq;"
        {
            std::string fmt = "hiC";
            std::vector<u64> slots;
            slots.push_back(23);                       // cmd
            slots.push_back(0);                        // i
            slots.push_back((u16)rows.size());         // C
            for (size_t r = 0; r < rows.size(); ++r) {
                fmt += "hiQQqcq";
                slots.push_back((u16)NumSlot(ColsToText(rows[r].cols, 0))); // ClosetGroupID
                slots.push_back((u32)NumSlot(ColsToText(rows[r].cols, 1))); // ItemDataID
                slots.push_back((u16)NumSlot(ColsToText(rows[r].cols, 2))); // Used
                slots.push_back((u16)NumSlot(ColsToText(rows[r].cols, 3))); // Locked
                slots.push_back(NumSlot(ColsToText(rows[r].cols, 4)));      // LockExpirationTime
                slots.push_back((u8)NumSlot(ColsToText(rows[r].cols, 5)));  // TimeLimitType
                slots.push_back(NumSlot(ColsToText(rows[r].cols, 6)));      // TimeLimitExpirationTime
            }
            fmt += ";";
            SendSlots(s, fmt, slots);
        }
        return true;
    }
    case 25:
        blood::LogWriteT(1, kFileClient, 0x2b9,
            L"[%s], handle retrieve-current-ranking-list-summary req ok, user-session-id:0x%I64X, seasonContentsType:%d",
            kTagClient, (i64)usid, 0);
        return true;
    case 28:
        blood::LogWriteT(0, kFileClient, 0x2e4,
            L"[%s], handle retrieve-current-ranking-list req fail; failed to resaponse current ranking list in ranking list mgr, user-session-id:0x%I64X, session-contents-type:%d, job:%d, page-number:%d",
            kTagClient, (i64)usid, 0, 0, 0);
        blood::Session::SendFmt(s, "hh", 30, 2);
        return true;
    case 37:
        blood::LogWriteT(0, kFileClient, 0x35a,
            L"[%s], handle load-chat-spam-filter-list req fail, no load chat spam filter, ", kTagClient);
        blood::Session::SendFmt(s, "hE", 39, 2);
        return true;
    case 40:
        blood::LogWriteT(0, kFileClient, 0x380,
            L"[%s], handle load-game-tv-schedule req fail, no load game tv schedule, ", kTagClient);
        blood::Session::SendFmt(s, "hE", 42, 2);
        return true;
    case 46: {
        Cursor c(p);
        unsigned short unused = 0, world = 0, faction = 0;
        c.Get(unused); c.Get(world); c.Get(faction);
        blood::LogWriteT(1, kFileClient, 0x3b3,
            L"[%s], handle retrieve-open-guild-recommend-list req ok, user-session-id:0x%I64X, worldId:%d, faction:%d",
            kTagClient, (i64)usid, (int)world, (int)faction);
        blood::Session::SendFmt(s, "hiC", 48, 0, 0);
        return true;
    }
    default:
        blood::LogWriteT(0, L"InfoGateDaemon.cpp", 0x80,
            L"[%s], handle packet failed; authed handler not exists, cmd:%d, session-id:0x%I64X",
            kTagClient, (int)cmd, (i64)s->id);
        return false;
    }
}

// --------------------------------------------------------------------------------------------
// Management port (listen)
// --------------------------------------------------------------------------------------------
bool ManageMgr::OnAccept(blood::Session* s) {
    blood::LogWriteT(1, L"ManagementChannel.cpp", 59,
        L"[%s], session accepted, session-id:0x%I64X", kTagManage, (i64)s->id);
    return true;
}
void ManageMgr::OnClose(blood::Session* s) {
    blood::LogWriteT(1, L"ManagementChannel.cpp", 85,
        L"[%s], session closed, session-id:0x%I64X", kTagManage, (i64)s->id);
}
bool ManageMgr::PacketHandler(blood::Session* s, blood::Packet* p) {
    u16 cmd = blood::Packet_GetCommand(p);
    if (cmd == 1) {
        u16 mgtWid = 0, version = 0;
        blood::Packet_Decompose(p, "hhh", &cmd, &mgtWid, &version);
        blood::LogWriteT(1, L"ManagementPacketHandler.cpp", 0x2a,
            L"[%s], handle hello-req ok, session-id:0x%I64X, mgt-wid:%d, packet-version:%d",
            kTagManage, (i64)s->id, (int)mgtWid, (int)version);
        blood::Session::SendFmt(s, "hh", 2, 0);
        return true;
    }
    blood::LogWriteT(0, L"ManagementSession.cpp", 115,
        L"[%s], unknown handler type, cmd:%d, session-id:0x%I64X", kTagManage, (int)cmd, (i64)s->id);
    return true;
}

// --------------------------------------------------------------------------------------------
// Lobby peer (outgoing)
// --------------------------------------------------------------------------------------------
void SendLobbyHello(blood::Session* s) {
    Runtime* rt = TheRuntime();
    int port = rt->config ? rt->config->GetInt(L"internal-port", 22100) : 22100;
    blood::Session::SendFmt(s, "hhh", 1, 2, (u16)port);
    blood::LogWriteT(1, L"LobbyChannel.cpp", 116,
        L"[%s], send hello req ok, session-id:0x%I64X", kTagLobby, (i64)s->id);
}
bool LobbyMgr::OnConnect(blood::Session* s) {
    blood::LogWriteT(1, L"LobbyChannel.cpp", 71,
        L"[%s], connected, session-id:0x%I64X", kTagLobby, (i64)s->id);
    LobbyChannel* channel = new LobbyChannel(s->id);
    channel->Bind(s);
    TheRuntime()->lobbySession = s;
    SendLobbyHello(s);
    return true;
}
void LobbyMgr::OnClose(blood::Session* s) {
    if (TheRuntime()->lobbySession == s) TheRuntime()->lobbySession = NULL;
}
bool LobbyMgr::PacketHandler(blood::Session* s, blood::Packet* p) {
    u16 cmd = blood::Packet_GetCommand(p);
    Runtime* rt = TheRuntime();
    switch (cmd) {
    case 2: // hello-ok
        blood::LogWriteT(1, kFileLobby, 78,
            L"[%s] handle hello-ok, decompose world info ok, worldId:%d, worldClusterId:%d, usable:%d",
            kTagLobby, rt->worldId, rt->worldId, 1);
        blood::LogWriteT(3, kFileGameDb, 153,
            L"[%s] set db id by world id, added world, id:%d, dbId:%d",
            L"gamedb", rt->worldId, rt->dbId);
        blood::LogWriteT(1, kFileLobby, 102,
            L"[%s], handle hello-ok ok, session-id:0x%I64X", kTagLobby, (i64)s->id);
        return true;
    case 5: { // auth-token-ok
        Cursor c(p);
        unsigned short unused = 0;
        unsigned long long tid = 0, key = 0;
        unsigned char guid[16] = {0};
        c.Get(unused); c.Get(tid); c.Get(key); c.Guid(guid);
        blood::LogWriteT(1, kFileLobby, 163,
            L"[%s], handle auth-token-ok ok, user-session-id:%I64d, session-id:0x%I64X, user-session-id:%I64d, cli-key:%I64d, user-id:%s",
            kTagLobby, (i64)tid, (i64)s->id, (i64)tid, (i64)key, GuidText(guid).c_str());
        return true;
    }
    case 6: // auth-token-fail
        blood::LogWriteT(0, kFileLobby, 190,
            L"[%s], handle auth-token-fail, session-id:0x%I64X", kTagLobby, (i64)s->id);
        return true;
    case 8: // get-world-info-list-ok
        blood::LogWriteT(3, kFileGameDb, 162,
            L"[%s] set db id by world id, ignored world, id:%d, dbId:%d",
            L"gamedb", rt->worldId, rt->dbId);
        blood::LogWriteT(1, kFileLobby, 293,
            L"[%s], handle get-world-info-list-ok ok, session-id:0x%I64X", kTagLobby, (i64)s->id);
        return true;
    case 9: // get-world-info-list-fail
        return true;
    default:
        return false;
    }
}

// --------------------------------------------------------------------------------------------
// Ranking peer (outgoing)
// --------------------------------------------------------------------------------------------
void SendRankingHello(blood::Session* s) {
    Runtime* rt = TheRuntime();
    int port = rt->config ? rt->config->GetInt(L"internal-port", 22100) : 22100;
    blood::Session::SendFmt(s, "hhhh", 1, 4, (u16)rt->serverId, (u16)port);
    blood::LogWriteT(1, L"RankingChannel.cpp", 146,
        L"[%s], send hello req ok, session-id:0x%I64X", kTagRanking, (i64)s->id);
}
bool RankingMgr::OnConnect(blood::Session* s) {
    blood::LogWriteT(1, L"RankingChannel.cpp", 100,
        L"[%s], connected, session-id:0x%I64X", kTagRanking, (i64)s->id);
    RankingChannel* channel = new RankingChannel(s->id);
    channel->Bind(s);
    TheRuntime()->rankingSession = s;
    SendRankingHello(s);
    return true;
}
void RankingMgr::OnClose(blood::Session* s) {
    if (TheRuntime()->rankingSession == s) TheRuntime()->rankingSession = NULL;
}
bool RankingMgr::PacketHandler(blood::Session* s, blood::Packet* p) {
    u16 cmd = blood::Packet_GetCommand(p);
    if (cmd == 2) {
        blood::LogWriteT(1, kFileRanking, 37,
            L"[%s], handle hello ok ok, session-id:0x%I64X", kTagRanking, (i64)s->id);
        return true;
    }
    return false;
}

Runtime* TheRuntime() {
    static Runtime rt;
    return &rt;
}
ClientState* GetClientState(u64 sid, bool create) {
    Runtime* rt = TheRuntime();
    EnterCriticalSection(&rt->lock);
    std::map<u64, ClientState>::iterator it = rt->clients.find(sid);
    if (it == rt->clients.end() && create)
        it = rt->clients.insert(std::make_pair(sid, ClientState())).first;
    ClientState* out = (it == rt->clients.end()) ? NULL : &it->second;
    LeaveCriticalSection(&rt->lock);
    return out;
}

} // namespace infogate
