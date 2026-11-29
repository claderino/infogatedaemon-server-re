// InfoGate reconstruction: process daemon, network setup and shared runtime state.
#pragma once
#include "../BloodLib/Daemon.h"
#include "../BloodLib/Network.h"
#include "../BloodLib/Log.h"
#include "Config.h"
#include <map>
#include <vector>

namespace infogate {

using blood::u8;
using blood::u16;
using blood::u32;
using blood::u64;
using blood::i64;

class ClientMgr;
class ManageMgr;
class LobbyMgr;
class RankingMgr;
class DbWrap;

// Per-session state for the client port.
struct ClientState {
    bool authed = false;
    unsigned long long tid = 0;
    unsigned long long cliKey = 0;
    unsigned char token[16] = {0};
    unsigned long long userSessionId = 0;
};

struct Runtime {
    AppConfig* config = NULL;
    ClientMgr* clientMgr = NULL;
    ManageMgr* manageMgr = NULL;
    LobbyMgr* lobbyMgr = NULL;
    RankingMgr* rankingMgr = NULL;
    DbWrap* db = NULL;
    blood::Session* lobbySession = NULL;
    blood::Session* rankingSession = NULL;
    std::map<unsigned long long, ClientState> clients;
    int serverId = 10080;
    int worldId = 7801;
    int dbId = 3;
    bool available = false;
    CRITICAL_SECTION lock;
    Runtime() { InitializeCriticalSection(&lock); }
    ~Runtime() { DeleteCriticalSection(&lock); }
};

Runtime* TheRuntime();
ClientState* GetClientState(unsigned long long sid, bool create);

class InfoGateDaemon : public blood::Daemon {
public:
    InfoGateDaemon();
    ~InfoGateDaemon() override;

    const wchar_t* GetServiceName() override { return L"BnS infogate"; }
    const wchar_t* GetLogTag() override { return L"infogated"; }
    const wchar_t* GetName() override { return L"InfoGateDaemon"; }
    const wchar_t* GetDescription() override { return L"Blade&Soul InfoGate Daemon"; }
    int GetTimerInterval() override;
    int GetTimerMaxTime() override;
    int GetWorkerThreadCount() override;

    bool initLog() override;
    bool initialize() override;
    bool initNetwork() override;
    bool onStart() override;
    void shutdown() override;
    bool reload(const wchar_t* what, int kind) override;
    bool cooldown() override;
    void setStatus(int status) override;

private:
    blood::LogFile* logFile_;
};

} // namespace infogate
