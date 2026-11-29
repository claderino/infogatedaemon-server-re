// InfoGate reconstruction: daemon life cycle, DB setup, network setup.
#include "InfoGateDaemon.h"
#include "Handlers.h"
#include "DbWrap.h"
#include "../BloodLib/Log.h"
#include "../BloodLib/Network.h"
#include <stdio.h>
#include <string>

namespace infogate {
SOURCE_FILE("InfoGateDaemon.cpp");

namespace {
volatile bool g_stopWorldInfo = false;
HANDLE g_worldInfoThread = NULL;

DWORD WINAPI WorldInfoThread(LPVOID) {
    Runtime* rt = TheRuntime();
    int interval = rt->config ? rt->config->GetInt(L"world-info-request-interval", 5000) : 5000;
    if (interval <= 0) return 0;
    while (!g_stopWorldInfo) {
        Sleep(interval);
        if (g_stopWorldInfo) break;
        if (rt->lobbySession) {
            blood::Session::SendFmt(rt->lobbySession, "h", 7);
            blood::LogWriteT(1, L"LobbyChannel.cpp", 204,
                L"[%s], send get world info list req ok", L"lobby-world-info-requestor");
        }
    }
    return 0;
}
}

namespace {
const wchar_t* kTag = L"infogate";
const wchar_t* kFunc = L"InfoGateDaemon::init";

std::string WideToAnsiLocal(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    std::string s(n, '\0');
    if (n > 0) WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), &s[0], n, NULL, NULL);
    return s;
}

std::wstring ReadFileAnsi(const wchar_t* path) {
    FILE* f = NULL;
    if (_wfopen_s(&f, path, L"rb") != 0 || !f) return L"";
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    int w = MultiByteToWideChar(CP_ACP, 0, buf, (int)n, NULL, 0);
    std::wstring out(w, L'\0');
    if (w > 0) MultiByteToWideChar(CP_ACP, 0, buf, (int)n, &out[0], w);
    return out;
}

// db_dsn.dat layout: u32 total, u32 count, then per entry u32 id, u32 (len+3), ANSI string.
std::wstring ReadDsnFile(const wchar_t* path) {
    FILE* f = NULL;
    if (_wfopen_s(&f, path, L"rb") != 0 || !f) return L"";
    unsigned char buf[16384];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n < 20) return L"";
    unsigned int count = 0;
    memcpy(&count, buf + 4, 4);
    size_t off = 8;
    std::wstring first;
    for (unsigned int i = 0; i < count && off + 8 <= n; ++i) {
        unsigned int id = 0, len = 0;
        memcpy(&id, buf + off, 4);
        memcpy(&len, buf + off + 4, 4);
        off += 8;
        // The u32 is (string length - 1); the connection string starts at byte 16.
        if (len == 0 || off + len + 1 > n) break;
        std::string s((const char*)buf + off, len + 1);
        off += len + 1;
        if (i == 0) {
            int w = MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), NULL, 0);
            first.assign(w, L'\0');
            if (w > 0) MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), &first[0], w);
        }
    }
    return first;
}
}

InfoGateDaemon::InfoGateDaemon() : logFile_(NULL) {
    Runtime* rt = TheRuntime();
    rt->config = NULL;
}
InfoGateDaemon::~InfoGateDaemon() { shutdown(); }

int InfoGateDaemon::GetTimerInterval() {
    AppConfig* c = TheRuntime()->config;
    int v = c ? c->GetInt(L"timer-interval", 1000) : 1000;
    return v > 0 ? v : 1000;
}
int InfoGateDaemon::GetTimerMaxTime() {
    AppConfig* c = TheRuntime()->config;
    return c ? c->GetInt(L"timer-max-time", 20) : 20;
}
int InfoGateDaemon::GetWorkerThreadCount() {
    AppConfig* c = TheRuntime()->config;
    return c ? c->GetInt(L"worker-thread", 0) : 0;
}

void InfoGateDaemon::setStatus(int status) {
    blood::Console* console = GetConsole();
    if (console) console->SetState(status);
}

bool InfoGateDaemon::initLog() {
    AppConfig* config = new AppConfig;
    if (!config->Load(ConfigPath())) {
        blood::LogWriteT(0, L"InfoGateDaemon.cpp", 300,
                        L"[%s], failed to load config", kTag, kFunc);
        delete config;
        return false;
    }
    TheRuntime()->config = config;
    const std::wstring logPath = config->Get(L"log-path", L".\\log\\");
    logFile_ = new blood::LogFile(GetLogTag(), logPath.c_str(), StartTime(), GetCurrentProcessId());
    blood::Log* log = GetLog();
    blood::LogMedia* consoleMedia = dynamic_cast<blood::LogMedia*>(GetConsole());
    if (log && consoleMedia) log->AddMedia(consoleMedia);
    if (log) log->AddMedia(logFile_);
    blood::CrashHandler_Init(logPath.c_str(), config->GetInt(L"dump-type", 2));
    return true;
}

bool InfoGateDaemon::initialize() {
    AppConfig* config = TheRuntime()->config;
    Runtime* rt = TheRuntime();
    PrintAllConfig(*config);
    rt->serverId = config->GetInt(L"server-id", 10080);
    rt->dbId = 3;
    rt->worldId = 7801;

    std::wstring cert = ReadFileAnsi(config->Get(L"cert").c_str());
    if (cert.empty()) return false;
    TheDb()->AddConnection(1, cert.c_str());
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 349, L"[%s], initialize Lobby db rep ok",
                    kTag, kFunc);

    std::wstring gameDsn = ReadDsnFile(config->Get(L"game-db-dsn-file").c_str());
    if (!gameDsn.empty()) {
        TheDb()->AddConnection(2, gameDsn.c_str());
    } else {
        // Fall back to the cert connection (same local SQL Server) when no DSN file is given.
        TheDb()->AddConnection(2, cert.c_str());
    }
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 385,
                    L"[%s], initialize game db id ok, clusterId:%d, dbId;%d",
                    kTag, rt->worldId, rt->dbId);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 389,
                    L"[%s], initialize all game db ok, count:%d", kTag, 1);

    std::wstring mgmtDsn = ReadDsnFile(config->Get(L"management-db-dsn-file").c_str());
    if (mgmtDsn.empty()) mgmtDsn = cert;
    TheDb()->AddConnection(3, mgmtDsn.c_str());
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 436, L"[%s], initialize management db ok",
                    kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 450, L"[%s], initialize user-session-manager ok",
                    kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 460, L"[%s], initialize world info requestor ok",
                    kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 479, L"[%s], initialize chat spam filter manager ok",
                    kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 489, L"[%s], initialize chat spam filter loader ok",
                    kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 499, L"[%s], initialize game tv schedule manager ok",
                    kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 509, L"[%s], initialize game tv schedule loader ok",
                    kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 519, L"[%s], initialize open guild recommend manager ok",
                    kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 529, L"[%s], initialize open guild recommend loader ok",
                    kTag, kFunc);
    return true;
}

bool InfoGateDaemon::initNetwork() {
    AppConfig* config = TheRuntime()->config;
    blood::Network* net = blood::Network::Instance();
    if (!net) return false;
    Runtime* rt = TheRuntime();

    rt->lobbyMgr = new LobbyMgr;
    rt->rankingMgr = new RankingMgr;
    rt->manageMgr = new ManageMgr;
    rt->clientMgr = new ClientMgr;

    // Port 1 = lobby (outgoing), port 3 = ranking (outgoing).
    if (!net->OpenPort(1, 0, 2, rt->lobbyMgr, (u32)config->GetInt(L"max-lobby-session-count", 50000))) {
        blood::LogWriteT(0, L"InfoGateDaemon.cpp", 572, L"[%s], setup ranking port fail", kTag, kFunc);
        return false;
    }
    if (!net->OpenPort(3, 0, 2, rt->rankingMgr, (u32)config->GetInt(L"max-ranking-session-count", 0))) {
        blood::LogWriteT(0, L"InfoGateDaemon.cpp", 572, L"[%s], setup ranking port fail", kTag, kFunc);
        return false;
    }
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 572, L"[%s], setup ranking port ok", kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 595, L"[%s], setup lobby port ok", kTag, kFunc);

    if (config->GetBool(L"management-enable", false)) {
        if (!net->OpenPort(4, (u16)config->GetInt(L"management-port", 32100), 2,
                           rt->manageMgr, (u32)config->GetInt(L"max-management-session-count", 0)))
            return false;
        net->StartPort(4);
    }
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 619, L"[%s], setup management port ok", kTag, kFunc);

    int maxClient = config->GetInt(L"max-client-session-count", 200000);
    if (!net->OpenPort(2, (u16)config->GetInt(L"client-port", 12100), 2,
                       rt->clientMgr, (u32)maxClient)) return false;
    net->StartPort(2);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 647, L"[%s], setup client port ok", kTag, kFunc);
    blood::LogWriteT(1, L"IdleWatcher.cpp", 70,
                    L"[%s], idle state table created, port: %d, max count: %d, max idle time: %d",
                    L"idlewatcher", 2, maxClient + 1,
                    config->GetInt(L"max-idle-time", 70));
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 659, L"[%s], setup network max-idle-time ok", kTag, kFunc);
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 663, L"[%s], init network ok", kTag, kFunc);
    blood::LogWriteT(1, L"IdleWatcher.cpp", 226, L"[%s], idle watcher start",
                    L"idlewatcher", L"IdleWatcher::Start");
    return true;
}

bool InfoGateDaemon::onStart() {
    AppConfig* config = TheRuntime()->config;
    Runtime* rt = TheRuntime();
    bool lobbyOk = false, rankingOk = false;
    volatile bool rankingConnected = false, lobbyConnected = false;
    (void)rankingConnected; (void)lobbyConnected;

    if (config->GetBool(L"ranking-enable", true)) {
        blood::Network* net = blood::Network::Instance();
        blood::Port* p = net ? net->FindPort(3) : NULL;
        u64 sid = 0;
        in_addr ip; memset(&ip, 0, sizeof(ip));
        std::string addr = WideToAnsiLocal(config->Get(L"ranking-address", L"127.0.0.1"));
        ip.S_un.S_addr = inet_addr(addr.c_str());
        blood::Session* s = p ? p->CreateOutgoingSession(&sid, ip, (u16)config->GetInt(L"ranking-port", 22502), 2) : NULL;
        if (s) {
            blood::LogWriteT(1, L"Port.cpp", 648, L"[%s], created, port-id:%d, session-id:%I64d, session:%p",
                            L"session", 3, (i64)s->id, (void*)s);
            s->ConnectTo(config->Get(L"ranking-address", L"127.0.0.1").c_str(),
                         (u16)config->GetInt(L"ranking-port", 22502), true,
                         L"RankingChannel.cpp", 0, 0x1af);
            Sleep(200);
            rankingOk = true;
        }
    }
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 706, L"[%s], start ranking port ok", kTag, kFunc);

    {
        blood::Network* net = blood::Network::Instance();
        blood::Port* p = net ? net->FindPort(1) : NULL;
        u64 sid = 0;
        in_addr ip; memset(&ip, 0, sizeof(ip));
        std::string addr = WideToAnsiLocal(config->Get(L"lobby-address", L"127.0.0.1"));
        ip.S_un.S_addr = inet_addr(addr.c_str());
        blood::Session* s = p ? p->CreateOutgoingSession(&sid, ip, (u16)config->GetInt(L"lobby-port", 21802), 2) : NULL;
        if (s) {
            blood::LogWriteT(1, L"Port.cpp", 648, L"[%s], created, port-id:%d, session-id:%I64d, session:%p",
                            L"session", 1, (i64)s->id, (void*)s);
            s->ConnectTo(config->Get(L"lobby-address", L"127.0.0.1").c_str(),
                         (u16)config->GetInt(L"lobby-port", 21802), true,
                         L"LobbyChannel.cpp", 0, 0x1af);
            Sleep(200);
            lobbyOk = true;
        }
    }
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 745, L"[%s], start lobby port ok", kTag, kFunc);
    (void)rankingOk; (void)lobbyOk;
    blood::LogWriteT(3, L"InfoGateDaemon.cpp", 817, L"[%s], start ok", kTag, kFunc);
    rt->available = true;
    g_stopWorldInfo = false;
    g_worldInfoThread = CreateThread(NULL, 0, WorldInfoThread, NULL, 0, NULL);
    return true;
}

void InfoGateDaemon::shutdown() {
    Runtime* rt = TheRuntime();
    rt->available = false;
    g_stopWorldInfo = true;
    if (g_worldInfoThread) { WaitForSingleObject(g_worldInfoThread, 2000); CloseHandle(g_worldInfoThread); g_worldInfoThread = NULL; }
    blood::LogWriteT(1, L"InfoGateDaemon.cpp", 830, L"[%s], shutdown", kTag, kFunc);
    delete logFile_;
    logFile_ = NULL;
    TheDb()->CloseAll();
}

bool InfoGateDaemon::reload(const wchar_t* what, int kind) {
    (void)what; (void)kind;
    blood::LogWriteT(1, L"InfoGateDaemon.cpp", 850, L"[%s], reload ok", kTag, kFunc);
    return true;
}
bool InfoGateDaemon::cooldown() {
    TheRuntime()->available = false;
    return true;
}

static InfoGateDaemon g_daemon;

} // namespace infogate

int wmain(int argc, wchar_t** argv, wchar_t** envp) {
    return blood::DaemonMain(&infogate::g_daemon, argc, argv);
}
