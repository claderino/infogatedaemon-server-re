// InfoGate reconstruction: XML option parser + PrintAll (original DaemonConfig.cpp).
#include "Config.h"
#include "../BloodLib/BloodLib.h"
#include "../BloodLib/Log.h"
#include <shlwapi.h>
#include <stdio.h>

namespace infogate {
SOURCE_FILE("DaemonConfig.cpp");

// Order, type and log line numbers are taken from the production startup log
// `infogated(20261129-103439,07868)20261129-10.log` (lines 3..49).
const ConfigEntry kConfigEntries[] = {
    { 132, 'H', L"", L"==== path ====" },
    { 156, 'S', L"root-path", L"" },
    { 156, 'S', L"log-path", L"" },
    { 132, 'H', L"", L"==== certification ====" },
    { 164, 'C', L"cert", L"" },
    { 164, 'C', L"game-db-dsn-file", L"" },
    { 164, 'C', L"management-db-dsn-file", L"" },
    { 132, 'H', L"", L"==== system configuration ====" },
    { 141, 'I', L"server-id", L"" },
    { 141, 'I', L"worker-thread", L"" },
    { 141, 'I', L"dump-type", L"" },
    { 141, 'I', L"timer-interval", L"" },
    { 141, 'I', L"timer-max-time", L"" },
    { 141, 'I', L"max-lobby-session-count", L"" },
    { 141, 'I', L"max-ranking-session-count", L"" },
    { 141, 'I', L"max-management-session-count", L"" },
    { 141, 'I', L"max-client-session-count", L"" },
    { 141, 'I', L"client-sesison-hash-count", L"" },
    { 141, 'I', L"search-character-count", L"" },
    { 141, 'I', L"search-character-minimum-search-string-length", L"" },
    { 141, 'I', L"world-info-request-interval", L"" },
    { 141, 'I', L"world-id-range-min", L"" },
    { 141, 'I', L"world-id-range-max", L"" },
    { 141, 'I', L"retrieve-character-guild-info-db-timeout", L"" },
    { 141, 'I', L"chat-spam-filter-load-interval", L"" },
    { 141, 'I', L"game-tv-schedule-load-interval", L"" },
    { 141, 'I', L"open-guild-recommend-count", L"" },
    { 141, 'I', L"open-guild-recommend-search-day", L"" },
    { 141, 'I', L"open-guild-recommend-member-limit-count", L"" },
    { 141, 'I', L"open-guild-recommend-load-interval", L"" },
    { 132, 'H', L"", L"==== network configuration ====" },
    { 141, 'I', L"internal-port", L"" },
    { 148, 'A', L"lobby-address", L"" },
    { 141, 'I', L"lobby-port", L"" },
    { 144, 'B', L"ranking-enable", L"" },
    { 148, 'A', L"ranking-address", L"" },
    { 141, 'I', L"ranking-port", L"" },
    { 144, 'B', L"management-enable", L"" },
    { 141, 'I', L"management-port", L"" },
    { 141, 'I', L"client-port", L"" },
    { 144, 'B', L"max-idle-time-enable", L"" },
    { 144, 'B', L"disconnect-after-idle-time", L"" },
    { 141, 'I', L"max-idle-time", L"" },
};
const int kConfigEntryCount = (int)(sizeof(kConfigEntries) / sizeof(kConfigEntries[0]));

namespace {
std::wstring AtoW(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), NULL, 0);
    std::wstring w(n, L'\0');
    if (n > 0) MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}
std::string WtoA(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    std::string s(n, '\0');
    if (n > 0) WideCharToMultiByte(CP_ACP, 0, w.c_str(), (int)w.size(), &s[0], n, NULL, NULL);
    return s;
}
size_t FindQuote(const std::string& line, size_t pos, char* quoteOut) {
    size_t a = line.find('\'', pos), b = line.find('"', pos);
    if (a == std::string::npos) { *quoteOut = '"'; return b; }
    if (b == std::string::npos) { *quoteOut = '\''; return a; }
    if (a < b) { *quoteOut = '\''; return a; }
    *quoteOut = '"'; return b;
}
}

std::wstring AppConfig::Get(const wchar_t* name, const wchar_t* def) const {
    std::map<std::wstring, std::wstring>::const_iterator it = values.find(name);
    return it == values.end() ? std::wstring(def) : it->second;
}
std::string AppConfig::GetA(const wchar_t* name, const char* def) const {
    std::map<std::wstring, std::wstring>::const_iterator it = values.find(name);
    return it == values.end() ? std::string(def) : WtoA(it->second);
}
int AppConfig::GetInt(const wchar_t* name, int def) const {
    std::map<std::wstring, std::wstring>::const_iterator it = values.find(name);
    return it == values.end() ? def : _wtoi(it->second.c_str());
}
bool AppConfig::GetBool(const wchar_t* name, bool def) const {
    std::map<std::wstring, std::wstring>::const_iterator it = values.find(name);
    if (it == values.end()) return def;
    return _wcsicmp(it->second.c_str(), L"yes") == 0 ||
           _wcsicmp(it->second.c_str(), L"true") == 0 || it->second == L"1";
}

bool AppConfig::Load(const wchar_t* configPathOrFile) {
    wchar_t file[MAX_PATH];
    if (!configPathOrFile || !configPathOrFile[0]) {
        wcscpy_s(file, MAX_PATH, L"infogated.config.xml");
    } else if (PathIsDirectoryW(configPathOrFile)) {
        swprintf_s(file, MAX_PATH, L"%s\\%s", configPathOrFile, L"infogated.config.xml");
    } else {
        wcscpy_s(file, MAX_PATH, configPathOrFile);
    }
    FILE* fp = NULL;
    if (_wfopen_s(&fp, file, L"rb") != 0 || !fp) return false;
    char line[4096];
    std::string section;
    while (fgets(line, sizeof(line), fp)) {
        std::string s(line);
        size_t p = s.find("<option");
        if (p == std::string::npos) continue;
        char q;
        size_t q1 = FindQuote(s, p, &q);
        if (q1 == std::string::npos) continue;
        char quote = s[q1++];
        size_t q2 = s.find(quote, q1);
        if (q2 == std::string::npos) continue;
        std::wstring name = AtoW(s.substr(q1, q2 - q1));
        size_t vp = s.find("value", q2);
        if (vp == std::string::npos) continue;
        q1 = FindQuote(s, vp, &q);
        if (q1 == std::string::npos) continue;
        quote = s[q1++];
        q2 = s.find(quote, q1);
        if (q2 == std::string::npos) continue;
        std::wstring value = AtoW(s.substr(q1, q2 - q1));
        values[name] = value;
        order.push_back(name);
    }
    fclose(fp);
    return !values.empty();
}

void PrintAllConfig(const AppConfig& cfg) {
    for (int i = 0; i < kConfigEntryCount; ++i) {
        const ConfigEntry& e = kConfigEntries[i];
        if (e.type == 'H') {
            blood::LogWrite(1, L"DaemonConfig.cpp", e.lineNo, L"[%s], %s",
                            L"config", e.section);
            continue;
        }
        std::map<std::wstring, std::wstring>::const_iterator it = cfg.values.find(e.name);
        if (it == cfg.values.end()) continue;
        const wchar_t* shown = it->second.empty() ? L"N/A" : it->second.c_str();
        blood::LogWrite(1, L"DaemonConfig.cpp", e.lineNo, L"[%s], %s : %s",
                        L"config", e.name, shown);
    }
}

} // namespace infogate
