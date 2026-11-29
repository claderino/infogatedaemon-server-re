// InfoGate reconstruction: infogated.config.xml option table and parser.
// The option/log table is derived verbatim from the original's PrintAll records
// (DaemonConfig.cpp,132/141/144/148/156/164).
#pragma once
#include <map>
#include <string>
#include <vector>

namespace infogate {

struct ConfigEntry {
    int lineNo;
    char type;          // 'H' section, 'I' int, 'B' bool, 'A' address, 'S'/'C' string
    const wchar_t* name;
    const wchar_t* section;
};

struct AppConfig {
    std::map<std::wstring, std::wstring> values;
    std::vector<std::wstring> order;

    bool Load(const wchar_t* configPathOrFile);
    std::wstring Get(const wchar_t* name, const wchar_t* def = L"") const;
    std::string GetA(const wchar_t* name, const char* def = "") const;
    int GetInt(const wchar_t* name, int def = 0) const;
    bool GetBool(const wchar_t* name, bool def = false) const;
};

void PrintAllConfig(const AppConfig& cfg);
extern const ConfigEntry kConfigEntries[];
extern const int kConfigEntryCount;

} // namespace infogate
