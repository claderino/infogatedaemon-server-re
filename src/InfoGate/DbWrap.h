// InfoGate reconstruction: small ODBC wrapper with one connection string per db id.
#pragma once
#include "../BloodLib/BloodLib.h"
#include <sql.h>
#include <sqlext.h>
#include <map>
#include <string>
#include <vector>

namespace infogate {

struct DbRow {
    std::vector<std::wstring> cols;
};

class DbWrap {
public:
    bool AddConnection(int dbId, const wchar_t* connectionString);
    void CloseAll();

    // Executes a SQL statement (or {call ...}) with up to 8 wide-string parameters.
    // Returns true when the statement succeeded; rows are appended to `out`.
    bool Query(int dbId, const wchar_t* sql, const std::vector<std::wstring>& params,
               std::vector<DbRow>& out, int* ret = NULL);

private:
    std::map<int, std::wstring> connections_;
};

DbWrap* TheDb();

} // namespace infogate
