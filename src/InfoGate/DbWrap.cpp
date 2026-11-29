// InfoGate reconstruction: ODBC query helper.
#include "DbWrap.h"
#include "../BloodLib/Log.h"
#include <stdio.h>
#include <objbase.h>

namespace infogate {
SOURCE_FILE("Db.cpp");

namespace {
SQLHENV g_env = SQL_NULL_HANDLE;

bool Ok(SQLRETURN r) { return r == SQL_SUCCESS || r == SQL_SUCCESS_WITH_INFO; }

void Diag(SQLSMALLINT type, SQLHANDLE h) {
    SQLWCHAR state[SQL_SQLSTATE_SIZE + 1] = {0};
    SQLWCHAR msg[SQL_MAX_MESSAGE_LENGTH + 1] = {0};
    SQLINTEGER native = 0;
    SQLSMALLINT len = 0;
    for (SQLSMALLINT rec = 1; ; ++rec) {
        if (!Ok(SQLGetDiagRecW(type, h, rec, state, &native, msg, SQL_MAX_MESSAGE_LENGTH, &len)))
            break;
        blood::LogWrite(0, L"Db.cpp", 0xba, L"%s: [%d] %s, %s", L"db", L"Db::diag",
                        L"SQL", (int)native, (const wchar_t*)state, (const wchar_t*)msg);
    }
}
}

DbWrap* TheDb() {
    static DbWrap db;
    return &db;
}

bool DbWrap::AddConnection(int dbId, const wchar_t* cs) {
    if (!cs || !cs[0]) return false;
    if (g_env == SQL_NULL_HANDLE) {
        if (!Ok(SQLAllocHandle(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &g_env))) return false;
        SQLSetEnvAttr(g_env, SQL_ATTR_ODBC_VERSION, (SQLPOINTER)SQL_OV_ODBC3, 0);
    }
    SQLHDBC hdbc = SQL_NULL_HANDLE;
    if (!Ok(SQLAllocHandle(SQL_HANDLE_DBC, g_env, &hdbc))) return false;
    SQLWCHAR out[4096] = {0};
    SQLSMALLINT outLen = 0;
    SQLRETURN r = SQLDriverConnectW(hdbc, NULL, (SQLWCHAR*)cs, SQL_NTS, out, 4096, &outLen,
                                    SQL_DRIVER_NOPROMPT);
    if (!Ok(r)) { Diag(SQL_HANDLE_DBC, hdbc); SQLFreeHandle(SQL_HANDLE_DBC, hdbc); return false; }
    connections_[dbId] = cs;
    SQLDisconnect(hdbc);
    SQLFreeHandle(SQL_HANDLE_DBC, hdbc);
    return true;
}

void DbWrap::CloseAll() { connections_.clear(); }

bool DbWrap::Query(int dbId, const wchar_t* sql, const std::vector<std::wstring>& params,
                   std::vector<DbRow>& out, int* ret) {
    std::map<int, std::wstring>::iterator it = connections_.find(dbId);
    if (it == connections_.end()) return false;
    SQLHDBC hdbc = SQL_NULL_HANDLE;
    SQLHSTMT stmt = SQL_NULL_HANDLE;
    if (!Ok(SQLAllocHandle(SQL_HANDLE_DBC, g_env, &hdbc))) return false;
    SQLWCHAR outCs[4096] = {0};
    SQLSMALLINT outLen = 0;
    if (!Ok(SQLDriverConnectW(hdbc, NULL, (SQLWCHAR*)it->second.c_str(), SQL_NTS,
                              outCs, 4096, &outLen, SQL_DRIVER_NOPROMPT))) {
        Diag(SQL_HANDLE_DBC, hdbc);
        SQLFreeHandle(SQL_HANDLE_DBC, hdbc);
        return false;
    }
    if (!Ok(SQLAllocHandle(SQL_HANDLE_STMT, hdbc, &stmt))) {
        SQLDisconnect(hdbc); SQLFreeHandle(SQL_HANDLE_DBC, hdbc); return false;
    }
    bool ok = Ok(SQLPrepareW(stmt, (SQLWCHAR*)sql, SQL_NTS));
    std::vector<SQLWCHAR> buffers;
    std::vector<SQLLEN> inds;
    int returnCode = 0;
    SQLLEN returnInd = 0;
    if (ok) {
        // Ordinal 1 is the procedure return value (ODBC escape CALL form).
        ok = Ok(SQLBindParameter(stmt, 1, SQL_PARAM_OUTPUT, SQL_C_SLONG, SQL_INTEGER,
                                 0, 0, &returnCode, sizeof(returnCode), &returnInd));
    }
    if (ok) {
        buffers.resize(params.size() * 512);
        inds.assign(params.size(), 0);
        std::vector<GUID> guidStore(params.size() + 1, GUID_NULL);
        std::vector<long long> intStore(params.size() + 1, 0);
        bool friendCall = wcsstr(sql, L"usp_RetrieveFriendList") != NULL;
        bool bigintCall = wcsstr(sql, L"usp_RetrieveCharacterGuildInfoList") != NULL;
        for (size_t i = 0; i < params.size(); ++i) {
            SQLWCHAR* buf = &buffers[i * 512];
            wcsncpy_s(buf, 512, params[i].c_str(), 511);
            inds[i] = (SQLLEN)(params[i].size() * sizeof(wchar_t));
            if (friendCall) {
                // All 30 slots are uniqueidentifier; unused slots are bound as NULL.
                if (params[i].empty()) {
                    inds[i] = SQL_NULL_DATA;
                } else {
                    std::wstring braced = L"{" + params[i] + L"}";
                    if (FAILED(IIDFromString((LPOLESTR)braced.c_str(), &guidStore[i])))
                        inds[i] = SQL_NULL_DATA;
                }
                ok = Ok(SQLBindParameter(stmt, (SQLUSMALLINT)(i + 2), SQL_PARAM_INPUT,
                                         SQL_C_GUID, SQL_GUID, 0, 0,
                                         &guidStore[i], 16, &inds[i]));
            } else if (bigintCall) {
                // Ten PCID slots; unused slots are bound as NULL.
                if (params[i].empty()) {
                    inds[i] = SQL_NULL_DATA;
                } else {
                    intStore[i] = _wcstoi64(params[i].c_str(), NULL, 10);
                    inds[i] = 0;
                }
                ok = Ok(SQLBindParameter(stmt, (SQLUSMALLINT)(i + 2), SQL_PARAM_INPUT,
                                         SQL_C_SBIGINT, SQL_BIGINT, 0, 0,
                                         &intStore[i], sizeof(intStore[i]), &inds[i]));
            } else {
                ok = Ok(SQLBindParameter(stmt, (SQLUSMALLINT)(i + 2), SQL_PARAM_INPUT, SQL_C_WCHAR,
                                         SQL_WVARCHAR, 510, 0, buf, 512 * sizeof(wchar_t), &inds[i]));
            }
            if (!ok) break;
        }
    }
    if (ret) *ret = returnCode;
    if (ok) ok = Ok(SQLExecute(stmt));
    if (ok) {
        SQLSMALLINT cols = 0;
        SQLNumResultCols(stmt, &cols);
        while (Ok(SQLFetch(stmt))) {
            DbRow row;
            for (SQLSMALLINT c = 1; c <= cols; ++c) {
                SQLWCHAR buf[1024] = {0};
                SQLLEN ind = 0;
                if (Ok(SQLGetData(stmt, c, SQL_C_WCHAR, buf, sizeof(buf), &ind))) {
                    row.cols.push_back(ind == SQL_NULL_DATA ? L"" : std::wstring(buf));
                } else {
                    row.cols.push_back(L"");
                }
            }
            out.push_back(row);
        }
        // Return code is bound at ordinal 1 and captured above.
    } else {
        Diag(SQL_HANDLE_STMT, stmt);
    }
    SQLFreeHandle(SQL_HANDLE_STMT, stmt);
    SQLDisconnect(hdbc);
    SQLFreeHandle(SQL_HANDLE_DBC, hdbc);
    return ok;
}

} // namespace infogate
