// Injected into a PRIVATE copy of InfoGateDaemon.exe to call its OaepEncoder::Encode.
#include <windows.h>
#include <stdio.h>
#include <string.h>

extern "C" __declspec(dllexport) void RunProbe(void);

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) RunProbe();
    return TRUE;
}

extern "C" __declspec(dllexport) void RunProbe(void) {
    const char* path = "C:\\serverside_re\\infogate\\analysis\\oracle_probe_out.txt";
    HMODULE h = GetModuleHandleW(L"InfoGateDaemon.exe");
    FILE* f = fopen(path, "w");
    if (!f) return;
    if (!h) { fprintf(f, "no module\n"); fclose(f); return; }
    unsigned char* base = (unsigned char*)h;
    unsigned char* obj = (unsigned char*)calloc(0x240, 1);
    unsigned char out[256];
    unsigned char msg[16] = {1, 0, 13, 0, 0, 0};
    unsigned char label[16] = {0};
    long long outLen = sizeof(out);

    // OaepEncoder ctor + Setup(maxBits=1024) + Encode(msg,..,label,16)
    ((void*(*)(void*))(base + 0x3d700))(obj);
    bool setup = ((bool(*)(void*, int))(base + 0x3d770))(obj, 1024);
    bool ok = ((bool(*)(void*, void*, int, void*, long long*, void*, int))(base + 0x3d810))(
        obj, msg, 6, out, &outLen, label, 16);

    fprintf(f, "module=%p setup=%d encode=%d outLen=%lld\n", (void*)h, (int)setup, (int)ok, outLen);
    for (long long i = 0; i < outLen && i < 256; ++i) fprintf(f, "%02x", out[i]);
    fprintf(f, "\n");
    fclose(f);
}
