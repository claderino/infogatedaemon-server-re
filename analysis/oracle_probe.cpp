// Injected into a PRIVATE copy of InfoGateDaemon.exe to call its RsaPublic::Encrypt.
// Writes hex of the ciphertext and diagnostics to a file.
#include <windows.h>
#include <stdio.h>
#include <string.h>

extern "C" __declspec(dllexport) void RunProbe(void);

BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) RunProbe();
    return TRUE;
}

extern "C" __declspec(dllexport) void RunProbe(void) {
    HMODULE h = GetModuleHandleW(L"InfoGateDaemon.exe");
    if (!h) { FILE* f = fopen("C:\\serverside_re\\infogate\\analysis\\oracle_probe_out.txt", "w"); fprintf(f, "no module\n"); fclose(f); return; }
    unsigned char* base = (unsigned char*)h;
    void* ctor = (void*)(base + 0x54b0);
    void* setkey = (void*)(base + 0x5e60);
    void* encrypt = (void*)(base + 0x5f30);
    void* vt = (void*)(base + 0xc0ab98);

    unsigned char* obj = (unsigned char*)calloc(0x598, 1);
    ((void(*)(void*))ctor)(obj);
    *(void**)obj = vt;  // RsaPublic vtable

    unsigned char keyblob[4 + 128];
    unsigned int keylen = 128;
    memcpy(keyblob, &keylen, 4);
    // Recovered fixed RSA modulus, little-endian words.
    FILE* img = fopen("C:\\serverside_re\\infogate\\analysis\\mem\\image.raw", "rb");
    if (!img) return;
    fseek(img, 0x7ff72fbeec94 - 0x7ff72fba0000, SEEK_SET);
    fread(keyblob + 4, 1, 128, img);
    fclose(img);

    bool ok = ((bool(*)(void*, void*, int, unsigned))setkey)(obj, keyblob, 132, 1024);
    unsigned char msg[16] = {1, 0, 13, 0, 0, 0};
    unsigned char out[512];
    long long outLen = sizeof(out);
    unsigned __int64 r = ((unsigned __int64(*)(void*, void*, int, void*, long long*))encrypt)(
        obj, msg, 6, out, &outLen);

    FILE* f = fopen("C:\\serverside_re\\infogate\\analysis\\oracle_probe_out.txt", "w");
    fprintf(f, "setkey=%d ret=%llx outLen=%lld\n", (int)ok, (unsigned long long)r, outLen);
    for (long long i = 0; i < outLen && i < 512; ++i) fprintf(f, "%02x", out[i]);
    fprintf(f, "\n");
    fclose(f);
}
