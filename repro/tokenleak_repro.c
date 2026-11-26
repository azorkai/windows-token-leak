/*
 * tokenleak_repro - measures the Windows kernel Token leak caused by console
 * process creation (win32kfull!CForegroundLaunch::_CheckAllowForeground).
 *
 * Each iteration starts a short-lived "middle" process which starts a "leaf"
 * console process and exits. If the kernel keeps a reference on the middle
 * process' primary token, that token survives it.
 *
 * To see the signal through the noise of a busy desktop, the middle process
 * first enlarges the default DACL of its own token. A leaked token then pins a
 * large "SeTd" (token dynamic part) allocation, so
 *     leaked tokens ~= delta(SeTd bytes) / padding
 * is far more precise than counting "Toke" objects.
 *
 * Nothing here needs administrator rights and no system setting is changed.
 * Every leaked token stays allocated until the next restart (a few KB each).
 *
 * Usage:  tokenleak_repro.exe [iterations] [mode]
 *   mode  child   middle process starts a leaf console process (default)
 *         nochild control: middle process exits without starting a leaf
 *
 * Build:  cl /nologo /O2 /W3 tokenleak_repro.c user32.lib advapi32.lib
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG(NTAPI *QSI)(ULONG, PVOID, ULONG, PULONG);

typedef struct {
    UCHAR tag[4];
    ULONG pagedAllocs, pagedFrees;
    SIZE_T pagedUsed;
    ULONG nonPagedAllocs, nonPagedFrees;
    SIZE_T nonPagedUsed;
} POOLTAG;

typedef struct { long long tokens, setd_bytes, toke_bytes; } SNAP;

static SNAP snapshot(void)
{
    QSI query = (QSI)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    ULONG size = 1u << 22, got = 0;
    BYTE *buf = malloc(size);
    SNAP s = {0, 0, 0};
    while (query(22 /* SystemPoolTagInformation */, buf, size, &got) != 0) {
        size *= 2;
        if (size > (1u << 27)) { fprintf(stderr, "pool tag query failed\n"); exit(2); }
        buf = realloc(buf, size);
    }
    ULONG n = *(ULONG *)buf;
    POOLTAG *t = (POOLTAG *)(buf + sizeof(ULONG_PTR));
    for (ULONG i = 0; i < n; i++) {
        if (!memcmp(t[i].tag, "Toke", 4)) {
            s.tokens = (long long)(ULONG)(t[i].pagedAllocs - t[i].pagedFrees);
            s.toke_bytes = (long long)t[i].pagedUsed;
        }
        if (!memcmp(t[i].tag, "SeTd", 4)) s.setd_bytes = (long long)t[i].pagedUsed;
    }
    free(buf);
    return s;
}

/* Returns the number of bytes the default DACL was grown to, 0 on failure. */
static DWORD pad_own_token(void)
{
    HANDLE token;
    BYTE sidbuf[SECURITY_MAX_SID_SIZE];
    DWORD sidlen = sizeof sidbuf;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, &token)) return 0;
    CreateWellKnownSid(WinWorldSid, NULL, sidbuf, &sidlen);
    /* The kernel caps the dynamic part of a token; take the largest accepted. */
    for (DWORD bytes = 8192; bytes >= 512; bytes -= 128) {
        TOKEN_DEFAULT_DACL dd;
        PACL acl = (PACL)calloc(1, bytes);
        DWORD acesize = sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + sidlen;
        DWORD count = (bytes - sizeof(ACL)) / acesize;
        InitializeAcl(acl, bytes, ACL_REVISION);
        for (DWORD i = 0; i < count; i++) AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sidbuf);
        dd.DefaultDacl = acl;
        BOOL ok = SetTokenInformation(token, TokenDefaultDacl, &dd, sizeof dd);
        free(acl);
        if (ok) { CloseHandle(token); return bytes; }
    }
    CloseHandle(token);
    return 0;
}

static DWORD run_self(const wchar_t *args, DWORD flags)
{
    wchar_t exe[MAX_PATH], cmd[MAX_PATH + 64];
    STARTUPINFOW si = {sizeof si};
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %ls", exe, args);
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, flags, NULL, NULL, &si, &pi)) return 0;
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc > 1 && !wcscmp(argv[1], L"--leaf")) return 0;
    if (argc > 2 && !wcscmp(argv[1], L"--middle")) {
        DWORD padded = pad_own_token();
        /* Make sure win32k knows this process: only such ancestors are referenced. */
        MSG msg;
        PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
        if (!wcscmp(argv[2], L"child")) run_self(L"--leaf", 0);
        return (int)padded;
    }

    int n = argc > 1 ? _wtoi(argv[1]) : 100;
    const wchar_t *mode = argc > 2 ? argv[2] : L"child";
    if (n < 1 || n > 2000 ||
        (wcscmp(mode, L"child") && wcscmp(mode, L"nochild"))) {
        fprintf(stderr, "usage: tokenleak_repro [1..2000] [child|nochild]\n");
        return 1;
    }

    DWORD timeout = 0, padded = 0;
    SystemParametersInfoW(SPI_GETFOREGROUNDLOCKTIMEOUT, 0, &timeout, 0);
    wchar_t args[32];
    swprintf(args, 32, L"--middle %ls", mode);

    SNAP before = snapshot();
    ULONGLONG t0 = GetTickCount64();
    for (int i = 0; i < n; i++) padded = run_self(args, CREATE_NO_WINDOW);
    Sleep(5000);
    SNAP after = snapshot();
    double secs = (GetTickCount64() - t0) / 1000.0;

    long long delta = after.setd_bytes - before.setd_bytes;
    printf("mode=%ls iterations=%d seconds=%.1f foreground_lock_timeout=%lu padding=%lu\n",
           mode, n, secs, timeout, padded);
    printf("  Toke objects: %+lld (system-wide, includes background noise)\n", after.tokens - before.tokens);
    printf("  SeTd bytes:   %+lld\n", delta);
    if (padded) printf("  estimated leaked middle-process tokens: %.0f of %d\n", (double)delta / padded, n);
    return 0;
}
