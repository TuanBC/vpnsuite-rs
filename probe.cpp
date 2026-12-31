// Which Wintun calls work with rights that are only lent to a thread?
#include <windows.h>
#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>
static FILE *out;
typedef void *H;
static H(WINAPI *create)(LPCWSTR, LPCWSTR, const GUID *);
static H(WINAPI *openA)(LPCWSTR);
static void(WINAPI *closeA)(H);
static H(WINAPI *start)(H, DWORD);
static void(WINAPI *endS)(H);
static HANDLE(WINAPI *event)(H);
static BYTE *(WINAPI *receive)(H, DWORD *);
static BYTE *(WINAPI *allocate)(H, DWORD);
static void(WINAPI *sendP)(H, const BYTE *);
typedef void(CALLBACK *Logger)(int, DWORD64, LPCWSTR);
static void(WINAPI *set_logger)(Logger);
static void CALLBACK logger(int level, DWORD64, LPCWSTR line) { fwprintf(out, L"    wintun[%d, thread %lu] %ls\n", level, GetCurrentThreadId(), line); fflush(out); }
static void say(const char *what, bool ok) { DWORD e = GetLastError(); if (ok) fprintf(out, "  OK    %s\n", what); else fprintf(out, "  FAIL  %s: error %lu\n", what, e); fflush(out); }
static std::wstring self() { wchar_t b[32768]; GetModuleFileNameW(nullptr, b, 32768); return b; }
static void load()
{
    std::wstring p = self(); p.erase(p.find_last_of(L'\\') + 1); p += L"wintun.dll";
    HMODULE m = LoadLibraryExW(p.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    say("load wintun.dll", m != nullptr); if (!m) ExitProcess(1);
#define G(f, n) f = reinterpret_cast<decltype(f)>(reinterpret_cast<void *>(GetProcAddress(m, n)))
    G(create, "WintunCreateAdapter"); G(openA, "WintunOpenAdapter"); G(closeA, "WintunCloseAdapter"); G(start, "WintunStartSession");
    G(endS, "WintunEndSession"); G(event, "WintunGetReadWaitEvent"); G(receive, "WintunReceivePacket"); G(allocate, "WintunAllocateSendPacket");
    G(sendP, "WintunSendPacket"); G(set_logger, "WintunSetLogger"); set_logger(logger);
}
static void whoami(const char *when)
{
    HANDLE t; char n[64] = "?"; DWORD s; SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous; bool lent = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t);
    if (!lent) OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    BYTE b[256]; char d[64]; DWORD ns = 64, ds = 64; SID_NAME_USE u;
    GetTokenInformation(t, TokenUser, b, 256, &s); LookupAccountSidA(nullptr, reinterpret_cast<TOKEN_USER *>(b)->User.Sid, n, &ns, d, &ds, &u);
    if (lent) GetTokenInformation(t, TokenImpersonationLevel, &level, sizeof level, &s);
    fprintf(out, "  %s: %s, %s token, level %d\n", when, n, lent ? "lent" : "own", (int)level); fflush(out);
}
static void use(H a)
{
    H s = start(a, 0x400000); say("start a session", s != nullptr); if (!s) return;
    say("RevertToSelf", RevertToSelf()); whoami("after");
    DWORD size; BYTE *p = receive(s, &size); DWORD e = GetLastError(); fprintf(out, "  receive: %s %lu\n", p ? "a packet" : "none, error", p ? size : e);
    p = allocate(s, 60); say("allocate a packet", p != nullptr); if (p) { memset(p, 0, 60); p[0] = 0x45; sendP(s, p); }
    HANDLE dup; say("duplicate the event", DuplicateHandle(GetCurrentProcess(), event(s), GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    endS(s); closeA(a); say("close", true);
}
static int child(const std::wstring &mode)
{
    whoami("start"); load();
    H a = mode == L"create" ? create(L"probe0", L"VPN", nullptr) : openA(L"probe0");
    say(mode == L"create" ? "create the adapter" : "open the adapter", a != nullptr);
    if (a) use(a);
    return 0;
}
static void spawn(const wchar_t *mode, bool low)
{
    fprintf(out, "== %ls, %s\n", mode, low ? "as Local Service with lent rights" : "as the system"); fflush(out);
    HANDLE t = nullptr, own, copy; STARTUPINFOW si = {}; si.cb = sizeof si; wchar_t desk[1] = L""; si.lpDesktop = desk; PROCESS_INFORMATION pi;
    std::wstring line = L"\"" + self() + L"\" child " + mode;
    if (low) say("LogonUser", LogonUserW(L"LocalService", L"NT AUTHORITY", nullptr, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t));
    fclose(out);
    BOOL ok = low ? CreateProcessAsUserW(t, nullptr, &line[0], nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)
                  : CreateProcessW(nullptr, &line[0], nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    DWORD e = GetLastError(); BOOL lent = TRUE;
    if (ok && low) { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &own); DuplicateTokenEx(own, TOKEN_IMPERSONATE | TOKEN_QUERY, nullptr, SecurityImpersonation, TokenImpersonation, &copy); lent = SetThreadToken(&pi.hThread, copy); }
    if (ok) { ResumeThread(pi.hThread); if (WaitForSingleObject(pi.hProcess, 60000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 9); }
    DWORD code = 0; if (ok) GetExitCodeProcess(pi.hProcess, &code);
    out = fopen("C:\\probe\\log.txt", "a"); if (!ok || !lent) fprintf(out, "  FAIL  start: %lu, lent %d\n", e, lent); fprintf(out, "  exit code %lx\n", code); fflush(out);
}
int wmain(int argc, wchar_t **argv)
{
    out = fopen("C:\\probe\\log.txt", "a"); if (!out) return 3;
    if (argc == 3) return child(argv[2]);
    whoami("parent");
    spawn(L"create", false);
    spawn(L"create", true);
    load();
    H a = create(L"probe0", L"VPN", nullptr); say("parent creates the adapter", a != nullptr);
    if (a) { spawn(L"open", true); spawn(L"open", true); closeA(a); }
    fprintf(out, "FINISHED\n"); fclose(out);
    return 0;
}
