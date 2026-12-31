// Which Wintun calls work with rights that are only lent to a thread?
#include <windows.h>
#include <sddl.h>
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
    HANDLE t; char n[64] = "?"; DWORD s; SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous; bool lent = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &t);
    if (!lent) OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    BYTE b[256]; char d[64]; DWORD ns = 64, ds = 64; SID_NAME_USE u;
    GetTokenInformation(t, TokenUser, b, 256, &s); LookupAccountSidA(nullptr, reinterpret_cast<TOKEN_USER *>(b)->User.Sid, n, &ns, d, &ds, &u);
    if (lent) GetTokenInformation(t, TokenImpersonationLevel, &level, sizeof level, &s);
    fprintf(out, "  %s: %s, %s token, level %d\n", when, n, lent ? "lent" : "own", (int)level); fflush(out);
}
static void groups()
{
    HANDLE t; if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, FALSE, &t)) { say("open the lent token", false); return; }
    std::vector<BYTE> b(65536); DWORD s; char *x;
    GetTokenInformation(t, TokenGroups, b.data(), (DWORD)b.size(), &s); auto *g = reinterpret_cast<TOKEN_GROUPS *>(b.data());
    for (DWORD i = 0; i < g->GroupCount; i++) { ConvertSidToStringSidA(g->Groups[i].Sid, &x); fprintf(out, "    group %s %lx\n", x, g->Groups[i].Attributes); }
    GetTokenInformation(t, TokenIntegrityLevel, b.data(), (DWORD)b.size(), &s); ConvertSidToStringSidA(reinterpret_cast<TOKEN_MANDATORY_LABEL *>(b.data())->Label.Sid, &x); fprintf(out, "    integrity %s\n", x);
}
static void mutex(const char *what, LPCWSTR name, LPCWSTR sddl)
{
    SECURITY_ATTRIBUTES a = {sizeof a, nullptr, FALSE};
    if (sddl && !ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, &a.lpSecurityDescriptor, nullptr)) { say("sddl", false); return; }
    HANDLE m = CreateMutexW(sddl ? &a : nullptr, FALSE, name); say(what, m != nullptr); if (m) CloseHandle(m);
}
static void mutexes()
{
    const wchar_t *BA = L"O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNRNX;;;HI)";
    mutex("mutex: unnamed, no descriptor", nullptr, nullptr);
    mutex("mutex: unnamed, wintun's", nullptr, BA);
    mutex("mutex: named, no descriptor", L"Global\\p1", nullptr);
    mutex("mutex: named, wintun's", L"Global\\p2", BA);
    mutex("mutex: named, no label", L"Global\\p3", L"O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)");
    mutex("mutex: named, no owner", L"Global\\p4", L"D:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNRNX;;;HI)");
    mutex("mutex: named, owner system", L"Global\\p5", L"O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for (const wchar_t *d : {BA, L"O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;LS)"})
    {
        SECURITY_ATTRIBUTES a = {sizeof a, nullptr, FALSE}; ConvertStringSecurityDescriptorToSecurityDescriptorW(d, 1, &a.lpSecurityDescriptor, nullptr);
        BYTE sid[68]; DWORD n = sizeof sid; CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &n);
        HANDLE b = CreateBoundaryDescriptorW(L"probe", 0); AddSIDToBoundaryDescriptor(&b, sid);
        fprintf(out, "   namespace with %ls\n", d);
        HANDLE ns = CreatePrivateNamespaceW(&a, b, L"probe"); say("namespace", ns != nullptr); if (!ns) continue;
        mutex("mutex in it: wintun's", L"probe\\m1", BA);
        mutex("mutex in it: no descriptor", L"probe\\m2", nullptr);
        ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY); DeleteBoundaryDescriptor(b);
    }
}
static void use(H a)
{
    H s = start(a, 0x400000); say("start a session", s != nullptr); if (!s) return;
    say("RevertToSelf", RevertToSelf()); whoami("after");
    HANDLE t; fprintf(out, "  %s\n", OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) ? "BAD: still lent" : "nothing lent any more");
    BYTE sid[68]; DWORD n = sizeof sid; BOOL admin = TRUE; CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &n); CheckTokenMembership(nullptr, sid, &admin); fprintf(out, "  administrator: %d\n", admin);
    DWORD size; BYTE *p = receive(s, &size); DWORD e = GetLastError(); fprintf(out, "  receive: %s %lu\n", p ? "a packet" : "none, error", p ? size : e);
    p = allocate(s, 60); say("allocate a packet", p != nullptr); if (p) { memset(p, 0, 60); p[0] = 0x45; sendP(s, p); }
    HANDLE dup; say("duplicate the event", DuplicateHandle(GetCurrentProcess(), event(s), GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS));
    endS(s); closeA(a); say("close", true);
}
static int child(const std::wstring &mode)
{
    whoami("start");
    if (mode == L"mutex") { groups(); mutexes(); return 0; }
    load();
    H a = mode == L"create" ? create(L"probe0", L"VPN", nullptr) : openA(L"probe0");
    say(mode == L"create" ? "create the adapter" : "open the adapter", a != nullptr);
    if (a) use(a);
    return 0;
}
static SECURITY_ATTRIBUTES sd(const std::wstring &sddl)
{
    SECURITY_ATTRIBUTES a = {sizeof a, nullptr, FALSE};
    say("descriptor", ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), 1, &a.lpSecurityDescriptor, nullptr));
    return a;
}
static void spawn(const wchar_t *mode, bool low)
{
    fprintf(out, "== %ls, %s\n", mode, low ? "as Local Service with lent rights" : "as the system"); fflush(out);
    HANDLE t = nullptr, own, copy; STARTUPINFOW si = {}; si.cb = sizeof si; wchar_t desk[1] = L""; si.lpDesktop = desk; PROCESS_INFORMATION pi;
    std::wstring line = L"\"" + self() + L"\" child " + mode;
    if (low) say("LogonUser", LogonUserW(L"LocalService", L"NT AUTHORITY", nullptr, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t));
    SECURITY_ATTRIBUTES lend = {}, closed = {};
    if (low)
    {
        std::vector<BYTE> b(4096); DWORD n; wchar_t *x; say("logon SID", GetTokenInformation(t, TokenLogonSid, b.data(), 4096, &n));
        ConvertSidToStringSidW(reinterpret_cast<TOKEN_GROUPS *>(b.data())->Groups[0].Sid, &x); fprintf(out, "    logon %ls\n", x);
        lend = sd(std::wstring(L"O:SYD:P(A;;GA;;;SY)(A;;0xc;;;") + x + L")");
        closed = sd(std::wstring(L"O:SYD:P(A;;GA;;;SY)(A;;GA;;;") + x + L")");
    }
    fclose(out);
    BOOL ok = low ? CreateProcessAsUserW(t, nullptr, &line[0], &closed, &closed, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)
                  : CreateProcessW(nullptr, &line[0], nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    DWORD e = GetLastError(); BOOL lent = TRUE;
    if (ok && low) { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &own); DuplicateTokenEx(own, TOKEN_IMPERSONATE | TOKEN_QUERY, &lend, SecurityImpersonation, TokenImpersonation, &copy); lent = SetThreadToken(&pi.hThread, copy); CloseHandle(copy); CloseHandle(own); }
    if (ok) { ResumeThread(pi.hThread); if (WaitForSingleObject(pi.hProcess, 60000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 9); }
    DWORD code = 0; if (ok) GetExitCodeProcess(pi.hProcess, &code);
    out = fopen("C:\\probe\\log.txt", "a"); if (!ok || !lent) fprintf(out, "  FAIL  start: %lu, lent %d\n", e, lent); fprintf(out, "  exit code %lx\n", code); fflush(out);
}
int wmain(int argc, wchar_t **argv)
{
    out = fopen("C:\\probe\\log.txt", "a"); if (!out) return 3;
    if (argc == 3) return child(argv[2]);
    whoami("parent");
    load(); { H a = create(L"setup", L"VPN", nullptr); say("installer step", a != nullptr); if (a) closeA(a); }
    H held = create(L"probe0", L"VPN", nullptr); say("helper creates the adapter", held != nullptr);
    if (held) { spawn(L"open", true); spawn(L"open", true); closeA(held); say("helper closes it", true); }
    fprintf(out, "FINISHED\n"); fclose(out);
    return 0;
}
