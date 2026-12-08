#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "globals.h"

// ============================================================================
// Forward declarations from other modules
// ============================================================================
extern void LoadConfigFromEnv();
extern void InitSharedDnsCache();
extern void EnvInjectFromConfig();
extern void InstallSocketHooks();
extern void InstallDnsHooks();
extern void InstallProcessHooks();
extern void NetLog(const char* format, ...);

// ============================================================================
// Real function pointers (resolved in SetupThreadInternal)
// ============================================================================
connect_t                 real_connect = NULL;
WSAConnect_t              real_WSAConnect = NULL;
ConnectEx_t               real_ConnectEx = NULL;
send_t                    real_send = NULL;
recv_t                    real_recv = NULL;
sendto_t                  real_sendto = NULL;
WSASendTo_t               real_WSASendTo = NULL;
recvfrom_t                real_recvfrom = NULL;
WSARecvFrom_t             real_WSARecvFrom = NULL;
WSASend_t                 real_WSASend = NULL;
WSARecv_t                 real_WSARecv = NULL;
closesocket_t             real_closesocket = NULL;
getpeername_t             real_getpeername = NULL;
getaddrinfo_t             real_getaddrinfo = NULL;
GetAddrInfoW_t            real_GetAddrInfoW = NULL;
gethostbyname_t           real_gethostbyname = NULL;
GetAddrInfoExW_t          real_GetAddrInfoExW = NULL;
DnsQuery_W_t              real_DnsQuery_W = NULL;
DnsQuery_A_t              real_DnsQuery_A = NULL;
DnsFree_t                 real_DnsFree = NULL;
DnsQueryEx_t              real_DnsQueryEx = NULL;
WSAIoctl_t                real_WSAIoctl = NULL;

// ============================================================================
// SetupThreadInternal: resolve function pointers, install MinHook hooks
// ============================================================================
void SetupThreadInternal() {
    // 支持 eject 后重新 GhostInit：清除上次关闭标记，否则所有 hook 会直接透传。
    g_ShuttingDown = false;
    LoadConfigFromEnv();
    MH_Initialize();

    // Start UDP log pipeline
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);
    InitLogging();

    HMODULE h = GetModuleHandleA("ws2_32.dll");
    if (!h) h = LoadLibraryA("ws2_32.dll");
    if (!h) {
        NetLog("[Init] ws2_32.dll is not available; hooks not installed");
        return;
    }

    // Network hooks
    real_send = (send_t)GetProcAddress(h, "send");
    real_recv = (recv_t)GetProcAddress(h, "recv");
    real_sendto = (sendto_t)GetProcAddress(h, "sendto");
    real_WSASendTo = (WSASendTo_t)GetProcAddress(h, "WSASendTo");
    real_recvfrom = (recvfrom_t)GetProcAddress(h, "recvfrom");
    real_WSARecvFrom = (WSARecvFrom_t)GetProcAddress(h, "WSARecvFrom");
    real_WSARecv = (WSARecv_t)GetProcAddress(h, "WSARecv");
    real_closesocket = (closesocket_t)GetProcAddress(h, "closesocket");
    real_getpeername = (getpeername_t)GetProcAddress(h, "getpeername");
    real_connect = (connect_t)GetProcAddress(h, "connect");
    real_WSAConnect = (WSAConnect_t)GetProcAddress(h, "WSAConnect");
    real_getaddrinfo = (getaddrinfo_t)GetProcAddress(h, "getaddrinfo");
    real_GetAddrInfoW = (GetAddrInfoW_t)GetProcAddress(h, "GetAddrInfoW");
    real_gethostbyname = (gethostbyname_t)GetProcAddress(h, "gethostbyname");
    real_WSASend = (WSASend_t)GetProcAddress(h, "WSASend");
    real_WSAIoctl = (WSAIoctl_t)GetProcAddress(h, "WSAIoctl");
    real_GetAddrInfoExW = (GetAddrInfoExW_t)GetProcAddress(h, "GetAddrInfoExW");

    // Eagerly hook ConnectEx — app may have already cached the function pointer
    // via WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) before injection.
    // If we wait for the lazy WSAIoctl hook, cached pointers bypass us entirely.
    {
        SOCKET tmp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (tmp != INVALID_SOCKET) {
            GUID gCE = WSAID_CONNECTEX;
            LPFN_CONNECTEX pCE = NULL;
            DWORD bytes;
            if (WSAIoctl(tmp, SIO_GET_EXTENSION_FUNCTION_POINTER,
                &gCE, sizeof(gCE), &pCE, sizeof(pCE), &bytes, NULL, NULL) == 0 && pCE) {
                if (MH_CreateHook((void*)pCE, (void*)hook_ConnectEx, (void**)&real_ConnectEx) == MH_OK) {
                    NetLog("[Init] ConnectEx eagerly hooked (before app cached pointer)");
                }
            }
            closesocket(tmp);
        }
    }

    // Load dnsapi.dll for DnsQuery hooks (Cygwin/MSYS2 getaddrinfo internally uses these)
    HMODULE hDnsapi = LoadLibraryA("dnsapi.dll");
    if (hDnsapi) {
        real_DnsQuery_W = (DnsQuery_W_t)GetProcAddress(hDnsapi, "DnsQuery_W");
        real_DnsQuery_A = (DnsQuery_A_t)GetProcAddress(hDnsapi, "DnsQuery_A");
        real_DnsFree = (DnsFree_t)GetProcAddress(hDnsapi, "DnsFree");
        real_DnsQueryEx = (DnsQueryEx_t)GetProcAddress(hDnsapi, "DnsQueryEx");
    }

    // Install hooks by category
    InstallSocketHooks();
    InstallDnsHooks();
    InstallProcessHooks();

    // Start DNS proxy thread early so g_DnsProxyPort is ready before hooks fire
    InitSharedDnsCache();
    MH_EnableHook(MH_ALL_HOOKS);
    g_Initialized = true;

    extern DWORD WINAPI DnsProxyThread(LPVOID);
    CreateThread(NULL, 0, DnsProxyThread, NULL, 0, NULL);

    // Start periodic stats reporting to CLI (monitor command)
    CreateThread(NULL, 0, StatsThread, NULL, 0, NULL);

    // Close pre-existing QUIC (UDP 443) sockets so Chrome/Edge fall back to TCP.
    //BreakExistingConnections();

    // Export config to env vars so child processes inherit proxy settings.
    EnvInjectFromConfig();

    NetLog("[Init] stable core initialized.");
}

// ============================================================================
// GhostInit: called by EntryDetour shellcode or DllMain fallback
// ============================================================================
// GhostInit is called by the EntryDetour shellcode via GetProcAddress AFTER
// LoadLibraryW returns — matching proxychains-windows' InitHook() approach.
// It runs in the FIRST thread (the entry-point thread), which is critical for
// Cygwin: Cygwin's cygtls is only correctly set up for the thread that receives
// DLL_PROCESS_ATTACH.  Calling MH_EnableHook from a CreateRemoteThread worker
// thread corrupts cygtls and causes SIGSEGV (proxychains-windows DEVNOTES.md).
//
// Also called from DllMain as a fallback for CreateRemoteThread injection.
// The g_Initialized guard prevents double-initialisation when both paths fire.
extern "C" __declspec(dllexport) void WINAPI GhostInit() {
    if (g_Initialized) return;

    GetEnvironmentVariableA("GHOST_GUID", g_CurrentGuid, sizeof(g_CurrentGuid));
    g_InjectTime = time(nullptr);
    g_InjectTick = GetTickCount();

    // Wrap initialisation in SEH to prevent crashes (e.g. in sandboxed
    // Chrome renderer processes) from killing the host.  Matches the
    // original SetupThread pattern from the initial commit.
#ifdef _MSC_VER
    __try {
        SetupThreadInternal();
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        // Silently absorb crashes — the host process must survive.
        NetLog("[Init] suppressed crash during SetupThreadInternal");
    }
#else
    SetupThreadInternal();
#endif
}

// GhostShutdown: called by the injector before FreeLibrary.  Disables the
// hooks, stops the worker threads and closes their sockets so the DLL can be
// unmapped without leaving a thread executing inside it.
extern "C" __declspec(dllexport) void WINAPI GhostShutdown() {
    if (!g_Initialized.exchange(false)) return;
    g_ShuttingDown = true;

    MH_DisableHook(MH_ALL_HOOKS);
    // 让正在 hook 函数体内执行的线程先返回，避免随后关闭 socket /
    // 卸载时踩到已释放的代码或结构。
    for (int i = 0; i < 10; i++) Sleep(100);
    CloseAllUdpAssocs();
    SsCloseAllTcpRelays();

    SOCKET dnsSock = g_DnsProxyUdpSocket;
    SOCKET logSock = g_LogSocket;
    SOCKET statsSock = g_StatsSocket;
    g_DnsProxyUdpSocket = INVALID_SOCKET;
    g_LogSocket = INVALID_SOCKET;
    g_StatsSocket = INVALID_SOCKET;
    if (dnsSock != INVALID_SOCKET) closesocket(dnsSock);
    if (logSock != INVALID_SOCKET) closesocket(logSock);
    if (statsSock != INVALID_SOCKET) closesocket(statsSock);

    // Give short-lived DNS workers and the stats thread time to observe the
    // flag and return before the module is unmapped.
    for (int i = 0; i < 100 && g_WorkerThreads.load() > 0; i++) {
        Sleep(100);
    }
    MH_Uninitialize();
}

// ============================================================================
// DllMain: entry point for DLL injection
// ============================================================================
// IMPORTANT: DllMain must return quickly — synchronous heavy initialization
// (socket creation, shared memory, MinHook) runs under the loader lock and
// will deadlock or fail in sandboxed processes (Chrome renderers, AppContainer).
// The original ghost_core.cpp spawned a thread; the shellcode calls GhostInit
// for EntryDetour.  We keep both paths: a worker thread for CreateRemoteThread,
// and the exported GhostInit (called by shellcode) runs in the first thread
// for Cygwin compatibility.
HMODULE g_hDllModule = NULL;

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hDllModule = hModule;
        DisableThreadLibraryCalls(hModule);
        // Spawn worker thread — matches original SetupThread pattern.
        // For EntryDetour: the shellcode will also call GhostInit on the first
        // thread (Cygwin cygtls); the g_Initialized guard makes the second call
        // a no-op.  The worker-thread push here ensures CreateRemoteThread
        // injection also triggers full init.
        GhostInit();
    }
    else if (reason == DLL_PROCESS_DETACH && reserved == NULL) {
        // FreeLibrary path: remove patches before the code is unmapped.
        g_ShuttingDown = true;
        if (g_Initialized) {
            g_Initialized = false;
            MH_DisableHook(MH_ALL_HOOKS);
            MH_Uninitialize();
        }
    }
    return TRUE;
}
