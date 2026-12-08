#include "globals.h"

// ============================================================================
// 子进程即时注入（CreateProcess hook）
// ============================================================================
// 主进程的进程树刷新是 2.4 秒轮询，短命子进程（例如终端里的 curl）会在
// 被注入之前就完成请求并直连真实网络。这里在 CreateProcess 层面把子进程
// 以挂起方式创建并立即注入同一 DLL，消除这个窗口。
//
// 约定：
//   - 只注入与当前 DLL 同架构（x64）的进程；32 位子进程保持原行为。
//   - 注入失败时立即 ResumeThread，避免把应用卡死。
//   - 调用者本身要求 CREATE_SUSPENDED 时，注入后不恢复，由其自行恢复。
//   - NodeName == "Direct"（直连模式）时不做任何注入。

extern bool SetThreadContextInject(HANDLE hProcess, HANDLE hThread,
                                   const std::wstring& fullDllPath,
                                   bool isX86, HANDLE hEvent);

typedef BOOL (WINAPI *PFN_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
    LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI *PFN_CreateProcessA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
    LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

static PFN_CreateProcessW real_CreateProcessW = NULL;
static PFN_CreateProcessA real_CreateProcessA = NULL;

static std::wstring SelfDllPath() {
    wchar_t buf[2 * MAX_PATH] = { 0 };
    if (g_hDllModule) GetModuleFileNameW(g_hDllModule, buf, 2 * MAX_PATH);
    return std::wstring(buf);
}

static bool IsSameArch(HANDLE hProcess) {
    typedef BOOL (WINAPI *PFN_IsWow64Process2)(HANDLE, USHORT*, USHORT*);
    static PFN_IsWow64Process2 pIsWow64Process2 = (PFN_IsWow64Process2)
        GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsWow64Process2");
    if (pIsWow64Process2) {
        USHORT processMachine = 0;
        USHORT nativeMachine = 0;
        if (pIsWow64Process2(hProcess, &processMachine, &nativeMachine)) {
#ifdef _WIN64
            return processMachine == IMAGE_FILE_MACHINE_UNKNOWN;
#else
            return processMachine == IMAGE_FILE_MACHINE_UNKNOWN && nativeMachine == IMAGE_FILE_MACHINE_I386;
#endif
        }
    }
    BOOL wow64 = FALSE;
    if (IsWow64Process(hProcess, &wow64)) {
#ifdef _WIN64
        return !wow64;
#else
        return false;
#endif
    }
    return false;
}

static bool ShouldInjectChild() {
    std::string node;
    bool shutting = g_ShuttingDown;
    {
        std::lock_guard<std::mutex> lock(g_ConfigMutex);
        node = g_Config.NodeName;
    }
    return !shutting && node != "Direct";
}

static void InjectChild(PROCESS_INFORMATION& pi, bool callerWantedSuspended) {
    if (!pi.hProcess || !pi.hThread) return;
    if (!ShouldInjectChild() || !IsSameArch(pi.hProcess)) {
        if (!callerWantedSuspended) ResumeThread(pi.hThread);
        return;
    }
    std::wstring dll = SelfDllPath();
    bool injected = false;
    if (!dll.empty()) {
        injected = SetThreadContextInject(pi.hProcess, pi.hThread, dll, false, NULL);
    }
    if (injected) {
        NetLog("[Child] injected into pid=%lu", (unsigned long)pi.dwProcessId);
    } else {
        NetLog("[Child] inject failed pid=%lu (err=%lu)", (unsigned long)pi.dwProcessId,
               (unsigned long)GetLastError());
    }
    if (!callerWantedSuspended) ResumeThread(pi.hThread);
}

BOOL WINAPI hook_CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    if (!g_Initialized || g_ShuttingDown || !real_CreateProcessW) {
        return real_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
            lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
            lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    }
    bool callerWantedSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD flags = dwCreationFlags | CREATE_SUSPENDED;
    BOOL ok = real_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes,
        lpThreadAttributes, bInheritHandles, flags, lpEnvironment,
        lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    if (!ok || !lpProcessInformation) return ok;
    InjectChild(*lpProcessInformation, callerWantedSuspended);
    return ok;
}

BOOL WINAPI hook_CreateProcessA(LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo,
    LPPROCESS_INFORMATION lpProcessInformation) {
    if (!g_Initialized || g_ShuttingDown || !real_CreateProcessA) {
        return real_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes,
            lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
            lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    }
    bool callerWantedSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    DWORD flags = dwCreationFlags | CREATE_SUSPENDED;
    BOOL ok = real_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes,
        lpThreadAttributes, bInheritHandles, flags, lpEnvironment,
        lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    if (!ok || !lpProcessInformation) return ok;
    InjectChild(*lpProcessInformation, callerWantedSuspended);
    return ok;
}

void InstallProcessHooks() {
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) return;
    // 每次初始化都重建 hook（eject 后重新 GhostInit 时，旧的 trampoline 已失效，
    // 不能因为 real_* 非空就跳过，否则子进程注入会悄悄失效）。
    void* pW = (void*)GetProcAddress(k32, "CreateProcessW");
    if (pW) {
        real_CreateProcessW = NULL;
        if (MH_CreateHook(pW, (void*)hook_CreateProcessW, (void**)&real_CreateProcessW) == MH_OK) {
            NetLog("[Child] CreateProcessW hook installed");
        } else {
            NetLog("[Child] CreateProcessW hook failed");
        }
    }
    void* pA = (void*)GetProcAddress(k32, "CreateProcessA");
    if (pA) {
        real_CreateProcessA = NULL;
        if (MH_CreateHook(pA, (void*)hook_CreateProcessA, (void**)&real_CreateProcessA) == MH_OK) {
            NetLog("[Child] CreateProcessA hook installed");
        } else {
            NetLog("[Child] CreateProcessA hook failed");
        }
    }
}
