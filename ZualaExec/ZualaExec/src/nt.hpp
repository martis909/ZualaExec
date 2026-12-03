#pragma once
/*
 * nt.hpp — undocumented NT functions called directly to dodge
 *           usermode hooks that Hyperion places on Win32 wrappers
 */
#include <Windows.h>
#include <winternl.h>

#ifndef NT_SUCCESS
#  define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#endif

using NtAllocateVirtualMemory_t = NTSTATUS(NTAPI*)(
    HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);

using NtWriteVirtualMemory_t = NTSTATUS(NTAPI*)(
    HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);

using NtReadVirtualMemory_t = NTSTATUS(NTAPI*)(
    HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);

using NtProtectVirtualMemory_t = NTSTATUS(NTAPI*)(
    HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);

using NtFreeVirtualMemory_t = NTSTATUS(NTAPI*)(
    HANDLE, PVOID*, PSIZE_T, ULONG);

using NtOpenProcess_t = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);

// NtCreateThreadEx — creates a thread without triggering standard
// CreateRemoteThread callbacks; flag 0x4 hides it from debuggers.
using NtCreateThreadEx_t = NTSTATUS(NTAPI*)(
    PHANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    PVOID ObjectAttributes,
    HANDLE ProcessHandle,
    PVOID StartAddress,
    PVOID Parameter,
    ULONG Flags,              // 0x4 = THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER
    SIZE_T ZeroBits,
    SIZE_T StackSize,
    SIZE_T MaximumStackSize,
    PVOID AttributeList);

struct NtFns {
    NtAllocateVirtualMemory_t AllocVm    = nullptr;
    NtWriteVirtualMemory_t    WriteVm    = nullptr;
    NtReadVirtualMemory_t     ReadVm     = nullptr;
    NtProtectVirtualMemory_t  ProtVm     = nullptr;
    NtFreeVirtualMemory_t     FreeVm     = nullptr;
    NtOpenProcess_t           OpenProc   = nullptr;
    NtCreateThreadEx_t        CreateThr  = nullptr;

    bool load() {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return false;
        auto G = [&](const char* n) { return GetProcAddress(ntdll, n); };
        AllocVm   = (NtAllocateVirtualMemory_t) G("NtAllocateVirtualMemory");
        WriteVm   = (NtWriteVirtualMemory_t)    G("NtWriteVirtualMemory");
        ReadVm    = (NtReadVirtualMemory_t)     G("NtReadVirtualMemory");
        ProtVm    = (NtProtectVirtualMemory_t)  G("NtProtectVirtualMemory");
        FreeVm    = (NtFreeVirtualMemory_t)     G("NtFreeVirtualMemory");
        OpenProc  = (NtOpenProcess_t)           G("NtOpenProcess");
        CreateThr = (NtCreateThreadEx_t)        G("NtCreateThreadEx");
        return AllocVm && WriteVm && ProtVm && CreateThr;
    }
};

inline NtFns& NT() {
    static NtFns fns;
    static bool  loaded = false;
    if (!loaded) { fns.load(); loaded = true; }
    return fns;
}
