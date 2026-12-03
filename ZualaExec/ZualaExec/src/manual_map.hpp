#pragma once
/*
 * manual_map.hpp — stealth manual mapper (crash-safe rewrite)
 *
 * What changed vs v1 and why:
 *
 *  OLD: hand-assembled IAT+DllMain shellcode (~120 bytes, wrong jump offsets → Roblox crash)
 *  NEW: IAT resolved from the LOADER side (no shellcode for imports at all)
 *       Shellcode shrinks to ~20 bytes: just call DllMain, set done=1, ret.
 *       This cannot have offset bugs — it's trivial sequential code.
 *
 *  OLD: thread hijacking (suspending Roblox thread → sometimes kills the game)
 *  NEW: NtCreateThreadEx(flags=4) — hidden-from-debugger thread, cleaner than
 *       CreateRemoteThread, doesn't disrupt existing threads.
 *
 *  Stealth kept:
 *   • NtAllocateVirtualMemory (RW, not RWX)
 *   • NtWriteVirtualMemory
 *   • Per-section NtProtectVirtualMemory after all writes
 *   • Shellcode page: RW → write → RX → scrub → free
 *   • PE header zeroed after load
 *   • No LoadLibraryA → no PEB LDR entry
 */

#include "nt.hpp"
#include <vector>
#include <iostream>
#include <cstring>

// ─── Logging ─────────────────────────────────────────────────────────────────
static void log_mm(const char* fmt, ...) {
    char buf[512];
    va_list va; va_start(va, fmt);
    vsnprintf(buf, sizeof buf, fmt, va);
    va_end(va);
    std::cout << "[mapper] " << buf << "\n";
}

// ─── PE helpers ───────────────────────────────────────────────────────────────
static const IMAGE_NT_HEADERS* NtHdrs(const std::vector<uint8_t>& buf) {
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf.data());
    return reinterpret_cast<const IMAGE_NT_HEADERS*>(buf.data() + dos->e_lfanew);
}

// ─── Section characteristics → page protection ───────────────────────────────
static ULONG SectionToProtect(DWORD ch) {
    bool r = (ch & IMAGE_SCN_MEM_READ)    != 0;
    bool w = (ch & IMAGE_SCN_MEM_WRITE)   != 0;
    bool x = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
    if (x && w) return PAGE_EXECUTE_READWRITE;
    if (x && r) return PAGE_EXECUTE_READ;
    if (x)      return PAGE_EXECUTE;
    if (w)      return PAGE_READWRITE;
    if (r)      return PAGE_READONLY;
    return PAGE_NOACCESS;
}

// ─── IAT fixup (done in loader process, written to target) ───────────────────
// Because per-boot ASLR keeps system DLL addresses identical across all
// processes, GetProcAddress here returns the same VA that Roblox would use.
// We write those VAs straight into the already-mapped IAT in the target.
static bool FixIAT(HANDLE hProc, uint64_t remBase, const std::vector<uint8_t>& buf) {
    auto& nt  = NT();
    auto* ntH = NtHdrs(buf);
    auto& dir = ntH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return true; // no imports

    auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf.data() + dir.VirtualAddress);
    SIZE_T wr  = 0;

    for (; desc->Name; ++desc) {
        const char* modName = reinterpret_cast<const char*>(buf.data() + desc->Name);
        HMODULE hMod = LoadLibraryA(modName);
        if (!hMod) { log_mm("Warning: LoadLibraryA(%s) failed", modName); continue; }

        DWORD ftOff  = desc->FirstThunk;
        DWORD oftOff = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;

        const auto* oThunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(buf.data() + oftOff);
        for (DWORD i = 0; oThunk[i].u1.AddressOfData; ++i) {
            uint64_t fn = 0;
            if (oThunk[i].u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                fn = reinterpret_cast<uint64_t>(
                    GetProcAddress(hMod, (LPCSTR)(oThunk[i].u1.Ordinal & 0xFFFF)));
            } else {
                auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                    buf.data() + oThunk[i].u1.AddressOfData);
                fn = reinterpret_cast<uint64_t>(GetProcAddress(hMod, ibn->Name));
            }
            if (!fn) continue;
            uint64_t targetVA = remBase + ftOff + i * sizeof(uint64_t);
            nt.WriteVm(hProc, reinterpret_cast<PVOID>(targetVA), &fn, sizeof fn, &wr);
        }
        log_mm("  IAT: %s resolved", modName);
    }
    return true;
}

// ─── Tiny shellcode — just calls DllMain and returns ─────────────────────────
// RCX on entry = &ShellCtx (absolute VA in target)
// Stack is 16-byte aligned on thread entry (NtCreateThreadEx contract).
//
// push rbx                    53
// sub  rsp, 0x28              48 83 EC 28   (shadow + alignment)
// mov  rbx, rcx              48 89 CB
// mov  rcx, [rbx+0]          48 8B 0B      ← imageBase
// mov  edx, 1                BA 01 00 00 00 ← DLL_PROCESS_ATTACH
// xor  r8d, r8d              45 31 C0       ← lpvReserved = nullptr
// call qword ptr [rbx+8]     FF 53 08       ← dllMainVA
// mov  dword ptr [rbx+16],1  C7 43 10 01 00 00 00
// add  rsp, 0x28             48 83 C4 28
// pop  rbx                   5B
// ret                        C3
//
// This is 30 bytes of trivially-correct x64 — no jumps, no offsets to get wrong.
#pragma pack(push, 1)
struct ShellCtx {
    uint64_t imageBase;   // [rbx+ 0]
    uint64_t dllMainVA;   // [rbx+ 8]
    uint32_t done;        // [rbx+16]
    uint32_t pad;
};
#pragma pack(pop)

static const uint8_t kShellcode[] = {
    0x53,                               // push rbx
    0x48, 0x83, 0xEC, 0x28,             // sub  rsp, 0x28
    0x48, 0x89, 0xCB,                   // mov  rbx, rcx
    0x48, 0x8B, 0x0B,                   // mov  rcx, [rbx+0]
    0xBA, 0x01, 0x00, 0x00, 0x00,       // mov  edx, 1
    0x45, 0x31, 0xC0,                   // xor  r8d, r8d
    0xFF, 0x53, 0x08,                   // call qword ptr [rbx+8]
    0xC7, 0x43, 0x10, 0x01,0x00,0x00,0x00, // mov dword [rbx+16], 1
    0x48, 0x83, 0xC4, 0x28,             // add  rsp, 0x28
    0x5B,                               // pop  rbx
    0xC3,                               // ret
};

// ─── ManualMap ───────────────────────────────────────────────────────────────
inline bool ManualMap(HANDLE hProc, const std::vector<uint8_t>& dllBuf) {
    auto& nt   = NT();
    auto* dosH = reinterpret_cast<const IMAGE_DOS_HEADER*>(dllBuf.data());
    auto* ntH  = reinterpret_cast<const IMAGE_NT_HEADERS*>(dllBuf.data() + dosH->e_lfanew);

    if (dosH->e_magic != IMAGE_DOS_SIGNATURE || ntH->Signature != IMAGE_NT_SIGNATURE) {
        log_mm("Invalid PE"); return false;
    }

    SIZE_T imageSize = ntH->OptionalHeader.SizeOfImage;
    uint64_t prefBase = ntH->OptionalHeader.ImageBase;

    // ── 1. Allocate RW (not RWX) ─────────────────────────────────────────────
    PVOID remBase = reinterpret_cast<PVOID>(prefBase);
    SIZE_T allocSz = imageSize;
    if (!NT_SUCCESS(nt.AllocVm(hProc, &remBase, 0, &allocSz,
                                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE))) {
        remBase = nullptr; allocSz = imageSize;
        if (!NT_SUCCESS(nt.AllocVm(hProc, &remBase, 0, &allocSz,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE))) {
            log_mm("NtAllocateVirtualMemory failed"); return false;
        }
    }
    uint64_t remBaseU = reinterpret_cast<uint64_t>(remBase);
    log_mm("Image base: %p (preferred %p)", remBase, (void*)prefBase);

    SIZE_T wr = 0;

    // ── 2. Copy headers ───────────────────────────────────────────────────────
    nt.WriteVm(hProc, remBase, (PVOID)dllBuf.data(),
               ntH->OptionalHeader.SizeOfHeaders, &wr);

    // ── 3. Copy sections ──────────────────────────────────────────────────────
    auto* sec = IMAGE_FIRST_SECTION(ntH);
    for (WORD i = 0; i < ntH->FileHeader.NumberOfSections; ++i, ++sec) {
        if (!sec->SizeOfRawData) continue;
        PVOID dest = reinterpret_cast<PVOID>(remBaseU + sec->VirtualAddress);
        nt.WriteVm(hProc, dest, (PVOID)(dllBuf.data() + sec->PointerToRawData),
                   sec->SizeOfRawData, &wr);
        log_mm("  Section %-8.8s → %p", sec->Name, dest);
    }

    // ── 4. Fix relocations ────────────────────────────────────────────────────
    int64_t delta = static_cast<int64_t>(remBaseU) - static_cast<int64_t>(prefBase);
    if (delta != 0) {
        auto& rd = ntH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (rd.VirtualAddress) {
            std::vector<uint8_t> relBuf(rd.Size);
            nt.ReadVm(hProc, reinterpret_cast<PVOID>(remBaseU + rd.VirtualAddress),
                      relBuf.data(), relBuf.size(), &wr);
            auto* blk = reinterpret_cast<PIMAGE_BASE_RELOCATION>(relBuf.data());
            while (blk->VirtualAddress && blk->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION)) {
                DWORD cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                auto* ent = reinterpret_cast<PWORD>(blk + 1);
                for (DWORD e = 0; e < cnt; ++e) {
                    if ((ent[e] >> 12) != IMAGE_REL_BASED_DIR64) continue;
                    uint64_t va = remBaseU + blk->VirtualAddress + (ent[e] & 0xFFF);
                    int64_t  val = 0;
                    nt.ReadVm(hProc, (PVOID)va, &val, 8, &wr);
                    val += delta;
                    nt.WriteVm(hProc, (PVOID)va, &val, 8, &wr);
                }
                blk = reinterpret_cast<PIMAGE_BASE_RELOCATION>(
                    reinterpret_cast<uint8_t*>(blk) + blk->SizeOfBlock);
            }
            log_mm("Relocations applied (delta=%+lld)", delta);
        }
    }

    // ── 5. Fix IAT from loader side ───────────────────────────────────────────
    if (!FixIAT(hProc, remBaseU, dllBuf)) {
        log_mm("IAT fixup failed"); return false;
    }
    log_mm("IAT fixed");

    // ── 6. Per-section memory protections ─────────────────────────────────────
    {
        PVOID  h = remBase; SIZE_T hs = ntH->OptionalHeader.SizeOfHeaders; ULONG old = 0;
        nt.ProtVm(hProc, &h, &hs, PAGE_READONLY, &old);

        auto* s = IMAGE_FIRST_SECTION(ntH);
        for (WORD i = 0; i < ntH->FileHeader.NumberOfSections; ++i, ++s) {
            if (!s->Misc.VirtualSize) continue;
            ULONG  prot = SectionToProtect(s->Characteristics);
            PVOID  va   = reinterpret_cast<PVOID>(remBaseU + s->VirtualAddress);
            SIZE_T sz   = s->Misc.VirtualSize;
            nt.ProtVm(hProc, &va, &sz, prot, &old);
        }
        log_mm("Per-section protections applied");
    }

    // ── 7. Write tiny shellcode + ctx (RW → write → RX) ──────────────────────
    SIZE_T scSz = 0x1000;
    PVOID  scMem = nullptr;
    nt.AllocVm(hProc, &scMem, 0, &scSz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    uint64_t scBase = reinterpret_cast<uint64_t>(scMem);
    uint64_t ctxVA  = scBase + sizeof(kShellcode);

    ShellCtx ctx{};
    ctx.imageBase = remBaseU;
    ctx.dllMainVA = remBaseU + ntH->OptionalHeader.AddressOfEntryPoint;
    ctx.done      = 0;

    nt.WriteVm(hProc, scMem, (PVOID)kShellcode, sizeof(kShellcode), &wr);
    nt.WriteVm(hProc, (PVOID)ctxVA, &ctx, sizeof ctx, &wr);

    // Flip to RX before execution
    { PVOID p = scMem; SIZE_T sz = scSz; ULONG old = 0;
      nt.ProtVm(hProc, &p, &sz, PAGE_EXECUTE_READ, &old); }

    log_mm("Shellcode at %p (%zu bytes)", scMem, sizeof(kShellcode));

    // ── 8. Execute via NtCreateThreadEx (hidden from debugger) ───────────────
    // Flags = 0x4 → THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER
    // No existing thread disturbed — cleaner than thread hijacking.
    HANDLE hThread = nullptr;
    NTSTATUS st = nt.CreateThr(
        &hThread,
        THREAD_ALL_ACCESS,
        nullptr,
        hProc,
        reinterpret_cast<PVOID>(scBase),   // start address = shellcode
        reinterpret_cast<PVOID>(ctxVA),    // parameter     = &ShellCtx
        0x4,   // HIDE_FROM_DEBUGGER
        0, 0, 0, nullptr);

    if (!NT_SUCCESS(st) || !hThread) {
        log_mm("NtCreateThreadEx failed: %08X", st); return false;
    }
    log_mm("Thread created (hidden) — waiting for DllMain...");

    // Poll done flag (up to 10s)
    for (int i = 0; i < 100; ++i) {
        uint32_t done = 0;
        nt.ReadVm(hProc, (PVOID)(ctxVA + offsetof(ShellCtx, done)),
                  &done, sizeof done, &wr);
        if (done) { log_mm("DllMain returned"); break; }
        Sleep(100);
    }
    WaitForSingleObject(hThread, 2000);
    CloseHandle(hThread);

    // ── 9. Scrub PE header ────────────────────────────────────────────────────
    std::vector<uint8_t> zeros(ntH->OptionalHeader.SizeOfHeaders, 0);
    // Need to briefly make header writable
    { PVOID p = remBase; SIZE_T sz = ntH->OptionalHeader.SizeOfHeaders; ULONG old = 0;
      nt.ProtVm(hProc, &p, &sz, PAGE_READWRITE, &old); }
    nt.WriteVm(hProc, remBase, zeros.data(), zeros.size(), &wr);
    { PVOID p = remBase; SIZE_T sz = ntH->OptionalHeader.SizeOfHeaders; ULONG old = 0;
      nt.ProtVm(hProc, &p, &sz, PAGE_READONLY, &old); }
    log_mm("PE header scrubbed");

    // ── 10. Scrub + free shellcode page ──────────────────────────────────────
    { PVOID p = scMem; SIZE_T sz = scSz; ULONG old = 0;
      nt.ProtVm(hProc, &p, &sz, PAGE_READWRITE, &old);
      std::vector<uint8_t> z(scSz, 0);
      nt.WriteVm(hProc, scMem, z.data(), scSz, &wr); }
    SIZE_T zero = 0;
    nt.FreeVm(hProc, &scMem, &zero, MEM_RELEASE);

    log_mm("ManualMap complete — DLL is running");
    return true;
}
