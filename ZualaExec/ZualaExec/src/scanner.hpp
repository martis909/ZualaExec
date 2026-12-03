#pragma once
#include <Windows.h>
#include <TlHelp32.h>
#include <Psapi.h>
#include <vector>
#include <cstring>
#include <cstdint>

// ─── Pattern scan over a memory region ───────────────────────────────────────
// pattern: byte values, -1 = wildcard
inline uintptr_t PatternScan(uintptr_t base, size_t size,
                              const std::vector<int>& pattern) {
    const uint8_t* mem = reinterpret_cast<const uint8_t*>(base);
    size_t plen = pattern.size();

    for (size_t i = 0; i + plen <= size; ++i) {
        bool found = true;
        for (size_t j = 0; j < plen; ++j) {
            if (pattern[j] != -1 && mem[i + j] != static_cast<uint8_t>(pattern[j])) {
                found = false;
                break;
            }
        }
        if (found) return base + i;
    }
    return 0;
}

// ─── Parse IDA-style pattern string into vector<int> ─────────────────────────
// e.g. "48 8B 05 ? ? ? ? 48 85 C0"
inline std::vector<int> ParsePattern(const char* str) {
    std::vector<int> out;
    const char* p = str;
    while (*p) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (p[0] == '?' ) { out.push_back(-1); ++p; if (*p == '?') ++p; }
        else {
            char hex[3] = { p[0], p[1], 0 };
            out.push_back(static_cast<int>(strtol(hex, nullptr, 16)));
            p += 2;
        }
    }
    return out;
}

// ─── Scan entire .text section of a module ───────────────────────────────────
inline uintptr_t ScanModule(HMODULE hMod, const char* patternStr) {
    if (!hMod) return 0;

    MODULEINFO mi{};
    GetModuleInformation(GetCurrentProcess(), hMod, &mi, sizeof mi);

    // Locate .text section for tighter, faster scan
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hMod);
    auto* nt  = reinterpret_cast<IMAGE_NT_HEADERS*>((uintptr_t)hMod + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (memcmp(sec->Name, ".text", 5) == 0) {
            uintptr_t base = (uintptr_t)hMod + sec->VirtualAddress;
            size_t    size = sec->Misc.VirtualSize;
            return PatternScan(base, size, ParsePattern(patternStr));
        }
    }

    // Fallback: whole module
    return PatternScan((uintptr_t)hMod, mi.SizeOfImage, ParsePattern(patternStr));
}

// ─── Resolve a RIP-relative 32-bit offset ────────────────────────────────────
// Many Roblox globals are referenced via LEA rax,[rip+offset]
inline uintptr_t ResolveRip(uintptr_t insnAddr, int offsetBytes, int instrLen) {
    int32_t rel = *reinterpret_cast<int32_t*>(insnAddr + offsetBytes);
    return insnAddr + instrLen + rel;
}
