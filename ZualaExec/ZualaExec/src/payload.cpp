/*
 * payload.cpp  —  Roblox executor DLL
 *
 * Flow:
 *  1. DllMain → spawns MainThread
 *  2. MainThread → resolves Lua state + function pointers via pattern scan
 *  3. PipeServer thread → listens on \\.\pipe\RbxExec for scripts
 *  4. On script receive → ExecuteScript() runs it in Roblox's Lua state
 *
 * Build (MSVC x64):
 *   cl /LD /EHsc /O2 /Fe:payload.dll payload.cpp /link Psapi.lib
 *
 * ─── HOW TO UPDATE PATTERNS ───────────────────────────────────────────────────
 * When Roblox updates and breaks offsets:
 *  1. Open RobloxPlayerBeta.exe in IDA / Ghidra / x64dbg
 *  2. Find luaL_loadbuffer: search for the string "attempt to yield"
 *     (it's nearby) or scan for the prologue shown below
 *  3. Find the global lua_State pointer via "luaO_tostring" or "getstate"
 *  4. Update PATTERN_* defines and RIP offsets accordingly
 */

#include "defs.hpp"
#include "scanner.hpp"
#include <thread>
#include <string>
#include <vector>
#include <atomic>

// ─── Patterns (x64, Roblox ~late-2024 baseline — UPDATE THESE) ───────────────
// luaL_loadbuffer:  48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 30 49 8B D8
#define PATTERN_LOADBUFFER "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 30 49 8B D8"

// lua_pcall:        48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 60
#define PATTERN_PCALL     "48 89 5C 24 ? 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 60"

// lua_settop:       48 63 C2 48 85 D2 79 ? 48 03 51 ? 48 2B C8
#define PATTERN_SETTOP    "48 63 C2 48 85 D2 79 ? 48 03 51 ? 48 2B C8"

// lua_gettop:       48 8B 41 ? 48 2B 41 ? 48 C1 F8 04 C3
#define PATTERN_GETTOP    "48 8B 41 ? 48 2B 41 ? 48 C1 F8 04 C3"

// lua_tolstring:    48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 20 48 8B FA 8B F1
#define PATTERN_TOLSTRING "48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC 20 48 8B FA 8B F1"

// Global lua_State*: LEA pattern referencing the global script scheduler state
// Typically found near "ScriptContext" string references
// Format: 48 8B 05 [4-byte RIP offset]  →  rip+offset = &g_luaState
#define PATTERN_LUASTATE  "48 8B 05 ? ? ? ? 48 85 C0 74 ? 48 8B 48 ? 48 85 C9"
#define LUASTATE_RIP_OFF  3   // offset to the 4-byte RIP displacement
#define LUASTATE_RIP_LEN  7   // instruction length

// ─── Globals ─────────────────────────────────────────────────────────────────
static RobloxFunctions g_rbx;
static std::atomic<bool> g_ready{ false };

// ─── Resolve all function pointers ───────────────────────────────────────────
static bool Resolve() {
    HMODULE hRbx = GetModuleHandleW(nullptr); // Roblox is the host EXE
    if (!hRbx) return false;

    // Resolve lua_State global pointer
    uintptr_t lsRef = ScanModule(hRbx, PATTERN_LUASTATE);
    if (!lsRef) { log("lua_State pattern not found"); return false; }
    uintptr_t lsPtr = ResolveRip(lsRef, LUASTATE_RIP_OFF, LUASTATE_RIP_LEN);
    g_rbx.L = *reinterpret_cast<lua_State**>(lsPtr);
    if (!g_rbx.L) { log("lua_State is null — Roblox may not be in-game yet"); return false; }

    // Resolve function pointers
    uintptr_t a;

    a = ScanModule(hRbx, PATTERN_LOADBUFFER);
    if (!a) { log("luaL_loadbuffer not found"); return false; }
    g_rbx.luaL_loadbuffer = reinterpret_cast<luaL_loadbuffer_fn>(a);

    a = ScanModule(hRbx, PATTERN_PCALL);
    if (!a) { log("lua_pcall not found"); return false; }
    g_rbx.lua_pcall = reinterpret_cast<lua_pcall_fn>(a);

    a = ScanModule(hRbx, PATTERN_SETTOP);
    if (!a) { log("lua_settop not found"); return false; }
    g_rbx.lua_settop = reinterpret_cast<lua_settop_fn>(a);

    a = ScanModule(hRbx, PATTERN_GETTOP);
    if (!a) { log("lua_gettop not found"); return false; }
    g_rbx.lua_gettop = reinterpret_cast<lua_gettop_fn>(a);

    a = ScanModule(hRbx, PATTERN_TOLSTRING);
    if (!a) { log("lua_tolstring not found"); return false; }
    g_rbx.lua_tolstring = reinterpret_cast<lua_tolstring_fn>(a);

    log("All pointers resolved — L=%p  loadbuffer=%p  pcall=%p",
        g_rbx.L, g_rbx.luaL_loadbuffer, g_rbx.lua_pcall);
    return true;
}

// ─── Execute a Lua script string ─────────────────────────────────────────────
static bool ExecuteScript(const std::string& src) {
    if (!g_rbx.valid()) {
        log("Not ready — resolve first");
        return false;
    }

    lua_State* L = g_rbx.L;

    // Load the buffer as a chunk named "@script"
    int r = g_rbx.luaL_loadbuffer(L, src.c_str(), src.size(), "@script");
    if (r != 0) {
        // Error string is on top of the stack
        size_t len = 0;
        const char* err = reinterpret_cast<const char*>(
            g_rbx.lua_tolstring(L, -1, &len));
        log("Load error: %.*s", (int)len, err);
        g_rbx.lua_settop(L, -2); // pop error
        return false;
    }

    // Call the loaded chunk (0 args, 0 results, no error handler)
    r = g_rbx.lua_pcall(L, 0, 0, 0);
    if (r != 0) {
        size_t len = 0;
        const char* err = reinterpret_cast<const char*>(
            g_rbx.lua_tolstring(L, -1, &len));
        log("Runtime error: %.*s", (int)len, err);
        g_rbx.lua_settop(L, -2);
        return false;
    }

    log("Script executed OK");
    return true;
}

// ─── Named-pipe server ────────────────────────────────────────────────────────
// UI sends scripts here; we receive and execute them.
static DWORD WINAPI PipeServer(LPVOID) {
    while (true) {
        HANDLE hPipe = CreateNamedPipeW(
            PIPE_NAME,
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,          // max instances
            0,          // out buf
            65536,      // in buf (64 KB)
            0,          // default timeout
            nullptr);

        if (hPipe == INVALID_HANDLE_VALUE) {
            log("CreateNamedPipe failed: %lu", GetLastError());
            Sleep(500);
            continue;
        }

        // Wait for the UI to connect
        if (!ConnectNamedPipe(hPipe, nullptr) &&
            GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(hPipe);
            continue;
        }

        // Read the script (up to 64 KB)
        std::string script;
        script.resize(65536);
        DWORD bytesRead = 0;
        BOOL ok = ReadFile(hPipe, &script[0], (DWORD)script.size() - 1,
                           &bytesRead, nullptr);
        CloseHandle(hPipe);

        if (!ok || bytesRead == 0) continue;
        script.resize(bytesRead);

        if (g_ready.load()) {
            ExecuteScript(script);
        } else {
            log("Not ready yet — waiting for Lua state");
        }
    }
    return 0;
}

// ─── Main initialization thread ──────────────────────────────────────────────
static DWORD WINAPI MainThread(LPVOID) {
    log("Payload loaded — scanning for Roblox internals...");

    // Retry until we're in-game and L is non-null (can take a few seconds)
    for (int attempt = 0; attempt < 60; ++attempt) {
        if (Resolve()) {
            g_ready = true;
            log("Ready — waiting for scripts on pipe");
            break;
        }
        Sleep(1000);
    }

    if (!g_ready) log("Gave up resolving after 60s");
    return 0;
}

// ─── DLL entry point ─────────────────────────────────────────────────────────
BOOL WINAPI DllMain(HINSTANCE hDll, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hDll);
        CreateThread(nullptr, 0, MainThread,  nullptr, 0, nullptr);
        CreateThread(nullptr, 0, PipeServer,  nullptr, 0, nullptr);
    }
    return TRUE;
}
