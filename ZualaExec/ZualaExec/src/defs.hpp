#pragma once
#include <Windows.h>
#include <cstdint>
#include <string>

// ─── Roblox Luau typedefs ────────────────────────────────────────────────────
// Roblox ships a modified Lua 5.1 (Luau). These match the ABI.
typedef struct lua_State lua_State;

// Core Lua functions – resolved at runtime via pattern scan
typedef int   (__cdecl* luaL_loadbuffer_fn)(lua_State* L, const char* buf, size_t sz, const char* chunkname);
typedef int   (__cdecl* lua_pcall_fn)       (lua_State* L, int nargs, int nresults, int msgh);
typedef void  (__cdecl* lua_settop_fn)      (lua_State* L, int idx);
typedef int   (__cdecl* lua_gettop_fn)      (lua_State* L);
typedef void* (__cdecl* lua_tolstring_fn)   (lua_State* L, int idx, size_t* len);
typedef void  (__cdecl* lua_pushstring_fn)  (lua_State* L, const char* s);

// ─── Resolved function pointers ──────────────────────────────────────────────
struct RobloxFunctions {
    lua_State*          L              = nullptr;
    luaL_loadbuffer_fn  luaL_loadbuffer = nullptr;
    lua_pcall_fn        lua_pcall       = nullptr;
    lua_settop_fn       lua_settop      = nullptr;
    lua_gettop_fn       lua_gettop      = nullptr;
    lua_tolstring_fn    lua_tolstring   = nullptr;
    lua_pushstring_fn   lua_pushstring  = nullptr;

    bool valid() const {
        return L && luaL_loadbuffer && lua_pcall && lua_settop;
    }
};

// ─── Pipe name ────────────────────────────────────────────────────────────────
constexpr wchar_t PIPE_NAME[] = L"\\\\.\\pipe\\RbxExec";

// ─── Helpers ─────────────────────────────────────────────────────────────────
inline void log(const char* fmt, ...) {
    static HANDLE con = nullptr;
    if (!con) {
        AllocConsole();
        freopen_s((FILE**)&con, "CONOUT$", "w", stdout);
    }
    char buf[512];
    va_list va; va_start(va, fmt); vsnprintf(buf, sizeof buf, fmt, va); va_end(va);
    printf("[Noob] %s\n", buf);
}
