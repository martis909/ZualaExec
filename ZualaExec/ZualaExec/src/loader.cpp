/*
 * loader.cpp — Zuala Executor (all-in-one GUI)
 *
 * Single exe:
 *   - Dark Win32 GUI (no Python, no external files)
 *   - payload.dll embedded as RCDATA resource
 *   - Inject button: extracts DLL from resource, manual-maps into Roblox
 *   - Execute button: sends script over named pipe to payload
 *   - Works exactly like Xeno
 *
 * Build:
 *   rc payload.rc → payload.res
 *   cl /EHsc /O2 /std:c++17 loader.cpp payload.res /Fe:loader.exe
 *      /link kernel32.lib ntdll.lib user32.lib gdi32.lib comctl32.lib
 *      /SUBSYSTEM:WINDOWS
 */

#define WIN32_LEAN_AND_MEAN
#define UNICODE
#include <Windows.h>
#include <TlHelp32.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <chrono>
#include "manual_map.hpp"

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

// ─── Resource ID (must match payload.rc) ─────────────────────────────────────
#define PAYLOAD_RES_ID 1

// ─── Control IDs ─────────────────────────────────────────────────────────────
#define ID_INJECT  200
#define ID_EXECUTE 201
#define ID_CLEAR   202
#define ID_EDIT    203

// ─── Colours ─────────────────────────────────────────────────────────────────
#define RGB_BG     RGB(13, 13, 20)
#define RGB_SURF   RGB(22, 22, 34)
#define RGB_SURF2  RGB(28, 28, 44)
#define RGB_BORDER RGB(42, 42, 60)
#define RGB_PURPLE RGB(155,93,229)
#define RGB_CYAN   RGB(0, 245, 212)
#define RGB_TEXT   RGB(232,228,245)
#define RGB_DIM    RGB(120,117,144)
#define RGB_GREEN  RGB(78, 204,163)
#define RGB_RED    RGB(220, 80, 80)

// ─── Globals ──────────────────────────────────────────────────────────────────
static HWND  g_hWnd    = nullptr;
static HWND  g_hEdit   = nullptr;
static HFONT g_hMono   = nullptr;
static HFONT g_hUI     = nullptr;
static HBRUSH g_brBg   = nullptr;
static HBRUSH g_brSurf = nullptr;
static HBRUSH g_brEdit = nullptr;

static std::atomic<bool>  g_injected{false};
static std::wstring g_status   = L"Open Roblox, get in a game, then click Inject";
static COLORREF     g_statCol  = RGB_DIM;
static CRITICAL_SECTION g_cs{};

static const wchar_t PIPE[] = L"\\\\.\\pipe\\RbxExec";

// ─── SetStatus (thread-safe) ──────────────────────────────────────────────────
static void SetStatus(const wchar_t* msg, COLORREF col) {
    EnterCriticalSection(&g_cs);
    g_status  = msg;
    g_statCol = col;
    LeaveCriticalSection(&g_cs);
    if (g_hWnd) InvalidateRect(g_hWnd, nullptr, FALSE);
}

// ─── Extract embedded payload.dll ─────────────────────────────────────────────
static std::vector<uint8_t> ExtractPayload() {
    HMODULE self = GetModuleHandleW(nullptr);
    HRSRC   res  = FindResourceW(self, MAKEINTRESOURCEW(PAYLOAD_RES_ID), RT_RCDATA);
    if (!res) return {};
    HGLOBAL g = LoadResource(self, res);
    if (!g)  return {};
    auto* p = static_cast<uint8_t*>(LockResource(g));
    DWORD  n = SizeofResource(self, res);
    if (!p || !n) return {};
    return {p, p + n};
}

// ─── Find Roblox PID ──────────────────────────────────────────────────────────
static DWORD FindPid() {
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{sizeof pe};
    if (Process32FirstW(snap, &pe)) do {
        if (!_wcsicmp(pe.szExeFile, L"RobloxPlayerBeta.exe"))
            { pid = pe.th32ProcessID; break; }
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    return pid;
}

// ─── Injection (runs on worker thread) ────────────────────────────────────────
static void DoInject() {
    SetStatus(L"Waiting for Roblox...", RGB_PURPLE);

    DWORD pid = 0;
    for (int i = 0; i < 120 && !pid; ++i) {
        pid = FindPid();
        if (!pid) std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    if (!pid) { SetStatus(L"✕  Roblox not found — open it and get in a game", RGB_RED); return; }

    SetStatus(L"Found Roblox — waiting 3s for game to load...", RGB_PURPLE);
    std::this_thread::sleep_for(std::chrono::seconds(3));

    auto buf = ExtractPayload();
    if (buf.empty()) { SetStatus(L"✕  Payload resource missing (rebuild)", RGB_RED); return; }

    // Open Roblox process
    CLIENT_ID cid{(HANDLE)(uintptr_t)pid, nullptr};
    OBJECT_ATTRIBUTES oa{}; oa.Length = sizeof oa;
    HANDLE hProc = nullptr;
    NT().OpenProc(&hProc, PROCESS_ALL_ACCESS, &oa, &cid);
    if (!hProc) hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!hProc) { SetStatus(L"✕  Couldn't open Roblox — try running as same user", RGB_RED); return; }

    SetStatus(L"Injecting (stealth)...", RGB_PURPLE);
    bool ok = ManualMap(hProc, buf);
    CloseHandle(hProc);

    if (ok) {
        g_injected = true;
        SetStatus(L"✓  Injected! Paste a script and click Execute", RGB_GREEN);
    } else {
        SetStatus(L"✕  Inject failed — make sure you're in a game, not the menu", RGB_RED);
    }
}

// ─── Execute script ───────────────────────────────────────────────────────────
static void DoExecute() {
    // Get script text
    int len = GetWindowTextLengthW(g_hEdit);
    if (len == 0) { SetStatus(L"⚠  Nothing to execute", RGB_DIM); return; }
    std::wstring ws(len + 1, L'\0');
    GetWindowTextW(g_hEdit, &ws[0], len + 1);
    ws.resize(len);

    // Convert to UTF-8
    int n = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string utf8(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), -1, &utf8[0], n, nullptr, nullptr);
    utf8.resize(n - 1); // strip null terminator

    SetStatus(L"Sending script...", RGB_CYAN);

    HANDLE pipe = CreateFileW(PIPE, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND)
            SetStatus(L"✕  Not connected — click Inject first", RGB_RED);
        else
            SetStatus(L"✕  Pipe error — DLL may not be ready yet", RGB_RED);
        return;
    }

    DWORD written = 0;
    WriteFile(pipe, utf8.c_str(), (DWORD)utf8.size(), &written, nullptr);
    CloseHandle(pipe);

    SetStatus(L"✓  Script sent!", RGB_GREEN);
}

// ─── Custom button draw ───────────────────────────────────────────────────────
static void DrawBtn(DRAWITEMSTRUCT* di) {
    HDC dc = di->hDC;
    RECT rc = di->rcItem;

    bool pressed = (di->itemState & ODS_SELECTED) != 0;
    bool hover   = (di->itemState & ODS_HOTLIGHT)  != 0;

    COLORREF bg; const wchar_t* label;
    switch (di->CtlID) {
        case ID_INJECT:  bg = RGB_PURPLE;        label = L"⚡  Inject";   break;
        case ID_EXECUTE: bg = RGB(30, 100, 60);  label = L"▶  Execute";  break;
        case ID_CLEAR:   bg = RGB_SURF2;         label = L"Clear";            break;
        default:         bg = RGB_SURF;          label = L"";                 break;
    }

    auto dim = [](COLORREF c, int pct) {
        return RGB(GetRValue(c)*pct/100, GetGValue(c)*pct/100, GetBValue(c)*pct/100);
    };
    if (pressed)    bg = dim(bg, 70);
    else if (hover) bg = RGB(min(255, GetRValue(bg)+25),
                              min(255, GetGValue(bg)+25),
                              min(255, GetBValue(bg)+25));

    // Rounded fill via clip region
    HRGN rgn = CreateRoundRectRgn(rc.left, rc.top, rc.right, rc.bottom, 10, 10);
    SelectClipRgn(dc, rgn);
    HBRUSH br = CreateSolidBrush(bg);
    FillRect(dc, &rc, br);
    DeleteObject(br);
    SelectClipRgn(dc, nullptr);
    DeleteObject(rgn);

    // Label
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB_TEXT);
    SelectObject(dc, g_hUI);
    DrawTextW(dc, label, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

// ─── Main window proc ─────────────────────────────────────────────────────────
static LRESULT CALLBACK WndProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {

    case WM_CREATE: {
        RECT rc; GetClientRect(hw, &rc);
        int W = rc.right, H = rc.bottom;

        g_hMono   = CreateFontW(14,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,
                      OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,
                      FIXED_PITCH, L"Consolas");
        g_hUI     = CreateFontW(13,0,0,0,FW_SEMIBOLD,0,0,0,DEFAULT_CHARSET,
                      OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,
                      DEFAULT_PITCH, L"Segoe UI");
        g_brBg    = CreateSolidBrush(RGB_BG);
        g_brSurf  = CreateSolidBrush(RGB_SURF);
        g_brEdit  = CreateSolidBrush(RGB_SURF);

        // Three buttons in top bar
        DWORD bs = WS_CHILD|WS_VISIBLE|BS_OWNERDRAW;
        CreateWindowExW(0,L"BUTTON",L"",bs, 10,10,130,32,hw,(HMENU)ID_INJECT, nullptr,nullptr);
        CreateWindowExW(0,L"BUTTON",L"",bs,148,10,130,32,hw,(HMENU)ID_EXECUTE,nullptr,nullptr);
        CreateWindowExW(0,L"BUTTON",L"",bs,286,10, 80,32,hw,(HMENU)ID_CLEAR,  nullptr,nullptr);

        // Script editor
        g_hEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT",
            L"-- paste script here\r\n",
            WS_CHILD|WS_VISIBLE|WS_VSCROLL|ES_MULTILINE|ES_WANTRETURN|ES_AUTOVSCROLL,
            10, 56, W-20, H-96, hw, (HMENU)ID_EDIT, nullptr, nullptr);
        SendMessageW(g_hEdit, WM_SETFONT, (WPARAM)g_hMono, TRUE);
        return 0;
    }

    case WM_SIZE: {
        int W = LOWORD(lp), H = HIWORD(lp);
        if (g_hEdit) SetWindowPos(g_hEdit,nullptr,10,56,W-20,H-96,SWP_NOZORDER);
        return 0;
    }

    case WM_ERASEBKGND: {
        HDC dc = (HDC)wp;
        RECT rc; GetClientRect(hw, &rc);
        // Full background
        FillRect(dc, &rc, g_brBg);
        // Top bar
        RECT top{0,0,rc.right,52};
        FillRect(dc, &top, g_brSurf);
        // Status strip at bottom
        RECT bot{0, rc.bottom-36, rc.right, rc.bottom};
        HBRUSH bb = CreateSolidBrush(RGB(10,10,16));
        FillRect(dc, &bot, bb);
        DeleteObject(bb);
        return 1;
    }

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hw, &ps);
        RECT rc; GetClientRect(hw, &rc);

        // Title text in top bar
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB_DIM);
        SelectObject(dc, g_hUI);
        RECT tr{380, 0, rc.right-10, 52};
        DrawTextW(dc, L"Zuala Executor", -1, &tr, DT_RIGHT|DT_VCENTER|DT_SINGLELINE);

        // Purple accent bar under top
        HPEN pen = CreatePen(PS_SOLID, 1, RGB_PURPLE);
        HPEN old = (HPEN)SelectObject(dc, pen);
        MoveToEx(dc, 0, 52, nullptr);
        LineTo(dc, rc.right, 52);
        SelectObject(dc, old);
        DeleteObject(pen);

        // Status bar text
        EnterCriticalSection(&g_cs);
        std::wstring st = g_status;
        COLORREF sc = g_statCol;
        LeaveCriticalSection(&g_cs);

        SetTextColor(dc, sc);
        RECT sr{10, rc.bottom-34, rc.right-10, rc.bottom};
        DrawTextW(dc, st.c_str(), -1, &sr, DT_LEFT|DT_VCENTER|DT_SINGLELINE);

        EndPaint(hw, &ps);
        return 0;
    }

    case WM_CTLCOLOREDIT: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, RGB_TEXT);
        SetBkColor(dc, RGB_SURF);
        return (LRESULT)g_brEdit;
    }

    case WM_DRAWITEM:
        DrawBtn((DRAWITEMSTRUCT*)lp);
        return TRUE;

    case WM_COMMAND:
        switch (LOWORD(wp)) {
            case ID_INJECT:  std::thread(DoInject).detach();  break;
            case ID_EXECUTE: std::thread(DoExecute).detach(); break;
            case ID_CLEAR:
                SetWindowTextW(g_hEdit, L"");
                SetStatus(L"Cleared", RGB_DIM);
                break;
        }
        return 0;

    case WM_DESTROY:
        DeleteObject(g_hMono); DeleteObject(g_hUI);
        DeleteObject(g_brBg);  DeleteObject(g_brSurf); DeleteObject(g_brEdit);
        DeleteCriticalSection(&g_cs);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

// ─── Entry ────────────────────────────────────────────────────────────────────
int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR, int) {
    InitializeCriticalSection(&g_cs);

    WNDCLASSEXW wc{sizeof wc};
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInst;
    wc.lpszClassName = L"ZualaExec";
    wc.hCursor       = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon         = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hbrBackground = nullptr;
    RegisterClassExW(&wc);

    g_hWnd = CreateWindowExW(0, L"ZualaExec", L"Zuala Executor",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 660, 500,
        nullptr, nullptr, hInst, nullptr);

    ShowWindow(g_hWnd, SW_SHOW);
    UpdateWindow(g_hWnd);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return (int)m.wParam;
}
