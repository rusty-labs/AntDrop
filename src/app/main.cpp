#include "core/log.hpp"
#include "core/session.hpp"
#include "app/resource.h"

#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <objbase.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr UINT WM_APP_XFER_UPDATE = WM_APP + 1;
constexpr UINT WM_APP_CHAT_MSG = WM_APP + 2;
constexpr UINT WM_APP_LOG_ENTRY = WM_APP + 3;
constexpr UINT WM_APP_CONN_STATE = WM_APP + 4;
constexpr UINT WM_APP_GEN_DONE = WM_APP + 5;
constexpr UINT WM_APP_CONNECT_DONE = WM_APP + 6;
constexpr UINT WM_APP_TRAY = WM_APP + 7;
constexpr UINT kTrayIconId = 1;
constexpr UINT IDM_TRAY_OPEN = 9001;
constexpr UINT IDM_TRAY_QUIT = 9002;
constexpr UINT_PTR kStatusTimerId = 1;

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring w(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), len);
    return w;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string s(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), len, nullptr, nullptr);
    return s;
}

std::wstring format_bytes(uint64_t bytes) {
    wchar_t buf[64];
    const double d = static_cast<double>(bytes);
    if (bytes < 1024ULL) {
        std::swprintf(buf, 64, L"%llu B", static_cast<unsigned long long>(bytes));
    } else if (bytes < 1024ULL * 1024ULL) {
        std::swprintf(buf, 64, L"%.1f KB", d / 1024.0);
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        std::swprintf(buf, 64, L"%.2f MB", d / (1024.0 * 1024.0));
    } else {
        std::swprintf(buf, 64, L"%.2f GB", d / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

std::wstring format_speed(double bps) {
    if (bps <= 1.0) return L"—";
    wchar_t buf[64];
    if (bps < 1024.0) {
        std::swprintf(buf, 64, L"%.0f B/s", bps);
    } else if (bps < 1024.0 * 1024.0) {
        std::swprintf(buf, 64, L"%.1f KB/s", bps / 1024.0);
    } else if (bps < 1024.0 * 1024.0 * 1024.0) {
        std::swprintf(buf, 64, L"%.2f MB/s", bps / (1024.0 * 1024.0));
    } else {
        std::swprintf(buf, 64, L"%.2f GB/s", bps / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

std::wstring format_eta(double sec) {
    if (sec < 0.0) return L"—";
    uint64_t total = static_cast<uint64_t>(sec + 0.5);
    uint64_t h = total / 3600;
    uint64_t m = (total % 3600) / 60;
    uint64_t s = total % 60;
    wchar_t buf[32];
    if (h > 0) {
        std::swprintf(buf, 32, L"%llu:%02llu:%02llu",
                      static_cast<unsigned long long>(h),
                      static_cast<unsigned long long>(m),
                      static_cast<unsigned long long>(s));
    } else {
        std::swprintf(buf, 32, L"%02llu:%02llu",
                      static_cast<unsigned long long>(m),
                      static_cast<unsigned long long>(s));
    }
    return buf;
}

std::wstring get_window_text(HWND h) {
    int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring buf(static_cast<size_t>(len + 1), L'\0');
    GetWindowTextW(h, buf.data(), len + 1);
    buf.resize(static_cast<size_t>(len));
    return buf;
}

void copy_to_clipboard(HWND hwnd, const std::wstring& text) {
    if (text.empty()) return;
    if (!OpenClipboard(hwnd)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hg) {
        void* p = GlobalLock(hg);
        if (p) {
            std::memcpy(p, text.c_str(), bytes);
            GlobalUnlock(hg);
            SetClipboardData(CF_UNICODETEXT, hg);
        } else {
            GlobalFree(hg);
        }
    }
    CloseClipboard();
}

void append_edit_text(HWND hEdit, const std::wstring& line) {
    int len = GetWindowTextLengthW(hEdit);
    if (len > 250000) {
        SetWindowTextW(hEdit, L"");
        len = 0;
    }
    SendMessageW(hEdit, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    SendMessageW(hEdit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(line.c_str()));
    SendMessageW(hEdit, EM_SCROLLCARET, 0, 0);
}

struct AsyncCodeResult {
    bool ok = false;
    bool copy_code = false;
    std::string code;
};

struct AppState {
    HWND hwnd = nullptr;
    bool quitting = false;
    bool tray_added = false;
    std::wstring last_tray_tip;
    std::wstring last_title;
    HFONT ui_font = nullptr;
    HFONT mono_font = nullptr;
    HFONT bold_font = nullptr;

    dft::Session session;
    std::vector<dft::TransferInfo> cached_xfers;

    std::mutex async_mu;
    std::vector<dft::ChatMessage> pending_chat;
    std::vector<dft::LogEntry> pending_logs;
    std::atomic<bool> discovery_busy{false};
    std::thread worker_thread;

    // Connection controls (2 fields only: My Code + Remote Code)
    HWND grp_conn = nullptr;
    HWND lbl_status = nullptr;
    HWND lbl_rtt = nullptr, lbl_safety = nullptr;
    HWND chk_upnp = nullptr, btn_disconnect = nullptr;

    HWND lbl_my_code = nullptr, edit_my_code = nullptr, btn_gen_code = nullptr, btn_copy_my_code = nullptr;
    HWND lbl_remote_code = nullptr, edit_remote_code = nullptr, btn_connect = nullptr;
    HWND lbl_save = nullptr, edit_savedir = nullptr, btn_browsedir = nullptr;

    // Queue & Table controls
    HWND btn_add = nullptr, btn_pause = nullptr, btn_resume = nullptr, btn_cancel = nullptr;
    HWND btn_up = nullptr, btn_down = nullptr;
    HWND list_xfers = nullptr;

    // Chat & Log controls
    HWND grp_chat = nullptr, edit_chat_hist = nullptr, edit_chat_in = nullptr, btn_send_chat = nullptr;
    HWND grp_log = nullptr, edit_log = nullptr, btn_clear_log = nullptr;
};

AppState* g_app = nullptr;

LRESULT CALLBACK ChatInputSubclassProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp,
                                       UINT_PTR /*uIdSubclass*/, DWORD_PTR dwRefData) {
    if (msg == WM_KEYDOWN && wp == VK_RETURN && (GetKeyState(VK_SHIFT) & 0x8000) == 0) {
        HWND parent = reinterpret_cast<HWND>(dwRefData);
        SendMessageW(parent, WM_COMMAND, MAKEWPARAM(IDC_BTN_SEND_CHAT, BN_CLICKED), 0);
        return 0;
    }
    if (msg == WM_CHAR && wp == L'\r') {
        return 0;
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

int scale_dpi(HWND hwnd, int px) {
    UINT dpi = GetDpiForWindow(hwnd);
    return MulDiv(px, static_cast<int>(dpi ? dpi : 96), 96);
}

void create_fonts(AppState& app) {
    UINT dpi = GetDpiForWindow(app.hwnd);
    if (dpi == 0) dpi = 96;
    if (app.ui_font) DeleteObject(app.ui_font);
    if (app.bold_font) DeleteObject(app.bold_font);
    if (app.mono_font) DeleteObject(app.mono_font);

    int h_ui = -MulDiv(9, static_cast<int>(dpi), 72);
    int h_mono = -MulDiv(9, static_cast<int>(dpi), 72);
    app.ui_font = CreateFontW(h_ui, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    app.bold_font = CreateFontW(h_ui, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    app.mono_font = CreateFontW(h_mono, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
}

void set_font_all(AppState& app) {
    HWND ctrls[] = {
        app.grp_conn, app.lbl_status, app.lbl_rtt, app.lbl_safety, app.chk_upnp, app.btn_disconnect,
        app.lbl_my_code, app.edit_my_code, app.btn_gen_code, app.btn_copy_my_code,
        app.lbl_remote_code, app.edit_remote_code, app.btn_connect,
        app.lbl_save, app.edit_savedir, app.btn_browsedir,
        app.btn_add, app.btn_pause, app.btn_resume, app.btn_cancel,
        app.btn_up, app.btn_down, app.list_xfers,
        app.grp_chat, app.edit_chat_hist, app.edit_chat_in, app.btn_send_chat,
        app.grp_log, app.btn_clear_log
    };
    for (HWND h : ctrls) {
        if (h) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(app.ui_font), TRUE);
    }
    if (app.lbl_status) SendMessageW(app.lbl_status, WM_SETFONT, reinterpret_cast<WPARAM>(app.bold_font), TRUE);
    if (app.lbl_rtt) SendMessageW(app.lbl_rtt, WM_SETFONT, reinterpret_cast<WPARAM>(app.bold_font), TRUE);
    if (app.lbl_safety) SendMessageW(app.lbl_safety, WM_SETFONT, reinterpret_cast<WPARAM>(app.bold_font), TRUE);
    if (app.edit_log) SendMessageW(app.edit_log, WM_SETFONT, reinterpret_cast<WPARAM>(app.mono_font), TRUE);
}

void layout_controls(AppState& app) {
    RECT rc{};
    GetClientRect(app.hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w < 200 || h < 200) return;

    auto S = [&](int v) { return scale_dpi(app.hwnd, v); };
    int pad = S(10);
    int gap = S(6);
    int row_h = S(24);
    int btn_h = S(26);

    int cw = w - 2 * pad - S(24);
    bool narrow_metrics = cw < S(340);
    int conn_h = S(narrow_metrics ? 200 : 171);
    MoveWindow(app.grp_conn, pad, pad, w - 2 * pad, conn_h, TRUE);

    int cx = pad + S(12);
    int cy = pad + S(20);

    // Row 1: Status + UPnP + Disconnect
    int chk_w = S(105);
    int disc_w = S(112);
    MoveWindow(app.lbl_status, cx, cy + S(3), cw - chk_w - disc_w - 2 * gap, row_h, TRUE);
    MoveWindow(app.chk_upnp, cx + cw - chk_w - disc_w - gap, cy, chk_w, row_h, TRUE);
    MoveWindow(app.btn_disconnect, cx + cw - disc_w, cy, disc_w, btn_h, TRUE);

    // Row 2: Connection metrics
    cy += S(30);
    int safety_w = S(210);
    if (narrow_metrics) {
        MoveWindow(app.lbl_safety, cx, cy + S(3), cw, row_h, TRUE);
        cy += S(29);
        MoveWindow(app.lbl_rtt, cx, cy + S(3), cw, row_h, TRUE);
    } else {
        MoveWindow(app.lbl_safety, cx, cy + S(3), safety_w, row_h, TRUE);
        MoveWindow(app.lbl_rtt, cx + safety_w + gap, cy + S(3), cw - safety_w - gap, row_h, TRUE);
    }

    // Row 3: Field 1 — Your Code
    cy += S(29);
    int lbl_w = S(98);
    int gen_w = S(140);
    int copy_w = S(86);
    MoveWindow(app.lbl_my_code, cx, cy + S(3), lbl_w, S(20), TRUE);
    MoveWindow(app.edit_my_code, cx + lbl_w + gap, cy, cw - lbl_w - gen_w - copy_w - 3 * gap, row_h, TRUE);
    MoveWindow(app.btn_gen_code, cx + cw - gen_w - copy_w - gap, cy, gen_w, row_h, TRUE);
    MoveWindow(app.btn_copy_my_code, cx + cw - copy_w, cy, copy_w, row_h, TRUE);

    // Row 4: Field 2 — Remote Code
    cy += S(29);
    int conn_btn_w = S(128);
    MoveWindow(app.lbl_remote_code, cx, cy + S(3), lbl_w, S(20), TRUE);
    MoveWindow(app.edit_remote_code, cx + lbl_w + gap, cy, cw - lbl_w - conn_btn_w - 2 * gap, row_h, TRUE);
    MoveWindow(app.btn_connect, cx + cw - conn_btn_w, cy, conn_btn_w, row_h, TRUE);

    // Row 5: Save Folder
    cy += S(29);
    int brw_w = S(95);
    MoveWindow(app.lbl_save, cx, cy + S(3), lbl_w, S(20), TRUE);
    MoveWindow(app.edit_savedir, cx + lbl_w + gap, cy, cw - lbl_w - brw_w - 2 * gap, row_h, TRUE);
    MoveWindow(app.btn_browsedir, cx + cw - brw_w, cy, brw_w, row_h, TRUE);

    // Toolbar above table
    int y = pad + conn_h + gap;
    int x = pad;
    auto place_btn = [&](HWND b, int bw) {
        MoveWindow(b, x, y, S(bw), btn_h, TRUE);
        x += S(bw) + gap;
    };
    place_btn(app.btn_add, 125);
    place_btn(app.btn_pause, 88);
    place_btn(app.btn_resume, 96);
    place_btn(app.btn_cancel, 90);
    place_btn(app.btn_up, 105);
    place_btn(app.btn_down, 115);

    y += btn_h + gap;
    int bottom_h = std::max(S(160), (h - y - pad) * 38 / 100);
    int list_h = std::max(S(140), h - y - bottom_h - 2 * pad);
    MoveWindow(app.list_xfers, pad, y, w - 2 * pad, list_h, TRUE);

    // Bottom split: Chat (left 42%) + Log (right 58%)
    int by = y + list_h + gap;
    int chat_w = (w - 2 * pad - gap) * 42 / 100;
    int log_w = (w - 2 * pad - gap) - chat_w;
    int log_x = pad + chat_w + gap;

    MoveWindow(app.grp_chat, pad, by, chat_w, bottom_h, TRUE);
    int ch_in_h = S(26);
    int send_w = S(82);
    int ch_inner_y = by + S(20);
    int ch_hist_h = std::max(S(40), bottom_h - S(28) - ch_in_h - gap);
    MoveWindow(app.edit_chat_hist, pad + S(8), ch_inner_y, chat_w - S(16), ch_hist_h, TRUE);
    MoveWindow(app.edit_chat_in, pad + S(8), ch_inner_y + ch_hist_h + gap,
               chat_w - S(16) - send_w - gap, ch_in_h, TRUE);
    MoveWindow(app.btn_send_chat, pad + chat_w - S(8) - send_w, ch_inner_y + ch_hist_h + gap,
               send_w, ch_in_h, TRUE);

    MoveWindow(app.grp_log, log_x, by, log_w, bottom_h, TRUE);
    int clr_w = S(100);
    int clr_h = S(22);
    MoveWindow(app.btn_clear_log, log_x + log_w - S(8) - clr_w, by + S(16), clr_w, clr_h, TRUE);
    MoveWindow(app.edit_log, log_x + S(8), by + S(42), log_w - S(16),
               std::max(S(40), bottom_h - S(50)), TRUE);
}

void update_status_banner(AppState& app);

// Mirrors the current status into the tray tooltip and window title (shown on taskbar hover)
void update_tray_and_title(AppState& app) {
    auto st = app.session.transport_stats();
    auto snap = app.session.transfers_snapshot();

    int live = 0;
    const dft::TransferInfo* primary = nullptr;
    auto rank = [](dft::TransferStatus s) {
        switch (s) {
            case dft::TransferStatus::Transferring: return 4;
            case dft::TransferStatus::Verifying: return 3;
            case dft::TransferStatus::Paused: return 2;
            case dft::TransferStatus::Error: return 1;
            default: return 0;
        }
    };
    for (const auto& t : snap) {
        int r = rank(t.status);
        if (r == 0) continue;
        ++live;
        if (!primary || r > rank(primary->status)) primary = &t;
    }

    std::wstring detail;
    if (primary) {
        std::wstring name = utf8_to_wide(primary->filename);
        if (name.size() > 40) name = name.substr(0, 37) + L"...";
        detail = std::wstring(primary->direction == dft::TransferDirection::Outgoing ? L"\u2191 " : L"\u2193 ") +
                 name + L" - " + utf8_to_wide(dft::transfer_status_str(primary->status));
    } else {
        switch (st.state) {
            case dft::TransportState::Connected: detail = L"Connected, idle"; break;
            case dft::TransportState::Punching: detail = L"Connecting..."; break;
            case dft::TransportState::WaitingForPeer: detail = L"Waiting for peer"; break;
            case dft::TransportState::Gathering: detail = L"Preparing..."; break;
            default: detail = L"Disconnected"; break;
        }
    }

    std::wstring tip = L"AntDrop - " + detail;
    if (tip.size() > 127) tip.resize(127);
    if (app.tray_added && tip != app.last_tray_tip) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = app.hwnd;
        nid.uID = kTrayIconId;
        nid.uFlags = NIF_TIP;
        wcscpy_s(nid.szTip, tip.c_str());
        Shell_NotifyIconW(NIM_MODIFY, &nid);
        app.last_tray_tip = tip;
    }

    std::wstring title = L"AntDrop - " + detail;
    if (title != app.last_title) {
        SetWindowTextW(app.hwnd, title.c_str());
        app.last_title = title;
    }
}

void update_status_banner(AppState& app) {
    if (app.discovery_busy.load()) {
        SetWindowTextW(app.lbl_status, L"Status: Preparing connection...");
        SetWindowTextW(app.lbl_safety, L"Safety Code: \u2014");
        SetWindowTextW(app.lbl_rtt, L"RTT: \u2014");
        EnableWindow(app.btn_disconnect, FALSE);
        EnableWindow(app.btn_copy_my_code, FALSE);
        return;
    }
    auto st = app.session.transport_stats();
    std::wstring text;
    switch (st.state) {
        case dft::TransportState::Disconnected:
            text = L"Status: Disconnected (Direct P2P, No Relays)";
            break;
        case dft::TransportState::Gathering:
            text = L"Status: Discovering NAT/STUN endpoints...";
            break;
        case dft::TransportState::WaitingForPeer:
            text = L"Status: Waiting for Remote Client (UDP :" + std::to_wstring(st.local_bound.port) +
                   (st.stun_public.port ? L" | Public " + utf8_to_wide(st.stun_public.to_string()) : L"") + L")";
            break;
        case dft::TransportState::Punching:
            text = L"Status: Connecting directly to Remote Client (UDP hole punching)...";
            break;
        case dft::TransportState::Connected: {
            text = L"CONNECTED (AES-256-GCM Direct) | Remote Client: " + utf8_to_wide(st.peer_endpoint.to_string());
            break;
        }
        case dft::TransportState::Closed:
            text = L"Status: Closed";
            break;
    }
    SetWindowTextW(app.lbl_status, text.c_str());

    bool connected = (st.state == dft::TransportState::Connected);
    std::wstring safety = connected && !st.safety_code.empty()
                              ? L"Safety Code: " + utf8_to_wide(st.safety_code)
                              : L"Safety Code: \u2014";
    std::wstring rtt = L"RTT: \u2014";
    if (connected && st.rtt_ms > 0.0) {
        wchar_t rtt_buf[32];
        std::swprintf(rtt_buf, 32, L"%.1f ms", st.rtt_ms);
        rtt = std::wstring(L"RTT: ") + rtt_buf;
    }
    SetWindowTextW(app.lbl_safety, safety.c_str());
    SetWindowTextW(app.lbl_rtt, rtt.c_str());
    EnableWindow(app.btn_disconnect, st.state != dft::TransportState::Disconnected);
    EnableWindow(app.btn_send_chat, connected);
    EnableWindow(app.btn_copy_my_code, GetWindowTextLengthW(app.edit_my_code) > 0);
}

void refresh_transfer_table(AppState& app) {
    auto snap = app.session.transfers_snapshot();

    uint32_t selected_id = 0;
    int sel = ListView_GetNextItem(app.list_xfers, -1, LVNI_SELECTED);
    if (sel >= 0 && sel < static_cast<int>(app.cached_xfers.size())) {
        selected_id = app.cached_xfers[static_cast<size_t>(sel)].id;
    }

    app.cached_xfers = std::move(snap);

    int current_count = ListView_GetItemCount(app.list_xfers);
    int target_count = static_cast<int>(app.cached_xfers.size());

    if (current_count != target_count) {
        SendMessageW(app.list_xfers, WM_SETREDRAW, FALSE, 0);
        ListView_DeleteAllItems(app.list_xfers);
        for (int i = 0; i < target_count; ++i) {
            LVITEMW lvi{};
            lvi.mask = LVIF_TEXT | LVIF_PARAM;
            lvi.iItem = i;
            lvi.lParam = static_cast<LPARAM>(app.cached_xfers[static_cast<size_t>(i)].id);
            lvi.pszText = const_cast<LPWSTR>(L"");
            ListView_InsertItem(app.list_xfers, &lvi);
        }
        SendMessageW(app.list_xfers, WM_SETREDRAW, TRUE, 0);
    }

    for (int i = 0; i < target_count; ++i) {
        const auto& t = app.cached_xfers[static_cast<size_t>(i)];
        std::wstring dir_prefix = (t.direction == dft::TransferDirection::Outgoing) ? L"\u2191 " : L"\u2193 ";
        std::wstring col_file = dir_prefix + utf8_to_wide(t.filename);
        std::wstring col_size = format_bytes(t.total_bytes);

        double pct = (t.total_bytes > 0)
                         ? (100.0 * static_cast<double>(t.bytes_done) / static_cast<double>(t.total_bytes))
                         : (t.status == dft::TransferStatus::Completed ? 100.0 : 0.0);
        pct = std::clamp(pct, 0.0, 100.0);
        wchar_t pct_buf[64];
        std::swprintf(pct_buf, 64, L"%.1f%%", pct);

        std::wstring col_speed = L"—";
        if (t.status == dft::TransferStatus::Transferring) {
            col_speed = format_speed(t.speed_bps);
        } else if (t.status == dft::TransferStatus::Completed && t.avg_speed_bps > 1.0) {
            col_speed = L"avg " + format_speed(t.avg_speed_bps);
        }
        std::wstring col_eta = (t.status == dft::TransferStatus::Transferring) ? format_eta(t.eta_seconds) : L"—";
        std::wstring col_status = utf8_to_wide(dft::transfer_status_str(t.status));
        if ((t.status == dft::TransferStatus::Error || t.status == dft::TransferStatus::Paused) &&
            !t.error_msg.empty()) {
            col_status += L": " + utf8_to_wide(t.error_msg);
        }

        auto update_sub = [&](int col, const std::wstring& txt) {
            wchar_t existing[256]{};
            ListView_GetItemText(app.list_xfers, i, col, existing, 255);
            if (txt != existing) {
                ListView_SetItemText(app.list_xfers, i, col, const_cast<LPWSTR>(txt.c_str()));
            }
        };

        update_sub(0, col_file);
        update_sub(1, col_size);
        update_sub(2, pct_buf);
        update_sub(3, col_speed);
        update_sub(4, col_eta);
        update_sub(5, col_status);

        if (t.id == selected_id) {
            ListView_SetItemState(app.list_xfers, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
    InvalidateRect(app.list_xfers, nullptr, FALSE);
}

uint32_t get_selected_transfer_id(AppState& app) {
    int sel = ListView_GetNextItem(app.list_xfers, -1, LVNI_SELECTED);
    if (sel >= 0 && sel < static_cast<int>(app.cached_xfers.size())) {
        return app.cached_xfers[static_cast<size_t>(sel)].id;
    }
    return 0;
}

void add_files_dialog(AppState& app) {
    std::vector<wchar_t> buf(65536, L'\0');
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = app.hwnd;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

    if (!GetOpenFileNameW(&ofn)) return;

    std::wstring first = buf.data();
    const wchar_t* p = buf.data() + first.size() + 1;
    if (*p == L'\0') {
        app.session.enqueue_file(wide_to_utf8(first));
    } else {
        while (*p != L'\0') {
            std::wstring fname = p;
            std::wstring full = first + L"\\" + fname;
            app.session.enqueue_file(wide_to_utf8(full));
            p += fname.size() + 1;
        }
    }
}

void browse_save_dir(AppState& app) {
    IFileOpenDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL,
                                   IID_IFileOpenDialog, reinterpret_cast<void**>(&dlg)))) {
        DWORD opts = 0;
        dlg->GetOptions(&opts);
        dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_PATHMUSTEXIST);
        if (SUCCEEDED(dlg->Show(app.hwnd))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item))) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
                    SetWindowTextW(app.edit_savedir, path);
                    app.session.set_download_dir(wide_to_utf8(path));
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
}

LRESULT handle_listview_custom_draw(AppState& app, LPNMLVCUSTOMDRAW cd) {
    switch (cd->nmcd.dwDrawStage) {
        case CDDS_PREPAINT:
            return CDRF_NOTIFYITEMDRAW;
        case CDDS_ITEMPREPAINT:
            return CDRF_NOTIFYSUBITEMDRAW;
        case CDDS_SUBITEM | CDDS_ITEMPREPAINT: {
            if (cd->iSubItem == 2) {
                int idx = static_cast<int>(cd->nmcd.dwItemSpec);
                if (idx >= 0 && idx < static_cast<int>(app.cached_xfers.size())) {
                    const auto& t = app.cached_xfers[static_cast<size_t>(idx)];
                    RECT cell{};
                    ListView_GetSubItemRect(app.list_xfers, idx, 2, LVIR_BOUNDS, &cell);
                    HDC hdc = cd->nmcd.hdc;

                    bool selected = (ListView_GetItemState(app.list_xfers, idx, LVIS_SELECTED) & LVIS_SELECTED) != 0;
                    HBRUSH bg = CreateSolidBrush(selected ? GetSysColor(COLOR_HIGHLIGHT) : RGB(255, 255, 255));
                    FillRect(hdc, &cell, bg);
                    DeleteObject(bg);

                    RECT bar = cell;
                    InflateRect(&bar, -3, -3);
                    HBRUSH track = CreateSolidBrush(RGB(230, 234, 238));
                    FillRect(hdc, &bar, track);
                    DeleteObject(track);

                    double ratio = (t.total_bytes > 0)
                                       ? std::clamp(static_cast<double>(t.bytes_done) / static_cast<double>(t.total_bytes), 0.0, 1.0)
                                       : (t.status == dft::TransferStatus::Completed ? 1.0 : 0.0);

                    RECT fill = bar;
                    fill.right = fill.left + static_cast<LONG>((bar.right - bar.left) * ratio);
                    COLORREF bar_col = RGB(46, 160, 67);
                    if (t.status == dft::TransferStatus::Paused) bar_col = RGB(210, 153, 34);
                    else if (t.status == dft::TransferStatus::Error || t.status == dft::TransferStatus::Cancelled) bar_col = RGB(207, 34, 46);
                    else if (t.status == dft::TransferStatus::Transferring) bar_col = RGB(31, 111, 235);

                    HBRUSH fb = CreateSolidBrush(bar_col);
                    FillRect(hdc, &fill, fb);
                    DeleteObject(fb);

                    FrameRect(hdc, &bar, reinterpret_cast<HBRUSH>(GetStockObject(GRAY_BRUSH)));

                    wchar_t pct_txt[32];
                    std::swprintf(pct_txt, 32, L"%.1f%%", ratio * 100.0);
                    SetBkMode(hdc, TRANSPARENT);
                    SetTextColor(hdc, ratio > 0.52 ? RGB(255, 255, 255) : RGB(25, 25, 25));
                    DrawTextW(hdc, pct_txt, -1, &bar, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                    return CDRF_SKIPDEFAULT;
                }
            }
            return CDRF_DODEFAULT;
        }
        default:
            return CDRF_DODEFAULT;
    }
}

void init_ui_controls(AppState& app) {
    HWND p = app.hwnd;
    HINSTANCE inst = GetModuleHandleW(nullptr);
    auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, DWORD ex_style, int id) -> HWND {
        return CreateWindowExW(ex_style, cls, txt, WS_CHILD | WS_VISIBLE | style,
                               0, 0, 10, 10, p, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst, nullptr);
    };

    app.grp_conn = mk(L"BUTTON", L"Direct P2P Connection (No Relays, AES-256-GCM Encrypted)", BS_GROUPBOX, 0, 0);
    app.lbl_status = mk(L"STATIC", L"Status: Disconnected", SS_LEFT | SS_ENDELLIPSIS | SS_NOTIFY, 0, IDC_LBL_STATUS);
    app.lbl_safety = mk(L"STATIC", L"Safety Code: \u2014", SS_LEFT | SS_NOTIFY, 0, 0);
    app.lbl_rtt = mk(L"STATIC", L"RTT: \u2014", SS_LEFT | SS_NOTIFY, 0, 0);
    app.chk_upnp = mk(L"BUTTON", L"Auto UPnP", BS_AUTOCHECKBOX, 0, IDC_CHK_UPNP);
    SendMessageW(app.chk_upnp, BM_SETCHECK, BST_CHECKED, 0);
    app.btn_disconnect = mk(L"BUTTON", L"\u2716  Disconnect", BS_PUSHBUTTON, 0, IDC_BTN_DISCONNECT);

    app.lbl_my_code = mk(L"STATIC", L"Your Code:", SS_LEFT | SS_NOTIFY, 0, 0);
    app.edit_my_code = mk(L"EDIT", L"", ES_AUTOHSCROLL | ES_READONLY, WS_EX_CLIENTEDGE, IDC_EDIT_MY_CODE);
    app.btn_gen_code = mk(L"BUTTON", L"\u27F3  Generate Code", BS_PUSHBUTTON, 0, IDC_BTN_GEN_CODE);
    app.btn_copy_my_code = mk(L"BUTTON", L"\u29C9  Copy", BS_PUSHBUTTON, 0, IDC_BTN_COPY_MY_CODE);

    app.lbl_remote_code = mk(L"STATIC", L"Remote Code:", SS_LEFT | SS_NOTIFY, 0, 0);
    app.edit_remote_code = mk(L"EDIT", L"", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, IDC_EDIT_REMOTE_CODE);
    app.btn_connect = mk(L"BUTTON", L"\u26A1  Connect", BS_PUSHBUTTON, 0, IDC_BTN_CONNECT);

    HWND tip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
                               WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
                               CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                               p, nullptr, inst, nullptr);
    if (tip) {
        SendMessageW(tip, TTM_SETMAXTIPWIDTH, 0, 420);
        SendMessageW(tip, TTM_SETDELAYTIME, TTDT_AUTOPOP, 30000);
        auto add_tip = [&](HWND target, const wchar_t* text) {
            TOOLINFOW ti{};
            ti.cbSize = sizeof(ti);
            ti.uFlags = TTF_SUBCLASS | TTF_IDISHWND;
            ti.hwnd = p;
            ti.uId = reinterpret_cast<UINT_PTR>(target);
            ti.lpszText = const_cast<wchar_t*>(text);
            SendMessageW(tip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
        };
        static const wchar_t kMyCodeTip[] =
            L"Your Code: contains your encryption key and network addresses.\n\n"
            L"1. Send your automatically generated code to the Remote Client.\n"
            L"2. The Remote Client must send THEIR code back to you.\n\n"
            L"Both sides must paste the other's code and click Connect; otherwise a NAT/firewall drops the "
            L"first packets and the connection never opens.";
        static const wchar_t kRemoteCodeTip[] =
            L"Remote Code: paste the code the Remote Client sent you, then click Connect.\n\n"
            L"The Remote Client must also paste YOUR code and click Connect at the same time - "
            L"each side has to send packets to the other for the direct connection to open.";
        static const wchar_t kRttTip[] =
            L"RTT (round-trip time): how long a packet takes to reach the Remote Client and for its "
            L"acknowledgement to come back. Lower is better.";
        static const wchar_t kSafetyTip[] =
            L"Safety Code: a short code derived from the encryption keys of this session. Both sides "
            L"should see the same code; compare it over a trusted channel. If it differs, do not trust "
            L"the connection and disconnect.";
        add_tip(app.lbl_my_code, kMyCodeTip);
        add_tip(app.edit_my_code, kMyCodeTip);
        add_tip(app.btn_gen_code,
                L"Generate Code: creates a fresh Your Code (re-detects your public address via STUN/UPnP) "
                L"and copies it to the clipboard. Send it to the Remote Client.");
        add_tip(app.lbl_remote_code, kRemoteCodeTip);
        add_tip(app.edit_remote_code, kRemoteCodeTip);
        add_tip(app.btn_connect,
                L"Connect: start the direct connection to the Remote Client using the pasted Remote Code. "
                L"The Remote Client must paste YOUR code and click Connect at the same time.");
        add_tip(app.btn_disconnect,
                L"Disconnect: closes the connection to the Remote Client and releases the network port. "
                L"Running transfers are paused (partial files are kept so they can resume after "
                L"reconnecting) and Your Code is cleared. Click Generate Code to connect again.");
        add_tip(app.btn_copy_my_code, L"Copy: copies Your Code to the clipboard so you can send it to the Remote Client.");
        add_tip(app.chk_upnp,
                L"Auto UPnP: asks your router to open the UDP port automatically. Helps when hole punching "
                L"alone does not work. Applies the next time a code is generated.");
        add_tip(app.lbl_rtt, kRttTip);
        add_tip(app.lbl_safety, kSafetyTip);
    }

    SendMessageW(app.edit_my_code, EM_SETCUEBANNER, TRUE,
                 reinterpret_cast<LPARAM>(L"Your code will appear here when ready"));
    SendMessageW(app.edit_remote_code, EM_SETCUEBANNER, TRUE,
                 reinterpret_cast<LPARAM>(L"Paste the Remote Client's code here and click Connect"));

    app.lbl_save = mk(L"STATIC", L"Save Folder:", SS_LEFT, 0, 0);
    app.edit_savedir = mk(L"EDIT", utf8_to_wide(app.session.download_dir()).c_str(),
                          ES_AUTOHSCROLL | ES_READONLY, WS_EX_CLIENTEDGE, IDC_EDIT_SAVEDIR);
    app.btn_browsedir = mk(L"BUTTON", L"\u2026  Browse", BS_PUSHBUTTON, 0, IDC_BTN_BROWSE_DIR);

    app.btn_add = mk(L"BUTTON", L"\uFF0B  Add Files...", BS_PUSHBUTTON, 0, IDC_BTN_ADD_FILES);
    app.btn_pause = mk(L"BUTTON", L"\u23F8  Pause", BS_PUSHBUTTON, 0, IDC_BTN_PAUSE);
    app.btn_resume = mk(L"BUTTON", L"\u25B6  Resume", BS_PUSHBUTTON, 0, IDC_BTN_RESUME);
    app.btn_cancel = mk(L"BUTTON", L"\u2715  Cancel", BS_PUSHBUTTON, 0, IDC_BTN_CANCEL);
    app.btn_up = mk(L"BUTTON", L"\u25B2  Move Up", BS_PUSHBUTTON, 0, IDC_BTN_MOVE_UP);
    app.btn_down = mk(L"BUTTON", L"\u25BC  Move Down", BS_PUSHBUTTON, 0, IDC_BTN_MOVE_DOWN);

    app.list_xfers = mk(WC_LISTVIEWW, L"",
                        LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | WS_BORDER,
                        0, IDC_LIST_TRANSFERS);
    ListView_SetExtendedListViewStyle(app.list_xfers,
                                      LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);

    struct ColDef { const wchar_t* name; int width; };
    const ColDef cols[] = {
        {L"File", 260},
        {L"Size", 95},
        {L"Progress", 150},
        {L"Speed", 105},
        {L"ETA", 80},
        {L"Status", 160}
    };
    for (int i = 0; i < 6; ++i) {
        LVCOLUMNW lvc{};
        lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        lvc.pszText = const_cast<LPWSTR>(cols[i].name);
        lvc.cx = scale_dpi(p, cols[i].width);
        lvc.iSubItem = i;
        ListView_InsertColumn(app.list_xfers, i, &lvc);
    }

    app.grp_chat = mk(L"BUTTON", L"Encrypted P2P Chat", BS_GROUPBOX, 0, 0);
    app.edit_chat_hist = mk(L"EDIT", L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
                            WS_EX_CLIENTEDGE, IDC_EDIT_CHAT_HIST);
    app.edit_chat_in = mk(L"EDIT", L"", ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, IDC_EDIT_CHAT_INPUT);
    app.btn_send_chat = mk(L"BUTTON", L"\u27A4  Send", BS_PUSHBUTTON, 0, IDC_BTN_SEND_CHAT);
    SetWindowSubclass(app.edit_chat_in, ChatInputSubclassProc, 1, reinterpret_cast<DWORD_PTR>(p));

    app.grp_log = mk(L"BUTTON", L"Activity & NAT Log", BS_GROUPBOX, 0, 0);
    app.btn_clear_log = mk(L"BUTTON", L"\u232B  Clear Log", BS_PUSHBUTTON, 0, IDC_BTN_CLEAR_LOG);
    app.edit_log = mk(L"EDIT", L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
                      WS_EX_CLIENTEDGE, IDC_EDIT_LOG);

    if (tip) {
        auto add_tip2 = [&](HWND target, const wchar_t* text) {
            TOOLINFOW ti{};
            ti.cbSize = sizeof(ti);
            ti.uFlags = TTF_SUBCLASS | TTF_IDISHWND;
            ti.hwnd = p;
            ti.uId = reinterpret_cast<UINT_PTR>(target);
            ti.lpszText = const_cast<wchar_t*>(text);
            SendMessageW(tip, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&ti));
        };
        add_tip2(app.btn_browsedir, L"Browse: choose the folder where received files are saved.");
        add_tip2(app.btn_add, L"Add Files: pick files to send to the Remote Client. You can also drag and drop files onto the window.");
        add_tip2(app.btn_pause, L"Pause: pauses the selected transfer (or all transfers if none is selected). Progress is kept.");
        add_tip2(app.btn_resume, L"Resume: continues the selected paused transfer (or all paused transfers if none is selected).");
        add_tip2(app.btn_cancel, L"Cancel: stops the selected transfer and tells the Remote Client. A partially received file is deleted.");
        add_tip2(app.btn_up, L"Move Up: moves the selected transfer earlier in the send queue.");
        add_tip2(app.btn_down, L"Move Down: moves the selected transfer later in the send queue.");
        add_tip2(app.btn_send_chat, L"Send: sends the chat message to the Remote Client (end-to-end encrypted). Enter also sends.");
        add_tip2(app.btn_clear_log, L"Clear Log: clears the Activity & NAT Log shown here. The log file on disk is not affected.");
    }

    create_fonts(app);
    set_font_all(app);
    update_status_banner(app);
}

void start_code_generation(AppState& app, bool copy_code) {
    if (app.discovery_busy.exchange(true)) return;
    EnableWindow(app.btn_gen_code, FALSE);
    EnableWindow(app.btn_connect, FALSE);
    EnableWindow(app.btn_disconnect, FALSE);
    EnableWindow(app.btn_copy_my_code, FALSE);
    SetWindowTextW(app.edit_my_code, L"");
    SetWindowTextW(app.lbl_status, L"Status: Gathering STUN/UPnP endpoints...");
    bool upnp = (SendMessageW(app.chk_upnp, BM_GETCHECK, 0, 0) == BST_CHECKED);
    if (app.worker_thread.joinable()) app.worker_thread.join();
    app.worker_thread = std::thread([&app, upnp, copy_code]() {
        auto* res = new AsyncCodeResult();
        res->copy_code = copy_code;
        res->ok = app.session.generate_local_code(0, upnp, false, res->code);
        if (!PostMessageW(app.hwnd, WM_APP_GEN_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
    });
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* app = g_app;
    switch (msg) {
        case WM_CREATE: {
            app->hwnd = hwnd;
            init_ui_controls(*app);
            DragAcceptFiles(hwnd, TRUE);
            SetTimer(hwnd, kStatusTimerId, 500, nullptr);
            {
                NOTIFYICONDATAW nid{};
                nid.cbSize = sizeof(nid);
                nid.hWnd = hwnd;
                nid.uID = kTrayIconId;
                nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
                nid.uCallbackMessage = WM_APP_TRAY;
                nid.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(1));
                wcscpy_s(nid.szTip, L"AntDrop - P2P encrypted file transfer");
                app->tray_added = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
            }
            return 0;
        }
        case WM_CLOSE:
            if (!app->quitting && app->tray_added) {
                ShowWindow(hwnd, SW_HIDE);
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;

        case WM_APP_TRAY:
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                HMENU menu = CreatePopupMenu();
                AppendMenuW(menu, MF_STRING, IDM_TRAY_OPEN, L"Open AntDrop");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, IDM_TRAY_QUIT, L"Quit AntDrop");
                SetMenuDefaultItem(menu, IDM_TRAY_OPEN, FALSE);
                POINT pt;
                GetCursorPos(&pt);
                SetForegroundWindow(hwnd); // required so the menu dismisses when clicking elsewhere
                UINT cmd = static_cast<UINT>(TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON,
                                                            pt.x, pt.y, 0, hwnd, nullptr));
                DestroyMenu(menu);
                if (cmd == IDM_TRAY_OPEN) {
                    ShowWindow(hwnd, SW_SHOW);
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                } else if (cmd == IDM_TRAY_QUIT) {
                    app->quitting = true;
                    DestroyWindow(hwnd);
                }
            }
            return 0;
        case WM_SIZE:
            layout_controls(*app);
            return 0;

        case WM_DPICHANGED: {
            create_fonts(*app);
            set_font_all(*app);
            auto* suggested = reinterpret_cast<RECT*>(lp);
            SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                         suggested->right - suggested->left, suggested->bottom - suggested->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            layout_controls(*app);
            return 0;
        }

        case WM_TIMER:
            if (wp == kStatusTimerId) {
                update_status_banner(*app);
                update_tray_and_title(*app);
            }
            return 0;

        case WM_DROPFILES: {
            HDROP hDrop = reinterpret_cast<HDROP>(wp);
            UINT count = DragQueryFileW(hDrop, 0xFFFFFFFF, nullptr, 0);
            for (UINT i = 0; i < count; ++i) {
                UINT len = DragQueryFileW(hDrop, i, nullptr, 0);
                std::wstring path(len + 1, L'\0');
                DragQueryFileW(hDrop, i, path.data(), len + 1);
                path.resize(len);
                app->session.enqueue_file(wide_to_utf8(path));
            }
            DragFinish(hDrop);
            return 0;
        }

        case WM_NOTIFY: {
            auto* nm = reinterpret_cast<NMHDR*>(lp);
            if (nm->idFrom == IDC_LIST_TRANSFERS && nm->code == NM_CUSTOMDRAW) {
                return handle_listview_custom_draw(*app, reinterpret_cast<LPNMLVCUSTOMDRAW>(lp));
            }
            break;
        }

        case WM_COMMAND: {
            int id = LOWORD(wp);
            switch (id) {
                case IDC_BTN_GEN_CODE: {
                    start_code_generation(*app, true);
                    break;
                }
                case IDC_BTN_COPY_MY_CODE:
                    copy_to_clipboard(hwnd, get_window_text(app->edit_my_code));
                    break;

                case IDC_BTN_CONNECT: {
                    std::string remote = wide_to_utf8(get_window_text(app->edit_remote_code));
                    if (remote.empty()) {
                        MessageBoxW(hwnd, L"Please paste the Remote Client's code first.", L"Connect", MB_ICONINFORMATION);
                        break;
                    }
                    if (app->discovery_busy.exchange(true)) break;
                    EnableWindow(app->btn_gen_code, FALSE);
                    EnableWindow(app->btn_connect, FALSE);
                    EnableWindow(app->btn_disconnect, FALSE);
                    SetWindowTextW(app->lbl_status, L"Status: Connecting directly to Remote Client...");
                    bool upnp = (SendMessageW(app->chk_upnp, BM_GETCHECK, 0, 0) == BST_CHECKED);
                    if (app->worker_thread.joinable()) app->worker_thread.join();
                    app->worker_thread = std::thread([app, remote, upnp]() {
                        auto* res = new AsyncCodeResult();
                        res->ok = app->session.connect_remote_code(remote, upnp, false, res->code);
                        if (!PostMessageW(app->hwnd, WM_APP_CONNECT_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
                    });
                    break;
                }

                case IDC_BTN_DISCONNECT:
                    app->session.disconnect();
                    SetWindowTextW(app->edit_my_code, L"");
                    update_status_banner(*app);
                    break;

                case IDC_BTN_BROWSE_DIR:
                    browse_save_dir(*app);
                    break;

                case IDC_BTN_ADD_FILES:
                    add_files_dialog(*app);
                    break;

                case IDC_BTN_PAUSE: {
                    uint32_t tid = get_selected_transfer_id(*app);
                    if (tid) app->session.pause_transfer(tid);
                    else app->session.pause_all();
                    break;
                }
                case IDC_BTN_RESUME: {
                    uint32_t tid = get_selected_transfer_id(*app);
                    if (tid) app->session.resume_transfer(tid);
                    else app->session.resume_all();
                    break;
                }
                case IDC_BTN_CANCEL: {
                    uint32_t tid = get_selected_transfer_id(*app);
                    if (tid) app->session.cancel_transfer(tid);
                    break;
                }
                case IDC_BTN_MOVE_UP: {
                    uint32_t tid = get_selected_transfer_id(*app);
                    if (tid) app->session.move_transfer_up(tid);
                    break;
                }
                case IDC_BTN_MOVE_DOWN: {
                    uint32_t tid = get_selected_transfer_id(*app);
                    if (tid) app->session.move_transfer_down(tid);
                    break;
                }
                case IDC_BTN_SEND_CHAT: {
                    std::wstring txt = get_window_text(app->edit_chat_in);
                    if (!txt.empty()) {
                        if (app->session.send_chat(wide_to_utf8(txt))) {
                            SetWindowTextW(app->edit_chat_in, L"");
                        } else {
                            dft::log_warn("Cannot send chat: not connected to Remote Client");
                        }
                    }
                    break;
                }

                case IDC_BTN_CLEAR_LOG:
                    dft::Logger::instance().clear();
                    SetWindowTextW(app->edit_log, L"");
                    break;
            }
            return 0;
        }

        case WM_APP_GEN_DONE: {
            std::unique_ptr<AsyncCodeResult> res(reinterpret_cast<AsyncCodeResult*>(lp));
            if (app->worker_thread.joinable()) app->worker_thread.join();
            app->discovery_busy.store(false);
            EnableWindow(app->btn_gen_code, TRUE);
            EnableWindow(app->btn_connect, TRUE);
            if (res->ok) {
                std::wstring wcode = utf8_to_wide(res->code);
                SetWindowTextW(app->edit_my_code, wcode.c_str());
                if (res->copy_code) {
                    copy_to_clipboard(hwnd, wcode);
                    dft::log_info("Your Code generated and copied to clipboard. Share it with the Remote Client.");
                } else {
                    dft::log_info("Your Code is ready. Use Copy to share it with the Remote Client.");
                }
            } else {
                MessageBoxW(hwnd, L"Failed to generate a connection code. See the log for details.", L"Error", MB_ICONERROR);
            }
            update_status_banner(*app);
            return 0;
        }

        case WM_APP_CONNECT_DONE: {
            std::unique_ptr<AsyncCodeResult> res(reinterpret_cast<AsyncCodeResult*>(lp));
            if (app->worker_thread.joinable()) app->worker_thread.join();
            app->discovery_busy.store(false);
            EnableWindow(app->btn_gen_code, TRUE);
            EnableWindow(app->btn_connect, TRUE);
            if (res->ok) {
                if (!res->code.empty() && GetWindowTextLengthW(app->edit_my_code) == 0) {
                    std::wstring wcode = utf8_to_wide(res->code);
                    SetWindowTextW(app->edit_my_code, wcode.c_str());
                    copy_to_clipboard(hwnd, wcode);
                }
                dft::log_info("Connecting directly to Remote Client. Share Your Code so the Remote Client can "
                              "also paste it and press Connect if needed for NAT traversal.");
            } else {
                MessageBoxW(hwnd, L"Failed to connect. Check the remote code and see the log for details.", L"Error", MB_ICONERROR);
            }
            update_status_banner(*app);
            return 0;
        }

        case WM_APP_XFER_UPDATE:
            refresh_transfer_table(*app);
            return 0;

        case WM_APP_CHAT_MSG: {
            std::vector<dft::ChatMessage> batch;
            {
                std::lock_guard<std::mutex> lk(app->async_mu);
                batch.swap(app->pending_chat);
            }
            for (const auto& cm : batch) {
                std::wstring line = L"[" + utf8_to_wide(cm.timestamp) + L"] " +
                                    (cm.from_me ? L"You: " : L"Remote Client: ") +
                                    utf8_to_wide(cm.text) + L"\r\n";
                append_edit_text(app->edit_chat_hist, line);
            }
            return 0;
        }

        case WM_APP_LOG_ENTRY: {
            std::vector<dft::LogEntry> batch;
            {
                std::lock_guard<std::mutex> lk(app->async_mu);
                batch.swap(app->pending_logs);
            }
            std::wstring combined;
            for (const auto& e : batch) {
                combined += L"[" + utf8_to_wide(e.timestamp) + L"] [" +
                            utf8_to_wide(dft::log_level_str(e.level)) + L"] " +
                            utf8_to_wide(e.message) + L"\r\n";
            }
            if (!combined.empty()) append_edit_text(app->edit_log, combined);
            return 0;
        }

        case WM_APP_CONN_STATE:
            update_status_banner(*app);
            return 0;

        case WM_DESTROY:
            if (app->tray_added) {
                NOTIFYICONDATAW nid{};
                nid.cbSize = sizeof(nid);
                nid.hWnd = hwnd;
                nid.uID = kTrayIconId;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                app->tray_added = false;
            }
            KillTimer(hwnd, kStatusTimerId);
            dft::Logger::instance().set_callback(nullptr);
            if (app->worker_thread.joinable()) app->worker_thread.join();
            MSG pending{};
            while (PeekMessageW(&pending, hwnd, WM_APP_GEN_DONE, WM_APP_CONNECT_DONE, PM_REMOVE)) {
                delete reinterpret_cast<AsyncCodeResult*>(pending.lParam);
            }
            app->session.disconnect();
            if (app->ui_font) DeleteObject(app->ui_font);
            if (app->bold_font) DeleteObject(app->bold_font);
            if (app->mono_font) DeleteObject(app->mono_font);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES | ICC_BAR_CLASSES};
    InitCommonControlsEx(&icc);

    HANDLE instance_mutex = CreateMutexW(nullptr, FALSE, L"Local\\AntDrop.SingleInstance");
    if (instance_mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"AntDropWnd", nullptr);
        if (existing) {
            ShowWindow(existing, IsIconic(existing) || !IsWindowVisible(existing) ? SW_RESTORE : SW_SHOW);
            SetForegroundWindow(existing);
        }
        int answer = MessageBoxW(existing, L"AntDrop is already running.\n\nStart a second instance too?",
                                 L"AntDrop", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2);
        if (answer != IDYES) {
            CloseHandle(instance_mutex);
            CoUninitialize();
            return 0;
        }
    }

    AppState app;
    g_app = &app;

    dft::Logger::instance().set_log_file("AntDrop.log");

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"AntDropWnd";
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1));
    RegisterClassExW(&wc);

    HWND hwnd = CreateWindowExW(
        0, wc.lpszClassName, L"AntDrop - P2P Encrypted File Transfer",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1080, 760,
        nullptr, nullptr, hInst, nullptr);

    if (!hwnd) return 1;

    app.session.set_callbacks(
        [&app]() { PostMessageW(app.hwnd, WM_APP_XFER_UPDATE, 0, 0); },
        [&app](const dft::ChatMessage& cm) {
            {
                std::lock_guard<std::mutex> lk(app.async_mu);
                app.pending_chat.push_back(cm);
            }
            PostMessageW(app.hwnd, WM_APP_CHAT_MSG, 0, 0);
        },
        [&app](bool, const std::string&, const dft::Endpoint&) {
            PostMessageW(app.hwnd, WM_APP_CONN_STATE, 0, 0);
        });

    dft::Logger::instance().set_callback([&app](const dft::LogEntry& entry) {
        {
            std::lock_guard<std::mutex> lk(app.async_mu);
            app.pending_logs.push_back(entry);
        }
        if (app.hwnd) PostMessageW(app.hwnd, WM_APP_LOG_ENTRY, 0, 0);
    });

    dft::log_info("AntDrop initialized. Direct P2P only (no relays).");

    start_code_generation(app, false);
    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    CoUninitialize();
    return static_cast<int>(msg.wParam);
}
