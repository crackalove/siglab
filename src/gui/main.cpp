// SigLab GUI - native Win32 + GDI front-end.
//
// Layout: native child controls (ListViews, edits, buttons, progress bar) on a
// double-buffered painted window. Long operations run on a worker thread with
// cooperative cancellation and progress posted back to the UI thread.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <commdlg.h>

#include "siglab/pattern.hpp"
#include "siglab/process.hpp"
#include "siglab/scanner.hpp"
#include "siglab/sig_file.hpp"
#include "siglab/signature.hpp"
#include "siglab/string_util.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace siglab;

namespace {

constexpr UINT WM_APP_PROGRESS = WM_APP + 1;
constexpr UINT WM_APP_JOB_DONE = WM_APP + 2;
constexpr UINT_PTR kTimerJobWatch = 1;

enum : int {
    IDC_PROC_FILTER = 1001,
    IDC_REFRESH,
    IDC_PROC_LIST,
    IDC_MOD_LIST,
    IDC_PATTERN,
    IDC_SCOPE,
    IDC_SEARCH,
    IDC_CANCEL,
    IDC_RESULTS,
    IDC_GEN_ADDR,
    IDC_GEN_MODE,
    IDC_GEN_INSTR,
    IDC_GEN_RUN,
    IDC_GEN_WILDCARD,
    IDC_SIG_TEXT,
    IDC_COPY,
    IDC_EXPORT_SIG,
    IDC_EXPORT_JSON,
    IDC_VER_ADD,
    IDC_VER_RUN,
    IDC_VER_CLEAR,
    IDC_VER_LIST,
    IDC_PROGRESS,
};

struct Box {
    int x = 0;
    int y = 0;
    int w = 0;
    int h = 0;
};

std::wstring u8w(const std::string& s) { return utf8_to_wide(s); }
std::wstring hex_w(uint64_t v) { return u8w(format_hex(v)); }

std::wstring trim_w(const std::wstring& input) {
    const size_t a = input.find_first_not_of(L" \t\r\n");
    if (a == std::wstring::npos) return L"";
    const size_t b = input.find_last_not_of(L" \t\r\n");
    return input.substr(a, b - a + 1);
}

std::wstring get_text_w(HWND h) {
    const int n = GetWindowTextLengthW(h);
    std::wstring s(static_cast<size_t>(n) + 1, L'\0');
    const int got = GetWindowTextW(h, s.data(), n + 1);
    s.resize(static_cast<size_t>(got > 0 ? got : 0));
    return s;
}

bool parse_hex_u64(const std::wstring& raw, uint64_t& out) {
    std::wstring t = trim_w(raw);
    if (t.empty() || t[0] == L'-' || t[0] == L'+') return false;
    if (t.size() > 2 && t[0] == L'0' && (t[1] == L'x' || t[1] == L'X')) t = t.substr(2);
    if (t.empty()) return false;
    for (wchar_t c : t) {
        if (!iswxdigit(c)) return false;
    }
    errno = 0;
    wchar_t* end = nullptr;
    const unsigned long long v = wcstoull(t.c_str(), &end, 16);
    if (errno == ERANGE || end == t.c_str() || *end != L'\0') return false;
    out = static_cast<uint64_t>(v);
    return true;
}

bool parse_dec_range(const std::wstring& raw, unsigned long lo, unsigned long hi, unsigned long& out) {
    const std::wstring t = trim_w(raw);
    if (t.empty()) return false;
    for (wchar_t c : t) {
        if (c < L'0' || c > L'9') return false;
    }
    errno = 0;
    wchar_t* end = nullptr;
    const unsigned long v = wcstoul(t.c_str(), &end, 10);
    if (errno == ERANGE || end == t.c_str() || *end != L'\0' || v < lo || v > hi) return false;
    out = v;
    return true;
}

std::wstring sanitize_filename(const std::wstring& raw) {
    std::wstring out;
    out.reserve(raw.size());
    for (wchar_t c : raw) {
        if (c < 32 || wcschr(L"<>:\"/\\|?*", c) != nullptr) {
            out.push_back(L'_');
        } else {
            out.push_back(c);
        }
    }
    if (out.empty()) out = L"signature";
    return out;
}

void lv_add_column(HWND lv, int index, const wchar_t* title, int width) {
    LVCOLUMNW col{};
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    col.pszText = const_cast<LPWSTR>(title);
    col.cx = width;
    col.iSubItem = index;
    ListView_InsertColumn(lv, index, &col);
}

int lv_add_row(HWND lv, const std::wstring& first, LPARAM param) {
    LVITEMW it{};
    it.mask = LVIF_TEXT | LVIF_PARAM;
    it.iItem = ListView_GetItemCount(lv);
    it.pszText = const_cast<LPWSTR>(first.c_str());
    it.lParam = param;
    return ListView_InsertItem(lv, &it);
}

void lv_set_sub(HWND lv, int item, int sub, const std::wstring& text) {
    ListView_SetItemText(lv, item, sub, const_cast<LPWSTR>(text.c_str()));
}

int lv_selected_index(HWND lv) {
    const int sel = ListView_GetNextItem(lv, -1, LVNI_SELECTED);
    if (sel < 0) return -1;
    LVITEMW it{};
    it.mask = LVIF_PARAM;
    it.iItem = sel;
    it.iSubItem = 0;
    if (!ListView_GetItem(lv, &it)) return -1;
    return static_cast<int>(it.lParam);
}

void set_control_font(HWND h, HFONT f) {
    if (h != nullptr && f != nullptr) SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
}

class SigLabGui {
public:
    bool create(HINSTANCE inst, int show);
    HWND window() const noexcept { return hwnd_; }

private:
    struct VerifyItem {
        std::wstring file;
        ScanResult scan;
        bool ok = false;
    };

    struct Job {
        enum class Kind { Scan, Generate, Verify };
        Kind kind = Kind::Scan;
        std::atomic_bool cancel{false};
        // scan
        Pattern pattern;
        uint32_t pid = 0;
        bool all_regions = false;
        std::wstring module;
        // generate
        uint64_t target = 0;
        std::wstring module_scope;
        size_t instructions = 8;
        bool wildcard_abs = false;
        // verify
        std::vector<std::wstring> files;
        // results
        bool ok = false;
        bool cancelled = false;
        uint64_t id = 0;
        std::atomic_bool done{false};
        std::string error;
        ScanResult scan;
        Signature signature;
        std::vector<VerifyItem> verify;
    };

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
    LRESULT handle(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

    HWND ctl(int id) const { return GetDlgItem(hwnd_, id); }
    int sx(int v) const { return MulDiv(v, static_cast<int>(dpi_), 96); }
    int sy(int v) const { return MulDiv(v, static_cast<int>(dpi_), 96); }
    RECT physical(const Box& b) const {
        return RECT{sx(b.x), sy(b.y), sx(b.x + b.w), sy(b.y + b.h)};
    }
    void move_ctl(int id, const Box& b) const;

    void create_controls();
    void refresh_fonts();
    void layout();
    void paint(HDC dc);
    void paint_panel(HDC dc, const Box& b, const wchar_t* title);
    void paint_label(HDC dc, const Box& b, const wchar_t* text);

    void refresh_processes();
    void rebuild_proc_list(bool activate);
    void activate_process(int index);
    void on_module_selected(int index);
    void handle_command(int id, int code);
    void handle_notify(LPARAM lp);
    void set_status(const std::wstring& text);
    void alert(const std::wstring& text, UINT icon = MB_ICONWARNING) const;
    void set_busy(bool busy);
    void update_action_states();

    void on_search();
    void on_generate();
    void on_copy();
    void on_export_sig();
    void on_export_json();
    void on_verify_add();
    void on_verify_run();
    void on_verify_clear();

    bool start_job(Job* job);
    void run_job(Job* job);
    void finish_job(Job* job);
    void on_job_complete();
    std::function<void(uint64_t, uint64_t)> make_progress() const;
    void populate_modules();
    void populate_results(const ScanResult& scan);
    void populate_verify(const std::vector<VerifyItem>& items);
    std::wstring build_sig_text(const Signature& sig) const;
    bool save_dialog(const wchar_t* filter, const wchar_t* def_ext,
                     const std::wstring& suggested, std::wstring& out) const;
    bool open_files_dialog(std::vector<std::wstring>& out) const;

    HINSTANCE inst_ = nullptr;
    HWND hwnd_ = nullptr;
    UINT dpi_ = 96;

    HFONT font_ui_ = nullptr;
    HFONT font_bold_ = nullptr;
    HFONT font_small_ = nullptr;
    HFONT font_mono_ = nullptr;
    HFONT font_title_ = nullptr;
    HFONT font_sub_ = nullptr;
    HBRUSH hbr_bg_ = nullptr;
    HBRUSH hbr_panel_ = nullptr;
    HBRUSH hbr_input_ = nullptr;
    HBRUSH hbr_header_ = nullptr;

    std::vector<ProcessInfo> processes_;
    std::vector<ModuleInfo> modules_;
    uint32_t selected_pid_ = 0;
    std::wstring selected_module_;
    std::vector<std::wstring> verify_files_;
    bool suppress_sel_ = false;
    bool busy_ = false;
    bool closing_ = false;
    bool sig_ready_ = false;
    Signature last_sig_;
    uint32_t last_sig_pid_ = 0;

    Job* active_job_ = nullptr;
    uint64_t next_job_id_ = 1;
    std::thread worker_;
    std::wstring status_text_;
    std::wstring progress_prefix_;

    Box rcHeader_;
    Box rcProcPanel_;
    Box rcModPanel_;
    Box rcResultsPanel_;
    Box rcGenPanel_;
    Box rcVerPanel_;
    Box rcStatus_;
};

void SigLabGui::move_ctl(int id, const Box& b) const {
    if (HWND h = ctl(id)) MoveWindow(h, sx(b.x), sy(b.y), sx(b.w), sy(b.h), TRUE);
}

void SigLabGui::create_controls() {
    auto mk = [this](const wchar_t* cls, const wchar_t* text, DWORD style, DWORD ex, int id) -> HWND {
        return CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 10, 10, hwnd_,
                               reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst_, nullptr);
    };
    auto mk_list = [this](int id, const wchar_t* const* names, int count) -> HWND {
        HWND lv = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL |
                                      LVS_SHOWSELALWAYS,
                                  0, 0, 10, 10, hwnd_,
                                  reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst_, nullptr);
        ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        for (int i = 0; i < count; ++i) lv_add_column(lv, i, names[i], 80);
        return lv;
    };

    // Left column: process filter + list, module list.
    mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, IDC_PROC_FILTER);
    mk(L"BUTTON", L"Refresh", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_REFRESH);
    static const wchar_t* const proc_cols[] = {L"PID", L"Arch", L"Name"};
    mk_list(IDC_PROC_LIST, proc_cols, 3);
    static const wchar_t* const mod_cols[] = {L"Module", L"Base", L"Size"};
    mk_list(IDC_MOD_LIST, mod_cols, 3);

    // Pattern row + scan results.
    mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, IDC_PATTERN);
    HWND scope = mk(WC_COMBOBOXW, L"", WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, 0, IDC_SCOPE);
    ComboBox_AddString(scope, L"Selected module");
    ComboBox_AddString(scope, L"All readable regions");
    ComboBox_SetCurSel(scope, 0);
    mk(L"BUTTON", L"Search", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_SEARCH);
    mk(L"BUTTON", L"Cancel", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_CANCEL);
    static const wchar_t* const res_cols[] = {L"Address", L"Module", L"RVA", L"Unique"};
    mk_list(IDC_RESULTS, res_cols, 4);

    // Generate section.
    mk(L"EDIT", L"", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, IDC_GEN_ADDR);
    HWND mode = mk(WC_COMBOBOXW, L"", WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, 0, IDC_GEN_MODE);
    ComboBox_AddString(mode, L"VA (absolute)");
    ComboBox_AddString(mode, L"Module RVA");
    ComboBox_SetCurSel(mode, 0);
    HWND instr = mk(L"EDIT", L"8", WS_TABSTOP | ES_AUTOHSCROLL | ES_NUMBER, WS_EX_CLIENTEDGE, IDC_GEN_INSTR);
    (void)instr;
    mk(L"BUTTON", L"Generate", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_GEN_RUN);
    mk(L"EDIT", L"",
       WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
       WS_EX_CLIENTEDGE, IDC_SIG_TEXT);
    mk(L"BUTTON", L"Copy", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_COPY);
    mk(L"BUTTON", L"Export .sig", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_EXPORT_SIG);
    mk(L"BUTTON", L"Export .json", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_EXPORT_JSON);
    mk(L"BUTTON", L"Wildcard abs", WS_TABSTOP | BS_AUTOCHECKBOX, 0, IDC_GEN_WILDCARD);

    // Verify section.
    mk(L"BUTTON", L"Add files...", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_VER_ADD);
    mk(L"BUTTON", L"Run verify", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_VER_RUN);
    mk(L"BUTTON", L"Clear", WS_TABSTOP | BS_PUSHBUTTON, 0, IDC_VER_CLEAR);
    static const wchar_t* const ver_cols[] = {L"File", L"Matches", L"Status"};
    mk_list(IDC_VER_LIST, ver_cols, 3);

    // Header progress bar (hidden until a job runs).
    HWND pb = CreateWindowExW(0, PROGRESS_CLASSW, L"", WS_CHILD | PBS_SMOOTH, 0, 0, 10, 10, hwnd_,
                              reinterpret_cast<HMENU>(static_cast<INT_PTR>(IDC_PROGRESS)), inst_, nullptr);
    SendMessageW(pb, PBM_SETRANGE32, 0, 100);
    SendMessageW(pb, PBM_SETPOS, 0, 0);

    suppress_sel_ = true;
    ListView_DeleteAllItems(ctl(IDC_RESULTS));
    ListView_DeleteAllItems(ctl(IDC_VER_LIST));
    suppress_sel_ = false;
}

void SigLabGui::refresh_fonts() {
    auto make_font = [this](int pt, int weight, const wchar_t* face) -> HFONT {
        return CreateFontW(-MulDiv(pt, static_cast<int>(dpi_), 72), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                           DEFAULT_PITCH | FF_DONTCARE, face);
    };
    HFONT new_ui = make_font(9, FW_NORMAL, L"Segoe UI");
    HFONT new_bold = make_font(9, FW_BOLD, L"Segoe UI");
    HFONT new_small = make_font(8, FW_NORMAL, L"Segoe UI");
    HFONT new_mono = make_font(9, FW_NORMAL, L"Consolas");
    HFONT new_title = make_font(15, FW_BOLD, L"Segoe UI");
    HFONT new_sub = make_font(9, FW_NORMAL, L"Segoe UI");

    // Keep the old fonts alive until every control has switched to the new set.
    HFONT old_ui = font_ui_;
    HFONT old_bold = font_bold_;
    HFONT old_small = font_small_;
    HFONT old_mono = font_mono_;
    HFONT old_title = font_title_;
    HFONT old_sub = font_sub_;

    if (new_ui != nullptr) font_ui_ = new_ui;
    if (new_bold != nullptr) font_bold_ = new_bold;
    if (new_small != nullptr) font_small_ = new_small;
    if (new_mono != nullptr) font_mono_ = new_mono;
    if (new_title != nullptr) font_title_ = new_title;
    if (new_sub != nullptr) font_sub_ = new_sub;

    const int ui_ids[] = {IDC_PROC_FILTER, IDC_REFRESH, IDC_SCOPE, IDC_SEARCH, IDC_CANCEL,
                          IDC_GEN_MODE, IDC_GEN_RUN, IDC_GEN_WILDCARD, IDC_COPY, IDC_EXPORT_SIG,
                          IDC_EXPORT_JSON, IDC_VER_ADD, IDC_VER_RUN, IDC_VER_CLEAR, IDC_PROC_LIST,
                          IDC_MOD_LIST, IDC_RESULTS, IDC_VER_LIST};
    for (int id : ui_ids) set_control_font(ctl(id), font_ui_);
    const int mono_ids[] = {IDC_PATTERN, IDC_GEN_ADDR, IDC_GEN_INSTR, IDC_SIG_TEXT};
    for (int id : mono_ids) set_control_font(ctl(id), font_mono_);

    auto del = [](HFONT f) {
        if (f != nullptr) DeleteObject(f);
    };
    del(old_ui);
    del(old_bold);
    del(old_small);
    del(old_mono);
    del(old_title);
    del(old_sub);
}

void SigLabGui::layout() {
    RECT cr{};
    GetClientRect(hwnd_, &cr);
    const int lw = std::max(640, MulDiv(cr.right, 96, static_cast<int>(dpi_)));
    const int lh = std::max(480, MulDiv(cr.bottom, 96, static_cast<int>(dpi_)));
    const int M = 12, GAP = 12, headerH = 40, statusH = 24, leftW = 320, bottomH = 264;

    rcHeader_ = Box{0, 0, lw, headerH};
    rcStatus_ = Box{0, lh - statusH, lw, statusH};
    const int top = headerH + M;
    const int contentBottom = lh - statusH - M;
    const int rightX = M + leftW + GAP;
    const int rightW = std::max(300, lw - rightX - M);
    const int bottomTop = contentBottom - bottomH;
    const int leftTotal = contentBottom - top - GAP;
    const int procPanelH = leftTotal * 44 / 100;
    const int modPanelH = leftTotal - procPanelH;

    rcProcPanel_ = Box{M, top, leftW, procPanelH};
    rcModPanel_ = Box{M, top + procPanelH + GAP, leftW, modPanelH};
    rcResultsPanel_ = Box{rightX, top, rightW, bottomTop - GAP - top};
    const int genW = (rightW - GAP) * 57 / 100;
    const int verW = rightW - GAP - genW;
    rcGenPanel_ = Box{rightX, bottomTop, genW, bottomH};
    rcVerPanel_ = Box{rightX + genW + GAP, bottomTop, verW, bottomH};

    move_ctl(IDC_PROGRESS, Box{lw - M - 180, 14, 180, 12});

    // Processes panel.
    const int lpIn = leftW - 20;
    move_ctl(IDC_PROC_FILTER, Box{M + 10, top + 30, lpIn - 90, 24});
    move_ctl(IDC_REFRESH, Box{M + 10 + lpIn - 84, top + 30, 84, 24});
    move_ctl(IDC_PROC_LIST, Box{M + 10, top + 62, lpIn, procPanelH - 62 - 10});
    move_ctl(IDC_MOD_LIST, Box{M + 10, rcModPanel_.y + 30, lpIn, modPanelH - 30 - 10});

    // Pattern row + results.
    const int rx = rightX + 10;
    const int rIn = rightW - 20;
    const int cancelW = 76, searchW = 92, scopeW = 168;
    const int patW = std::max(100, rIn - scopeW - searchW - cancelW - 24);
    move_ctl(IDC_PATTERN, Box{rx, top + 30, patW, 24});
    move_ctl(IDC_SCOPE, Box{rx + patW + 8, top + 30, scopeW, 24});
    move_ctl(IDC_SEARCH, Box{rx + patW + 8 + scopeW + 8, top + 30, searchW, 24});
    move_ctl(IDC_CANCEL, Box{rx + rIn - cancelW, top + 30, cancelW, 24});
    move_ctl(IDC_RESULTS, Box{rx, top + 62, rIn, rcResultsPanel_.h - 62 - 10});

    // Generate panel.
    const int gx = rcGenPanel_.x + 10;
    const int gy = rcGenPanel_.y;
    const int addrW = 118, modeW = 106, instrW = 42, runW = 84;
    move_ctl(IDC_GEN_ADDR, Box{gx, gy + 40, addrW, 24});
    move_ctl(IDC_GEN_MODE, Box{gx + addrW + 6, gy + 40, modeW, 24});
    move_ctl(IDC_GEN_INSTR, Box{gx + addrW + modeW + 12, gy + 40, instrW, 24});
    move_ctl(IDC_GEN_RUN, Box{gx + addrW + modeW + instrW + 18, gy + 40, runW, 24});
    const int btnY = gy + bottomH - 10 - 26;
    const int sigY = gy + 72;
    move_ctl(IDC_SIG_TEXT, Box{gx, sigY, genW - 20, std::max(40, btnY - 6 - sigY)});
    move_ctl(IDC_COPY, Box{gx, btnY, 58, 26});
    move_ctl(IDC_EXPORT_SIG, Box{gx + 64, btnY, 88, 26});
    move_ctl(IDC_EXPORT_JSON, Box{gx + 158, btnY, 96, 26});
    move_ctl(IDC_GEN_WILDCARD, Box{gx + 262, btnY + 1, std::max(80, genW - 20 - 262), 24});

    // Verify panel.
    const int vx = rcVerPanel_.x + 10;
    move_ctl(IDC_VER_ADD, Box{vx, gy + 30, 94, 24});
    move_ctl(IDC_VER_RUN, Box{vx + 100, gy + 30, 86, 24});
    move_ctl(IDC_VER_CLEAR, Box{vx + 192, gy + 30, 58, 24});
    move_ctl(IDC_VER_LIST, Box{vx, gy + 62, verW - 20, bottomH - 62 - 10});

    // Column widths.
    HWND proc = ctl(IDC_PROC_LIST);
    // Column totals stay below (client width - vertical scrollbar) so no horizontal scrollbar shows.
    ListView_SetColumnWidth(proc, 0, sx(50));
    ListView_SetColumnWidth(proc, 1, sx(66));
    ListView_SetColumnWidth(proc, 2, sx(std::max(60, lpIn - 116 - 24)));
    HWND mod = ctl(IDC_MOD_LIST);
    ListView_SetColumnWidth(mod, 0, sx(100));
    ListView_SetColumnWidth(mod, 1, sx(108));
    ListView_SetColumnWidth(mod, 2, sx(std::max(50, lpIn - 208 - 24)));
    HWND res = ctl(IDC_RESULTS);
    ListView_SetColumnWidth(res, 0, sx(132));
    ListView_SetColumnWidth(res, 1, sx(120));
    ListView_SetColumnWidth(res, 2, sx(100));
    ListView_SetColumnWidth(res, 3, sx(std::max(50, rIn - 352 - 26)));
    HWND ver = ctl(IDC_VER_LIST);
    ListView_SetColumnWidth(ver, 0, sx(std::max(60, verW - 188 - 24)));
    ListView_SetColumnWidth(ver, 1, sx(58));
    ListView_SetColumnWidth(ver, 2, sx(130));

    InvalidateRect(hwnd_, nullptr, FALSE);
}

void SigLabGui::set_status(const std::wstring& text) {
    status_text_ = text;
    if (hwnd_ != nullptr) {
        RECT r = physical(rcStatus_);
        InvalidateRect(hwnd_, &r, FALSE);
    }
}

void SigLabGui::alert(const std::wstring& text, UINT icon) const {
    MessageBoxW(hwnd_, text.c_str(), L"SigLab", MB_OK | icon);
}

void SigLabGui::update_action_states() {
    const int actions[] = {IDC_REFRESH, IDC_SEARCH, IDC_GEN_RUN, IDC_VER_ADD, IDC_VER_RUN, IDC_VER_CLEAR,
                           IDC_COPY, IDC_EXPORT_SIG, IDC_EXPORT_JSON};
    for (int id : actions) EnableWindow(ctl(id), FALSE);
    if (!busy_) {
        const int runnable[] = {IDC_REFRESH, IDC_SEARCH, IDC_GEN_RUN, IDC_VER_ADD, IDC_VER_RUN,
                                IDC_VER_CLEAR};
        for (int id : runnable) EnableWindow(ctl(id), TRUE);
        if (sig_ready_) {
            EnableWindow(ctl(IDC_COPY), TRUE);
            EnableWindow(ctl(IDC_EXPORT_SIG), TRUE);
            EnableWindow(ctl(IDC_EXPORT_JSON), TRUE);
        }
    }
    EnableWindow(ctl(IDC_CANCEL), busy_ ? TRUE : FALSE);
}

void SigLabGui::set_busy(bool busy) {
    busy_ = busy;
    update_action_states();
}

void SigLabGui::refresh_processes() {
    std::string err;
    std::vector<ProcessInfo> list;
    if (!list_processes(list, err)) {
        set_status(L"Failed to list processes: " + u8w(err));
        return;
    }
    const std::wstring keepModule = selected_module_;
    processes_ = std::move(list);
    rebuild_proc_list(true);
    if (selected_pid_ == 0) {
        modules_.clear();
        selected_module_.clear();
        ListView_DeleteAllItems(ctl(IDC_MOD_LIST));
        set_status(L"Loaded " + std::to_wstring(processes_.size()) + L" process(es)");
    } else if (!keepModule.empty() && selected_module_.empty()) {
        // Refresh keeps the selected process; restore the module selection too if it still exists.
        HWND mlv = ctl(IDC_MOD_LIST);
        const int n = ListView_GetItemCount(mlv);
        for (int i = 0; i < n; ++i) {
            wchar_t buf[512]{};
            ListView_GetItemText(mlv, i, 0, buf, 512);
            if (keepModule == buf) {
                suppress_sel_ = true;
                ListView_SetItemState(mlv, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                ListView_EnsureVisible(mlv, i, FALSE);
                suppress_sel_ = false;
                on_module_selected(i);
                break;
            }
        }
    }
}

void SigLabGui::rebuild_proc_list(bool activate) {
    HWND lv = ctl(IDC_PROC_LIST);
    const std::wstring filter = lower_wide(trim_w(get_text_w(ctl(IDC_PROC_FILTER))));
    suppress_sel_ = true;
    ListView_DeleteAllItems(lv);
    int selectedRow = -1;
    size_t shown = 0;
    for (size_t i = 0; i < processes_.size(); ++i) {
        const ProcessInfo& p = processes_[i];
        const std::wstring pidText = std::to_wstring(p.pid);
        if (!filter.empty()) {
            const std::wstring hay =
                lower_wide(p.name + L" " + pidText + L" " + p.path);
            if (hay.find(filter) == std::wstring::npos) continue;
        }
        const int row = lv_add_row(lv, pidText, static_cast<LPARAM>(i));
        lv_set_sub(lv, row, 1, std::wstring(process_arch_name(p.arch)));
        lv_set_sub(lv, row, 2, p.name);
        ++shown;
        if (selected_pid_ != 0 && p.pid == selected_pid_) selectedRow = row;
    }
    if (selectedRow >= 0) {
        ListView_SetItemState(lv, selectedRow, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_EnsureVisible(lv, selectedRow, FALSE);
    }
    suppress_sel_ = false;
    if (!activate) {
        set_status(L"Showing " + std::to_wstring(shown) + L" of " +
                   std::to_wstring(processes_.size()) + L" process(es)" +
                   (selected_pid_ != 0 && selectedRow < 0
                        ? L"; PID " + std::to_wstring(selected_pid_) +
                              L" stays selected but is hidden by the filter"
                        : L""));
        return;
    }
    if (selectedRow >= 0) {
        activate_process(lv_selected_index(lv));
    } else if (selected_pid_ != 0) {
        const bool stillListed =
            std::any_of(processes_.begin(), processes_.end(),
                        [this](const ProcessInfo& p) { return p.pid == selected_pid_; });
        if (!stillListed) {
            selected_pid_ = 0;
            selected_module_.clear();
            modules_.clear();
            ListView_DeleteAllItems(ctl(IDC_MOD_LIST));
            set_status(L"Selected process is gone; " + std::to_wstring(shown) + L" of " +
                       std::to_wstring(processes_.size()) + L" process(es) shown");
        } else {
            // Filtered out of view only: keep the process/module selection intact.
            set_status(L"Showing " + std::to_wstring(shown) + L" of " +
                       std::to_wstring(processes_.size()) + L" process(es); PID " +
                       std::to_wstring(selected_pid_) + L" stays selected but is hidden by the filter");
        }
    }
}

void SigLabGui::activate_process(int index) {
    if (index < 0 || static_cast<size_t>(index) >= processes_.size()) return;
    const ProcessInfo& info = processes_[static_cast<size_t>(index)];
    selected_pid_ = info.pid;
    selected_module_.clear();
    modules_.clear();
    ListView_DeleteAllItems(ctl(IDC_MOD_LIST));

    std::string err;
    std::optional<Process> proc = Process::open(selected_pid_, err);
    const std::wstring base = L"PID " + std::to_wstring(selected_pid_) + L" [" +
                              std::wstring(process_arch_name(info.arch)) + L"] " + info.name;
    if (!proc) {
        set_status(base + L": cannot open process (" + u8w(err) + L")");
        return;
    }
    std::vector<ModuleInfo> mods;
    if (!proc->modules(mods, err)) {
        set_status(base + L": cannot enumerate modules (" + u8w(err) + L")");
        return;
    }
    modules_ = std::move(mods);
    populate_modules();
    std::wstring st = base + L" | " + std::to_wstring(modules_.size()) + L" module(s)";
    if (!info.path.empty()) st += L" | " + info.path;
    set_status(st);
}

void SigLabGui::populate_modules() {
    HWND lv = ctl(IDC_MOD_LIST);
    ListView_DeleteAllItems(lv);
    for (size_t i = 0; i < modules_.size(); ++i) {
        const ModuleInfo& m = modules_[i];
        const int row = lv_add_row(lv, m.name, static_cast<LPARAM>(i));
        lv_set_sub(lv, row, 1, hex_w(m.base));
        lv_set_sub(lv, row, 2, hex_w(m.size));
    }
}

void SigLabGui::on_module_selected(int index) {
    if (index < 0 || static_cast<size_t>(index) >= modules_.size()) return;
    const ModuleInfo& m = modules_[static_cast<size_t>(index)];
    selected_module_ = m.name;
    std::wstring st = L"Module " + m.name + L" | base " + hex_w(m.base) + L" | size " + hex_w(m.size);
    if (!m.path.empty()) st += L" | " + m.path;
    set_status(st);
}

void SigLabGui::paint_label(HDC dc, const Box& b, const wchar_t* text) {
    RECT r = physical(b);
    HGDIOBJ old = SelectObject(dc, font_small_);
    SetTextColor(dc, RGB(96, 106, 122));
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, text, -1, &r, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(dc, old);
}

void SigLabGui::paint_panel(HDC dc, const Box& b, const wchar_t* title) {
    RECT r = physical(b);
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(212, 217, 226));
    HGDIOBJ old_pen = SelectObject(dc, pen);
    HGDIOBJ old_br = SelectObject(dc, hbr_panel_);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, sx(8), sy(8));
    SelectObject(dc, old_pen);
    SelectObject(dc, old_br);
    DeleteObject(pen);

    SetBkMode(dc, TRANSPARENT);
    HGDIOBJ old_font = SelectObject(dc, font_bold_);
    SetTextColor(dc, RGB(34, 44, 60));
    RECT tr{r.left + sx(10), r.top + sy(6), r.right - sx(10), r.top + sy(24)};
    DrawTextW(dc, title, -1, &tr, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(dc, old_font);
}

void SigLabGui::paint(HDC dc) {
    RECT cr{};
    GetClientRect(hwnd_, &cr);
    const int w = cr.right, h = cr.bottom;
    if (w <= 0 || h <= 0) return;

    HDC mem = CreateCompatibleDC(dc);
    if (mem == nullptr) return;
    HBITMAP bmp = CreateCompatibleBitmap(dc, w, h);
    if (bmp == nullptr) {
        DeleteDC(mem);
        return;
    }
    HGDIOBJ old_bmp = SelectObject(mem, bmp);
    if (old_bmp == nullptr || old_bmp == HGDI_ERROR) {
        DeleteObject(bmp);
        DeleteDC(mem);
        return;
    }
    RECT full{0, 0, w, h};
    FillRect(mem, &full, hbr_bg_);

    // Header band.
    RECT hdr = physical(rcHeader_);
    FillRect(mem, &hdr, hbr_header_);
    SetBkMode(mem, TRANSPARENT);
    HGDIOBJ old_font = SelectObject(mem, font_title_);
    SetTextColor(mem, RGB(255, 255, 255));
    RECT titleR = hdr;
    titleR.left += sx(14);
    titleR.right -= sx(200);
    DrawTextW(mem, L"SigLab", -1, &titleR, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SIZE titleSize{};
    GetTextExtentPoint32W(mem, L"SigLab", 6, &titleSize);
    RECT subR = hdr;
    subR.left += sx(14) + titleSize.cx + sx(12);
    subR.right -= sx(196);
    SelectObject(mem, font_sub_);
    SetTextColor(mem, RGB(165, 177, 196));
    const std::wstring sub = std::wstring(L"AOB scanner & x64 signature generator  v") +
                             u8w(kSigLabVersion) + L"  |  read-only process access";
    DrawTextW(mem, sub.c_str(), -1, &subR, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(mem, old_font);

    paint_panel(mem, rcProcPanel_, L"Processes");
    paint_panel(mem, rcModPanel_, L"Modules of selected process");
    paint_panel(mem, rcResultsPanel_, L"AOB pattern & scan results");
    paint_panel(mem, rcGenPanel_, L"Generate signature");
    paint_panel(mem, rcVerPanel_, L"Verify pattern in files");

    const int gx = rcGenPanel_.x + 10;
    const int gy = rcGenPanel_.y;
    paint_label(mem, Box{gx, gy + 27, 118, 12}, L"Address / RVA (hex)");
    paint_label(mem, Box{gx + 124, gy + 27, 106, 12}, L"Mode");
    paint_label(mem, Box{gx + 236, gy + 27, 42, 12}, L"Instr");

    // Status band.
    RECT st = physical(rcStatus_);
    FillRect(mem, &st, hbr_panel_);
    HPEN pen = CreatePen(PS_SOLID, 1, RGB(212, 217, 226));
    HGDIOBJ old_pen = SelectObject(mem, pen);
    MoveToEx(mem, st.left, st.top, nullptr);
    LineTo(mem, st.right, st.top);
    SelectObject(mem, old_pen);
    DeleteObject(pen);
    RECT stText{st.left + sx(12), st.top, st.right - sx(12), st.bottom};
    old_font = SelectObject(mem, font_ui_);
    SetTextColor(mem, RGB(45, 55, 70));
    SetBkMode(mem, TRANSPARENT);
    DrawTextW(mem, status_text_.c_str(), -1, &stText,
              DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(mem, old_font);

    BitBlt(dc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem);
}

void SigLabGui::handle_command(int id, int code) {
    if (id == IDC_PROC_FILTER) {
        // Only rebuild the list; do not reopen the selected process and
        // re-enumerate its modules on every keystroke.
        if (code == EN_CHANGE) rebuild_proc_list(false);
        return;
    }
    if (code != BN_CLICKED) return;
    switch (id) {
    case IDC_REFRESH:
        if (!busy_) refresh_processes();
        break;
    case IDC_SEARCH: on_search(); break;
    case IDC_CANCEL:
        if (active_job_ != nullptr) {
            active_job_->cancel.store(true);
            set_status(L"Cancelling...");
            EnableWindow(ctl(IDC_CANCEL), FALSE);
        }
        break;
    case IDC_GEN_RUN: on_generate(); break;
    case IDC_COPY: on_copy(); break;
    case IDC_EXPORT_SIG: on_export_sig(); break;
    case IDC_EXPORT_JSON: on_export_json(); break;
    case IDC_VER_ADD: on_verify_add(); break;
    case IDC_VER_RUN: on_verify_run(); break;
    case IDC_VER_CLEAR: on_verify_clear(); break;
    default: break;
    }
}

void SigLabGui::handle_notify(LPARAM lp) {
    auto* nh = reinterpret_cast<NMHDR*>(lp);
    if (nh->code != LVN_ITEMCHANGED) return;
    auto* nm = reinterpret_cast<NMLISTVIEW*>(lp);
    if ((nm->uChanged & LVIF_STATE) == 0) return;
    const bool nowSelected = (nm->uNewState & LVIS_SELECTED) != 0;
    const bool wasSelected = (nm->uOldState & LVIS_SELECTED) != 0;
    if (!nowSelected || wasSelected || suppress_sel_) return;
    if (nh->idFrom == IDC_PROC_LIST) {
        const int idx = lv_selected_index(ctl(IDC_PROC_LIST));
        if (idx >= 0) activate_process(idx);
    } else if (nh->idFrom == IDC_MOD_LIST) {
        const int idx = lv_selected_index(ctl(IDC_MOD_LIST));
        if (idx >= 0) on_module_selected(idx);
    }
}

void SigLabGui::on_search() {
    if (busy_) return;
    if (selected_pid_ == 0) {
        alert(L"Select a process first.");
        return;
    }
    const PatternParseResult parsed = parse_pattern(wide_to_utf8(get_text_w(ctl(IDC_PATTERN))));
    if (!parsed.ok) {
        const std::wstring msg =
            L"Invalid pattern at position " + std::to_wstring(parsed.position) + L": " + u8w(parsed.error);
        set_status(msg);
        alert(msg);
        return;
    }
    const bool allRegions = ComboBox_GetCurSel(ctl(IDC_SCOPE)) == 1;
    if (!allRegions && selected_module_.empty()) {
        alert(L"Select a module in the Modules list, or switch scope to \"All readable regions\".");
        return;
    }
    Job* job = new Job();
    job->kind = Job::Kind::Scan;
    job->pid = selected_pid_;
    job->pattern = parsed.pattern;
    job->all_regions = allRegions;
    job->module = selected_module_;
    progress_prefix_ = L"Scanning...";
    start_job(job);
}

void SigLabGui::on_generate() {
    if (busy_) return;
    if (selected_pid_ == 0) {
        alert(L"Select a process first.");
        return;
    }
    uint64_t addr = 0;
    if (!parse_hex_u64(get_text_w(ctl(IDC_GEN_ADDR)), addr)) {
        alert(L"Enter a hexadecimal address or RVA (e.g. 0x7FF612345678 or 1A2B0).");
        return;
    }
    unsigned long instr = 8;
    if (!parse_dec_range(get_text_w(ctl(IDC_GEN_INSTR)), 1, 512, instr)) {
        alert(L"Instructions must be a decimal number from 1 to 512.");
        return;
    }
    const bool rvaMode = ComboBox_GetCurSel(ctl(IDC_GEN_MODE)) == 1;
    uint64_t target = 0;
    std::wstring scope;
    if (rvaMode) {
        if (selected_module_.empty()) {
            alert(L"Module RVA mode needs a selected module in the Modules list.");
            return;
        }
        const ModuleInfo* mod = nullptr;
        for (const ModuleInfo& m : modules_) {
            if (m.name == selected_module_) {
                mod = &m;
                break;
            }
        }
        if (mod == nullptr) {
            alert(L"Selected module is no longer available; reload the process.");
            return;
        }
        if (addr >= mod->size) {
            alert(L"RVA " + hex_w(addr) + L" is outside module " + mod->name + L" (size " +
                  hex_w(mod->size) + L").");
            return;
        }
        target = mod->base + addr;
        scope = mod->name;
    } else {
        target = addr;
    }

    Job* job = new Job();
    job->kind = Job::Kind::Generate;
    job->pid = selected_pid_;
    job->target = target;
    job->module_scope = scope;
    job->instructions = static_cast<size_t>(instr);
    job->wildcard_abs = IsDlgButtonChecked(hwnd_, IDC_GEN_WILDCARD) == BST_CHECKED;
    progress_prefix_ = L"Generating signature...";
    start_job(job);
}

void SigLabGui::on_copy() {
    if (!sig_ready_) return;
    const std::wstring text = u8w(last_sig_.pattern);
    if (!OpenClipboard(hwnd_)) {
        alert(L"Cannot open the clipboard.", MB_ICONERROR);
        set_status(L"Copy to clipboard failed.");
        return;
    }
    EmptyClipboard();
    bool copied = false;
    const SIZE_T bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem != nullptr) {
        void* dst = GlobalLock(mem);
        if (dst != nullptr) {
            std::memcpy(dst, text.c_str(), bytes);
            GlobalUnlock(mem);
            if (SetClipboardData(CF_UNICODETEXT, mem) != nullptr) {
                copied = true;
            } else {
                GlobalFree(mem);
            }
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
    if (!copied) {
        alert(L"Cannot copy the pattern to the clipboard.", MB_ICONERROR);
        set_status(L"Copy to clipboard failed.");
        return;
    }
    set_status(L"Pattern copied to clipboard (" + std::to_wstring(text.size()) + L" chars).");
}

bool SigLabGui::save_dialog(const wchar_t* filter, const wchar_t* def_ext,
                            const std::wstring& suggested, std::wstring& out) const {
    std::vector<wchar_t> buf(1024, L'\0');
    const size_t n = std::min(suggested.size(), buf.size() - 1);
    std::copy_n(suggested.begin(), n, buf.begin());
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd_;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.lpstrDefExt = def_ext;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (!GetSaveFileNameW(&ofn)) {
        const DWORD err = CommDlgExtendedError();
        if (err != 0) {
            alert(L"Save dialog failed (error " + std::to_wstring(err) + L").", MB_ICONERROR);
        }
        return false;
    }
    out = buf.data();
    return true;
}

bool SigLabGui::open_files_dialog(std::vector<std::wstring>& out) const {
    std::vector<wchar_t> buf(65536, L'\0');
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd_;
    ofn.lpstrFilter = L"All files (*.*)\0*.*\0Executables (*.exe;*.dll)\0*.exe;*.dll\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) {
        const DWORD err = CommDlgExtendedError();
        if (err != 0) {
            alert(L"Open dialog failed (error " + std::to_wstring(err) + L").", MB_ICONERROR);
        }
        return false;
    }
    const wchar_t* p = buf.data();
    const std::wstring dir = p;
    p += dir.size() + 1;
    if (*p == L'\0') {
        out.push_back(dir);
        return true;
    }
    while (*p != L'\0') {
        const std::wstring name = p;
        out.push_back(dir + L"\\" + name);
        p += name.size() + 1;
    }
    return !out.empty();
}

void SigLabGui::on_export_sig() {
    if (!sig_ready_) return;
    const std::wstring suggested = sanitize_filename(u8w(last_sig_.name)) + L".sig";
    std::wstring file;
    if (!save_dialog(L"SigLab signature (*.sig)\0*.sig\0All files (*.*)\0*.*\0", L"sig", suggested, file)) {
        return;
    }
    SigFile sf;
    sf.name = last_sig_.name.empty() ? "unnamed" : last_sig_.name;
    sf.module = last_sig_.module;
    sf.rva = last_sig_.has_module ? last_sig_.rva : 0;
    sf.pattern = last_sig_.pattern;
    sf.comment = last_sig_.comment;
    std::string err;
    if (!write_sig_file(file, sf, err)) {
        alert(L"Failed to write .sig: " + u8w(err), MB_ICONERROR);
        return;
    }
    set_status(L"Exported .sig: " + file);
}

void SigLabGui::on_export_json() {
    if (!sig_ready_) return;
    const std::wstring suggested = sanitize_filename(u8w(last_sig_.name)) + L".json";
    std::wstring file;
    if (!save_dialog(L"JSON report (*.json)\0*.json\0All files (*.*)\0*.*\0", L"json", suggested, file)) {
        return;
    }
    const Signature& sig = last_sig_;
    JsonReport report;
    report.target_type = sig.has_module ? "module" : "process";
    report.target_description =
        "PID " + std::to_string(last_sig_pid_) +
        (sig.has_module ? " module " + sig.module + " pattern_start=" + format_hex(sig.address)
                        : " all readable regions, pattern_start=" + format_hex(sig.address));
    report.has_pid = true;
    report.pid = last_sig_pid_;
    report.has_module = sig.has_module;
    report.module = sig.module;
    report.module_base = sig.module_base;
    report.module_size = sig.module_size;
    report.has_pattern = true;
    report.pattern = sig.pattern;
    report.unique = sig.unique;
    report.total_matches = sig.match_count;
    report.truncated = sig.match_count > sig.matches.size();
    report.complete = sig.complete;
    report.matches = sig.matches;
    report.warnings = sig.warnings;
    report.has_signature = true;
    report.signature = sig;
    std::string err;
    if (!write_json_report(file, report, err)) {
        alert(L"Failed to write JSON report: " + u8w(err), MB_ICONERROR);
        return;
    }
    set_status(L"Exported JSON report: " + file);
}

void SigLabGui::on_verify_add() {
    if (busy_) return;
    std::vector<std::wstring> picked;
    if (!open_files_dialog(picked) || picked.empty()) return;
    verify_files_.insert(verify_files_.end(), picked.begin(), picked.end());
    ListView_DeleteAllItems(ctl(IDC_VER_LIST));
    set_status(L"Added " + std::to_wstring(picked.size()) + L" file(s); " +
               std::to_wstring(verify_files_.size()) + L" total queued. Click Run verify.");
}

void SigLabGui::on_verify_run() {
    if (busy_) return;
    if (verify_files_.empty()) {
        alert(L"Click Add files... and choose one or more files first.");
        return;
    }
    const PatternParseResult parsed = parse_pattern(wide_to_utf8(get_text_w(ctl(IDC_PATTERN))));
    if (!parsed.ok) {
        const std::wstring msg =
            L"Invalid pattern at position " + std::to_wstring(parsed.position) + L": " + u8w(parsed.error);
        set_status(msg);
        alert(msg);
        return;
    }
    Job* job = new Job();
    job->kind = Job::Kind::Verify;
    job->pattern = parsed.pattern;
    job->files = verify_files_;
    progress_prefix_ = L"Verifying files...";
    start_job(job);
}

void SigLabGui::on_verify_clear() {
    if (busy_) return;
    verify_files_.clear();
    ListView_DeleteAllItems(ctl(IDC_VER_LIST));
    set_status(L"Verify queue cleared.");
}

void SigLabGui::populate_results(const ScanResult& scan) {
    HWND lv = ctl(IDC_RESULTS);
    ListView_DeleteAllItems(lv);
    for (size_t i = 0; i < scan.matches.size(); ++i) {
        const ScanMatch& m = scan.matches[i];
        const int row = lv_add_row(lv, hex_w(m.address), 0);
        lv_set_sub(lv, row, 1, m.module.empty() ? L"-" : u8w(m.module));
        lv_set_sub(lv, row, 2, m.module.empty() ? L"-" : hex_w(m.rva));
        lv_set_sub(lv, row, 3, scan.unique ? L"YES" : L"NO");
    }
}

void SigLabGui::populate_verify(const std::vector<VerifyItem>& items) {
    HWND lv = ctl(IDC_VER_LIST);
    ListView_DeleteAllItems(lv);
    for (size_t i = 0; i < items.size(); ++i) {
        const VerifyItem& it = items[i];
        std::wstring matches = L"-";
        std::wstring status;
        if (!it.ok) {
            status = L"ERROR: " + u8w(it.scan.error);
        } else if (it.scan.cancelled) {
            status = L"CANCELLED";
            matches = std::to_wstring(it.scan.total_matches);
        } else if (it.scan.unique) {
            status = L"UNIQUE";
            matches = std::to_wstring(it.scan.total_matches);
        } else if (!it.scan.complete) {
            status = it.scan.total_matches == 0 ? L"BROKEN/INCOMPLETE" : L"INCOMPLETE";
            matches = std::to_wstring(it.scan.total_matches);
        } else if (it.scan.total_matches == 0) {
            status = L"BROKEN";
            matches = L"0";
        } else {
            status = L"NOT UNIQUE";
            matches = std::to_wstring(it.scan.total_matches);
        }
        const int row = lv_add_row(lv, it.file, static_cast<LPARAM>(i));
        lv_set_sub(lv, row, 1, matches);
        lv_set_sub(lv, row, 2, status);
    }
}

std::wstring SigLabGui::build_sig_text(const Signature& s) const {
    std::wstring t = u8w(s.pattern) + L"\r\n\r\n";
    t += L"Module: ";
    t += s.has_module ? (u8w(s.module) + L" + " + hex_w(s.rva)) : L"(none)";
    t += L"\r\nAddress: " + hex_w(s.address);
    if (s.target_address != s.address) t += L"   (anchor " + hex_w(s.target_address) + L")";
    t += L"\r\nSize: " + std::to_wstring(s.bytes_count) + L" bytes, " +
         std::to_wstring(s.instructions_count) + L" instruction(s), " +
         std::to_wstring(s.wildcard_count) + L" wildcard(s)\r\n";
    t += L"Unique: " + std::wstring(s.unique ? L"yes" : L"no") + L" (" +
         std::to_wstring(s.match_count) + L" match(es)), quality: " + u8w(s.quality) +
         L" (score " + std::to_wstring(s.score) + L")";
    if (!s.complete) t += L"\r\nWarning: scan scope was incomplete";
    for (const std::string& w : s.warnings) t += L"\r\nWarning: " + u8w(w);
    return t;
}

std::function<void(uint64_t, uint64_t)> SigLabGui::make_progress() const {
    const HWND hwnd = hwnd_;
    auto last = std::make_shared<int>(-1);
    return [hwnd, last](uint64_t done, uint64_t total) {
        int pct = total ? static_cast<int>((done * 100ULL) / total) : 0;
        if (pct > 100) pct = 100;
        if (pct != *last) {
            *last = pct;
            PostMessageW(hwnd, WM_APP_PROGRESS, static_cast<WPARAM>(pct), 0);
        }
    };
}

void SigLabGui::run_job(Job* job) {
    switch (job->kind) {
    case Job::Kind::Scan: {
        std::string err;
        std::optional<Process> proc = Process::open(job->pid, err);
        if (!proc) {
            job->error = err;
            return;
        }
        ScanOptions opt;
        opt.max_results = 200;
        opt.cancel = &job->cancel;
        opt.progress = make_progress();
        if (job->all_regions) {
            std::vector<RegionInfo> regions;
            if (!proc->regions(regions, err)) {
                job->error = err;
                return;
            }
            std::vector<RegionInfo> readable = readable_regions(regions);
            if (readable.empty()) {
                job->error = "no readable committed regions found";
                return;
            }
            std::vector<ModuleInfo> mods;
            std::string mod_err;
            const bool have_mods = proc->modules(mods, mod_err);
            job->scan = scan_process_regions(proc->handle(), readable, mods, job->pattern, opt);
            if (!have_mods) {
                job->scan.warnings.insert(job->scan.warnings.begin(),
                                          "module list unavailable: " + mod_err);
            }
        } else {
            std::vector<ModuleInfo> mods;
            if (!proc->modules(mods, err)) {
                job->error = err;
                return;
            }
            const ModuleInfo* mod = nullptr;
            if (!find_module_by_name(mods, job->module, mod, err)) {
                job->error = err;
                return;
            }
            job->scan = scan_process_module(proc->handle(), *mod, job->pattern, opt);
        }
        job->ok = job->scan.error.empty();
        job->error = job->scan.error;
        job->cancelled = job->scan.cancelled;
        return;
    }
    case Job::Kind::Generate: {
        std::string err;
        std::optional<Process> proc = Process::open(job->pid, err);
        if (!proc) {
            job->error = err;
            return;
        }
        std::vector<ModuleInfo> mods;
        if (!proc->modules(mods, err)) {
            job->error = err;
            return;
        }
        SignatureOptions so;
        so.instructions = job->instructions;
        so.max_bytes = 64;
        so.wildcard_abs = job->wildcard_abs;
        so.scan.max_results = 200;
        so.scan.cancel = &job->cancel;
        so.scan.progress = make_progress();
        Signature sig;
        if (!generate_process_signature(*proc, mods, job->target, job->module_scope, so, sig, err,
                                        false)) {
            job->error = err;
            job->cancelled = job->cancel.load();
            return;
        }
        if (sig.name.empty()) {
            sig.name = sig.has_module ? (sig.module + "+" + format_hex(sig.rva))
                                      : ("sig_" + format_hex(sig.address));
        }
        job->signature = std::move(sig);
        job->ok = true;
        return;
    }
    case Job::Kind::Verify: {
        const size_t total = job->files.size();
        for (size_t i = 0; i < total; ++i) {
            if (job->cancel.load(std::memory_order_relaxed)) {
                job->cancelled = true;
                break;
            }
            ScanOptions opt;
            opt.max_results = 100;
            opt.cancel = &job->cancel;
            VerifyItem item;
            item.file = job->files[i];
            item.scan = scan_file(item.file, job->pattern, opt);
            item.ok = item.scan.error.empty();
            if (!item.ok) item.scan.complete = false;
            if (item.scan.cancelled) job->cancelled = true;
            job->verify.push_back(std::move(item));
            const int pct = total ? static_cast<int>(((i + 1) * 100) / total) : 100;
            PostMessageW(hwnd_, WM_APP_PROGRESS, static_cast<WPARAM>(pct), 0);
            if (job->cancel.load(std::memory_order_relaxed)) {
                job->cancelled = true;
                break;
            }
        }
        job->ok = !job->cancelled;
        return;
    }
    }
}

bool SigLabGui::start_job(Job* job) {
    if (busy_) {
        delete job;
        alert(L"A job is already running. Wait for it or press Cancel.");
        return false;
    }
    active_job_ = job;
    job->id = next_job_id_++;
    closing_ = false;
    set_busy(true);
    set_status(progress_prefix_ + L" 0%");
    if (HWND pb = ctl(IDC_PROGRESS)) {
        SendMessageW(pb, PBM_SETPOS, 0, 0);
        ShowWindow(pb, SW_SHOW);
    }
    SetTimer(hwnd_, kTimerJobWatch, 50, nullptr);
    try {
        worker_ = std::thread([this, job, job_id = job->id]() {
            try {
                run_job(job);
            } catch (const std::exception& e) {
                job->ok = false;
                job->error = std::string("unexpected exception: ") + e.what();
            } catch (...) {
                job->ok = false;
                job->error = "unexpected unknown exception";
            }
            job->done.store(true, std::memory_order_release);
            // The UI also polls `done` via a timer, so a failed post cannot
            // leave the window permanently busy.
            PostMessageW(hwnd_, WM_APP_JOB_DONE, 0, static_cast<LPARAM>(job_id));
        });
    } catch (const std::exception& e) {
        KillTimer(hwnd_, kTimerJobWatch);
        active_job_ = nullptr;
        set_busy(false);
        delete job;
        const std::wstring msg = L"Failed to start worker thread: " + u8w(e.what());
        set_status(msg);
        alert(msg, MB_ICONERROR);
        return false;
    } catch (...) {
        KillTimer(hwnd_, kTimerJobWatch);
        active_job_ = nullptr;
        set_busy(false);
        delete job;
        set_status(L"Failed to start worker thread.");
        alert(L"Failed to start worker thread.", MB_ICONERROR);
        return false;
    }
    return true;
}

void SigLabGui::on_job_complete() {
    if (worker_.joinable()) worker_.join();
    KillTimer(hwnd_, kTimerJobWatch);
    Job* job = active_job_;
    active_job_ = nullptr;
    if (job == nullptr) return;
    if (closing_) {
        delete job;
        DestroyWindow(hwnd_);
        return;
    }
    finish_job(job);
    delete job;
}

void SigLabGui::finish_job(Job* job) {
    if (HWND pb = ctl(IDC_PROGRESS)) ShowWindow(pb, SW_HIDE);
    set_busy(false);
    progress_prefix_.clear();
    switch (job->kind) {
    case Job::Kind::Scan: {
        const ScanResult& scan = job->scan;
        if (job->ok) {
            populate_results(scan);
            std::wstring st = L"Scan: " + std::to_wstring(scan.total_matches) + L" match(es), unique=" +
                              std::wstring(scan.unique ? L"yes" : L"no") + L", complete=" +
                              std::wstring(scan.complete ? L"yes" : L"no");
            if (scan.truncated) {
                st += L", showing first " + std::to_wstring(scan.matches.size());
            }
            if (!scan.warnings.empty()) {
                st += L", warnings: " + std::to_wstring(scan.warnings.size()) + L" (" +
                      u8w(scan.warnings.front()) + L")";
            }
            set_status(st);
        } else if (job->cancelled || job->error.find("cancel") != std::string::npos) {
            set_status(L"Scan cancelled: " + u8w(job->error));
        } else {
            const std::wstring msg = L"Scan failed: " + u8w(job->error);
            set_status(msg);
            alert(msg, MB_ICONERROR);
        }
        break;
    }
    case Job::Kind::Generate: {
        if (job->ok) {
            last_sig_ = job->signature;
            last_sig_pid_ = job->pid;
            sig_ready_ = true;
            update_action_states();
            SetWindowTextW(ctl(IDC_SIG_TEXT), build_sig_text(last_sig_).c_str());
            set_status(L"Signature generated: unique=" +
                       std::wstring(last_sig_.unique ? L"yes" : L"no") + L", " +
                       std::to_wstring(last_sig_.bytes_count) + L" bytes, " +
                       std::to_wstring(last_sig_.instructions_count) + L" instruction(s), quality=" +
                       u8w(last_sig_.quality));
        } else if (job->cancelled || job->error.find("cancel") != std::string::npos) {
            set_status(L"Generate cancelled: " + u8w(job->error));
        } else {
            const std::wstring msg = L"Signature generation failed: " + u8w(job->error);
            set_status(msg);
            alert(msg, MB_ICONERROR);
        }
        break;
    }
    case Job::Kind::Verify: {
        populate_verify(job->verify);
        size_t unique = 0, notUnique = 0, broken = 0, incomplete = 0, errors = 0;
        for (const VerifyItem& it : job->verify) {
            if (!it.ok) ++errors;
            else if (it.scan.unique) ++unique;
            else if (it.scan.cancelled) ++incomplete;
            else if (!it.scan.complete) ++incomplete;
            else if (it.scan.total_matches == 0) ++broken;
            else ++notUnique;
        }
        std::wstring st = L"Verify" + std::wstring(job->cancelled ? L" (cancelled)" : L"") +
                          L": " + std::to_wstring(job->verify.size()) + L" file(s): OK " +
                          std::to_wstring(unique) + L", broken " + std::to_wstring(broken) +
                          L", not unique " + std::to_wstring(notUnique) + L", incomplete " +
                          std::to_wstring(incomplete) + L", errors " + std::to_wstring(errors);
        set_status(st);
        break;
    }
    }
}

LRESULT CALLBACK SigLabGui::wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    SigLabGui* self = reinterpret_cast<SigLabGui*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        self = static_cast<SigLabGui*>(cs->lpCreateParams);
        self->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (self != nullptr) return self->handle(hwnd, msg, wp, lp);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

LRESULT SigLabGui::handle(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        create_controls();
        hbr_bg_ = CreateSolidBrush(RGB(240, 242, 245));
        hbr_panel_ = CreateSolidBrush(RGB(255, 255, 255));
        hbr_input_ = CreateSolidBrush(RGB(255, 255, 255));
        hbr_header_ = CreateSolidBrush(RGB(22, 30, 42));
        update_action_states();
        status_text_ = L"Loading processes...";
        refresh_processes();
        return 0;
    }
    case WM_SIZE:
        layout();
        return 0;
    case WM_DPICHANGED: {
        dpi_ = HIWORD(wp);
        refresh_fonts();
        const RECT* sug = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd, nullptr, sug->left, sug->top, sug->right - sug->left,
                     sug->bottom - sug->top, SWP_NOZORDER | SWP_NOACTIVATE);
        layout();
        return 0;
    }
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        int min_w = sx(760);
        int min_h = sy(560);
        HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        if (mon != nullptr && GetMonitorInfoW(mon, &mi)) {
            const int work_w = mi.rcWork.right - mi.rcWork.left;
            const int work_h = mi.rcWork.bottom - mi.rcWork.top;
            if (work_w > 0) min_w = std::min(min_w, work_w);
            if (work_h > 0) min_h = std::min(min_h, work_h);
        }
        RECT r{0, 0, min_w, min_h};
        const DWORD style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
        const DWORD ex = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
        AdjustWindowRectEx(&r, style, FALSE, ex);
        int min_track_w = r.right - r.left;
        int min_track_h = r.bottom - r.top;
        if (mon != nullptr && GetMonitorInfoW(mon, &mi)) {
            const int work_w = mi.rcWork.right - mi.rcWork.left;
            const int work_h = mi.rcWork.bottom - mi.rcWork.top;
            if (work_w > 0) min_track_w = std::min(min_track_w, work_w);
            if (work_h > 0) min_track_h = std::min(min_track_h, work_h);
        }
        mmi->ptMinTrackSize.x = min_track_w;
        mmi->ptMinTrackSize.y = min_track_h;
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC dc = BeginPaint(hwnd, &ps);
        paint(dc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wp);
        SetBkColor(dc, RGB(252, 252, 254));
        SetTextColor(dc, RGB(28, 38, 52));
        return reinterpret_cast<LRESULT>(hbr_input_);
    }
    case WM_CTLCOLOREDIT: {
        HDC dc = reinterpret_cast<HDC>(wp);
        SetBkColor(dc, RGB(255, 255, 255));
        SetTextColor(dc, RGB(20, 28, 40));
        return reinterpret_cast<LRESULT>(hbr_input_);
    }
    case WM_TIMER:
        if (wp == kTimerJobWatch) {
            if (active_job_ != nullptr && active_job_->done.load(std::memory_order_acquire)) {
                on_job_complete();
            }
            return 0;
        }
        break;
    case WM_COMMAND:
        handle_command(LOWORD(wp), HIWORD(wp));
        return 0;
    case WM_NOTIFY:
        handle_notify(lp);
        return 0;
    case WM_APP_PROGRESS: {
        if (busy_) {
            const int pct = static_cast<int>(wp);
            if (HWND pb = ctl(IDC_PROGRESS)) {
                SendMessageW(pb, PBM_SETPOS, static_cast<WPARAM>(pct), 0);
            }
            const bool cancelling =
                (active_job_ != nullptr && active_job_->cancel.load(std::memory_order_relaxed)) ||
                closing_;
            if (cancelling) {
                set_status(L"Cancelling... " + std::to_wstring(pct) + L"%");
            } else {
                set_status(progress_prefix_ + L" " + std::to_wstring(pct) + L"%");
            }
        }
        return 0;
    }
    case WM_APP_JOB_DONE:
        if (active_job_ != nullptr && lp != 0 &&
            active_job_->id == static_cast<uint64_t>(lp)) {
            on_job_complete();
        }
        return 0;
    case WM_CLOSE: {
        if (closing_) return 0;
        if (active_job_ != nullptr) {
            closing_ = true;
            active_job_->cancel.store(true);
            set_status(L"Cancelling... closing when the current job stops.");
            return 0;
        }
        if (worker_.joinable()) worker_.join();
        DestroyWindow(hwnd_);
        return 0;
    }
    case WM_DESTROY: {
        KillTimer(hwnd_, kTimerJobWatch);
        auto del_font = [](HFONT& f) {
            if (f != nullptr) {
                DeleteObject(f);
                f = nullptr;
            }
        };
        auto del_brush = [](HBRUSH& b) {
            if (b != nullptr) {
                DeleteObject(b);
                b = nullptr;
            }
        };
        del_font(font_ui_);
        del_font(font_bold_);
        del_font(font_small_);
        del_font(font_mono_);
        del_font(font_title_);
        del_font(font_sub_);
        del_brush(hbr_bg_);
        del_brush(hbr_panel_);
        del_brush(hbr_input_);
        del_brush(hbr_header_);
        PostQuitMessage(0);
        return 0;
    }
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool SigLabGui::create(HINSTANCE inst, int show) {
    inst_ = inst;
    // DPI is resolved from the actual monitor after the window is created; use
    // the neutral 96 DPI value for the pre-creation sizing calculations.
    dpi_ = 96;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = &SigLabGui::wnd_proc;
    wc.hInstance = inst;
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"SigLabGuiWindow";
    if (RegisterClassExW(&wc) == 0) return false;

    const DWORD style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
    RECT r{0, 0, sx(1280), sy(820)};
    AdjustWindowRectEx(&r, style, FALSE, 0);
    const std::wstring title = std::wstring(L"SigLab ") + u8w(kSigLabVersion) +
                               L" - AOB Scanner & Signature Generator";
    hwnd_ = CreateWindowExW(0, wc.lpszClassName, title.c_str(), style,
                            CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, nullptr,
                            nullptr, inst, this);
    if (hwnd_ == nullptr) return false;
    const UINT monitor_dpi = GetDpiForWindow(hwnd_);
    if (monitor_dpi != 0) dpi_ = monitor_dpi;
    refresh_fonts();
    layout();
    // Resize for the actual monitor DPI, but stay within the work area.
    RECT target{0, 0, sx(1280), sy(820)};
    AdjustWindowRectEx(&target, style, FALSE, 0);
    int win_w = target.right - target.left;
    int win_h = target.bottom - target.top;
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(MonitorFromWindow(hwnd_, MONITOR_DEFAULTTONEAREST), &mi)) {
        const int work_w = mi.rcWork.right - mi.rcWork.left;
        const int work_h = mi.rcWork.bottom - mi.rcWork.top;
        if (work_w > 0) win_w = std::min(win_w, work_w);
        if (work_h > 0) win_h = std::min(win_h, work_h);
    }
    SetWindowPos(hwnd_, nullptr, 0, 0, win_w, win_h,
                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(hwnd_, show);
    UpdateWindow(hwnd_);
    return true;
}

} // namespace

int WINAPI wWinMain(HINSTANCE hinst, HINSTANCE, PWSTR, int show) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES;
    InitCommonControlsEx(&icc);

    SigLabGui app;
    if (!app.create(hinst, show)) {
        MessageBoxW(nullptr, L"Failed to create the SigLab window.", L"SigLab", MB_ICONERROR);
        return 1;
    }
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(app.window(), &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

