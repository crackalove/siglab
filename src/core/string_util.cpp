#include "siglab/string_util.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <vector>

namespace siglab {

std::string format_hex(uint64_t value) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(value));
    return buf;
}

std::string format_hex_fixed(uint64_t value, unsigned digits) {
    char buf[40]{};
    std::snprintf(buf, sizeof(buf), "0x%0*llX", static_cast<int>(digits),
                  static_cast<unsigned long long>(value));
    return buf;
}

std::string format_byte(uint8_t value) {
    char buf[4]{};
    std::snprintf(buf, sizeof(buf), "%02X", static_cast<unsigned>(value));
    return buf;
}

std::string format_size(uint64_t bytes) {
    char buf[48]{};
    if (bytes < 1024) {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    } else if (bytes < 1024ull * 1024ull) {
        std::snprintf(buf, sizeof(buf), "%.1f KiB", static_cast<double>(bytes) / 1024.0);
    } else if (bytes < 1024ull * 1024ull * 1024ull) {
        std::snprintf(buf, sizeof(buf), "%.1f MiB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else {
        std::snprintf(buf, sizeof(buf), "%.2f GiB",
                      static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

std::wstring utf8_to_wide(std::string_view text) {
    if (text.empty()) return {};
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                           static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) {
        // Invalid UTF-8: use replacement behaviour so UI output never crashes.
        const int fallback = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                                 static_cast<int>(text.size()), nullptr, 0);
        if (fallback <= 0) return {};
        std::wstring result(static_cast<size_t>(fallback), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(),
                            fallback);
        return result;
    }
    std::wstring result(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                        result.data(), needed);
    return result;
}

std::string wide_to_utf8(std::wstring_view text) {
    if (text.empty()) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string result(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(),
                        needed, nullptr, nullptr);
    return result;
}

std::string ascii_lower(std::string_view text) {
    std::string out(text);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

std::wstring ascii_lower(std::wstring_view text) {
    std::wstring out(text);
    for (wchar_t& c : out) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return out;
}

bool ascii_iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

bool ascii_iequals(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca = static_cast<wchar_t>(ca - L'A' + L'a');
        if (cb >= L'A' && cb <= L'Z') cb = static_cast<wchar_t>(cb - L'A' + L'a');
        if (ca != cb) return false;
    }
    return true;
}

std::string trim_ascii(std::string_view text) {
    size_t begin = 0;
    size_t end = text.size();
    auto is_space = [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
    };
    while (begin < end && is_space(static_cast<unsigned char>(text[begin]))) ++begin;
    while (end > begin && is_space(static_cast<unsigned char>(text[end - 1]))) --end;
    return std::string(text.substr(begin, end - begin));
}

std::string strip_utf8_bom(std::string_view text) {
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        return std::string(text.substr(3));
    }
    return std::string(text);
}

std::string win32_error_message(unsigned long code) {
    wchar_t* buffer = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                        FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD n = FormatMessageW(flags, nullptr, static_cast<DWORD>(code),
                                   MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                   reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring message;
    if (n != 0 && buffer != nullptr) {
        message.assign(buffer, n);
        LocalFree(buffer);
    }
    while (!message.empty() &&
           (message.back() == L'\r' || message.back() == L'\n' || message.back() == L' ' ||
            message.back() == L'.')) {
        // Keep a single trailing period for readability, strip the rest.
        if (message.back() == L'.') break;
        message.pop_back();
    }
    while (message.size() >= 2 && message.back() == L'.' && message[message.size() - 2] == L'.') {
        message.pop_back();
    }
    std::string utf8 = wide_to_utf8(message);
    if (utf8.empty()) utf8 = "unknown error";
    return utf8;
}

std::string format_win32_error(unsigned long code) {
    return win32_error_message(code) + " (Win32 error " + std::to_string(code) + ")";
}

namespace {

bool read_all_handle(HANDLE file, uint64_t size, std::string& out, std::string& error) {
    out.clear();
    if (size > (64ull << 20)) {
        error = "file is too large for a text read (> 64 MiB)";
        return false;
    }
    out.resize(static_cast<size_t>(size));
    size_t offset = 0;
    while (offset < out.size()) {
        const DWORD want = static_cast<DWORD>(std::min<size_t>(out.size() - offset, 1u << 20));
        DWORD got = 0;
        if (!ReadFile(file, out.data() + offset, want, &got, nullptr)) {
            const DWORD err = GetLastError();
            error = "ReadFile failed: " + format_win32_error(err);
            return false;
        }
        if (got == 0) break;
        offset += got;
    }
    out.resize(offset);
    return true;
}

} // namespace

bool read_text_file(const std::wstring& path, std::string& out, std::string& error) {
    out.clear();
    error.clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = "cannot open '" + wide_to_utf8(path) + "': " + format_win32_error(GetLastError());
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size)) {
        const DWORD err = GetLastError();
        CloseHandle(file);
        error = "cannot get size of '" + wide_to_utf8(path) + "': " + format_win32_error(err);
        return false;
    }
    if (size.QuadPart < 0) {
        CloseHandle(file);
        error = "invalid file size for '" + wide_to_utf8(path) + "'";
        return false;
    }
    std::string raw;
    const bool ok = read_all_handle(file, static_cast<uint64_t>(size.QuadPart), raw, error);
    CloseHandle(file);
    if (!ok) {
        error = "'" + wide_to_utf8(path) + "': " + error;
        return false;
    }
    // Accept UTF-16LE text as a convenience for hand-written pattern files.
    if (raw.size() >= 2 && static_cast<unsigned char>(raw[0]) == 0xFF &&
        static_cast<unsigned char>(raw[1]) == 0xFE) {
        std::wstring wide;
        wide.reserve((raw.size() - 2) / 2);
        for (size_t i = 2; i + 1 < raw.size(); i += 2) {
            const wchar_t ch = static_cast<wchar_t>(
                static_cast<unsigned char>(raw[i]) |
                (static_cast<unsigned char>(raw[i + 1]) << 8));
            wide.push_back(ch);
        }
        out = wide_to_utf8(wide);
        return true;
    }
    out = strip_utf8_bom(raw);
    return true;
}

bool write_text_file(const std::wstring& path, std::string_view data, std::string& error) {
    error.clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = "cannot create '" + wide_to_utf8(path) + "': " + format_win32_error(GetLastError());
        return false;
    }
    size_t offset = 0;
    while (offset < data.size()) {
        const DWORD want = static_cast<DWORD>(std::min<size_t>(data.size() - offset, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(file, data.data() + offset, want, &written, nullptr)) {
            const DWORD err = GetLastError();
            CloseHandle(file);
            error = "cannot write '" + wide_to_utf8(path) + "': " + format_win32_error(err);
            return false;
        }
        offset += written;
        if (written == 0) {
            CloseHandle(file);
            error = "cannot write '" + wide_to_utf8(path) + "': zero bytes written";
            return false;
        }
    }
    CloseHandle(file);
    return true;
}

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    static constexpr char kHex[] = "0123456789abcdef";
    for (unsigned char c : text) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                out += "\\u00";
                out.push_back(kHex[(c >> 4) & 0xF]);
                out.push_back(kHex[c & 0xF]);
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

} // namespace siglab
