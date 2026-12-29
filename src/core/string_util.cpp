#include "siglab/string_util.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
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

std::wstring lower_wide(std::wstring text) {
    if (!text.empty()) CharLowerBuffW(text.data(), static_cast<DWORD>(text.size()));
    return text;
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

namespace {

// Returns the length of a valid UTF-8 sequence starting at `text[i]`, or 0 if
// the sequence is invalid (overlong, surrogate, out of range or truncated).
size_t utf8_valid_sequence(std::string_view text, size_t i) {
    const unsigned char c = static_cast<unsigned char>(text[i]);
    const size_t n = text.size();
    auto cont = [&](size_t at) {
        return at < n && (static_cast<unsigned char>(text[at]) & 0xC0) == 0x80;
    };
    if (c < 0x80) return 1;
    if (c >= 0xC2 && c <= 0xDF) return cont(i + 1) ? 2 : 0;
    if (c == 0xE0) {
        if (i + 2 >= n) return 0;
        const unsigned char c1 = static_cast<unsigned char>(text[i + 1]);
        return c1 >= 0xA0 && c1 <= 0xBF && cont(i + 2) ? 3 : 0;
    }
    if ((c >= 0xE1 && c <= 0xEC) || (c >= 0xEE && c <= 0xEF)) {
        return i + 2 < n && cont(i + 1) && cont(i + 2) ? 3 : 0;
    }
    if (c == 0xED) {
        if (i + 2 >= n) return 0;
        const unsigned char c1 = static_cast<unsigned char>(text[i + 1]);
        return c1 >= 0x80 && c1 <= 0x9F && cont(i + 2) ? 3 : 0;
    }
    if (c == 0xF0) {
        if (i + 3 >= n) return 0;
        const unsigned char c1 = static_cast<unsigned char>(text[i + 1]);
        return c1 >= 0x90 && c1 <= 0xBF && cont(i + 2) && cont(i + 3) ? 4 : 0;
    }
    if (c >= 0xF1 && c <= 0xF3) {
        return i + 3 < n && cont(i + 1) && cont(i + 2) && cont(i + 3) ? 4 : 0;
    }
    if (c == 0xF4) {
        if (i + 3 >= n) return 0;
        const unsigned char c1 = static_cast<unsigned char>(text[i + 1]);
        return c1 >= 0x80 && c1 <= 0x8F && cont(i + 2) && cont(i + 3) ? 4 : 0;
    }
    return 0;
}

bool valid_utf16_surrogates(std::wstring_view text) {
    for (size_t i = 0; i < text.size(); ++i) {
        const wchar_t c = text[i];
        if (c >= 0xD800 && c <= 0xDBFF) {
            if (i + 1 >= text.size()) return false;
            const wchar_t lo = text[i + 1];
            if (lo < 0xDC00 || lo > 0xDFFF) return false;
            ++i;
        } else if (c >= 0xDC00 && c <= 0xDFFF) {
            return false;
        }
    }
    return true;
}

} // namespace

bool is_valid_utf8(std::string_view text) {
    for (size_t i = 0; i < text.size();) {
        const size_t len = utf8_valid_sequence(text, i);
        if (len == 0) return false;
        i += len;
    }
    return true;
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

bool read_all_handle(HANDLE file, uint64_t size, std::string& out, std::string& error,
                     bool& short_read) {
    out.clear();
    short_read = false;
    if (size > (16ull << 20)) {
        error = "file is too large for a text read (> 16 MiB)";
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
        if (got == 0) {
            short_read = true;
            break;
        }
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
    bool short_read = false;
    const bool ok = read_all_handle(file, static_cast<uint64_t>(size.QuadPart), raw, error,
                                    short_read);
    CloseHandle(file);
    if (!ok) {
        error = "'" + wide_to_utf8(path) + "': " + error;
        return false;
    }
    if (short_read) {
        error = "'" + wide_to_utf8(path) + "': file changed while reading (short read)";
        return false;
    }
    // Accept UTF-16LE text as a convenience for hand-written pattern files.
    if (raw.size() >= 2 && static_cast<unsigned char>(raw[0]) == 0xFF &&
        static_cast<unsigned char>(raw[1]) == 0xFE) {
        if (((raw.size() - 2) % 2) != 0) {
            error = "'" + wide_to_utf8(path) + "': invalid UTF-16LE text (odd byte length)";
            return false;
        }
        std::wstring wide;
        wide.reserve((raw.size() - 2) / 2);
        for (size_t i = 2; i + 1 < raw.size(); i += 2) {
            const wchar_t ch = static_cast<wchar_t>(
                static_cast<unsigned char>(raw[i]) |
                (static_cast<unsigned char>(raw[i + 1]) << 8));
            wide.push_back(ch);
        }
        if (!valid_utf16_surrogates(wide)) {
            error = "'" + wide_to_utf8(path) + "': invalid UTF-16LE text (bad surrogate pair)";
            return false;
        }
        out = wide_to_utf8(wide);
        return true;
    }
    out = strip_utf8_bom(raw);
    if (!is_valid_utf8(out)) {
        out.clear();
        error = "'" + wide_to_utf8(path) + "': text is not valid UTF-8";
        return false;
    }
    return true;
}

bool write_text_file(const std::wstring& path, std::string_view data, std::string& error) {
    error.clear();
    // Write to a sibling temporary file and atomically replace the target on
    // success, so a failed write never destroys an existing output file.
    static std::atomic<uint64_t> temp_counter{0};
    HANDLE file = INVALID_HANDLE_VALUE;
    std::wstring temp_path;
    for (int attempt = 0; attempt < 16; ++attempt) {
        temp_path = path + L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." +
                    std::to_wstring(temp_counter.fetch_add(1, std::memory_order_relaxed));
        file = CreateFileW(temp_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file != INVALID_HANDLE_VALUE) break;
        const DWORD err = GetLastError();
        if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
            error = "cannot create '" + wide_to_utf8(path) + "': " + format_win32_error(err);
            return false;
        }
    }
    if (file == INVALID_HANDLE_VALUE) {
        error = "cannot create '" + wide_to_utf8(path) + "': unable to allocate a temporary file";
        return false;
    }
    auto cleanup = [&]() {
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
            file = INVALID_HANDLE_VALUE;
        }
        DeleteFileW(temp_path.c_str());
    };
    size_t offset = 0;
    while (offset < data.size()) {
        const DWORD want = static_cast<DWORD>(std::min<size_t>(data.size() - offset, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(file, data.data() + offset, want, &written, nullptr)) {
            const DWORD err = GetLastError();
            cleanup();
            error = "cannot write '" + wide_to_utf8(path) + "': " + format_win32_error(err);
            return false;
        }
        offset += written;
        if (written == 0) {
            cleanup();
            error = "cannot write '" + wide_to_utf8(path) + "': zero bytes written";
            return false;
        }
    }
    if (!FlushFileBuffers(file)) {
        const DWORD err = GetLastError();
        cleanup();
        error = "cannot flush '" + wide_to_utf8(path) + "': " + format_win32_error(err);
        return false;
    }
    CloseHandle(file);
    file = INVALID_HANDLE_VALUE;
    if (!MoveFileExW(temp_path.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD err = GetLastError();
        DeleteFileW(temp_path.c_str());
        error = "cannot replace '" + wide_to_utf8(path) + "': " + format_win32_error(err);
        return false;
    }
    return true;
}

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    static constexpr char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < text.size();) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        switch (c) {
        case '"': out += "\\\""; ++i; break;
        case '\\': out += "\\\\"; ++i; break;
        case '\b': out += "\\b"; ++i; break;
        case '\f': out += "\\f"; ++i; break;
        case '\n': out += "\\n"; ++i; break;
        case '\r': out += "\\r"; ++i; break;
        case '\t': out += "\\t"; ++i; break;
        default:
            if (c < 0x20) {
                out += "\\u00";
                out.push_back(kHex[(c >> 4) & 0xF]);
                out.push_back(kHex[c & 0xF]);
                ++i;
            } else if (c < 0x80) {
                out.push_back(static_cast<char>(c));
                ++i;
            } else {
                const size_t len = utf8_valid_sequence(text, i);
                if (len == 0) {
                    // Keep JSON output valid UTF-8 even if the source contained
                    // stray bytes (for example from an external tool).
                    out += "\\ufffd";
                    ++i;
                } else {
                    out.append(text.data() + i, len);
                    i += len;
                }
            }
            break;
        }
    }
    return out;
}

} // namespace siglab
