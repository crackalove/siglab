#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#ifndef SIGLAB_VERSION_STRING
#define SIGLAB_VERSION_STRING "1.0.0"
#endif

namespace siglab {

inline constexpr const char* kSigLabName = "SigLab";
inline constexpr const char* kSigLabVersion = SIGLAB_VERSION_STRING;

// 0x-prefixed uppercase hexadecimal without leading zeroes: 0x7FF6AABBCCDD.
std::string format_hex(uint64_t value);
std::string format_hex_fixed(uint64_t value, unsigned digits);
std::string format_byte(uint8_t value);
std::string format_size(uint64_t bytes);

std::wstring utf8_to_wide(std::string_view text);
std::string wide_to_utf8(std::wstring_view text);

std::string ascii_lower(std::string_view text);
std::wstring ascii_lower(std::wstring_view text);
std::wstring lower_wide(std::wstring text);
bool ascii_iequals(std::string_view a, std::string_view b);
bool ascii_iequals(std::wstring_view a, std::wstring_view b);
std::string trim_ascii(std::string_view text);
std::string strip_utf8_bom(std::string_view text);
bool is_valid_utf8(std::string_view text);

// "Access is denied. (Win32 error 5)" in UTF-8.
std::string format_win32_error(unsigned long code);
std::string win32_error_message(unsigned long code);

// UTF-8 text helpers built on CreateFileW so Unicode paths work everywhere.
bool read_text_file(const std::wstring& path, std::string& out, std::string& error);
bool write_text_file(const std::wstring& path, std::string_view data, std::string& error);

std::string json_escape(std::string_view text);

} // namespace siglab
