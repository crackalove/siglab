#include "siglab/pattern.hpp"

#include <algorithm>
#include <cctype>

namespace siglab {

namespace {

constexpr size_t kMaxPatternBytes = 4096;

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

// Converts a byte offset into a 0-based UTF-8 character offset.
size_t utf8_char_offset(std::string_view text, size_t byte_pos) {
    byte_pos = std::min(byte_pos, text.size());
    size_t chars = 0;
    for (size_t i = 0; i < byte_pos; ++i) {
        if ((static_cast<unsigned char>(text[i]) & 0xC0) != 0x80) ++chars;
    }
    return chars;
}

std::string make_error(size_t token, size_t pos, const std::string& message) {
    return "position " + std::to_string(pos) + " (token " + std::to_string(token + 1) + "): " +
           message;
}

char nibble_char(uint8_t nibble) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    return kHex[nibble & 0xF];
}

} // namespace

Pattern::Pattern(std::vector<PatternByte> bytes) : bytes_(std::move(bytes)) {
    fixed_.reserve(bytes_.size());
    for (size_t i = 0; i < bytes_.size(); ++i) {
        if (bytes_[i].mask != 0) {
            fixed_.push_back(FixedCheck{i, bytes_[i].mask, bytes_[i].value});
        }
    }
}

PatternParseResult parse_pattern(std::string_view text) {
    PatternParseResult result;
    std::vector<PatternByte> bytes;
    size_t i = 0;
    size_t token = 0;

    while (i < text.size()) {
        while (i < text.size() && is_space(text[i])) ++i;
        if (i >= text.size()) break;
        const size_t token_start = i;
        while (i < text.size() && !is_space(text[i])) ++i;
        const std::string_view raw = text.substr(token_start, i - token_start);

        auto fail_at = [&](size_t byte_pos, std::string message) -> PatternParseResult {
            result.position = utf8_char_offset(text, byte_pos);
            result.error = make_error(token, result.position, message);
            return result;
        };
        auto push_byte = [&](PatternByte pb) -> bool {
            if (bytes.size() >= kMaxPatternBytes) {
                result.position = utf8_char_offset(text, token_start);
                result.error = make_error(token, result.position,
                                          "pattern is too long (maximum " +
                                              std::to_string(kMaxPatternBytes) + " bytes)");
                return false;
            }
            bytes.push_back(pb);
            return true;
        };

        if (raw == "?") {
            if (!push_byte(PatternByte{0, 0})) return result;
            ++token;
            continue;
        }
        if (raw.size() == 1 && hex_value(raw[0]) >= 0) {
            return fail_at(token_start, "incomplete byte '" + std::string(raw) +
                                            "' (a byte needs two nibbles or '?')");
        }
        if ((raw.size() % 2) != 0) {
            return fail_at(token_start + raw.size() - 1,
                           "odd number of nibbles in token '" + std::string(raw) + "'");
        }
        for (size_t k = 0; k < raw.size(); k += 2) {
            const char hi = raw[k];
            const char lo = raw[k + 1];
            const int hv = hi == '?' ? 0 : hex_value(hi);
            const int lv = lo == '?' ? 0 : hex_value(lo);
            if (hv < 0) {
                return fail_at(token_start + k,
                               std::string("invalid hex digit '") + hi + "' in token '" +
                                   std::string(raw) + "'");
            }
            if (lv < 0) {
                return fail_at(token_start + k + 1,
                               std::string("invalid hex digit '") + lo + "' in token '" +
                                   std::string(raw) + "'");
            }
            PatternByte pb{};
            if (hi != '?') {
                pb.mask = static_cast<uint8_t>(pb.mask | 0xF0);
                pb.value = static_cast<uint8_t>(pb.value | (hv << 4));
            }
            if (lo != '?') {
                pb.mask = static_cast<uint8_t>(pb.mask | 0x0F);
                pb.value = static_cast<uint8_t>(pb.value | lv);
            }
            if (!push_byte(pb)) return result;
        }
        ++token;
    }

    if (bytes.empty()) {
        result.ok = false;
        result.position = 0;
        result.error = "position 0: pattern is empty";
        return result;
    }

    result.ok = true;
    result.pattern = Pattern(std::move(bytes));
    return result;
}

std::string Pattern::to_string() const {
    std::string out;
    out.reserve(bytes_.size() * 3);
    for (size_t i = 0; i < bytes_.size(); ++i) {
        if (i != 0) out.push_back(' ');
        const PatternByte& b = bytes_[i];
        if (b.mask == 0) {
            out += "??";
        } else {
            out.push_back((b.mask & 0xF0) ? nibble_char(static_cast<uint8_t>(b.value >> 4)) : '?');
            out.push_back((b.mask & 0x0F) ? nibble_char(static_cast<uint8_t>(b.value & 0x0F)) : '?');
        }
    }
    return out;
}

bool Pattern::matches_at(const uint8_t* data, size_t size, size_t offset) const noexcept {
    if (data == nullptr || bytes_.empty() || offset > size || bytes_.size() > size - offset) {
        return false;
    }
    const uint8_t* p = data + offset;
    for (const FixedCheck& check : fixed_) {
        if ((p[check.offset] & check.mask) != check.value) return false;
    }
    return true;
}

bool Pattern::matches(std::span<const uint8_t> data) const noexcept {
    return matches_at(data.data(), data.size(), 0);
}

size_t Pattern::wildcard_count() const noexcept {
    size_t count = 0;
    for (const auto& b : bytes_) {
        if (b.mask == 0) ++count;
    }
    return count;
}

size_t Pattern::exact_count() const noexcept {
    size_t count = 0;
    for (const auto& b : bytes_) {
        if (b.mask == 0xFF) ++count;
    }
    return count;
}

size_t Pattern::nibble_count() const noexcept {
    size_t count = 0;
    for (const auto& b : bytes_) {
        if (b.mask != 0 && b.mask != 0xFF) ++count;
    }
    return count;
}

} // namespace siglab
