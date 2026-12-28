#include "siglab/pattern.hpp"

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

std::string make_error(size_t token, size_t pos, const std::string& message) {
    return "position " + std::to_string(pos) + " (token " + std::to_string(token + 1) + "): " +
           message;
}

char nibble_char(uint8_t nibble) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    return kHex[nibble & 0xF];
}

} // namespace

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

        if (raw == "?") {
            bytes.push_back(PatternByte{0, 0});
            ++token;
            continue;
        }
        if (raw.size() == 1 && hex_value(raw[0]) >= 0) {
            result.position = token_start;
            result.error = make_error(token, token_start,
                                      "incomplete byte '" + std::string(raw) +
                                          "' (a byte needs two nibbles or '?')");
            return result;
        }
        if ((raw.size() % 2) != 0) {
            result.position = token_start;
            result.error = make_error(token, token_start,
                                      "odd number of nibbles in token '" + std::string(raw) + "'");
            return result;
        }
        for (size_t k = 0; k < raw.size(); k += 2) {
            const char hi = raw[k];
            const char lo = raw[k + 1];
            const int hv = hi == '?' ? 0 : hex_value(hi);
            const int lv = lo == '?' ? 0 : hex_value(lo);
            if (hv < 0) {
                result.position = token_start + k;
                result.error = make_error(token, result.position,
                                          std::string("invalid hex digit '") + hi +
                                              "' in token '" + std::string(raw) + "'");
                return result;
            }
            if (lv < 0) {
                result.position = token_start + k + 1;
                result.error = make_error(token, result.position,
                                          std::string("invalid hex digit '") + lo +
                                              "' in token '" + std::string(raw) + "'");
                return result;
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
            bytes.push_back(pb);
            if (bytes.size() > kMaxPatternBytes) {
                result.position = token_start;
                result.error = make_error(token, token_start,
                                          "pattern is too long (maximum " +
                                              std::to_string(kMaxPatternBytes) + " bytes)");
                return result;
            }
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
    for (size_t i = 0; i < bytes_.size(); ++i) {
        if ((p[i] & bytes_[i].mask) != bytes_[i].value) return false;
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
