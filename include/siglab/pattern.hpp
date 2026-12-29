#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace siglab {

// One byte of an AOB pattern. bits set in `mask` are fixed, `value` holds the
// expected bits (always zero outside `mask`).
struct PatternByte {
    uint8_t value = 0;
    uint8_t mask = 0;

    bool is_wildcard() const noexcept { return mask == 0; }
    bool is_exact() const noexcept { return mask == 0xFF; }
    bool matches(uint8_t byte) const noexcept { return (byte & mask) == value; }

    bool operator==(const PatternByte&) const = default;
};

class Pattern {
public:
    Pattern() = default;
    explicit Pattern(std::vector<PatternByte> bytes);

    bool empty() const noexcept { return bytes_.empty(); }
    size_t size() const noexcept { return bytes_.size(); }
    const PatternByte& operator[](size_t index) const noexcept { return bytes_[index]; }
    const std::vector<PatternByte>& bytes() const noexcept { return bytes_; }
    auto begin() const noexcept { return bytes_.begin(); }
    auto end() const noexcept { return bytes_.end(); }

    // Canonical IDA-style text: uppercase bytes separated by single spaces,
    // "??" for fully wildcard bytes and "4?" / "?F" for nibble masks.
    std::string to_string() const;

    bool matches_at(const uint8_t* data, size_t size, size_t offset = 0) const noexcept;
    bool matches(std::span<const uint8_t> data) const noexcept;

    size_t wildcard_count() const noexcept;
    size_t exact_count() const noexcept;
    size_t nibble_count() const noexcept;

    bool operator==(const Pattern& other) const noexcept { return bytes_ == other.bytes_; }

private:
    struct FixedCheck {
        size_t offset = 0;
        uint8_t mask = 0;
        uint8_t value = 0;
    };

    std::vector<PatternByte> bytes_;
    // Non-wildcard bytes only, checked in matches_at() so wildcard-heavy
    // patterns do not scan wildcard positions on every candidate.
    std::vector<FixedCheck> fixed_;
};

struct PatternParseResult {
    bool ok = false;
    Pattern pattern;
    std::string error;
    // 0-based character offset in the input where the offending token starts.
    size_t position = 0;
};

// Accepted syntax:
//   "48 8B 05 ?? ?? ?? ?? 48 85 C0"   whitespace separated bytes
//   "488B05????????4885C0"           compact even-length tokens
//   "4? ?F ?" / "4??F?"               nibble masks / single '?' wildcard
// Tokens may be separated by spaces, tabs, CR or LF. Empty input is rejected.
PatternParseResult parse_pattern(std::string_view text);

} // namespace siglab
