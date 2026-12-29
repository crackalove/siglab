#include "test_framework.hpp"

#include "siglab/pattern.hpp"

#include <string>
#include <vector>

using namespace siglab;

SL_TEST(pattern_parse_basic_tokens) {
    auto r = parse_pattern("48 8B 05 ?? ?? ?? ?? 48 85 C0");
    SL_CHECK(r.ok);
    SL_EQ(r.pattern.size(), size_t{10});
    SL_EQ(r.pattern.to_string(), std::string("48 8B 05 ?? ?? ?? ?? 48 85 C0"));
    SL_TRUE(r.pattern[0].is_exact());
    SL_EQ(int(r.pattern[0].value), 0x48);
    SL_EQ(int(r.pattern[0].mask), 0xFF);
    SL_TRUE(r.pattern[3].is_wildcard());
    SL_EQ(r.pattern.wildcard_count(), size_t{4});
    SL_EQ(r.pattern.exact_count(), size_t{6});
    SL_EQ(r.pattern.nibble_count(), size_t{0});
}

SL_TEST(pattern_parse_whitespace_and_newlines) {
    auto r = parse_pattern("  48\t8b\r\n05\n\n ??  aa  ");
    SL_CHECK(r.ok);
    SL_EQ(r.pattern.to_string(), std::string("48 8B 05 ?? AA"));
}

SL_TEST(pattern_parse_single_question_and_compact) {
    auto r = parse_pattern("? 4? ?F 488B05????????");
    SL_CHECK(r.ok);
    SL_EQ(r.pattern.size(), size_t{10});
    SL_EQ(r.pattern.to_string(), std::string("?? 4? ?F 48 8B 05 ?? ?? ?? ??"));
    SL_EQ(int(r.pattern[1].mask), 0xF0);
    SL_EQ(int(r.pattern[1].value), 0x40);
    SL_EQ(int(r.pattern[2].mask), 0x0F);
    SL_EQ(int(r.pattern[2].value), 0x0F);
    SL_EQ(r.pattern.wildcard_count(), size_t{5});
    SL_EQ(r.pattern.nibble_count(), size_t{2});
}

SL_TEST(pattern_parse_compact_question_runs) {
    auto r = parse_pattern("8:?? ???? ??"); // not a pattern (offset prefix)
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("position") != std::string::npos);

    auto q = parse_pattern("?? ???? ??");
    SL_CHECK(q.ok);
    SL_EQ(q.pattern.size(), size_t{4});
    SL_EQ(q.pattern.to_string(), std::string("?? ?? ?? ??"));

    auto mixed = parse_pattern("4??F48??");
    SL_CHECK(mixed.ok);
    SL_EQ(mixed.pattern.to_string(), std::string("4? ?F 48 ??"));
}

SL_TEST(pattern_parse_invalid_inputs) {
    SL_FALSE(parse_pattern("").ok);
    SL_FALSE(parse_pattern("   \t\r\n ").ok);
    SL_FALSE(parse_pattern("4G").ok);
    SL_FALSE(parse_pattern("48 8B 0G").ok);
    SL_FALSE(parse_pattern("48 8B 0").ok);
    SL_FALSE(parse_pattern("48 8B 0x90").ok);
    SL_FALSE(parse_pattern("48,8B").ok);
    SL_FALSE(parse_pattern("488B0").ok);
    SL_FALSE(parse_pattern("48 ??? 90").ok);
    SL_FALSE(parse_pattern("48 8? ????G").ok);

    auto bad = parse_pattern("48 8B 0G");
    SL_FALSE(bad.ok);
    SL_EQ(bad.position, size_t{7});
    SL_CHECK(bad.error.find("position 7") != std::string::npos);
    SL_CHECK(bad.error.find("token 3") != std::string::npos);
    SL_CHECK(bad.error.find("'G'") != std::string::npos);

    auto odd = parse_pattern("48 8B 488");
    SL_FALSE(odd.ok);
    SL_EQ(odd.position, size_t{8});
    SL_CHECK(odd.error.find("odd") != std::string::npos);
}

SL_TEST(pattern_question_tokens_respect_byte_limit) {
    std::string max_questions;
    for (size_t i = 0; i < 4096; ++i) {
        if (i != 0) max_questions.push_back(' ');
        max_questions.push_back('?');
    }
    auto ok = parse_pattern(max_questions);
    SL_CHECK_MSG(ok.ok, ok.error);
    SL_EQ(ok.pattern.size(), size_t{4096});

    // Canonical form must round-trip at the limit.
    const std::string canonical = ok.pattern.to_string();
    auto again = parse_pattern(canonical);
    SL_CHECK_MSG(again.ok, again.error);
    SL_EQ(again.pattern.size(), size_t{4096});

    std::string too_many = max_questions + " ?";
    auto bad = parse_pattern(too_many);
    SL_FALSE(bad.ok);
    SL_CHECK(bad.error.find("too long") != std::string::npos);

    // A mix of hex bytes and '?' must share the same limit.
    std::string mixed;
    for (size_t i = 0; i < 4096; ++i) {
        if (i != 0) mixed.push_back(' ');
        mixed += "AA";
    }
    SL_CHECK(parse_pattern(mixed).ok);
    auto over = parse_pattern(mixed + " ?");
    SL_FALSE(over.ok);
    SL_CHECK(over.error.find("too long") != std::string::npos);
}

SL_TEST(pattern_match_and_masks) {
    auto r = parse_pattern("48 8B 4? ?F AA");
    SL_CHECK(r.ok);
    const uint8_t good[] = {0x48, 0x8B, 0x4C, 0xAF, 0xAA};
    const uint8_t bad_hi[] = {0x48, 0x8B, 0x5C, 0xAF, 0xAA};
    const uint8_t bad_lo[] = {0x48, 0x8B, 0x4C, 0xAE, 0xAA};
    const uint8_t bad_tail[] = {0x48, 0x8B, 0x4C, 0xAF, 0xAB};
    SL_TRUE(r.pattern.matches(good));
    SL_FALSE(r.pattern.matches(bad_hi));
    SL_FALSE(r.pattern.matches(bad_lo));
    SL_FALSE(r.pattern.matches(bad_tail));
    SL_FALSE(r.pattern.matches_at(good, sizeof(good), 1));
    SL_TRUE(r.pattern.matches_at(good, sizeof(good), 0));

    auto w = parse_pattern("?? ??");
    SL_CHECK(w.ok);
    const uint8_t any[] = {0x00, 0xFF};
    SL_TRUE(w.pattern.matches(any));
}
