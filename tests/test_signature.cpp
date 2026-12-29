#include "test_framework.hpp"

#include "siglab/signature.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

using namespace siglab;

namespace {

bool has_warning_containing(const std::vector<std::string>& warnings, const std::string& needle) {
    for (const auto& w : warnings) {
        if (w.find(needle) != std::string::npos) return true;
    }
    return false;
}

SignatureBuildResult gen_in_buffer(const std::vector<uint8_t>& whole, size_t target_off,
                                   const SignatureOptions& opts, uint64_t base = 0x140000000ull,
                                   int* eval_calls = nullptr) {
    const size_t window_off = target_off - static_cast<size_t>(opts.context_bytes);
    const size_t window_len = std::min<size_t>(opts.max_bytes, whole.size() - window_off);
    std::span<const uint8_t> window(whole.data() + window_off, window_len);
    PatternEvaluator evaluator = [&](const Pattern& p) {
        if (eval_calls != nullptr) ++(*eval_calls);
        return scan_buffer(whole, p, base);
    };
    return generate_signature(window, base + window_off, base + target_off, opts, evaluator);
}

} // namespace

SL_TEST(signature_basic_wildcards_and_metadata) {
    std::vector<uint8_t> whole(0x80, 0xCC);
    const std::vector<uint8_t> code = {
        0x48, 0x8B, 0x05, 0x78, 0x56, 0x34, 0x12, // mov rax, [rip+...]
        0x48, 0x85, 0xC0,                         // test rax, rax
        0x74, 0x05,                               // jz +5
        0xE8, 0x11, 0x22, 0x33, 0x44,             // call rel32
        0x48, 0x89, 0x5C, 0x24, 0x08,             // mov [rsp+8], rbx
        0xC3,                                     // ret
        0x90, 0x90, 0x90, 0x90,
    };
    const size_t off = 0x20;
    std::copy(code.begin(), code.end(), whole.begin() + static_cast<ptrdiff_t>(off));
    const uint64_t base = 0x140000000ull;

    SignatureOptions opts;
    opts.instructions = 6;
    opts.max_bytes = 64;
    opts.name = "unit_test_sig";
    opts.comment = "basic test";
    int calls = 0;
    SignatureBuildResult r = gen_in_buffer(whole, off, opts, base, &calls);
    SL_CHECK_MSG(r.ok, r.error);
    const Signature& s = r.signature;
    SL_EQ(s.pattern, std::string("48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? E8 ?? ?? ?? ?? "
                                 "48 89 5C 24 08 C3"));
    SL_EQ(s.bytes_count, size_t{23});
    SL_EQ(s.wildcard_count, size_t{9});
    SL_EQ(s.fixed_bytes, size_t{14});
    SL_EQ(s.instructions_count, size_t{6});
    SL_TRUE(s.unique);
    SL_TRUE(s.complete);
    SL_EQ(s.match_count, uint64_t{1});
    SL_EQ(s.matches.size(), size_t{1});
    SL_EQ(s.matches[0].address, base + off);
    SL_EQ(s.address, base + off);
    SL_EQ(s.target_address, base + off);
    SL_EQ(s.name, std::string("unit_test_sig"));
    SL_EQ(s.comment, std::string("basic test"));
    SL_EQ(calls, 1);
    SL_EQ(s.expansion_bytes.size(), size_t{1});
    SL_EQ(s.expansion_bytes[0], size_t{23});
    SL_TRUE(s.quality != "not_unique");
    SL_CHECK(s.score >= 50 && s.score <= 100);
    SL_FALSE(s.verified);
    SL_TRUE(s.warnings.empty());
    SL_EQ(s.abs_fixed_bytes, size_t{0});
    SL_TRUE(s.structural_fixed_bytes >= 8);
}

SL_TEST(signature_auto_expansion_until_unique) {
    std::vector<uint8_t> whole(0x60, 0xCC);
    const std::vector<uint8_t> code_a = {
        0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, // mov rax,[rip+...] (same pattern)
        0x48, 0x85, 0xC0,                         // test rax,rax
        0x48, 0x89, 0x5C, 0x24, 0x08,             // mov [rsp+8],rbx (unique here)
        0xC3,
    };
    const std::vector<uint8_t> code_b = {
        0x48, 0x8B, 0x05, 0x99, 0x88, 0x77, 0x66,
        0x48, 0x85, 0xC0,
        0x90, 0x90, 0x90, 0x90, 0x90,
        0xCC,
    };
    std::copy(code_a.begin(), code_a.end(), whole.begin() + 0x10);
    std::copy(code_b.begin(), code_b.end(), whole.begin() + 0x30);
    const uint64_t base = 0x7FF600000000ull;
    SignatureOptions opts;
    opts.instructions = 1;
    opts.max_bytes = 16;
    int calls = 0;
    SignatureBuildResult r = gen_in_buffer(whole, 0x10, opts, base, &calls);
    SL_CHECK_MSG(r.ok, r.error);
    const Signature& s = r.signature;
    SL_TRUE(s.unique);
    SL_EQ(s.instructions_count, size_t{3});
    SL_EQ(s.bytes_count, size_t{15});
    SL_EQ(s.pattern, std::string("48 8B 05 ?? ?? ?? ?? 48 85 C0 48 89 5C 24 08"));
    SL_EQ(calls, 3);
    SL_EQ(s.expansion_bytes.size(), size_t{3});
    SL_EQ(s.expansion_bytes[0], size_t{7});
    SL_EQ(s.expansion_bytes[1], size_t{10});
    SL_EQ(s.expansion_bytes[2], size_t{15});
    SL_EQ(s.matches.size(), size_t{1});
    SL_EQ(s.matches[0].address, base + 0x10);
    SL_EQ(s.match_count, uint64_t{1});
    SL_TRUE(s.quality != "not_unique");
}

SL_TEST(signature_not_unique_reports_matches_and_recommendation) {
    std::vector<uint8_t> whole(0x40, 0xCC);
    const uint8_t code[] = {0x90, 0xC3};
    for (size_t off : {size_t{0x10}, size_t{0x20}, size_t{0x30}}) {
        std::copy(std::begin(code), std::end(code), whole.begin() + static_cast<ptrdiff_t>(off));
    }
    const uint64_t base = 0x140000000ull;
    SignatureOptions opts;
    opts.instructions = 1;
    opts.max_bytes = 2;
    int calls = 0;
    SignatureBuildResult r = gen_in_buffer(whole, 0x10, opts, base, &calls);
    SL_CHECK_MSG(r.ok, r.error);
    const Signature& s = r.signature;
    SL_FALSE(s.unique);
    SL_EQ(s.pattern, std::string("90 C3"));
    SL_EQ(s.bytes_count, size_t{2});
    SL_EQ(s.instructions_count, size_t{2});
    SL_EQ(s.match_count, uint64_t{3});
    SL_EQ(s.matches.size(), size_t{3});
    SL_EQ(s.quality, std::string("not_unique"));
    SL_TRUE(s.score <= 40);
    SL_EQ(calls, 2);
    SL_TRUE(has_warning_containing(s.warnings, "not unique"));
    SL_TRUE(has_warning_containing(s.warnings, "Recommendation:"));
    for (size_t i = 0; i < 3; ++i) {
        SL_EQ(s.matches[i].address, base + 0x10 + i * 0x10);
    }
}

SL_TEST(signature_invalid_instruction_errors) {
    std::vector<uint8_t> bad = {0x06, 0x90, 0x90, 0x90};
    SignatureOptions opts;
    opts.instructions = 1;
    opts.max_bytes = 4;
    SignatureBuildResult r = gen_in_buffer(bad, 0, opts, 0x140000000ull);
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("cannot decode at address 0x140000000") != std::string::npos);
    SL_CHECK(r.error.find("opcode") != std::string::npos);

    std::vector<uint8_t> second_bad = {0x90, 0x06, 0x90, 0x90};
    opts.instructions = 2;
    r = gen_in_buffer(second_bad, 0, opts, 0x140000000ull);
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("cannot decode at address 0x140000001") != std::string::npos);

    // Truncated relative call (E8 needs 4 displacement bytes).
    std::vector<uint8_t> truncated = {0xE8, 0x11, 0x22};
    opts.instructions = 1;
    r = gen_in_buffer(truncated, 0, opts, 0x140000000ull);
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("cannot decode at address 0x140000000") != std::string::npos);
    SL_CHECK(r.error.find("truncated") != std::string::npos);

    // Unsupported VEX prefix is refused rather than guessed.
    std::vector<uint8_t> vex = {0xC5, 0xF8, 0x77, 0x90};
    r = gen_in_buffer(vex, 0, opts, 0x140000000ull);
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("cannot decode at address") != std::string::npos);
    SL_CHECK(r.error.find("unsupported") != std::string::npos);

    // Option validation.
    std::vector<uint8_t> good(8, 0x90);
    opts = SignatureOptions{};
    opts.instructions = 0;
    r = gen_in_buffer(good, 0, opts);
    SL_FALSE(r.ok);
    opts = SignatureOptions{};
    opts.max_bytes = 0;
    r = gen_in_buffer(good, 0, opts);
    SL_FALSE(r.ok);
    opts.max_bytes = 129;
    r = gen_in_buffer(good, 0, opts);
    SL_FALSE(r.ok);
    opts = SignatureOptions{};
    opts.context_bytes = 4;
    opts.max_bytes = 4;
    r = gen_in_buffer(good, 4, opts);
    SL_FALSE(r.ok);
    opts = SignatureOptions{};
    r = generate_signature(good, 0x1000, 0x1000, opts, PatternEvaluator{});
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("evaluator") != std::string::npos);
}

SL_TEST(signature_manual_masks_and_errors) {
    std::vector<uint8_t> whole(0x20, 0xCC);
    const std::vector<uint8_t> code = {0x48, 0x89, 0x5C, 0x24, 0x08, 0x90, 0x90, 0x90};
    std::copy(code.begin(), code.end(), whole.begin() + 0x10);
    const uint64_t base = 0x140000000ull;
    SignatureOptions opts;
    opts.instructions = 4; // 5 + 1 + 1 + 1 = 8 bytes
    opts.max_bytes = 16;

    auto pm = parse_manual_mask("2:?? ??");
    SL_CHECK(pm.ok);
    opts.manual_masks.push_back(pm.mask);
    SignatureBuildResult r = gen_in_buffer(whole, 0x10, opts, base);
    SL_CHECK_MSG(r.ok, r.error);
    SL_EQ(r.signature.pattern, std::string("48 89 ?? ?? 08 90 90 90"));
    SL_EQ(r.signature.wildcard_count, size_t{2});
    SL_EQ(r.signature.bytes_count, size_t{8});
    SL_TRUE(r.signature.unique);

    // Nibble mask that agrees with the target byte 0x89.
    opts = SignatureOptions{};
    opts.instructions = 1;
    opts.max_bytes = 8;
    auto nib = parse_manual_mask("1:8?");
    SL_CHECK(nib.ok);
    opts.manual_masks.push_back(nib.mask);
    r = gen_in_buffer(whole, 0x10, opts, base);
    SL_CHECK_MSG(r.ok, r.error);
    SL_EQ(r.signature.pattern, std::string("48 8? 5C 24 08"));
    SL_EQ(r.signature.nibble_wildcard_count, size_t{1});
    SL_EQ(r.signature.wildcard_count, size_t{0});
    SL_TRUE(r.signature.unique);

    // Conflicting mask bits must be rejected, not silently rewritten.
    opts.manual_masks.clear();
    auto conflict = parse_manual_mask("1:?0");
    SL_CHECK(conflict.ok);
    opts.manual_masks.push_back(conflict.mask);
    r = gen_in_buffer(whole, 0x10, opts, base);
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("conflicts") != std::string::npos);
    SL_CHECK(r.error.find("offset 1") != std::string::npos);

    // Mask beyond the final signature length is an error.
    opts.manual_masks.clear();
    auto late = parse_manual_mask("6:??");
    SL_CHECK(late.ok);
    opts.manual_masks.push_back(late.mask);
    r = gen_in_buffer(whole, 0x10, opts, base);
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("beyond the generated signature length 5") != std::string::npos);

    // Mask beyond --max-bytes is rejected up front.
    opts.max_bytes = 5;
    opts.manual_masks.clear();
    auto too_far = parse_manual_mask("5:??");
    SL_CHECK(too_far.ok);
    opts.manual_masks.push_back(too_far.mask);
    r = gen_in_buffer(whole, 0x10, opts, base);
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("beyond --max-bytes") != std::string::npos);
}

SL_TEST(signature_manual_mask_parser) {
    auto r = parse_manual_mask("8:?? ???? ??");
    SL_CHECK(r.ok);
    SL_EQ(r.mask.offset, uint64_t{8});
    SL_EQ(r.mask.bytes.size(), size_t{4});
    for (const auto& b : r.mask.bytes) SL_TRUE(b.is_wildcard());

    r = parse_manual_mask(" 0x10 : 4? ?F 48 ");
    SL_CHECK(r.ok);
    SL_EQ(r.mask.offset, uint64_t{16});
    SL_EQ(r.mask.bytes.size(), size_t{3});
    SL_EQ(int(r.mask.bytes[0].mask), 0xF0);
    SL_EQ(int(r.mask.bytes[0].value), 0x40);
    SL_EQ(int(r.mask.bytes[1].mask), 0x0F);
    SL_EQ(int(r.mask.bytes[1].value), 0x0F);
    SL_EQ(int(r.mask.bytes[2].value), 0x48);

    SL_FALSE(parse_manual_mask("8").ok);
    SL_FALSE(parse_manual_mask(":??").ok);
    SL_FALSE(parse_manual_mask("8:").ok);
    SL_FALSE(parse_manual_mask("-1:??").ok);
    SL_FALSE(parse_manual_mask("0x:??").ok);
    SL_FALSE(parse_manual_mask("8:4G").ok);
    SL_FALSE(parse_manual_mask("8:123").ok);
    SL_FALSE(parse_manual_mask("99999999999999999999999999:??").ok);
    r = parse_manual_mask("8:4G");
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("position") != std::string::npos);
}

SL_TEST(signature_wildcard_abs_toggle) {
    std::vector<uint8_t> whole(0x50, 0xCC);
    const std::vector<uint8_t> code_a = {0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0xF6,
                                         0x7F, 0x00, 0x00, 0xC3};
    const std::vector<uint8_t> code_b = {0x48, 0xB8, 0x44, 0x33, 0x22, 0x11, 0xF6,
                                         0x7F, 0x00, 0x00, 0xC3};
    std::copy(code_a.begin(), code_a.end(), whole.begin() + 0x10);
    std::copy(code_b.begin(), code_b.end(), whole.begin() + 0x30);
    const uint64_t base = 0x140000000ull;

    SignatureOptions opts;
    opts.instructions = 1;
    opts.max_bytes = 11;
    opts.wildcard_abs = false;
    SignatureBuildResult fixed = gen_in_buffer(whole, 0x10, opts, base);
    SL_CHECK_MSG(fixed.ok, fixed.error);
    SL_TRUE(fixed.signature.unique);
    SL_EQ(fixed.signature.pattern,
          std::string("48 B8 88 77 66 55 F6 7F 00 00"));
    SL_EQ(fixed.signature.wildcard_count, size_t{0});
    SL_EQ(fixed.signature.abs_fixed_bytes, size_t{8});
    SL_TRUE(has_warning_containing(fixed.signature.warnings, "wildcard-abs"));

    opts.wildcard_abs = true;
    SignatureBuildResult wild = gen_in_buffer(whole, 0x10, opts, base);
    SL_CHECK_MSG(wild.ok, wild.error);
    SL_FALSE(wild.signature.unique);
    SL_EQ(wild.signature.pattern,
          std::string("48 B8 ?? ?? ?? ?? ?? ?? ?? ?? C3"));
    SL_EQ(wild.signature.wildcard_count, size_t{8});
    SL_EQ(wild.signature.abs_fixed_bytes, size_t{0});
    SL_EQ(wild.signature.bytes_count, size_t{11});
    SL_EQ(wild.signature.match_count, uint64_t{2});
    SL_EQ(wild.signature.matches.size(), size_t{2});
    SL_EQ(wild.signature.matches[0].address, base + 0x10);
    SL_EQ(wild.signature.matches[1].address, base + 0x30);
    SL_EQ(wild.signature.quality, std::string("not_unique"));
    SL_TRUE(has_warning_containing(wild.signature.warnings, "Recommendation:"));
}

SL_TEST(signature_wildcard_abs_skips_small_immediates) {
    std::vector<uint8_t> whole(0x30, 0xCC);
    const std::vector<uint8_t> code = {0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3}; // mov eax, 5; ret
    std::copy(code.begin(), code.end(), whole.begin() + 0x10);
    SignatureOptions opts;
    opts.instructions = 1;
    opts.max_bytes = 5;
    opts.wildcard_abs = true;
    SignatureBuildResult r = gen_in_buffer(whole, 0x10, opts, 0x140000000ull);
    SL_CHECK_MSG(r.ok, r.error);
    SL_EQ(r.signature.pattern, std::string("B8 05 00 00 00"));
    SL_EQ(r.signature.wildcard_count, size_t{0});
    SL_TRUE(r.signature.unique);
}

SL_TEST(signature_context_bytes_before_target) {
    std::vector<uint8_t> whole(0x40, 0xCC);
    const std::vector<uint8_t> bytes = {0xDE, 0xAD, 0xBE, 0xEF, 0x48, 0x89,
                                        0x5C, 0x24, 0x08, 0xC3};
    std::copy(bytes.begin(), bytes.end(), whole.begin() + 0x10);
    const uint64_t base = 0x140000000ull;
    SignatureOptions opts;
    opts.context_bytes = 4;
    opts.instructions = 2;
    opts.max_bytes = 12;
    SignatureBuildResult r = gen_in_buffer(whole, 0x14, opts, base);
    SL_CHECK_MSG(r.ok, r.error);
    const Signature& s = r.signature;
    SL_EQ(s.pattern, std::string("DE AD BE EF 48 89 5C 24 08 C3"));
    SL_EQ(s.bytes_count, size_t{10});
    SL_EQ(s.instructions_count, size_t{2});
    SL_EQ(s.address, base + 0x10);
    SL_EQ(s.target_address, base + 0x14);
    SL_TRUE(s.unique);
    SL_EQ(s.matches[0].address, base + 0x10);

    // A window that does not start context_bytes before target is rejected.
    const PatternEvaluator ev = [&](const Pattern& p) { return scan_buffer(whole, p, base); };
    SignatureBuildResult bad = generate_signature(
        std::span<const uint8_t>(whole.data() + 0x14, 12), base + 0x14, base + 0x14, opts, ev);
    SL_FALSE(bad.ok);
    SL_CHECK(bad.error.find("context mismatch") != std::string::npos);
}

SL_TEST(signature_expansion_stops_on_invalid_next_instruction) {
    std::vector<uint8_t> whole(0x40, 0xCC);
    whole[0] = 0x90;
    whole[1] = 0x06; // invalid in 64-bit
    whole[0x20] = 0x90;
    const uint64_t base = 0x140000000ull;
    SignatureOptions opts;
    opts.instructions = 1;
    opts.max_bytes = 8;
    SignatureBuildResult r = gen_in_buffer(whole, 0, opts, base);
    SL_CHECK_MSG(r.ok, r.error);
    SL_FALSE(r.signature.unique);
    SL_EQ(r.signature.pattern, std::string("90"));
    SL_EQ(r.signature.match_count, uint64_t{2});
    SL_TRUE(has_warning_containing(r.signature.warnings, "Auto-expansion stopped"));
    SL_TRUE(has_warning_containing(r.signature.warnings, "cannot decode at address 0x140000001"));
    SL_TRUE(has_warning_containing(r.signature.warnings, "Recommendation:"));
    SL_EQ(r.signature.expansion_bytes.size(), size_t{1});
}

SL_TEST(signature_evaluator_edge_results) {
    const std::vector<uint8_t> window = {0x90, 0xC3, 0x90, 0xCC};
    SignatureOptions opts;
    opts.instructions = 1;
    opts.max_bytes = 4;

    // Target does not occur in evaluator scope: stop immediately, warn, no expansion.
    const std::vector<uint8_t> other = {0xCC, 0xCC, 0xCC, 0xCC};
    PatternEvaluator zero = [&](const Pattern& p) { return scan_buffer(other, p, 0x9000); };
    SignatureBuildResult r = generate_signature(window, 0x1000, 0x1000, opts, zero);
    SL_CHECK_MSG(r.ok, r.error);
    SL_FALSE(r.signature.unique);
    SL_EQ(r.signature.match_count, uint64_t{0});
    SL_EQ(r.signature.expansion_bytes.size(), size_t{1});
    SL_TRUE(has_warning_containing(r.signature.warnings, "does not match"));
    SL_TRUE(has_warning_containing(r.signature.warnings, "Recommendation:"));

    // Incomplete scan cannot prove uniqueness; stop and report complete=false.
    PatternEvaluator incomplete = [](const Pattern&) {
        ScanResult res;
        res.complete = false;
        res.total_matches = 1;
        res.unique = false;
        res.warnings.push_back("test warning: page skipped");
        return res;
    };
    r = generate_signature(window, 0x1000, 0x1000, opts, incomplete);
    SL_CHECK_MSG(r.ok, r.error);
    SL_FALSE(r.signature.unique);
    SL_FALSE(r.signature.complete);
    SL_EQ(r.signature.expansion_bytes.size(), size_t{1});
    SL_TRUE(has_warning_containing(r.signature.warnings, "test warning: page skipped"));
    SL_TRUE(has_warning_containing(r.signature.warnings, "partially"));

    // Cancellation is a hard error.
    PatternEvaluator cancelled = [](const Pattern&) {
        ScanResult res;
        res.cancelled = true;
        res.complete = false;
        return res;
    };
    r = generate_signature(window, 0x1000, 0x1000, opts, cancelled);
    SL_FALSE(r.ok);
    SL_CHECK(r.error.find("cancelled") != std::string::npos);
}

SL_TEST(signature_default_instructions_are_eight) {
    SignatureOptions opts;
    SL_EQ(opts.instructions, size_t{8});
    SL_EQ(opts.max_bytes, size_t{64});
    SL_EQ(opts.context_bytes, size_t{0});
    SL_FALSE(opts.wildcard_abs);
}
