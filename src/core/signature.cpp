#include "siglab/signature.hpp"

#include "siglab/string_util.hpp"
#include "siglab/x64_length.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace siglab {

namespace {

constexpr size_t kHardMaxBytes = 128;

struct BuildFailure {
    bool ok = false;
    std::string error;
};

void add_unique_warning(std::vector<std::string>& warnings, const std::string& message) {
    if (message.empty()) return;
    if (std::find(warnings.begin(), warnings.end(), message) == warnings.end()) {
        warnings.push_back(message);
    }
}

bool has_recommendation(const std::vector<std::string>& warnings) {
    for (const auto& w : warnings) {
        if (w.find("Recommendation:") != std::string::npos) return true;
    }
    return false;
}

void add_not_unique_warnings(Signature& sig) {
    if (sig.unique) return;
    if (sig.match_count == 0) {
        add_unique_warning(sig.warnings,
                           "Pattern does not match anywhere in the evaluation scope; uniqueness "
                           "was not established.");
    } else if (sig.complete) {
        add_unique_warning(sig.warnings,
                           "Signature is not unique: " + std::to_string(sig.match_count) +
                               " matches in the evaluation scope.");
    } else {
        add_unique_warning(sig.warnings,
                           "Evaluation scope was scanned only partially; uniqueness cannot be "
                           "guaranteed.");
    }
    if (!has_recommendation(sig.warnings)) {
        add_unique_warning(sig.warnings,
                           "Recommendation: expand the signature (increase --instructions or "
                           "--max-bytes), add manual masks, or narrow the scan scope.");
    }
}

bool validate_options(const SignatureOptions& options, std::string& error) {
    if (options.instructions == 0) {
        error = "--instructions must be at least 1";
        return false;
    }
    if (options.instructions > 512) {
        error = "--instructions is unreasonably large (maximum 512)";
        return false;
    }
    if (options.max_bytes == 0 || options.max_bytes > kHardMaxBytes) {
        error = "--max-bytes must be between 1 and " + std::to_string(kHardMaxBytes);
        return false;
    }
    if (options.context_bytes >= options.max_bytes) {
        error = "--context (" + std::to_string(options.context_bytes) +
                ") must be smaller than --max-bytes (" + std::to_string(options.max_bytes) + ")";
        return false;
    }
    for (size_t i = 0; i < options.manual_masks.size(); ++i) {
        const ManualMask& mask = options.manual_masks[i];
        if (mask.bytes.empty()) {
            error = "manual mask #" + std::to_string(i + 1) + " is empty";
            return false;
        }
        if (mask.offset >= options.max_bytes) {
            error = "manual mask #" + std::to_string(i + 1) + " starts at offset " +
                    std::to_string(mask.offset) + ", beyond --max-bytes " +
                    std::to_string(options.max_bytes);
            return false;
        }
        if (mask.bytes.size() > options.max_bytes - mask.offset) {
            error = "manual mask #" + std::to_string(i + 1) + " covers offsets " +
                    std::to_string(mask.offset) + ".." +
                    std::to_string(mask.offset + mask.bytes.size() - 1) +
                    ", beyond --max-bytes " + std::to_string(options.max_bytes);
            return false;
        }
    }
    return true;
}

// Applies one decoded instruction to the constraint array. `cons` must have at
// least base + insn.length writable entries.
void apply_instruction(const X64Insn& insn, size_t base, const uint8_t* raw,
                       const SignatureOptions& options, std::vector<PatternByte>& cons,
                       std::vector<std::pair<size_t, size_t>>& abs_ranges) {
    for (size_t k = 0; k < insn.length; ++k) {
        cons[base + k] = PatternByte{raw[k], 0xFF};
    }
    if (insn.address_disp && insn.disp_size == 4) {
        for (size_t k = 0; k < 4; ++k) cons[base + insn.disp_offset + k] = PatternByte{0, 0};
    }
    if (insn.is_relative && insn.rel_size != 0) {
        for (size_t k = 0; k < insn.rel_size; ++k) {
            cons[base + insn.rel_offset + k] = PatternByte{0, 0};
        }
    }
    if (insn.abs_imm_candidate && (insn.abs_imm_size == 4 || insn.abs_imm_size == 8)) {
        abs_ranges.emplace_back(base + insn.abs_imm_offset, static_cast<size_t>(insn.abs_imm_size));
        if (options.wildcard_abs) {
            for (size_t k = 0; k < insn.abs_imm_size; ++k) {
                cons[base + insn.abs_imm_offset + k] = PatternByte{0, 0};
            }
        }
    }
}

// Builds the pattern from `total` bytes of constraints plus manual mask overlays.
Pattern build_candidate(const std::vector<PatternByte>& cons, size_t total,
                        const std::vector<ManualMask>& masks) {
    std::vector<PatternByte> bytes(cons.begin(), cons.begin() + static_cast<ptrdiff_t>(total));
    for (const auto& mask : masks) {
        for (size_t k = 0; k < mask.bytes.size(); ++k) {
            const uint64_t at = mask.offset + k;
            if (at < total) bytes[static_cast<size_t>(at)] = mask.bytes[k];
        }
    }
    return Pattern(std::move(bytes));
}

} // namespace

ManualMaskParseResult parse_manual_mask(std::string_view text) {
    ManualMaskParseResult result;
    const size_t colon = text.find(':');
    if (colon == std::string_view::npos) {
        result.error = "manual mask position 0: expected 'offset:pattern', e.g. \"8:?? ??\"";
        return result;
    }
    const std::string offset_text = trim_ascii(text.substr(0, colon));
    if (offset_text.empty()) {
        result.position = 0;
        result.error = "manual mask position 0: missing byte offset before ':'";
        return result;
    }
    uint64_t offset = 0;
    size_t digit_pos = 0;
    unsigned base = 10;
    if (offset_text.size() > 2 && offset_text[0] == '0' &&
        (offset_text[1] == 'x' || offset_text[1] == 'X')) {
        base = 16;
        digit_pos = 2;
    }
    if (digit_pos >= offset_text.size()) {
        result.error = "manual mask: invalid byte offset '" + offset_text + "'";
        return result;
    }
    for (; digit_pos < offset_text.size(); ++digit_pos) {
        const char c = offset_text[digit_pos];
        unsigned digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<unsigned>(c - '0');
        } else if (base == 16 && c >= 'a' && c <= 'f') {
            digit = static_cast<unsigned>(c - 'a' + 10);
        } else if (base == 16 && c >= 'A' && c <= 'F') {
            digit = static_cast<unsigned>(c - 'A' + 10);
        } else {
            result.error = "manual mask: invalid byte offset '" + offset_text + "'";
            return result;
        }
        if (digit >= base) {
            result.error = "manual mask: invalid byte offset '" + offset_text + "'";
            return result;
        }
        if (offset > (std::numeric_limits<uint64_t>::max() - digit) / base) {
            result.error = "manual mask: byte offset is too large";
            return result;
        }
        offset = offset * base + digit;
    }
    if (offset > std::numeric_limits<size_t>::max()) {
        result.error = "manual mask: byte offset is too large";
        return result;
    }

    const std::string_view pattern_text = text.substr(colon + 1);
    if (trim_ascii(pattern_text).empty()) {
        result.position = colon + 1;
        result.error = "manual mask: missing pattern bytes after ':'";
        return result;
    }
    PatternParseResult parsed = parse_pattern(pattern_text);
    if (!parsed.ok) {
        result.position = colon + 1 + parsed.position;
        result.error = "manual mask: " + parsed.error;
        return result;
    }
    result.ok = true;
    result.mask.offset = offset;
    result.mask.bytes = parsed.pattern.bytes();
    return result;
}

void update_signature_quality(Signature& sig) {
    int score = 0;
    if (sig.unique) score += 45;
    score += static_cast<int>(std::min<size_t>(25, sig.fixed_bytes));
    score += static_cast<int>(std::min<size_t>(15, sig.structural_fixed_bytes));
    if (sig.wildcard_count == 0) {
        score += 10;
    } else {
        score -= static_cast<int>(std::min<size_t>(30, sig.wildcard_count * 3));
    }
    score += static_cast<int>(std::min<size_t>(5, (sig.nibble_wildcard_count + 1) / 2));
    if (sig.abs_fixed_bytes == 0) {
        score += 5;
    } else {
        score -= static_cast<int>(std::min<size_t>(15, sig.abs_fixed_bytes * 2));
    }
    score = std::clamp(score, 0, 100);
    if (!sig.unique) score = std::min(score, 40);
    sig.score = score;

    if (!sig.unique) {
        sig.quality = "not_unique";
    } else if (score >= 85) {
        sig.quality = "excellent";
    } else if (score >= 70) {
        sig.quality = "good";
    } else if (score >= 50) {
        sig.quality = "fair";
    } else {
        sig.quality = "weak";
    }
}

SignatureBuildResult generate_signature(std::span<const uint8_t> window, uint64_t window_base,
                                        uint64_t target_address, const SignatureOptions& options,
                                        const PatternEvaluator& evaluator) {
    SignatureBuildResult result;
    auto fail = [&](std::string message) -> SignatureBuildResult {
        SignatureBuildResult bad;
        bad.ok = false;
        bad.error = std::move(message);
        return bad;
    };

    std::string opt_error;
    if (!validate_options(options, opt_error)) return fail(opt_error);
    if (!evaluator) return fail("no evaluator was provided for uniqueness checking");
    if (target_address < window_base) {
        return fail("target address " + format_hex(target_address) +
                    " is before the supplied memory window " + format_hex(window_base));
    }
    const uint64_t target_offset64 = target_address - window_base;
    if (target_offset64 != options.context_bytes) {
        return fail("internal context mismatch: target offset in window is " +
                    std::to_string(target_offset64) + " but --context is " +
                    std::to_string(options.context_bytes));
    }
    const size_t target_offset = options.context_bytes;
    if (window.size() <= target_offset) {
        return fail("cannot read target bytes at " + format_hex(target_address));
    }
    const size_t limit = std::min<size_t>(window.size(), options.max_bytes);
    if (target_offset >= limit) {
        return fail("cannot decode at address " + format_hex(target_address) +
                    ": target starts beyond --max-bytes");
    }

    // Validate manual masks against the raw target bytes (nibble/fixed bits
    // must agree with what is actually in memory).
    for (size_t mi = 0; mi < options.manual_masks.size(); ++mi) {
        const ManualMask& mask = options.manual_masks[mi];
        for (size_t k = 0; k < mask.bytes.size(); ++k) {
            const uint64_t at64 = mask.offset + k;
            if (at64 >= limit) continue;
            const PatternByte& pb = mask.bytes[k];
            if (pb.mask == 0) continue;
            const uint8_t raw = window[static_cast<size_t>(at64)];
            if ((raw & pb.mask) != pb.value) {
                return fail("manual mask #" + std::to_string(mi + 1) +
                            " conflicts with target bytes at signature offset " +
                            std::to_string(at64) + " (raw " + format_byte(raw) + ", mask " +
                            format_byte(pb.mask) + ", expected " + format_byte(pb.value) + ")");
            }
        }
    }

    std::vector<PatternByte> cons(options.max_bytes, PatternByte{0, 0});
    for (size_t i = 0; i < target_offset; ++i) {
        cons[i] = PatternByte{window[i], 0xFF};
    }

    std::vector<std::pair<size_t, size_t>> abs_ranges;
    std::vector<std::pair<size_t, size_t>> structural_ranges;
    std::vector<X64Insn> insns;
    insns.reserve(options.instructions + 8);

    // Decode the initial N instructions from the target address.
    size_t decode_pos = target_offset;
    for (size_t i = 0; i < options.instructions; ++i) {
        if (decode_pos >= limit) {
            return fail("cannot decode at address " + format_hex(window_base + decode_pos) +
                        ": not enough readable bytes within --max-bytes (" +
                        std::to_string(options.max_bytes) + ") for " +
                        std::to_string(options.instructions) + " initial instruction(s)");
        }
        X64Insn insn = decode_x64(window.data() + decode_pos, limit - decode_pos);
        if (insn.status != X64DecodeStatus::Ok) {
            return fail("cannot decode at address " + format_hex(window_base + decode_pos) +
                        ": " + insn.error + " (initial instruction " + std::to_string(i + 1) +
                        " of " + std::to_string(options.instructions) +
                        "; check --max-bytes and the target bytes)");
        }
        const size_t base = decode_pos;
        apply_instruction(insn, base, window.data() + base, options, cons, abs_ranges);
        const size_t structural = insn.structural_bytes();
        if (structural != 0) structural_ranges.emplace_back(base, structural);
        decode_pos += insn.length;
        insns.push_back(std::move(insn));
    }

    size_t current_total = decode_pos;
    PatternEvaluator const* eval = &evaluator;
    (void)eval;

    ScanResult last;
    bool expansion_blocked = false;
    std::string expansion_block_reason;
    bool evaluated_any = false;
    std::vector<size_t> tried;

    for (;;) {
        const Pattern candidate = build_candidate(cons, current_total, options.manual_masks);
        last = evaluator(candidate);
        evaluated_any = true;
        tried.push_back(current_total);
        if (last.cancelled) {
            return fail("operation cancelled");
        }
        if (last.unique) break;
        if (!last.complete) {
            break; // incomplete scope: more bytes cannot make uniqueness guaranteeable
        }
        if (last.total_matches == 0) {
            break; // expanding a pattern that is absent from the scope cannot help
        }
        if (decode_pos >= options.max_bytes) break;
        if (decode_pos >= limit) {
            expansion_blocked = true;
            expansion_block_reason = "no more readable bytes in the window at " +
                                     format_hex(window_base + limit);
            break;
        }
        X64Insn next = decode_x64(window.data() + decode_pos, limit - decode_pos);
        if (next.status != X64DecodeStatus::Ok) {
            expansion_blocked = true;
            expansion_block_reason = "cannot decode at address " +
                                     format_hex(window_base + decode_pos) + ": " + next.error;
            break;
        }
        const size_t base = decode_pos;
        apply_instruction(next, base, window.data() + base, options, cons, abs_ranges);
        const size_t structural = next.structural_bytes();
        if (structural != 0) structural_ranges.emplace_back(base, structural);
        decode_pos += next.length;
        current_total = decode_pos;
        insns.push_back(std::move(next));
    }

    if (!evaluated_any) {
        return fail("internal error: no pattern was evaluated");
    }

    // Every manual mask must lie inside the final signature. If it does not,
    // refuse to silently ignore the requested mask.
    for (size_t mi = 0; mi < options.manual_masks.size(); ++mi) {
        const ManualMask& mask = options.manual_masks[mi];
        if (mask.offset + mask.bytes.size() > current_total) {
            return fail("manual mask #" + std::to_string(mi + 1) + " covers offsets " +
                        std::to_string(mask.offset) + ".." +
                        std::to_string(mask.offset + mask.bytes.size() - 1) +
                        ", beyond the generated signature length " + std::to_string(current_total) +
                        "; increase --instructions or --max-bytes so the mask falls inside the "
                        "signature");
        }
    }

    Signature sig;
    sig.name = options.name;
    sig.comment = options.comment;
    const Pattern final_pattern = build_candidate(cons, current_total, options.manual_masks);
    sig.pattern = final_pattern.to_string();
    sig.bytes_count = final_pattern.size();
    sig.wildcard_count = final_pattern.wildcard_count();
    sig.nibble_wildcard_count = final_pattern.nibble_count();
    sig.fixed_bytes = final_pattern.exact_count();
    sig.instructions_count = insns.size();
    sig.address = window_base;
    sig.target_address = target_address;
    sig.unique = last.unique;
    sig.complete = last.complete;
    sig.match_count = last.total_matches;
    sig.matches = last.matches;
    sig.expansion_bytes = std::move(tried);

    size_t structural_fixed = 0;
    for (const auto& range : structural_ranges) {
        if (range.first + range.second > final_pattern.size()) continue;
        for (size_t k = 0; k < range.second; ++k) {
            if (final_pattern[range.first + k].is_exact()) ++structural_fixed;
        }
    }
    size_t abs_fixed = 0;
    for (const auto& range : abs_ranges) {
        if (range.first + range.second > final_pattern.size()) continue;
        for (size_t k = 0; k < range.second; ++k) {
            if (final_pattern[range.first + k].is_exact()) ++abs_fixed;
        }
    }
    sig.structural_fixed_bytes = structural_fixed;
    sig.abs_fixed_bytes = abs_fixed;
    update_signature_quality(sig);

    // Collect warnings. Scan warnings from the final evaluation come first.
    for (const auto& warning : last.warnings) add_unique_warning(sig.warnings, warning);
    if (!last.error.empty()) add_unique_warning(sig.warnings, last.error);
    if (!sig.unique) {
        if (expansion_blocked) {
            add_unique_warning(sig.warnings,
                               "Auto-expansion stopped: " + expansion_block_reason + ".");
        }
        add_not_unique_warnings(sig);
    }
    if (sig.abs_fixed_bytes > 0 && !options.wildcard_abs) {
        add_unique_warning(sig.warnings,
                           "Signature keeps " + std::to_string(sig.abs_fixed_bytes) +
                               " fixed byte(s) of 4/8-byte immediate fields; if they are absolute "
                               "addresses, consider --wildcard-abs or a manual mask.");
    }

    result.ok = true;
    result.signature = std::move(sig);
    return result;
}

bool generate_process_signature(const Process& process, const std::vector<ModuleInfo>& modules,
                                uint64_t target_address, const std::wstring& module_scope,
                                const SignatureOptions& options, Signature& out, std::string& error,
                                bool explicit_verify) {
    out = Signature{};
    error.clear();
    if (!process.valid()) {
        error = "process handle is not open";
        return false;
    }
    if (options.all_regions && !module_scope.empty()) {
        error = "--all-regions cannot be combined with an explicit module scope";
        return false;
    }
    if (target_address < options.context_bytes) {
        error = "--context (" + std::to_string(options.context_bytes) +
                ") exceeds target address " + format_hex(target_address);
        return false;
    }
    const uint64_t pattern_start = target_address - options.context_bytes;

    const ModuleInfo* scope_mod = nullptr;
    if (!module_scope.empty()) {
        if (!find_module_by_name(modules, module_scope, scope_mod, error)) return false;
        const uint64_t mod_end = scope_mod->base + scope_mod->size;
        if (target_address < scope_mod->base || target_address >= mod_end) {
            error = "address " + format_hex(target_address) + " is outside module '" +
                    wide_to_utf8(scope_mod->name) + "' (" + format_hex(scope_mod->base) + " + " +
                    format_hex(scope_mod->size) + ")";
            return false;
        }
        if (pattern_start < scope_mod->base) {
            error = "--context of " + std::to_string(options.context_bytes) +
                    " bytes starts before module '" + wide_to_utf8(scope_mod->name) +
                    "' base; reduce --context";
            return false;
        }
    } else if (!options.all_regions) {
        const ModuleInfo* containing = find_containing_module(modules, target_address);
        if (containing != nullptr && pattern_start >= containing->base) {
            scope_mod = containing;
        }
    }
    const ModuleInfo* meta_mod = scope_mod;
    if (meta_mod == nullptr) meta_mod = find_containing_module(modules, pattern_start);

    std::vector<uint8_t> window;
    if (!read_process_bytes(process.handle(), pattern_start, options.max_bytes, window, error)) {
        return false;
    }
    if (window.size() <= options.context_bytes) {
        error = "not enough readable bytes at target address " + format_hex(target_address) +
                " (read " + std::to_string(window.size()) + " byte(s) from " +
                format_hex(pattern_start) + ")";
        return false;
    }

    std::vector<RegionInfo> scope_regions;
    if (scope_mod == nullptr) {
        std::vector<RegionInfo> all_regions;
        if (!query_regions(process.handle(), all_regions, error)) return false;
        scope_regions = readable_regions(all_regions);
        if (scope_regions.empty()) {
            error = "no readable memory regions found for uniqueness scanning";
            return false;
        }
    }

    const ScanOptions scan_options = options.scan;
    const ModuleInfo* captured_scope = scope_mod;
    PatternEvaluator evaluator = [&](const Pattern& pattern) -> ScanResult {
        if (captured_scope != nullptr) {
            return scan_process_module(process.handle(), *captured_scope, pattern, scan_options);
        }
        return scan_process_regions(process.handle(), scope_regions, modules, pattern, scan_options);
    };

    SignatureBuildResult built =
        generate_signature(window, pattern_start, target_address, options, evaluator);
    if (!built.ok) {
        error = built.error;
        return false;
    }
    Signature sig = std::move(built.signature);

    sig.has_module = meta_mod != nullptr;
    if (meta_mod != nullptr) {
        sig.module_w = meta_mod->name;
        sig.module = wide_to_utf8(meta_mod->name);
        sig.module_base = meta_mod->base;
        sig.module_size = meta_mod->size;
        sig.rva = sig.address - meta_mod->base;
        if (sig.target_address >= meta_mod->base &&
            (sig.target_address - meta_mod->base) < meta_mod->size) {
            sig.target_rva = sig.target_address - meta_mod->base;
        }
    }

    if (explicit_verify) {
        PatternParseResult parsed = parse_pattern(sig.pattern);
        if (!parsed.ok) {
            error = "internal error: generated pattern failed to re-parse: " + parsed.error;
            return false;
        }
        ScanResult verify = evaluator(parsed.pattern);
        if (verify.cancelled) {
            error = "operation cancelled during final verification";
            return false;
        }
        sig.verified = true;
        sig.unique = verify.unique;
        sig.complete = verify.complete;
        sig.match_count = verify.total_matches;
        sig.matches = verify.matches;
        for (const auto& warning : verify.warnings) add_unique_warning(sig.warnings, warning);
        if (!verify.error.empty()) add_unique_warning(sig.warnings, verify.error);
        update_signature_quality(sig);
        if (!sig.unique) add_not_unique_warnings(sig);
    }

    out = std::move(sig);
    return true;
}

} // namespace siglab
