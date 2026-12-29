#pragma once

#include "siglab/pattern.hpp"
#include "siglab/process.hpp"
#include "siglab/scanner.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace siglab {

// Manual mask: overwrite constraints starting at byte `offset` of the finished
// signature. Bytes inside the mask may be ??, ?, hex or nibble masks (4?/?F).
struct ManualMask {
    uint64_t offset = 0;
    std::vector<PatternByte> bytes;
};

struct ManualMaskParseResult {
    bool ok = false;
    ManualMask mask;
    std::string error;
    size_t position = 0;
};

// Parses "8:?? ???? ??" (decimal or 0x-prefixed offset, ':' then pattern bytes).
ManualMaskParseResult parse_manual_mask(std::string_view text);

struct SignatureOptions {
    size_t instructions = 8;
    size_t max_bytes = 64; // hard upper bound: 128 bytes
    size_t context_bytes = 0;
    bool wildcard_abs = false;
    // Force uniqueness scanning over all readable regions instead of the module
    // containing the target address. Cannot be combined with an explicit module
    // scope (module_scope passed to generate_process_signature).
    bool all_regions = false;
    std::vector<ManualMask> manual_masks;
    ScanOptions scan; // used by process generation (max_results, chunk_size, cancel, progress)
    std::string name;
    std::string comment;
};

struct Signature {
    std::string name;
    std::string comment;
    std::string pattern;
    std::wstring module_w;
    std::string module; // UTF-8 base name
    // Address/RVA of the first byte of the pattern (target - context_bytes).
    uint64_t address = 0;
    uint64_t rva = 0;
    uint64_t module_base = 0;
    uint64_t module_size = 0;
    bool has_module = false;
    // The requested anchor address (the first decoded instruction).
    uint64_t target_address = 0;
    uint64_t target_rva = 0;

    size_t bytes_count = 0;
    size_t wildcard_count = 0;
    size_t nibble_wildcard_count = 0;
    size_t fixed_bytes = 0;
    size_t structural_fixed_bytes = 0;
    size_t abs_fixed_bytes = 0;
    size_t instructions_count = 0;
    bool unique = false;
    bool complete = true;
    uint64_t match_count = 0;
    std::vector<ScanMatch> matches;
    int score = 0;
    std::string quality; // excellent / good / fair / weak / not_unique
    std::vector<std::string> warnings;
    std::vector<size_t> expansion_bytes; // signature byte length after each evaluation
    bool verified = false; // true only when an explicit final verification pass was requested
};

using PatternEvaluator = std::function<ScanResult(const Pattern&)>;

struct SignatureBuildResult {
    bool ok = false;
    Signature signature;
    std::string error;
};

// Recomputes score and quality from the structural fields of `sig`.
void update_signature_quality(Signature& sig);

// Pure generator core. `window` starts at `window_base`; the target instruction
// stream starts at `target_address` and must sit exactly options.context_bytes
// bytes into the window. `evaluator` scans the evaluation scope for a pattern.
// The initial N instructions are expanded until the pattern is unique or
// max_bytes is reached. Invalid instructions yield:
//   "cannot decode at address 0x...: <reason>"
SignatureBuildResult generate_signature(std::span<const uint8_t> window, uint64_t window_base,
                                        uint64_t target_address, const SignatureOptions& options,
                                        const PatternEvaluator& evaluator);

// Reads memory from an opened process, picks the scope module (explicit name,
// containing module, or all readable regions) and generates a signature.
// If options.all_regions is true, all readable regions are scanned; it cannot be
// combined with a non-empty module_scope. Otherwise, if module_scope is empty,
// the module containing target_address is used when possible; otherwise all
// readable regions are scanned for uniqueness.
bool generate_process_signature(const Process& process, const std::vector<ModuleInfo>& modules,
                                uint64_t target_address, const std::wstring& module_scope,
                                const SignatureOptions& options, Signature& out, std::string& error,
                                bool explicit_verify = false);

} // namespace siglab
