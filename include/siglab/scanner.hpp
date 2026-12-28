#pragma once

#include "siglab/pattern.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace siglab {

inline constexpr size_t kDefaultMaxResults = 100;
inline constexpr size_t kDefaultChunkSize = 1u << 20; // 1 MiB

struct ScanMatch {
    // Virtual address for memory scans, or byte offset for file scans.
    uint64_t address = 0;
    // Module-relative offset when the match lies inside a known module.
    uint64_t rva = 0;
    uint64_t module_size = 0;
    // Set for file scans (target offset in the file).
    bool has_file_offset = false;
    uint64_t file_offset = 0;
    std::string module; // UTF-8 base name, empty if unknown
    std::string source; // optional label added by higher-level verify reports
};

struct ScanResult {
    std::vector<ScanMatch> matches; // capped by ScanOptions::max_results
    uint64_t total_matches = 0;     // total count, not capped
    uint64_t bytes_scanned = 0;
    // True iff exactly one match was found and the requested area was fully
    // scanned (no skipped pages, no cancellation, no fatal error).
    bool unique = false;
    bool complete = true;
    bool truncated = false; // total_matches > matches.size()
    bool cancelled = false;
    std::string error; // fatal error, e.g. file cannot be opened
    std::vector<std::string> warnings;
};

struct ScanOptions {
    size_t chunk_size = kDefaultChunkSize;
    size_t max_results = kDefaultMaxResults;
    // Optional cooperative cancellation. Can be set by the CLI/GUI/tests.
    std::atomic_bool* cancel = nullptr;
    // Optional progress callback: (bytes processed, total bytes or 0 if unknown).
    std::function<void(uint64_t, uint64_t)> progress;
};

// Streaming chunk scanner. Chunks may be fed in arbitrary sizes; up to
// pattern.size()-1 bytes of tail are retained so matches crossing chunk
// boundaries are found exactly once. Feeding a non-contiguous address breaks
// the carry chain (used after unreadable pages).
class ChunkScanner {
public:
    ChunkScanner(const Pattern& pattern, const ScanOptions& options = {});

    void feed(uint64_t address, const uint8_t* data, size_t size);
    ScanResult finish();

    bool cancelled() const noexcept { return cancelled_; }

private:
    Pattern pattern_;
    size_t max_results_ = kDefaultMaxResults;
    const std::atomic_bool* cancel_ = nullptr;

    std::vector<ScanMatch> matches_;
    uint64_t total_matches_ = 0;
    uint64_t bytes_scanned_ = 0;

    std::vector<uint8_t> tail_;
    std::vector<uint8_t> combined_;
    uint64_t tail_address_ = 0;
    uint64_t next_address_ = 0;
    bool has_next_ = false;

    bool complete_ = true;
    bool cancelled_ = false;
    bool finished_ = false;
};

// Scans a contiguous buffer. Match addresses are base_address + offset.
ScanResult scan_buffer(std::span<const uint8_t> buffer, const Pattern& pattern,
                       uint64_t base_address = 0, const ScanOptions& options = {});

// Scans a file on disk in chunks. Match addresses/file offsets are file offsets,
// has_file_offset is set, rva is 0. A missing/unreadable file is reported in
// ScanResult::error with complete=false.
ScanResult scan_file(const std::wstring& path, const Pattern& pattern,
                     const ScanOptions& options = {});

} // namespace siglab
