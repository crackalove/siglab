#include "siglab/scanner.hpp"

#include "siglab/string_util.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <cstring>
#include <limits>

namespace siglab {

namespace {

struct BufferOutcome {
    uint64_t count = 0;
    bool cancelled = false;
    uint64_t scanned = 0;
};

// Searches for `pat` in data[0..n), appends matches (up to max_store total
// entries in `out`) and returns the total number of matches found.
BufferOutcome scan_buffer_into(const uint8_t* data, size_t n, uint64_t base_address,
                               const Pattern& pat, size_t max_store,
                               std::vector<ScanMatch>& out,
                               const std::atomic_bool* cancel) {
    BufferOutcome res;
    res.scanned = 0;
    if (data == nullptr || n == 0 || pat.empty()) return res;

    const size_t m = pat.size();
    if (m > n) {
        res.scanned = n;
        return res;
    }
    if (cancel != nullptr && cancel->load(std::memory_order_relaxed)) {
        res.cancelled = true;
        return res;
    }

    const auto& bytes = pat.bytes();

    auto store_match = [&](size_t start) {
        if (out.size() < max_store) {
            ScanMatch match;
            match.address = base_address + static_cast<uint64_t>(start);
            out.push_back(std::move(match));
        }
    };

    // Choose the longest contiguous run of fully fixed bytes as the search
    // core. This avoids O(n*m) verification on every byte for common patterns.
    size_t core_start = 0;
    size_t core_len = 0;
    for (size_t i = 0; i < m;) {
        if (bytes[i].is_exact()) {
            size_t j = i;
            while (j < m && bytes[j].is_exact()) ++j;
            if (j - i > core_len) {
                core_len = j - i;
                core_start = i;
            }
            i = j;
        } else {
            ++i;
        }
    }

    if (core_len == 0) {
        // No fully fixed byte: find a byte with a nibble mask.
        size_t anchor = m;
        for (size_t i = 0; i < m; ++i) {
            if (!bytes[i].is_wildcard()) {
                anchor = i;
                break;
            }
        }
        if (anchor == m) {
            // All bytes are wildcards: every valid start matches.
            const uint64_t total = static_cast<uint64_t>(n - m + 1);
            for (uint64_t k = 0; k < total && out.size() < max_store; ++k) {
                ScanMatch match;
                match.address = base_address + k;
                out.push_back(std::move(match));
            }
            res.count = total;
            res.scanned = n;
            return res;
        }

        const uint8_t anchor_mask = bytes[anchor].mask;
        const uint8_t anchor_value = bytes[anchor].value;
        size_t i = anchor;
        size_t iterations = 0;
        while (i + (m - anchor) <= n) {
            if (cancel != nullptr && (++iterations & 0x1FFFu) == 0 &&
                cancel->load(std::memory_order_relaxed)) {
                res.cancelled = true;
                res.scanned = i;
                return res;
            }
            if ((data[i] & anchor_mask) == anchor_value) {
                const size_t start = i - anchor;
                if (pat.matches_at(data, n, start)) {
                    ++res.count;
                    store_match(start);
                }
            }
            ++i;
        }
        res.scanned = n;
        return res;
    }

    // Fixed-byte core: memchr for the first core byte, memcmp for the full run,
    // then verify the remaining pattern bytes around the core.
    std::vector<uint8_t> core_values(core_len);
    for (size_t k = 0; k < core_len; ++k) {
        core_values[k] = bytes[core_start + k].value;
    }
    const uint8_t anchor_byte = core_values[0];

    size_t i = core_start;
    size_t iterations = 0;
    while (i + (m - core_start) <= n) {
        if (cancel != nullptr && (++iterations & 0xFFFu) == 0 &&
            cancel->load(std::memory_order_relaxed)) {
            res.cancelled = true;
            res.scanned = i;
            return res;
        }
        const void* hit = std::memchr(data + i, anchor_byte, n - i);
        if (hit == nullptr) break;
        i = static_cast<size_t>(static_cast<const uint8_t*>(hit) - data);
        if (i + (m - core_start) > n) break;
        const size_t start = i - core_start;
        if (std::memcmp(data + start + core_start, core_values.data(), core_len) == 0 &&
            pat.matches_at(data, n, start)) {
            ++res.count;
            store_match(start);
        }
        ++i;
    }
    res.scanned = n;
    return res;
}

struct ScopedFileHandle {
    HANDLE handle = INVALID_HANDLE_VALUE;
    ScopedFileHandle() = default;
    ~ScopedFileHandle() {
        if (handle != INVALID_HANDLE_VALUE && handle != nullptr) CloseHandle(handle);
    }
    ScopedFileHandle(const ScopedFileHandle&) = delete;
    ScopedFileHandle& operator=(const ScopedFileHandle&) = delete;
};

ScanResult finalize_result(ScanResult result) {
    result.truncated = result.total_matches > result.matches.size();
    result.unique = result.complete && !result.cancelled && result.error.empty() &&
                    result.total_matches == 1;
    return result;
}

} // namespace

ChunkScanner::ChunkScanner(const Pattern& pattern, const ScanOptions& options)
    : pattern_(pattern), max_results_(options.max_results), cancel_(options.cancel) {}

void ChunkScanner::feed(uint64_t address, const uint8_t* data, size_t size) {
    if (finished_ || cancelled_ || data == nullptr || size == 0) return;
    if (cancel_ != nullptr && cancel_->load(std::memory_order_relaxed)) {
        cancelled_ = true;
        complete_ = false;
        return;
    }

    const size_t m = pattern_.size();
    if (!has_next_ || address != next_address_) {
        tail_.clear();
        tail_address_ = address;
    }

    const size_t tail_len = tail_.size();
    const uint64_t combined_base = tail_len != 0 ? tail_address_ : address;

    const uint8_t* search_data = data;
    size_t search_size = size;
    if (tail_len != 0) {
        combined_.clear();
        combined_.reserve(tail_len + size);
        combined_.insert(combined_.end(), tail_.begin(), tail_.end());
        combined_.insert(combined_.end(), data, data + size);
        search_data = combined_.data();
        search_size = combined_.size();
    }

    const BufferOutcome outcome = scan_buffer_into(search_data, search_size, combined_base,
                                                   pattern_, max_results_, matches_, cancel_);
    total_matches_ += outcome.count;
    if (outcome.cancelled) {
        // `outcome.scanned` is relative to the combined tail+new buffer; count
        // only the new bytes actually visited before cancellation.
        const size_t consumed =
            outcome.scanned > tail_len ? std::min<size_t>(size, outcome.scanned - tail_len) : 0;
        bytes_scanned_ += consumed;
    } else {
        bytes_scanned_ += size;
    }

    if (outcome.cancelled) {
        cancelled_ = true;
        complete_ = false;
        tail_.clear();
        has_next_ = false;
        return;
    }

    next_address_ = address + size;
    has_next_ = true;

    const size_t keep = m > 1 ? std::min<size_t>(m - 1, search_size) : 0;
    if (keep == 0) {
        tail_.clear();
        tail_address_ = next_address_;
        return;
    }
    tail_.resize(keep);
    std::memcpy(tail_.data(), search_data + (search_size - keep), keep);
    tail_address_ = next_address_ - static_cast<uint64_t>(keep);
}

ScanResult ChunkScanner::finish() {
    finished_ = true;
    // Copy instead of moving so repeated finish() calls return the same result.
    ScanResult result;
    result.matches = matches_;
    result.total_matches = total_matches_;
    result.bytes_scanned = bytes_scanned_;
    result.complete = complete_;
    result.cancelled = cancelled_;
    return finalize_result(std::move(result));
}

ScanResult scan_buffer(std::span<const uint8_t> buffer, const Pattern& pattern,
                       uint64_t base_address, const ScanOptions& options) {
    ScanResult result;
    std::vector<ScanMatch> matches;
    const BufferOutcome outcome =
        scan_buffer_into(buffer.data(), buffer.size(), base_address, pattern,
                         options.max_results, matches, options.cancel);
    result.matches = std::move(matches);
    result.total_matches = outcome.count;
    result.bytes_scanned = outcome.scanned;
    result.cancelled = outcome.cancelled;
    result.complete = !outcome.cancelled;
    if (options.progress) {
        const uint64_t total = static_cast<uint64_t>(buffer.size());
        options.progress(outcome.scanned, total);
    }
    return finalize_result(std::move(result));
}

ScanResult scan_file(const std::wstring& path, const Pattern& pattern,
                     const ScanOptions& options) {
    ScanResult result;
    const std::string path_utf8 = wide_to_utf8(path);
    ScopedFileHandle file;
    file.handle = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                              nullptr);
    if (file.handle == INVALID_HANDLE_VALUE) {
        result.complete = false;
        result.error = "cannot open file '" + path_utf8 + "': " + format_win32_error(GetLastError());
        result.unique = false;
        return result;
    }

    LARGE_INTEGER file_size{};
    if (!GetFileSizeEx(file.handle, &file_size)) {
        const DWORD err = GetLastError();
        result.complete = false;
        result.error = "cannot get size of file '" + path_utf8 + "': " + format_win32_error(err);
        result.unique = false;
        return result;
    }
    const uint64_t total_size =
        file_size.QuadPart > 0 ? static_cast<uint64_t>(file_size.QuadPart) : 0;
    const size_t chunk_size = options.chunk_size == 0 ? kDefaultChunkSize : options.chunk_size;

    ChunkScanner scanner(pattern, options);
    std::vector<uint8_t> buffer(chunk_size);
    std::vector<std::string> extra_warnings;
    uint64_t offset = 0;
    bool read_failed = false;
    bool short_read = false;
    std::string fatal_error;
    while (offset < total_size) {
        if (scanner.cancelled()) break;
        if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed)) {
            break;
        }
        const size_t want_size = static_cast<size_t>(std::min<uint64_t>(
            {static_cast<uint64_t>(chunk_size), total_size - offset,
             static_cast<uint64_t>(std::numeric_limits<DWORD>::max())}));
        const DWORD want = static_cast<DWORD>(want_size);
        if (want == 0) break;
        DWORD got = 0;
        if (!ReadFile(file.handle, buffer.data(), want, &got, nullptr)) {
            const DWORD err = GetLastError();
            fatal_error = "file read failed at offset " + format_hex(offset) + ": " +
                          format_win32_error(err);
            read_failed = true;
            break;
        }
        if (got == 0) {
            if (offset < total_size) {
                short_read = true;
                extra_warnings.push_back("file ended early at offset " + format_hex(offset) +
                                         " (expected " + std::to_string(total_size) +
                                         " bytes, got " + std::to_string(offset) + ")");
            }
            break;
        }
        const size_t usable = std::min<size_t>(got, want);
        scanner.feed(offset, buffer.data(), usable);
        offset += usable;
        if (options.progress) options.progress(std::min(offset, total_size), total_size);
        if (usable < want) {
            if (offset < total_size) {
                short_read = true;
                extra_warnings.push_back("short read at offset " + format_hex(offset) +
                                         " (expected " + std::to_string(total_size) +
                                         " bytes, got " + std::to_string(offset) + ")");
            }
            break;
        }
    }

    result = scanner.finish();
    result.warnings.insert(result.warnings.begin(), extra_warnings.begin(), extra_warnings.end());
    if (read_failed || short_read) result.complete = false;
    if (read_failed) result.error = std::move(fatal_error);
    // A cancelled scan is complete=false already via ChunkScanner. If the
    // cancel flag was raised between reads, mark it too.
    if (options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed) &&
        offset < total_size) {
        result.cancelled = true;
        result.complete = false;
    } else if (offset < total_size && !read_failed && !short_read && !result.cancelled) {
        // Defensive: never report complete for a partially read file.
        result.complete = false;
        result.warnings.push_back("file scan ended at offset " + format_hex(offset) + " of " +
                                  std::to_string(total_size) + " bytes");
    }
    for (ScanMatch& match : result.matches) {
        match.has_file_offset = true;
        match.file_offset = match.address;
        match.rva = 0;
        match.module.clear();
    }
    if (options.progress && !result.cancelled) {
        options.progress(offset, total_size);
    }
    return finalize_result(std::move(result));
}

} // namespace siglab
