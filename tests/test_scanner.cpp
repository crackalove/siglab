#include "test_framework.hpp"

#include "siglab/pattern.hpp"
#include "siglab/scanner.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

using namespace siglab;

namespace {

std::wstring temp_file_path(const wchar_t* suffix) {
    const DWORD needed = GetTempPathW(0, nullptr);
    std::wstring base;
    if (needed > 1) {
        base.resize(static_cast<size_t>(needed) + 1, L'\0');
        const DWORD n = GetTempPathW(static_cast<DWORD>(base.size()), base.data());
        base.resize(n);
    }
    if (base.empty()) base = L".";
    if (!base.empty() && base.back() != L'\\') base.push_back(L'\\');
    base += L"siglab_test_" + std::to_wstring(GetCurrentProcessId()) + L"_" + suffix;
    return base;
}

bool write_binary(const std::wstring& path, const std::vector<uint8_t>& bytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written,
                              nullptr);
    CloseHandle(file);
    return ok && written == bytes.size();
}

} // namespace

SL_TEST(scanner_buffer_basic_matches_and_limit) {
    Pattern pat = parse_pattern("48 8B 05 ?? ?? ?? ?? 48 85 C0").pattern;
    std::vector<uint8_t> buf(300, 0x90);
    const uint8_t code[] = {0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, 0x48, 0x85, 0xC0};
    const size_t offsets[] = {10, 100, 290};
    for (size_t off : offsets) {
        for (size_t k = 0; k < sizeof(code); ++k) buf[off + k] = code[k];
    }
    const uint64_t base = 0x140000000ull;
    ScanResult r = scan_buffer(buf, pat, base);
    SL_TRUE(r.complete);
    SL_FALSE(r.unique);
    SL_EQ(r.total_matches, uint64_t{3});
    SL_EQ(r.matches.size(), size_t{3});
    SL_FALSE(r.truncated);
    for (size_t i = 0; i < 3; ++i) {
        SL_EQ(r.matches[i].address, base + offsets[i]);
    }

    ScanOptions limited;
    limited.max_results = 2;
    r = scan_buffer(buf, pat, base, limited);
    SL_EQ(r.total_matches, uint64_t{3});
    SL_EQ(r.matches.size(), size_t{2});
    SL_TRUE(r.truncated);
    SL_FALSE(r.unique);
    SL_EQ(r.matches[1].address, base + 100);
}

SL_TEST(scanner_buffer_edges_absent_and_unique) {
    Pattern pat = parse_pattern("DE AD BE EF").pattern;
    std::vector<uint8_t> buf = {0xDE, 0xAD, 0xBE, 0xEF};
    ScanResult r = scan_buffer(buf, pat, 0x1000);
    SL_TRUE(r.unique);
    SL_TRUE(r.complete);
    SL_EQ(r.total_matches, uint64_t{1});
    SL_EQ(r.matches[0].address, uint64_t{0x1000});

    std::vector<uint8_t> prefixed = {0x00, 0xDE, 0xAD, 0xBE, 0xEF};
    r = scan_buffer(prefixed, pat, 0x2000);
    SL_TRUE(r.unique);
    SL_EQ(r.matches[0].address, uint64_t{0x2001});

    std::vector<uint8_t> too_short = {0xDE, 0xAD, 0xBE};
    r = scan_buffer(too_short, pat, 0x3000);
    SL_EQ(r.total_matches, uint64_t{0});
    SL_FALSE(r.unique);
    SL_TRUE(r.complete);

    std::vector<uint8_t> empty;
    r = scan_buffer(empty, pat, 0);
    SL_EQ(r.total_matches, uint64_t{0});
    SL_TRUE(r.complete);
}

SL_TEST(scanner_buffer_overlapping_matches) {
    Pattern pat = parse_pattern("AA AA").pattern;
    const std::vector<uint8_t> buf = {0xAA, 0xAA, 0xAA, 0xAA, 0x00, 0xAA};
    ScanResult r = scan_buffer(buf, pat, 0x5000);
    SL_EQ(r.total_matches, uint64_t{3});
    SL_EQ(r.matches[0].address, uint64_t{0x5000});
    SL_EQ(r.matches[1].address, uint64_t{0x5001});
    SL_EQ(r.matches[2].address, uint64_t{0x5002});
    SL_FALSE(r.unique);
}

SL_TEST(scanner_buffer_nibble_and_all_wildcards) {
    Pattern nib = parse_pattern("4? ?F").pattern;
    const std::vector<uint8_t> buf = {0x48, 0x8F, 0x00, 0x58, 0x0E, 0x4A, 0xAE, 0x40, 0x0F};
    ScanResult r = scan_buffer(buf, nib, 0);
    SL_EQ(r.total_matches, uint64_t{2});
    SL_EQ(r.matches[0].address, uint64_t{0});
    SL_EQ(r.matches[1].address, uint64_t{7});

    Pattern any = parse_pattern("?? ??").pattern;
    const std::vector<uint8_t> five = {1, 2, 3, 4, 5};
    ScanOptions opt;
    opt.max_results = 2;
    r = scan_buffer(five, any, 0x10, opt);
    SL_EQ(r.total_matches, uint64_t{4});
    SL_EQ(r.matches.size(), size_t{2});
    SL_TRUE(r.truncated);
    SL_FALSE(r.unique);
    SL_EQ(r.matches[0].address, uint64_t{0x10});
    SL_EQ(r.matches[1].address, uint64_t{0x11});

    Pattern single_any = parse_pattern("?").pattern;
    r = scan_buffer(five, single_any, 0);
    SL_EQ(r.total_matches, uint64_t{5});
}

SL_TEST(scanner_chunk_boundaries_all_splits) {
    Pattern pat = parse_pattern("48 8B 05 ?? ?? ?? ?? 48 85 C0").pattern; // 10 bytes
    const uint8_t code[] = {0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, 0x48, 0x85, 0xC0};
    std::vector<uint8_t> big(160, 0x90);
    const size_t positions[] = {7, 31, 99};
    for (size_t p : positions) {
        for (size_t k = 0; k < sizeof(code); ++k) big[p + k] = code[k];
    }
    const uint64_t base = 0x7FF600001000ull;

    for (size_t chunk = 1; chunk <= 17; ++chunk) {
        ChunkScanner scanner(pat);
        for (size_t off = 0; off < big.size(); off += chunk) {
            const size_t n = std::min(chunk, big.size() - off);
            scanner.feed(base + off, big.data() + off, n);
        }
        ScanResult r = scanner.finish();
        SL_CHECK_MSG(r.complete, "chunk=" + std::to_string(chunk));
        SL_EQ(r.total_matches, uint64_t{3});
        SL_EQ(r.matches.size(), size_t{3});
        SL_TRUE(r.matches[0].address == base + 7);
        SL_TRUE(r.matches[1].address == base + 31);
        SL_TRUE(r.matches[2].address == base + 99);
        SL_FALSE(r.unique);
    }

    // Also with max_results smaller than the match count.
    ScanOptions opt;
    opt.max_results = 2;
    ChunkScanner limited(pat, opt);
    for (size_t off = 0; off < big.size(); off += 5) {
        const size_t n = std::min<size_t>(5, big.size() - off);
        limited.feed(base + off, big.data() + off, n);
    }
    ScanResult lr = limited.finish();
    SL_EQ(lr.total_matches, uint64_t{3});
    SL_EQ(lr.matches.size(), size_t{2});
    SL_TRUE(lr.truncated);
}

SL_TEST(scanner_chunk_unique_and_single_byte_chunks) {
    // Pattern fully at the very start and at the very end, 1-byte chunks.
    Pattern pat = parse_pattern("AA BB CC DD").pattern;
    std::vector<uint8_t> a = {0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00};
    ChunkScanner s1(pat);
    for (size_t i = 0; i < a.size(); ++i) s1.feed(0x100 + i, &a[i], 1);
    ScanResult r1 = s1.finish();
    SL_TRUE(r1.unique);
    SL_EQ(r1.matches[0].address, uint64_t{0x100});

    std::vector<uint8_t> b = {0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD};
    ChunkScanner s2(pat);
    for (size_t i = 0; i < b.size(); ++i) s2.feed(0x200 + i, &b[i], 1);
    ScanResult r2 = s2.finish();
    SL_TRUE(r2.unique);
    SL_EQ(r2.matches[0].address, uint64_t{0x202});

    // A 1-byte all-wildcard pattern across chunks.
    Pattern any1 = parse_pattern("??").pattern;
    ChunkScanner s3(any1);
    uint8_t x = 0x11;
    s3.feed(0x300, &x, 1);
    s3.feed(0x301, &x, 1);
    s3.feed(0x302, &x, 1);
    ScanResult r3 = s3.finish();
    SL_EQ(r3.total_matches, uint64_t{3});
    SL_EQ(r3.matches.size(), size_t{3});
    SL_EQ(r3.matches[2].address, uint64_t{0x302});
}

SL_TEST(scanner_chunk_non_contiguous_feed_breaks_carry) {
    Pattern pat = parse_pattern("AA BB CC DD").pattern;
    ChunkScanner scanner(pat);
    const uint8_t first[] = {0xAA, 0xBB};
    const uint8_t second[] = {0xCC, 0xDD, 0xAA, 0xBB, 0xCC, 0xDD};
    scanner.feed(0x1000, first, sizeof(first));
    scanner.feed(0x2000, second, sizeof(second)); // gap: carry must be dropped
    ScanResult r = scanner.finish();
    SL_EQ(r.total_matches, uint64_t{1});
    SL_EQ(r.matches[0].address, uint64_t{0x2002});
    SL_TRUE(r.unique);
}

SL_TEST(scanner_cancellation) {
    Pattern pat = parse_pattern("AA BB").pattern;
    const std::vector<uint8_t> buf = {0xAA, 0xBB, 0xAA, 0xBB, 0xAA, 0xBB};
    std::atomic_bool cancel{true};
    ScanOptions opt;
    opt.cancel = &cancel;
    ScanResult r = scan_buffer(buf, pat, 0, opt);
    SL_TRUE(r.cancelled);
    SL_FALSE(r.complete);
    SL_FALSE(r.unique);
    SL_EQ(r.total_matches, uint64_t{0});

    cancel.store(false);
    ChunkScanner scanner(pat, opt);
    scanner.feed(0x1040, buf.data(), 4); // finds matches at 0x1040 and 0x1042
    cancel.store(true);
    scanner.feed(0x1044, buf.data() + 4, 2);
    ScanResult cr = scanner.finish();
    SL_TRUE(cr.cancelled);
    SL_FALSE(cr.complete);
    SL_FALSE(cr.unique);
    SL_EQ(cr.total_matches, uint64_t{2});
    SL_EQ(cr.matches.size(), size_t{2});
    // The cancelled chunk contributed nothing; only the first 4 bytes count.
    SL_EQ(cr.bytes_scanned, uint64_t{4});

    // Repeated finish() must return the same result.
    ScanResult again = scanner.finish();
    SL_EQ(again.total_matches, cr.total_matches);
    SL_EQ(again.matches.size(), cr.matches.size());
    SL_EQ(again.bytes_scanned, cr.bytes_scanned);
    SL_EQ(again.cancelled, cr.cancelled);
    SL_EQ(again.complete, cr.complete);
}

SL_TEST(scanner_chunk_finish_is_idempotent) {
    Pattern pat = parse_pattern("AA BB").pattern;
    const std::vector<uint8_t> buf = {0xAA, 0xBB, 0x00, 0xAA, 0xBB};
    ChunkScanner scanner(pat);
    scanner.feed(0x2000, buf.data(), buf.size());
    ScanResult first = scanner.finish();
    ScanResult second = scanner.finish();
    SL_EQ(first.total_matches, uint64_t{2});
    SL_EQ(first.matches.size(), size_t{2});
    SL_EQ(second.total_matches, first.total_matches);
    SL_EQ(second.matches.size(), first.matches.size());
    SL_EQ(second.bytes_scanned, first.bytes_scanned);
    SL_TRUE(second.complete);
    SL_FALSE(second.unique);
}

SL_TEST(scanner_file_offsets_and_chunk_boundaries) {
    const std::wstring path = temp_file_path(L"scan.bin");
    std::vector<uint8_t> data(70000, 0x90);
    const std::vector<uint8_t> pat_bytes = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
    const size_t pos = 4094; // crosses a 4096-byte boundary and small chunk boundaries
    for (size_t k = 0; k < pat_bytes.size(); ++k) data[pos + k] = pat_bytes[k];
    SL_TRUE(write_binary(path, data));

    Pattern pat = parse_pattern("DE AD BE EF 01 02 03 04").pattern;
    ScanOptions opt;
    opt.chunk_size = 4096;
    ScanResult r = scan_file(path, pat, opt);
    SL_TRUE(r.error.empty());
    SL_TRUE(r.complete);
    SL_TRUE(r.unique);
    SL_EQ(r.total_matches, uint64_t{1});
    SL_EQ(r.bytes_scanned, uint64_t{70000});
    SL_EQ(r.matches.size(), size_t{1});
    SL_EQ(r.matches[0].file_offset, uint64_t{pos});
    SL_EQ(r.matches[0].address, uint64_t{pos});
    SL_TRUE(r.matches[0].has_file_offset);
    SL_EQ(r.matches[0].rva, uint64_t{0});

    const std::wstring missing = temp_file_path(L"does_not_exist_12345.bin");
    DeleteFileW(missing.c_str());
    r = scan_file(missing, pat, opt);
    SL_FALSE(r.error.empty());
    SL_FALSE(r.complete);
    SL_FALSE(r.unique);
    SL_CHECK(r.error.find("cannot open file") != std::string::npos);

    // Empty file is valid and has no matches.
    const std::wstring empty_path = temp_file_path(L"empty.bin");
    std::vector<uint8_t> empty;
    SL_TRUE(write_binary(empty_path, empty));
    r = scan_file(empty_path, pat, opt);
    SL_TRUE(r.error.empty());
    SL_TRUE(r.complete);
    SL_EQ(r.total_matches, uint64_t{0});
    SL_EQ(r.bytes_scanned, uint64_t{0});

    // Pattern at chunk boundary with an odd 3-byte chunk size.
    opt.chunk_size = 3;
    r = scan_file(path, pat, opt);
    SL_EQ(r.total_matches, uint64_t{1});
    SL_EQ(r.matches[0].file_offset, uint64_t{pos});

    DeleteFileW(path.c_str());
    DeleteFileW(empty_path.c_str());
}
