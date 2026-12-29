#include "test_framework.hpp"

#include "siglab/process.hpp"
#include "siglab/signature.hpp"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

using namespace siglab;

namespace {

const uint8_t kSelfMarker[32] = {
    0x53, 0x69, 0x67, 0x4C, 0x61, 0x62, 0x2E, 0x54, 0x65, 0x73, 0x74, 0x4D, 0x61, 0x72, 0x6B, 0x65,
    0x72, 0x21, 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0x42, 0x99, 0xA5, 0x5A, 0xC3, 0x3C, 0x7E, 0xE7,
};

bool warnings_contain(const std::vector<std::string>& warnings, const std::string& needle) {
    for (const auto& w : warnings) {
        if (w.find(needle) != std::string::npos) return true;
    }
    return false;
}

Pattern pattern_from_bytes(const uint8_t* data, size_t size) {
    std::string text;
    for (size_t i = 0; i < size; ++i) {
        if (i != 0) text.push_back(' ');
        text += format_byte(data[i]);
    }
    return parse_pattern(text).pattern;
}

const RegionInfo* find_region_containing(const std::vector<RegionInfo>& regions, uint64_t address) {
    for (const auto& r : regions) {
        if (r.size != 0 && address >= r.base && address - r.base < r.size) return &r;
    }
    return nullptr;
}

struct Allocation {
    uint8_t* ptr = nullptr;
    size_t size = 0;

    Allocation(size_t bytes, DWORD protect) : size(bytes) {
        ptr = static_cast<uint8_t*>(VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, protect));
    }
    ~Allocation() {
        if (ptr != nullptr) VirtualFree(ptr, 0, MEM_RELEASE);
    }
    Allocation(const Allocation&) = delete;
    Allocation& operator=(const Allocation&) = delete;
};

} // namespace

SL_TEST(process_list_and_self_query) {
    std::vector<ProcessInfo> procs;
    std::string error;
    SL_CHECK_MSG(list_processes(procs, error), error);
    SL_FALSE(procs.empty());
    const DWORD self_pid = GetCurrentProcessId();
    const ProcessInfo* self = nullptr;
    for (const auto& p : procs) {
        if (p.pid == self_pid) self = &p;
    }
    SL_CHECK(self != nullptr);
    if (self != nullptr) {
        SL_FALSE(self->name.empty());
        SL_FALSE(self->path.empty());
        SL_TRUE(self->arch == ProcessArch::X64 || self->arch == ProcessArch::Wow64);
        SL_CHECK(ascii_iequals(self->name, L"siglab_tests.exe"));
    }
    // At least the System Idle Process should be visible on every Windows install.
    bool saw_zero = false;
    for (const auto& p : procs) {
        if (p.pid == 0) saw_zero = true;
    }
    SL_TRUE(saw_zero);

    std::optional<Process> proc = Process::open(self_pid, error);
    SL_CHECK_MSG(proc.has_value(), error);
    if (!proc) return;
    ProcessArch arch = ProcessArch::Unknown;
    SL_CHECK_MSG(proc->architecture(arch, error), error);
    SL_CHECK(arch == ProcessArch::X64);

    std::vector<ModuleInfo> modules;
    SL_CHECK_MSG(proc->modules(modules, error), error);
    SL_FALSE(modules.empty());
    const uint64_t expected_base = reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
    const ModuleInfo* main_mod = find_containing_module(modules, expected_base);
    SL_CHECK(main_mod != nullptr);
    if (main_mod != nullptr) {
        SL_EQ(main_mod->base, expected_base);
        SL_TRUE(main_mod->size > 0);
        SL_TRUE(ascii_iequals(main_mod->name, L"siglab_tests.exe"));
        SL_FALSE(main_mod->path.empty());
    }

    // Synthetic module-name lookup rules.
    std::vector<ModuleInfo> fake = {
        {L"game.exe", L"C:\\Games\\game.exe", 0x10000000ull, 0x1000},
        {L"render.dll", L"C:\\Games\\render.dll", 0x20000000ull, 0x2000},
        {L"game_extra.dll", L"C:\\Other\\game_extra.dll", 0x30000000ull, 0x1000},
    };
    const ModuleInfo* found = nullptr;
    SL_CHECK(find_module_by_name(fake, L"GAME.EXE", found, error));
    SL_EQ(found->base, uint64_t{0x10000000});
    SL_CHECK(find_module_by_name(fake, L"render", found, error));
    SL_EQ(found->base, uint64_t{0x20000000});
    SL_CHECK(find_module_by_name(fake, L"C:\\Games\\game.exe", found, error));
    SL_EQ(found->base, uint64_t{0x10000000});
    SL_FALSE(find_module_by_name(fake, L"game", found, error));
    SL_CHECK(error.find("ambiguous") != std::string::npos);
    SL_FALSE(find_module_by_name(fake, L"missing.dll", found, error));
    SL_CHECK(error.find("not found") != std::string::npos);

    SL_TRUE(find_containing_module(fake, 0x10000000ull) != nullptr);
    SL_TRUE(find_containing_module(fake, 0x10000FFFull) != nullptr);
    SL_TRUE(find_containing_module(fake, 0x10001000ull) == nullptr);
    SL_TRUE(find_containing_module(fake, 0x0FFFFFFFull) == nullptr);
}

SL_TEST(process_open_errors) {
    std::string error;
    SL_FALSE(Process::open(0, error).has_value());
    SL_CHECK(error.find("invalid PID") != std::string::npos);

    error.clear();
    SL_FALSE(Process::open(0xFFFFFFF0u, error).has_value());
    SL_CHECK(error.find("cannot open process") != std::string::npos);
    SL_CHECK(error.find("Win32 error") != std::string::npos);
}

SL_TEST(process_self_module_scan_marker) {
    // Keep the marker referenced so the linker cannot drop it.
    SL_EQ(int(kSelfMarker[0]), 0x53);
    SL_EQ(int(kSelfMarker[31]), 0xE7);

    std::string error;
    std::optional<Process> proc = Process::open(GetCurrentProcessId(), error);
    SL_CHECK_MSG(proc.has_value(), error);
    if (!proc) return;
    std::vector<ModuleInfo> modules;
    SL_CHECK_MSG(proc->modules(modules, error), error);
    const uint64_t main_base = reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
    const ModuleInfo* main_mod = find_containing_module(modules, main_base);
    SL_CHECK(main_mod != nullptr);
    if (main_mod == nullptr) return;

    const uint64_t marker_addr = reinterpret_cast<uint64_t>(kSelfMarker);
    const Pattern pat = pattern_from_bytes(kSelfMarker, sizeof(kSelfMarker));
    SL_EQ(pat.size(), size_t{32});
    ScanOptions opt;
    opt.max_results = 10;
    ScanResult r = scan_process_module(proc->handle(), *main_mod, pat, opt);
    SL_TRUE(r.error.empty());
    SL_TRUE(r.complete);
    SL_TRUE(r.unique);
    SL_EQ(r.total_matches, uint64_t{1});
    SL_EQ(r.matches.size(), size_t{1});
    if (!r.matches.empty()) {
        SL_EQ(r.matches[0].address, marker_addr);
        SL_EQ(r.matches[0].rva, marker_addr - main_mod->base);
        SL_EQ(r.matches[0].module, wide_to_utf8(main_mod->name));
        SL_EQ(r.matches[0].module_size, main_mod->size);
    }

    // Second occurrence check with a shorter prefix: must not claim uniqueness
    // if more than one match exists; we only require consistency here.
    const Pattern prefix = pattern_from_bytes(kSelfMarker, 8);
    ScanResult pr = scan_process_module(proc->handle(), *main_mod, prefix, opt);
    SL_TRUE(pr.complete);
    SL_CHECK(pr.total_matches >= 1);
    SL_EQ(pr.unique, pr.total_matches == 1);
    SL_TRUE(pr.matches.size() <= 10);
}

SL_TEST(process_self_alloc_scan_unique_and_free) {
    Allocation alloc(0x10000, PAGE_READWRITE);
    SL_CHECK(alloc.ptr != nullptr);
    if (alloc.ptr == nullptr) return;
    std::memset(alloc.ptr, 0x90, alloc.size);
    const uint8_t payload[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    std::memcpy(alloc.ptr + 0x1234, payload, sizeof(payload));
    const Pattern pat = pattern_from_bytes(payload, sizeof(payload));
    const uint64_t target = reinterpret_cast<uint64_t>(alloc.ptr + 0x1234);

    std::string error;
    std::optional<Process> proc = Process::open(GetCurrentProcessId(), error);
    SL_CHECK_MSG(proc.has_value(), error);
    if (!proc) return;
    std::vector<RegionInfo> regions;
    SL_CHECK_MSG(proc->regions(regions, error), error);
    const RegionInfo* region = find_region_containing(regions, target);
    SL_CHECK(region != nullptr);
    if (region == nullptr) return;
    SL_TRUE(is_region_readable(*region));
    const RegionInfo old_region = *region;

    ScanOptions opt;
    opt.max_results = 16;
    ScanResult r = scan_process_regions(proc->handle(), {*region}, {}, pat, opt);
    SL_TRUE(r.error.empty());
    SL_TRUE(r.complete);
    SL_TRUE(r.unique);
    SL_EQ(r.total_matches, uint64_t{1});
    SL_EQ(r.matches.size(), size_t{1});
    if (!r.matches.empty()) {
        SL_EQ(r.matches[0].address, target);
        SL_EQ(r.matches[0].rva, uint64_t{0});
        SL_EQ(r.matches[0].module, std::string(""));
    }
    SL_EQ(r.bytes_scanned, uint64_t{region->size});

    // ReadProcessMemory helpers.
    std::vector<uint8_t> bytes;
    SL_CHECK_MSG(read_process_bytes(proc->handle(), target, sizeof(payload), bytes, error), error);
    SL_EQ(bytes.size(), sizeof(payload));
    SL_TRUE(std::memcmp(bytes.data(), payload, sizeof(payload)) == 0);
    error.clear();
    SL_FALSE(read_process_bytes(proc->handle(), 0, 16, bytes, error));
    SL_CHECK(error.find("0x0") != std::string::npos);
    error.clear();
    SL_FALSE(read_process_bytes(nullptr, target, 16, bytes, error));
    SL_CHECK(error.find("null") != std::string::npos);

    // Freeing the allocation must not break subsequent scans.
    const uint64_t freed_addr = reinterpret_cast<uint64_t>(alloc.ptr);
    SL_TRUE(VirtualFree(alloc.ptr, 0, MEM_RELEASE) != 0);
    alloc.ptr = nullptr;

    ScanResult stale = scan_process_regions(proc->handle(), {old_region}, {}, pat, opt);
    SL_EQ(stale.total_matches, uint64_t{0});
    SL_FALSE(stale.unique); // no crash, no stale cached hit after VirtualFree

    // Fresh allocation at a different address and pattern still works.
    Allocation fresh(0x10000, PAGE_READWRITE);
    SL_CHECK(fresh.ptr != nullptr);
    if (fresh.ptr == nullptr) return;
    std::memset(fresh.ptr, 0xCC, fresh.size);
    const uint8_t payload2[] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0};
    std::memcpy(fresh.ptr + 0x2222, payload2, sizeof(payload2));
    const Pattern pat2 = pattern_from_bytes(payload2, sizeof(payload2));
    const RegionInfo* fresh_region = nullptr;
    std::vector<RegionInfo> regions2;
    SL_CHECK_MSG(proc->regions(regions2, error), error);
    fresh_region = find_region_containing(regions2, reinterpret_cast<uint64_t>(fresh.ptr + 0x2222));
    SL_CHECK(fresh_region != nullptr);
    if (fresh_region != nullptr) {
        ScanResult r2 = scan_process_regions(proc->handle(), {*fresh_region}, {}, pat2, opt);
        SL_TRUE(r2.complete);
        SL_TRUE(r2.unique);
        SL_EQ(r2.total_matches, uint64_t{1});
        SL_EQ(r2.matches[0].address, reinterpret_cast<uint64_t>(fresh.ptr + 0x2222));
    }
    (void)freed_addr;
}

SL_TEST(process_scan_page_boundary_chunking) {
    Allocation alloc(0x3000, PAGE_READWRITE);
    SL_CHECK(alloc.ptr != nullptr);
    if (alloc.ptr == nullptr) return;
    std::memset(alloc.ptr, 0x90, alloc.size);
    const uint8_t crossing[] = {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    const size_t pos = 4090; // 6 bytes before the 4096 page boundary
    std::memcpy(alloc.ptr + pos, crossing, sizeof(crossing));
    const Pattern pat = pattern_from_bytes(crossing, sizeof(crossing));
    const uint64_t target = reinterpret_cast<uint64_t>(alloc.ptr + pos);

    std::string error;
    std::optional<Process> proc = Process::open(GetCurrentProcessId(), error);
    SL_CHECK_MSG(proc.has_value(), error);
    if (!proc) return;
    std::vector<RegionInfo> regions;
    SL_CHECK_MSG(proc->regions(regions, error), error);
    const RegionInfo* region = find_region_containing(regions, target);
    SL_CHECK(region != nullptr);
    if (region == nullptr) return;

    ScanOptions opt;
    opt.chunk_size = 4096; // forces a ReadProcessMemory boundary through the pattern
    ScanResult r = scan_process_regions(proc->handle(), {*region}, {}, pat, opt);
    SL_TRUE(r.complete);
    SL_TRUE(r.unique);
    SL_EQ(r.total_matches, uint64_t{1});
    SL_EQ(r.matches[0].address, target);
}

SL_TEST(process_scan_skips_unreadable_pages) {
    Allocation alloc(0x3000, PAGE_READWRITE);
    SL_CHECK(alloc.ptr != nullptr);
    if (alloc.ptr == nullptr) return;
    std::memset(alloc.ptr, 0xCC, alloc.size);
    const uint8_t good_bytes[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC};
    std::memcpy(alloc.ptr + 0x2010, good_bytes, sizeof(good_bytes));
    const Pattern good = pattern_from_bytes(good_bytes, sizeof(good_bytes));
    const uint64_t good_addr = reinterpret_cast<uint64_t>(alloc.ptr + 0x2010);

    DWORD old_protect = 0;
    SL_TRUE(VirtualProtect(alloc.ptr + 0x1000, 0x1000, PAGE_NOACCESS, &old_protect) != 0);

    std::string error;
    std::optional<Process> proc = Process::open(GetCurrentProcessId(), error);
    SL_CHECK_MSG(proc.has_value(), error);
    if (!proc) return;

    // 1) Manually supplied region spanning the inaccessible page: forces the
    //    page-by-page ReadProcessMemory fallback.
    RegionInfo combined;
    combined.base = reinterpret_cast<uint64_t>(alloc.ptr);
    combined.size = 0x3000;
    combined.state = MEM_COMMIT;
    combined.protect = PAGE_READWRITE;
    combined.type = MEM_PRIVATE;
    combined.readable = true;
    ScanOptions opt;
    opt.max_results = 8;
    ScanResult r = scan_process_regions(proc->handle(), {combined}, {}, good, opt);
    SL_EQ(r.total_matches, uint64_t{1});
    SL_EQ(r.matches.size(), size_t{1});
    if (!r.matches.empty()) SL_EQ(r.matches[0].address, good_addr);
    SL_FALSE(r.complete);
    SL_FALSE(r.unique);
    SL_TRUE(warnings_contain(r.warnings, "unreadable page"));
    SL_CHECK(std::any_of(r.warnings.begin(), r.warnings.end(), [](const std::string& w) {
        return w.find("0x") != std::string::npos;
    }));

    // 2) Real VirtualQueryEx map: the PAGE_NOACCESS region is skipped, the
    //    readable neighbours are still scanned.
    std::vector<RegionInfo> all;
    SL_CHECK_MSG(proc->regions(all, error), error);
    std::vector<RegionInfo> overlap;
    const uint64_t lo = reinterpret_cast<uint64_t>(alloc.ptr);
    const uint64_t hi = lo + alloc.size;
    for (const auto& rr : all) {
        const uint64_t r_end = rr.base + rr.size;
        if (rr.base < hi && r_end > lo) overlap.push_back(rr);
    }
    SL_CHECK(overlap.size() >= 2);
    const RegionInfo* noaccess = find_region_containing(overlap, reinterpret_cast<uint64_t>(alloc.ptr + 0x1000));
    SL_CHECK(noaccess != nullptr);
    if (noaccess != nullptr) {
        SL_EQ(noaccess->protect & 0xFFu, DWORD{PAGE_NOACCESS});
        SL_FALSE(is_region_readable(*noaccess));
    }
    ScanResult r2 = scan_process_regions(proc->handle(), overlap, {}, good, opt);
    SL_EQ(r2.total_matches, uint64_t{1});
    SL_EQ(r2.matches[0].address, good_addr);
    SL_FALSE(r2.complete);
    SL_FALSE(r2.unique);
    SL_TRUE(warnings_contain(r2.warnings, "not readable"));

    // 3) read_process_bytes stops at the unreadable page, returning readable prefix.
    std::vector<uint8_t> partial;
    error.clear();
    SL_CHECK_MSG(read_process_bytes(proc->handle(), reinterpret_cast<uint64_t>(alloc.ptr + 0xFF8),
                                    16, partial, error),
                 error);
    SL_EQ(partial.size(), size_t{8});
    SL_EQ(int(partial[0]), 0xCC); // page 0 still intact

    // 4) Explicit non-readable region is skipped without RPM and marks incomplete.
    ScanResult r3 = scan_process_regions(proc->handle(), {*noaccess}, {}, good, opt);
    SL_EQ(r3.total_matches, uint64_t{0});
    SL_FALSE(r3.complete);
    SL_FALSE(r3.unique);
    SL_TRUE(warnings_contain(r3.warnings, "not readable"));

    DWORD dummy = 0;
    VirtualProtect(alloc.ptr + 0x1000, 0x1000, old_protect, &dummy);
}

SL_TEST(process_scan_access_denied_handle) {
    Allocation alloc(0x2000, PAGE_READWRITE);
    SL_CHECK(alloc.ptr != nullptr);
    if (alloc.ptr == nullptr) return;
    std::memset(alloc.ptr, 0xCC, alloc.size);
    const uint8_t bytes[] = {0xFA, 0xCE, 0xB0, 0x0C, 0x12, 0x34, 0x56, 0x78};
    std::memcpy(alloc.ptr + 0x100, bytes, sizeof(bytes));
    const Pattern pat = pattern_from_bytes(bytes, sizeof(bytes));

    // Query-only handle: VirtualQueryEx works, ReadProcessMemory is denied.
    HANDLE limited = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    SL_CHECK(limited != nullptr);
    if (limited == nullptr) return;
    std::vector<RegionInfo> regions;
    std::string error;
    SL_CHECK_MSG(query_regions(limited, regions, error), error);
    const RegionInfo* region = find_region_containing(regions, reinterpret_cast<uint64_t>(alloc.ptr + 0x100));
    SL_CHECK(region != nullptr);
    if (region != nullptr) {
        ScanOptions opt;
        ScanResult r = scan_process_regions(limited, {*region}, {}, pat, opt);
        SL_EQ(r.total_matches, uint64_t{0});
        SL_FALSE(r.complete);
        SL_FALSE(r.unique);
        SL_FALSE(r.warnings.empty());
        SL_TRUE(warnings_contain(r.warnings, "unreadable memory") ||
                warnings_contain(r.warnings, "unreadable page"));
    }
    CloseHandle(limited);

    // Null handle and null region lists are handled cleanly.
    ScanResult null_res = scan_process_regions(nullptr, {}, {}, pat);
    SL_FALSE(null_res.complete);
    SL_FALSE(null_res.error.empty());
    ScanResult empty_res = scan_process_regions(GetCurrentProcess(), {}, {}, pat);
    SL_TRUE(empty_res.complete);
    SL_EQ(empty_res.total_matches, uint64_t{0});
    SL_FALSE(empty_res.unique);

    ModuleInfo zero_mod{L"zero.exe", L"", 0, 0};
    ScanResult zero = scan_process_module(GetCurrentProcess(), zero_mod, pat);
    SL_FALSE(zero.complete);
    SL_FALSE(zero.error.empty());
}

SL_TEST(process_generate_signature_high_level_and_errors) {
    Allocation alloc(0x10000, PAGE_READWRITE);
    SL_CHECK(alloc.ptr != nullptr);
    if (alloc.ptr == nullptr) return;
    std::memset(alloc.ptr, 0xCC, alloc.size);
    const std::vector<uint8_t> code = {
        0x48, 0x8B, 0x05, 0x78, 0x56, 0x34, 0x12, // mov rax, [rip+...]
        0x48, 0x85, 0xC0,                         // test rax, rax
        0x74, 0x05,                               // jz +5
        0xE8, 0x11, 0x22, 0x33, 0x44,             // call rel32
        0x48, 0x89, 0x5C, 0x24, 0x08,             // mov [rsp+8], rbx
        0xC3,                                     // ret
    };
    std::memcpy(alloc.ptr + 0x100, code.data(), code.size());
    alloc.ptr[0x3000] = 0x06; // invalid in 64-bit for the decode error test

    std::string error;
    std::optional<Process> proc = Process::open(GetCurrentProcessId(), error);
    SL_CHECK_MSG(proc.has_value(), error);
    if (!proc) return;
    std::vector<ModuleInfo> modules;
    SL_CHECK_MSG(proc->modules(modules, error), error);
    const uint64_t page_base = reinterpret_cast<uint64_t>(alloc.ptr);
    // Synthetic module backed by our committed page, appended after real modules.
    modules.push_back(ModuleInfo{L"testmod.exe", L"", page_base, alloc.size});

    const uint64_t target = page_base + 0x100;
    SignatureOptions opts;
    opts.instructions = 6;
    opts.max_bytes = 64;
    opts.scan.max_results = 20;
    Signature sig;
    SL_CHECK_MSG(generate_process_signature(*proc, modules, target, L"testmod.exe", opts, sig,
                                            error, true),
                 error);
    SL_EQ(sig.pattern, std::string("48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? E8 ?? ?? ?? ?? "
                                   "48 89 5C 24 08 C3"));
    SL_TRUE(sig.unique);
    SL_TRUE(sig.verified);
    SL_TRUE(sig.has_module);
    SL_EQ(sig.module, std::string("testmod.exe"));
    SL_EQ(sig.module_base, page_base);
    SL_EQ(sig.module_size, uint64_t{alloc.size});
    SL_EQ(sig.rva, uint64_t{0x100});
    SL_EQ(sig.target_rva, uint64_t{0x100});
    SL_EQ(sig.address, target);
    SL_EQ(sig.match_count, uint64_t{1});
    SL_EQ(sig.matches.size(), size_t{1});
    if (!sig.matches.empty()) {
        SL_EQ(sig.matches[0].address, target);
        SL_EQ(sig.matches[0].rva, uint64_t{0x100});
        SL_EQ(sig.matches[0].module, std::string("testmod.exe"));
        SL_EQ(sig.matches[0].module_size, uint64_t{alloc.size});
    }

    // Without explicit_verify, generation still proves uniqueness internally but
    // must not claim that an explicit final verification pass was requested.
    Signature auto_sig;
    SL_CHECK_MSG(generate_process_signature(*proc, modules, target, L"testmod.exe", opts,
                                            auto_sig, error, false),
                 error);
    SL_TRUE(auto_sig.unique);
    SL_FALSE(auto_sig.verified);

    // Invalid opcode at an otherwise readable address.
    Signature bad;
    error.clear();
    SL_FALSE(generate_process_signature(*proc, modules, page_base + 0x3000, L"testmod.exe", opts,
                                        bad, error, false));
    SL_CHECK(error.find("cannot decode at address 0x") != std::string::npos);
    SL_CHECK(error.find("opcode") != std::string::npos);

    // Unreadable address.
    error.clear();
    SL_FALSE(generate_process_signature(*proc, modules, 0, L"", opts, bad, error, false));
    SL_FALSE(error.empty());

    // Explicit module not found / target outside module / context before base.
    error.clear();
    SL_FALSE(generate_process_signature(*proc, modules, target, L"no_such_module.exe", opts, bad,
                                        error, false));
    SL_CHECK(error.find("not found") != std::string::npos);
    error.clear();
    SL_FALSE(generate_process_signature(*proc, modules, page_base + 0x20000, L"testmod.exe", opts,
                                        bad, error, false));
    SL_CHECK(error.find("outside module") != std::string::npos);
    error.clear();
    SignatureOptions ctx = opts;
    ctx.context_bytes = 0x10;
    SL_FALSE(generate_process_signature(*proc, modules, page_base + 8, L"testmod.exe", ctx, bad,
                                        error, false));
    SL_CHECK(error.find("starts before module") != std::string::npos);

    // --all-regions cannot be combined with an explicit module scope.
    error.clear();
    SignatureOptions bad_scope = opts;
    bad_scope.all_regions = true;
    SL_FALSE(generate_process_signature(*proc, modules, target, L"testmod.exe", bad_scope, bad,
                                        error, false));
    SL_CHECK(error.find("all-regions") != std::string::npos);

    // A pre-cancelled scan aborts with a cancellation error.
    error.clear();
    std::atomic_bool cancel{true};
    SignatureOptions cancelled = opts;
    cancelled.scan.cancel = &cancel;
    SL_FALSE(generate_process_signature(*proc, modules, target, L"testmod.exe", cancelled, bad,
                                        error, false));
    SL_CHECK(error.find("cancelled") != std::string::npos);

    // Context bytes before an instruction boundary inside the synthetic module:
    // target is the second instruction (test rax,rax) at 0x107; the 7 preceding
    // bytes are captured verbatim as fixed prefix (not decoded/wildcarded).
    SignatureOptions ctx_ok;
    ctx_ok.context_bytes = 7;
    ctx_ok.instructions = 2;
    ctx_ok.max_bytes = 16;
    Signature ctx_sig;
    const uint64_t ctx_target = page_base + 0x107;
    SL_CHECK_MSG(generate_process_signature(*proc, modules, ctx_target, L"testmod.exe", ctx_ok,
                                            ctx_sig, error, true),
                 error);
    SL_EQ(ctx_sig.address, page_base + 0x100);
    SL_EQ(ctx_sig.rva, uint64_t{0x100});
    SL_EQ(ctx_sig.target_address, ctx_target);
    SL_EQ(ctx_sig.target_rva, uint64_t{0x107});
    SL_EQ(ctx_sig.pattern, std::string("48 8B 05 78 56 34 12 48 85 C0 74 ??"));
    SL_EQ(ctx_sig.instructions_count, size_t{2});
    SL_TRUE(ctx_sig.unique);
    SL_EQ(ctx_sig.matches[0].address, page_base + 0x100);
    SL_EQ(ctx_sig.matches[0].rva, uint64_t{0x100});
}
