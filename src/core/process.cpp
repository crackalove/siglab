#include "siglab/process.hpp"

#include "siglab/string_util.hpp"

#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>

namespace siglab {

namespace {

constexpr DWORD kOpenRights = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
constexpr size_t kMaxWarnings = 64;
constexpr size_t kMaxConsecutivePageFailures = 32;

uint64_t saturating_add(uint64_t a, uint64_t b) {
    if (a > std::numeric_limits<uint64_t>::max() - b) {
        return std::numeric_limits<uint64_t>::max();
    }
    return a + b;
}

ProcessArch arch_from_machines(USHORT process_machine, USHORT native_machine) {
    constexpr USHORT kUnknown = IMAGE_FILE_MACHINE_UNKNOWN;
    constexpr USHORT kI386 = IMAGE_FILE_MACHINE_I386;
    constexpr USHORT kAmd64 = IMAGE_FILE_MACHINE_AMD64;
    constexpr USHORT kArm64 = IMAGE_FILE_MACHINE_ARM64;
    if (process_machine == kI386) {
        return native_machine == kAmd64 ? ProcessArch::Wow64 : ProcessArch::X86;
    }
    if (process_machine == kAmd64) return ProcessArch::X64;
    if (process_machine == kArm64) return ProcessArch::Arm64;
    if (process_machine == kUnknown) {
        if (native_machine == kI386) return ProcessArch::X86;
        if (native_machine == kAmd64 || native_machine == kUnknown) return ProcessArch::X64;
        if (native_machine == kArm64) return ProcessArch::Arm64;
    }
    return ProcessArch::Unknown;
}

} // namespace

const wchar_t* process_arch_name(ProcessArch arch) {
    switch (arch) {
    case ProcessArch::X64: return L"x64";
    case ProcessArch::X86: return L"x86";
    case ProcessArch::Wow64: return L"x86/WOW64";
    case ProcessArch::Arm64: return L"ARM64";
    case ProcessArch::Unknown: return L"unknown";
    }
    return L"unknown";
}

Process::~Process() {
    if (handle_ != nullptr) CloseHandle(handle_);
}

Process::Process(Process&& other) noexcept : handle_(other.handle_), pid_(other.pid_) {
    other.handle_ = nullptr;
    other.pid_ = 0;
}

Process& Process::operator=(Process&& other) noexcept {
    if (this != &other) {
        if (handle_ != nullptr) CloseHandle(handle_);
        handle_ = other.handle_;
        pid_ = other.pid_;
        other.handle_ = nullptr;
        other.pid_ = 0;
    }
    return *this;
}

std::optional<Process> Process::open(uint32_t pid, std::string& error) {
    error.clear();
    if (pid == 0) {
        error = "invalid PID 0";
        return std::nullopt;
    }
    HANDLE handle = OpenProcess(kOpenRights, FALSE, pid);
    if (handle == nullptr) {
        const DWORD err = GetLastError();
        error = "cannot open process " + std::to_string(pid) + ": " + format_win32_error(err);
        if (err == ERROR_ACCESS_DENIED) {
            error += ". Access denied: the process may be protected, elevated, or owned by "
                     "another user. SigLab is read-only and does not bypass security.";
        }
        return std::nullopt;
    }
    return Process(handle, pid);
}

ProcessArch query_process_arch(HANDLE process, std::string* error) {
    if (error != nullptr) error->clear();
    USHORT process_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    USHORT native_machine = IMAGE_FILE_MACHINE_UNKNOWN;
    if (IsWow64Process2(process, &process_machine, &native_machine)) {
        return arch_from_machines(process_machine, native_machine);
    }
    // Fallback for environments where IsWow64Process2 is unavailable.
    BOOL wow64 = FALSE;
    if (IsWow64Process(process, &wow64)) {
        if (wow64) return ProcessArch::Wow64;
        SYSTEM_INFO si{};
        GetNativeSystemInfo(&si);
        if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) return ProcessArch::X86;
        if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) return ProcessArch::X64;
        if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) return ProcessArch::Arm64;
        return ProcessArch::X64;
    }
    if (error != nullptr) *error = format_win32_error(GetLastError());
    return ProcessArch::Unknown;
}

bool list_processes(std::vector<ProcessInfo>& out, std::string& error) {
    out.clear();
    error.clear();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        error = "CreateToolhelp32Snapshot failed: " + format_win32_error(GetLastError());
        return false;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snapshot, &entry)) {
        const DWORD err = GetLastError();
        CloseHandle(snapshot);
        error = "Process32FirstW failed: " + format_win32_error(err);
        return false;
    }
    do {
        ProcessInfo info;
        info.pid = entry.th32ProcessID;
        info.name = entry.szExeFile;
        // Query-only access for path and architecture; no VM_READ needed here.
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, info.pid);
        if (process != nullptr) {
            wchar_t path_buffer[32768]{};
            DWORD path_len = static_cast<DWORD>(sizeof(path_buffer) / sizeof(path_buffer[0]));
            if (QueryFullProcessImageNameW(process, 0, path_buffer, &path_len)) {
                info.path.assign(path_buffer, path_len);
            }
            info.arch = query_process_arch(process);
            CloseHandle(process);
        }
        out.push_back(std::move(info));
    } while (Process32NextW(snapshot, &entry));
    CloseHandle(snapshot);
    std::sort(out.begin(), out.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
        return a.pid < b.pid;
    });
    return true;
}

bool Process::architecture(ProcessArch& arch, std::string& error) const {
    error.clear();
    if (handle_ == nullptr) {
        error = "process handle is not open";
        return false;
    }
    std::string arch_error;
    arch = query_process_arch(handle_, &arch_error);
    if (arch == ProcessArch::Unknown && !arch_error.empty()) {
        error = "cannot determine process architecture: " + arch_error;
        return false;
    }
    return true;
}

bool Process::modules(std::vector<ModuleInfo>& out, std::string& error) const {
    out.clear();
    error.clear();
    if (handle_ == nullptr) {
        error = "process handle is not open";
        return false;
    }
    std::vector<HMODULE> handles(1024);
    DWORD needed = 0;
    auto call_enum = [&]() -> BOOL {
        return EnumProcessModulesEx(handle_, handles.data(),
                                    static_cast<DWORD>(handles.size() * sizeof(HMODULE)), &needed,
                                    LIST_MODULES_ALL);
    };
    if (!call_enum()) {
        const DWORD err = GetLastError();
        error = "EnumProcessModulesEx failed for PID " + std::to_string(pid_) + ": " +
                format_win32_error(err);
        return false;
    }
    const size_t required = (static_cast<size_t>(needed) + sizeof(HMODULE) - 1) / sizeof(HMODULE);
    if (required > handles.size()) {
        handles.resize(required + 16);
        needed = 0;
        if (!call_enum()) {
            const DWORD err = GetLastError();
            error = "EnumProcessModulesEx failed for PID " + std::to_string(pid_) + ": " +
                    format_win32_error(err);
            return false;
        }
    }
    const size_t count = std::min(handles.size(), static_cast<size_t>(needed) / sizeof(HMODULE));
    out.reserve(count);
    std::vector<wchar_t> name_buffer(32768);
    std::vector<wchar_t> path_buffer(32768);
    for (size_t i = 0; i < count; ++i) {
        MODULEINFO mi{};
        if (!GetModuleInformation(handle_, handles[i], &mi, sizeof(mi))) continue;
        ModuleInfo info;
        info.base = reinterpret_cast<uint64_t>(mi.lpBaseOfDll);
        info.size = static_cast<uint64_t>(mi.SizeOfImage);
        const DWORD name_len = GetModuleBaseNameW(handle_, handles[i], name_buffer.data(),
                                                  static_cast<DWORD>(name_buffer.size()));
        if (name_len != 0) info.name.assign(name_buffer.data(), name_len);
        const DWORD path_len = GetModuleFileNameExW(handle_, handles[i], path_buffer.data(),
                                                    static_cast<DWORD>(path_buffer.size()));
        if (path_len != 0) info.path.assign(path_buffer.data(), path_len);
        if (info.name.empty() && !info.path.empty()) {
            const size_t slash = info.path.find_last_of(L"\\/");
            info.name = slash == std::wstring::npos ? info.path : info.path.substr(slash + 1);
        }
        out.push_back(std::move(info));
    }
    if (out.empty() && count != 0) {
        error = "EnumProcessModulesEx returned modules but GetModuleInformation failed for all of "
                "them (PID " + std::to_string(pid_) + ")";
        return false;
    }
    return true;
}

bool Process::regions(std::vector<RegionInfo>& out, std::string& error) const {
    if (handle_ == nullptr) {
        error = "process handle is not open";
        return false;
    }
    return query_regions(handle_, out, error);
}

bool is_protection_readable(DWORD state, DWORD protect) {
    if (state != MEM_COMMIT) return false;
    if ((protect & PAGE_GUARD) != 0) return false;
    const DWORD base = protect & 0xFFu;
    switch (base) {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false; // PAGE_NOACCESS, PAGE_EXECUTE, reserved values
    }
}

bool is_region_readable(const RegionInfo& region) {
    return is_protection_readable(region.state, region.protect);
}

std::vector<RegionInfo> readable_regions(const std::vector<RegionInfo>& all) {
    std::vector<RegionInfo> out;
    out.reserve(all.size());
    for (const auto& region : all) {
        if (is_region_readable(region)) out.push_back(region);
    }
    return out;
}

bool query_regions(HANDLE process, std::vector<RegionInfo>& out, std::string& error) {
    out.clear();
    error.clear();
    if (process == nullptr) {
        error = "process handle is null";
        return false;
    }
    uint64_t address = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    while (true) {
        const SIZE_T got = VirtualQueryEx(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(address)),
                                          &mbi, sizeof(mbi));
        if (got == 0) {
            const DWORD err = GetLastError();
            if (address == 0) {
                error = "VirtualQueryEx failed: " + format_win32_error(err);
                return false;
            }
            // Walking off the end of the user address space is reported as
            // ERROR_INVALID_PARAMETER; any other error is a real failure and
            // must not silently truncate the region list.
            if (err == ERROR_INVALID_PARAMETER) break;
            error = "VirtualQueryEx failed at " + format_hex(address) + ": " +
                    format_win32_error(err);
            return false;
        }
        if (mbi.RegionSize == 0) {
            error = "VirtualQueryEx returned a zero-sized region at " + format_hex(address);
            return false;
        }
        RegionInfo info;
        info.base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        info.size = static_cast<uint64_t>(mbi.RegionSize);
        info.state = mbi.State;
        info.protect = mbi.Protect;
        info.type = mbi.Type;
        info.readable = is_protection_readable(info.state, info.protect);
        out.push_back(info);
        const uint64_t next = saturating_add(info.base, info.size);
        if (next <= address) {
            error = "VirtualQueryEx region walk did not advance at " + format_hex(address);
            return false;
        }
        address = next;
        if (out.size() > 2000000) {
            error = "process has more than 2000000 memory regions; refusing to continue";
            return false;
        }
    }
    return true;
}

std::string region_state_name(DWORD state) {
    switch (state) {
    case MEM_COMMIT: return "COMMIT";
    case MEM_RESERVE: return "RESERVE";
    case MEM_FREE: return "FREE";
    default: return "0x" + format_hex(state).substr(2);
    }
}

std::string region_type_name(DWORD type) {
    switch (type) {
    case MEM_IMAGE: return "IMAGE";
    case MEM_MAPPED: return "MAPPED";
    case MEM_PRIVATE: return "PRIVATE";
    case 0: return "-";
    default: return format_hex(type);
    }
}

std::string region_protect_name(DWORD protect) {
    std::string name;
    switch (protect & 0xFFu) {
    case PAGE_NOACCESS: name = "NOACCESS"; break;
    case PAGE_READONLY: name = "R"; break;
    case PAGE_READWRITE: name = "RW"; break;
    case PAGE_WRITECOPY: name = "WC"; break;
    case PAGE_EXECUTE: name = "X"; break;
    case PAGE_EXECUTE_READ: name = "RX"; break;
    case PAGE_EXECUTE_READWRITE: name = "RWX"; break;
    case PAGE_EXECUTE_WRITECOPY: name = "XWC"; break;
    default: name = format_hex(protect & 0xFFu); break;
    }
    if ((protect & PAGE_GUARD) != 0) name += "|GUARD";
    if ((protect & PAGE_NOCACHE) != 0) name += "|NC";
    if ((protect & PAGE_WRITECOMBINE) != 0) name += "|WC";
    return name;
}

bool find_module_by_name(const std::vector<ModuleInfo>& modules, const std::wstring& name,
                         const ModuleInfo*& out, std::string& error) {
    out = nullptr;
    error.clear();
    if (name.empty()) {
        error = "module name is empty";
        return false;
    }
    // 1) Exact case-insensitive base name or full path.
    auto wide_iequals = [](std::wstring_view a, std::wstring_view b) {
        return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(),
                                    static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
    };
    for (const auto& m : modules) {
        if (wide_iequals(m.name, name) || wide_iequals(m.path, name)) {
            out = &m;
            return true;
        }
    }
    // 2) Unique case-insensitive substring match.
    const std::wstring needle = lower_wide(name);
    std::vector<const ModuleInfo*> hits;
    for (const auto& m : modules) {
        const std::wstring lname = lower_wide(m.name);
        const std::wstring lpath = lower_wide(m.path);
        if (lname.find(needle) != std::wstring::npos || lpath.find(needle) != std::wstring::npos) {
            hits.push_back(&m);
        }
    }
    if (hits.size() == 1) {
        out = hits.front();
        return true;
    }
    if (hits.empty()) {
        error = "module '" + wide_to_utf8(name) + "' not found in process";
        return false;
    }
    std::string names;
    for (size_t i = 0; i < hits.size() && i < 8; ++i) {
        if (i != 0) names += ", ";
        names += wide_to_utf8(hits[i]->name);
    }
    if (hits.size() > 8) names += ", ...";
    error = "module name '" + wide_to_utf8(name) + "' is ambiguous; matches: " + names;
    return false;
}

const ModuleInfo* find_containing_module(const std::vector<ModuleInfo>& modules, uint64_t address) {
    for (const auto& m : modules) {
        if (m.size == 0) continue;
        if (address >= m.base && (address - m.base) < m.size) return &m;
    }
    return nullptr;
}

bool read_process_bytes(HANDLE process, uint64_t address, size_t max_size,
                        std::vector<uint8_t>& out, std::string& error) {
    out.clear();
    error.clear();
    if (process == nullptr) {
        error = "process handle is null";
        return false;
    }
    if (max_size == 0) return true;
    out.reserve(max_size);
    std::vector<uint8_t> buffer(std::min<size_t>(max_size, 64u * 1024u));
    uint64_t pos = address;
    size_t remaining = max_size;

    while (remaining > 0) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(pos)), &mbi,
                           sizeof(mbi)) == 0) {
            const DWORD err = GetLastError();
            if (out.empty()) {
                error = "cannot query memory at " + format_hex(address) + ": " +
                        format_win32_error(err);
                return false;
            }
            break;
        }
        if (!is_protection_readable(mbi.State, mbi.Protect) || mbi.RegionSize == 0) {
            if (out.empty()) {
                error = "memory at " + format_hex(address) + " is not readable (" +
                        region_state_name(mbi.State) + ", " + region_protect_name(mbi.Protect) + ")";
                return false;
            }
            break;
        }
        const uint64_t region_base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        const uint64_t region_end = saturating_add(region_base, static_cast<uint64_t>(mbi.RegionSize));
        if (pos >= region_end) break; // defensive; should not happen
        const uint64_t region_remaining = region_end - pos;
        const size_t want = static_cast<size_t>(
            std::min<uint64_t>({static_cast<uint64_t>(remaining),
                                static_cast<uint64_t>(buffer.size()), region_remaining}));
        if (want == 0) break;
        SIZE_T got = 0;
        const BOOL ok = ReadProcessMemory(process,
                                          reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(pos)),
                                          buffer.data(), want, &got);
        if (got > 0) {
            const size_t usable = std::min<size_t>(got, want);
            out.insert(out.end(), buffer.begin(), buffer.begin() + static_cast<ptrdiff_t>(usable));
            pos += usable;
            remaining -= usable;
            if (!ok && got < want) continue; // retry remainder / next region
            if (usable < want) break;
            continue;
        }
        const DWORD err = GetLastError();
        if (out.empty()) {
            error = "cannot read memory at " + format_hex(address) + ": " +
                    format_win32_error(err);
            return false;
        }
        break;
    }
    return true;
}

ScanResult scan_process_regions(HANDLE process, const std::vector<RegionInfo>& regions,
                                const std::vector<ModuleInfo>& modules, const Pattern& pattern,
                                const ScanOptions& options) {
    ScanResult result;
    if (process == nullptr) {
        result.complete = false;
        result.error = "process handle is null";
        return result;
    }

    const size_t chunk_size = options.chunk_size == 0 ? kDefaultChunkSize : options.chunk_size;
    uint64_t total_requested = 0;
    for (const auto& r : regions) total_requested = saturating_add(total_requested, r.size);

    std::vector<std::string> warnings;
    size_t suppressed_warnings = 0;
    auto add_warning = [&](std::string message) {
        if (warnings.size() < kMaxWarnings) {
            warnings.push_back(std::move(message));
        } else {
            ++suppressed_warnings;
        }
    };
    auto is_cancelled = [&]() {
        return options.cancel != nullptr && options.cancel->load(std::memory_order_relaxed);
    };

    ChunkScanner scanner(pattern, options);
    std::vector<uint8_t> buffer(std::max<size_t>(chunk_size, 4096));
    uint64_t done = 0;
    bool local_complete = true;
    bool local_cancelled = false;

    auto report_progress = [&]() {
        if (options.progress) options.progress(std::min(done, total_requested), total_requested);
    };

    for (const auto& region : regions) {
        if (local_cancelled) break;
        if (region.size == 0) continue;
        if (is_cancelled()) {
            local_cancelled = true;
            local_complete = false;
            break;
        }
        if (!is_region_readable(region)) {
            add_warning("region " + format_hex(region.base) + " (" + format_size(region.size) +
                        ") skipped: not readable (" + region_state_name(region.state) + ", " +
                        region_protect_name(region.protect) + ")");
            local_complete = false;
            done = saturating_add(done, region.size);
            report_progress();
            continue;
        }

        const uint64_t end = saturating_add(region.base, region.size);
        uint64_t pos = region.base;
        while (pos < end) {
            if (is_cancelled()) {
                local_cancelled = true;
                local_complete = false;
                break;
            }
            const uint64_t remaining = end - pos;
            const size_t want = static_cast<size_t>(
                std::min<uint64_t>(static_cast<uint64_t>(chunk_size), remaining));
            if (want == 0) break;

            SIZE_T got = 0;
            const BOOL ok = ReadProcessMemory(
                process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(pos)), buffer.data(),
                want, &got);
            const DWORD first_err = ok ? ERROR_SUCCESS : GetLastError();

            if (ok && got == want) {
                scanner.feed(pos, buffer.data(), got);
                pos += got;
                done = saturating_add(done, got);
                report_progress();
                if (scanner.cancelled()) {
                    local_cancelled = true;
                    local_complete = false;
                    break;
                }
                continue;
            }
            if (got > 0) {
                // Partial read: consume what we got and retry the remainder.
                const size_t usable = std::min<size_t>(got, want);
                scanner.feed(pos, buffer.data(), usable);
                pos += usable;
                done = saturating_add(done, usable);
                report_progress();
                if (!ok) {
                    // Avoid an infinite loop if the API keeps returning the same short count.
                    // The next iteration either progresses or reports a failure.
                }
                continue;
            }

            // Whole chunk failed. If access is denied at the handle level, fall
            // back page by page would be wasted work; skip this chunk and warn.
            if (!ok && first_err == ERROR_ACCESS_DENIED) {
                add_warning("unreadable memory at " + format_hex(pos) + " (" + format_size(want) +
                            " skipped): " + format_win32_error(first_err));
                local_complete = false;
                pos += want;
                done = saturating_add(done, want);
                report_progress();
                continue;
            }

            // Fallback: read the failed chunk page by page so one bad page does
            // not discard readable neighbours.
            const uint64_t fail_end = pos + want;
            size_t consecutive_failures = 0;
            while (pos < fail_end) {
                if (is_cancelled()) {
                    local_cancelled = true;
                    local_complete = false;
                    break;
                }
                const uint64_t page_space = 4096u - (pos & 0xFFFu);
                const size_t page_want = static_cast<size_t>(
                    std::min<uint64_t>(page_space, fail_end - pos));
                SIZE_T pgot = 0;
                const BOOL pok = ReadProcessMemory(
                    process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(pos)), buffer.data(),
                    page_want, &pgot);
                const DWORD perr = pok ? ERROR_SUCCESS : GetLastError();
                if (pok && pgot == page_want) {
                    scanner.feed(pos, buffer.data(), pgot);
                    pos += pgot;
                    done = saturating_add(done, pgot);
                    consecutive_failures = 0;
                    report_progress();
                    if (scanner.cancelled()) {
                        local_cancelled = true;
                        local_complete = false;
                        break;
                    }
                    continue;
                }
                if (pgot > 0) {
                    const size_t usable = std::min<size_t>(pgot, page_want);
                    scanner.feed(pos, buffer.data(), usable);
                    pos += usable;
                    done = saturating_add(done, usable);
                    report_progress();
                }
                // Skip the unreadable remainder of the current page.
                uint64_t next_page = (pos & ~0xFFFull) + 0x1000ull;
                if (next_page <= pos) next_page = pos + 1; // overflow guard
                const uint64_t skip_to = std::min(next_page, fail_end);
                if (skip_to > pos) {
                    add_warning("unreadable page at " + format_hex(pos) + " skipped: " +
                                (pok ? std::string("short read") : format_win32_error(perr)));
                    local_complete = false;
                    done = saturating_add(done, skip_to - pos);
                    pos = skip_to;
                    ++consecutive_failures;
                    report_progress();
                }
                if (consecutive_failures >= kMaxConsecutivePageFailures && pos < fail_end) {
                    add_warning("remaining " + format_size(fail_end - pos) +
                                " of chunk at " + format_hex(pos) +
                                " skipped after repeated unreadable pages");
                    local_complete = false;
                    done = saturating_add(done, fail_end - pos);
                    pos = fail_end;
                    report_progress();
                    break;
                }
            }
            if (local_cancelled) break;
        }
    }

    report_progress();
    result = scanner.finish();
    result.warnings = std::move(warnings);
    if (suppressed_warnings != 0) {
        result.warnings.push_back("... and " + std::to_string(suppressed_warnings) +
                                  " more warning(s) suppressed");
    }
    if (local_cancelled || is_cancelled()) {
        result.cancelled = true;
        result.complete = false;
    }
    if (!local_complete) result.complete = false;
    result.unique = result.complete && !result.cancelled && result.error.empty() &&
                    result.total_matches == 1;

    for (ScanMatch& match : result.matches) {
        match.rva = 0;
        match.module_size = 0;
        match.module.clear();
        match.has_file_offset = false;
        match.file_offset = 0;
        if (const ModuleInfo* mod = find_containing_module(modules, match.address)) {
            match.module = wide_to_utf8(mod->name);
            match.rva = match.address - mod->base;
            match.module_size = mod->size;
        }
    }
    return result;
}

ScanResult scan_process_module(HANDLE process, const ModuleInfo& module, const Pattern& pattern,
                               const ScanOptions& options) {
    ScanResult result;
    if (process == nullptr) {
        result.complete = false;
        result.error = "process handle is null";
        return result;
    }
    if (module.size == 0) {
        result.complete = false;
        result.error = "module '" + wide_to_utf8(module.name) + "' has zero size";
        return result;
    }

    std::vector<RegionInfo> all;
    std::string error;
    if (!query_regions(process, all, error)) {
        result.complete = false;
        result.error = error;
        return result;
    }

    const uint64_t mod_end = saturating_add(module.base, module.size);
    std::vector<RegionInfo> clipped;
    uint64_t cursor = module.base;
    for (const auto& r : all) {
        const uint64_t r_end = saturating_add(r.base, r.size);
        if (r_end <= module.base || r.base >= mod_end) continue;
        const uint64_t start = std::max(r.base, module.base);
        const uint64_t stop = std::min(r_end, mod_end);
        if (stop <= start) continue;
        if (start > cursor) {
            RegionInfo gap;
            gap.base = cursor;
            gap.size = start - cursor;
            gap.readable = false;
            clipped.push_back(gap);
        }
        RegionInfo piece = r;
        piece.base = start;
        piece.size = stop - start;
        piece.readable = is_region_readable(piece);
        clipped.push_back(piece);
        cursor = std::max(cursor, stop);
        if (cursor >= mod_end) break;
    }
    if (cursor < mod_end) {
        RegionInfo gap;
        gap.base = cursor;
        gap.size = mod_end - cursor;
        gap.readable = false;
        clipped.push_back(gap);
    }

    const std::vector<ModuleInfo> scope_modules{module};
    return scan_process_regions(process, clipped, scope_modules, pattern, options);
}

} // namespace siglab
