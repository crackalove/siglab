#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "siglab/pattern.hpp"
#include "siglab/scanner.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace siglab {

enum class ProcessArch : uint8_t {
    X64 = 0,
    X86,     // native 32-bit process on a 32-bit OS
    Wow64,   // x86 process running under WOW64 on x64 Windows
    Arm64,
    Unknown,
};

const wchar_t* process_arch_name(ProcessArch arch);

struct ProcessInfo {
    uint32_t pid = 0;
    std::wstring name;
    std::wstring path; // empty when query-only access is denied
    ProcessArch arch = ProcessArch::Unknown;
};

struct ModuleInfo {
    std::wstring name; // base name, e.g. game.exe
    std::wstring path; // full path when available
    uint64_t base = 0;
    uint64_t size = 0;
};

struct RegionInfo {
    uint64_t base = 0;
    uint64_t size = 0;
    DWORD state = 0;
    DWORD protect = 0;
    DWORD type = 0;
    bool readable = false;
};

// Enumerates processes via Toolhelp32Snapshot. Paths and architecture are
// queried with PROCESS_QUERY_LIMITED_INFORMATION only; failures are tolerated
// and leave path empty / arch Unknown.
bool list_processes(std::vector<ProcessInfo>& out, std::string& error);

// Read-only process handle wrapper. Opens exactly
// PROCESS_VM_READ | PROCESS_QUERY_INFORMATION and never writes to the target.
class Process {
public:
    Process() = default;
    ~Process();
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    Process(Process&& other) noexcept;
    Process& operator=(Process&& other) noexcept;

    static std::optional<Process> open(uint32_t pid, std::string& error);

    bool valid() const noexcept { return handle_ != nullptr; }
    HANDLE handle() const noexcept { return handle_; }
    uint32_t pid() const noexcept { return pid_; }

    bool architecture(ProcessArch& arch, std::string& error) const;
    bool modules(std::vector<ModuleInfo>& out, std::string& error) const;
    bool regions(std::vector<RegionInfo>& out, std::string& error) const;

private:
    Process(HANDLE handle, uint32_t pid) : handle_(handle), pid_(pid) {}
    HANDLE handle_ = nullptr;
    uint32_t pid_ = 0;
};

ProcessArch query_process_arch(HANDLE process, std::string* error = nullptr);
bool query_regions(HANDLE process, std::vector<RegionInfo>& out, std::string& error);

bool is_region_readable(const RegionInfo& region);
bool is_protection_readable(DWORD state, DWORD protect);
std::vector<RegionInfo> readable_regions(const std::vector<RegionInfo>& all);

std::string region_state_name(DWORD state);
std::string region_type_name(DWORD type);
std::string region_protect_name(DWORD protect);

// Matches by case-insensitive base name or full path first, then by a unique
// case-insensitive substring. Returns false with a descriptive error otherwise.
bool find_module_by_name(const std::vector<ModuleInfo>& modules, const std::wstring& name,
                         const ModuleInfo*& out, std::string& error);
const ModuleInfo* find_containing_module(const std::vector<ModuleInfo>& modules,
                                         uint64_t address);

// Reads up to max_size contiguous readable bytes starting at address. Stops at
// the first unreadable page/region. If the very first byte is unreadable,
// returns false with error; otherwise returns true with a possibly short buffer.
bool read_process_bytes(HANDLE process, uint64_t address, size_t max_size,
                        std::vector<uint8_t>& out, std::string& error);

// Scans a module's address range. Readable regions are read via RPM in chunks;
// unreadable pages/gaps are skipped with warnings and mark complete=false.
ScanResult scan_process_module(HANDLE process, const ModuleInfo& module, const Pattern& pattern,
                               const ScanOptions& options = {});

// Scans the supplied regions (only readable ones are actually read; non-readable
// regions are reported as skipped and make complete=false). Matches inside
// `modules` are annotated with module name, RVA and module size.
ScanResult scan_process_regions(HANDLE process, const std::vector<RegionInfo>& regions,
                                const std::vector<ModuleInfo>& modules, const Pattern& pattern,
                                const ScanOptions& options = {});

} // namespace siglab
