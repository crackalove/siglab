#include "siglab/pattern.hpp"
#include "siglab/process.hpp"
#include "siglab/scanner.hpp"
#include "siglab/sig_file.hpp"
#include "siglab/signature.hpp"
#include "siglab/string_util.hpp"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <iostream>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using namespace siglab;

namespace {

// --------------------------------------------------------------------------
// Small output / argument helpers
// --------------------------------------------------------------------------

void out_line(const std::string& text = std::string()) {
    std::cout << text << '\n';
}

void err_line(const std::string& text) {
    std::cerr << text << '\n';
}

int fail(const std::string& message, bool hint = false) {
    std::cerr << "siglab: error: " << message << '\n';
    if (hint) std::cerr << "Run 'siglab --help' for usage.\n";
    return 2;
}

std::string pad_right(std::string text, size_t width) {
    if (text.size() < width) text.append(width - text.size(), ' ');
    return text;
}

std::string bool_word(bool value) {
    return value ? "yes" : "no";
}

std::wstring trim_wide(std::wstring_view text) {
    size_t b = 0;
    size_t e = text.size();
    auto ws = [](wchar_t c) { return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n'; };
    while (b < e && ws(text[b])) ++b;
    while (e > b && ws(text[e - 1])) --e;
    return std::wstring(text.substr(b, e - b));
}

bool parse_u64_arg(const std::wstring& raw, uint64_t& value) {
    const std::wstring text = trim_wide(raw);
    if (text.empty()) return false;
    size_t i = 0;
    unsigned base = 10;
    if (text.size() > 2 && text[0] == L'0' && (text[1] == L'x' || text[1] == L'X')) {
        base = 16;
        i = 2;
    }
    if (i >= text.size()) return false;
    uint64_t result = 0;
    for (; i < text.size(); ++i) {
        const wchar_t c = text[i];
        unsigned digit = 0;
        if (c >= L'0' && c <= L'9') {
            digit = static_cast<unsigned>(c - L'0');
        } else if (base == 16 && c >= L'a' && c <= L'f') {
            digit = static_cast<unsigned>(c - L'a' + 10);
        } else if (base == 16 && c >= L'A' && c <= L'F') {
            digit = static_cast<unsigned>(c - L'A' + 10);
        } else {
            return false;
        }
        if (digit >= base) return false;
        if (result > (std::numeric_limits<uint64_t>::max() - digit) / base) return false;
        result = result * base + digit;
    }
    value = result;
    return true;
}

bool parse_pid_arg(const std::wstring& raw, uint32_t& pid, std::string& error) {
    uint64_t value = 0;
    if (!parse_u64_arg(raw, value) || value == 0 || value > 0xFFFFFFFFull) {
        error = "invalid --pid value '" + wide_to_utf8(raw) + "' (expected 1..4294967295)";
        return false;
    }
    pid = static_cast<uint32_t>(value);
    return true;
}

bool parse_size_arg(const std::wstring& raw, const std::string& option, size_t min_value,
                    size_t max_value, size_t& value, std::string& error) {
    uint64_t parsed = 0;
    if (!parse_u64_arg(raw, parsed) || parsed < min_value || parsed > max_value) {
        error = "invalid " + option + " value '" + wide_to_utf8(raw) + "' (expected " +
                std::to_string(min_value) + ".." + std::to_string(max_value) + ")";
        return false;
    }
    value = static_cast<size_t>(parsed);
    return true;
}

bool parse_u64_option(const std::wstring& raw, const std::string& option, uint64_t& value,
                      std::string& error) {
    if (!parse_u64_arg(raw, value)) {
        error = "invalid " + option + " value '" + wide_to_utf8(raw) +
                "' (expected decimal or 0x-prefixed hexadecimal)";
        return false;
    }
    return true;
}

bool take_value(const std::vector<std::wstring>& args, size_t& i, const std::string& option,
                std::wstring& value, std::string& error) {
    if (i + 1 >= args.size()) {
        error = "option " + option + " requires a value";
        return false;
    }
    const std::wstring& candidate = args[i + 1];
    if (candidate.size() >= 2 && candidate[0] == L'-' && candidate[1] == L'-') {
        error = "option " + option + " requires a value (got option '" +
                wide_to_utf8(candidate) + "')";
        return false;
    }
    value = candidate;
    ++i;
    return true;
}

bool take_path_value(const std::vector<std::wstring>& args, size_t& i, const std::string& option,
                     std::wstring& value, std::string& error) {
    if (!take_value(args, i, option, value, error)) return false;
    if (value.empty()) {
        error = "option " + option + " requires a non-empty path";
        return false;
    }
    return true;
}

struct OptionGuard {
    std::set<std::wstring> seen;
    bool once(const wchar_t* name, std::string& error) {
        if (!seen.insert(name).second) {
            error = "option " + wide_to_utf8(name) + " specified more than once";
            return false;
        }
        return true;
    }
};

std::wstring full_path(const std::wstring& path) {
    const DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (needed == 0) return path;
    std::wstring out(static_cast<size_t>(needed), L'\0');
    const DWORD n = GetFullPathNameW(path.c_str(), needed, out.data(), nullptr);
    if (n == 0 || n >= needed) return path;
    out.resize(n);
    return out;
}

bool same_path(const std::wstring& a, const std::wstring& b) {
    const std::wstring fa = full_path(a);
    const std::wstring fb = full_path(b);
    return CompareStringOrdinal(fa.c_str(), static_cast<int>(fa.size()), fb.c_str(),
                                static_cast<int>(fb.size()), TRUE) == CSTR_EQUAL;
}

struct PatternSource {
    bool from_sig = false;
    SigFile sig;
    Pattern pattern;
    std::string canonical;
};

bool load_pattern_text(const std::wstring& pattern_wide, PatternSource& source, std::string& error) {
    const std::string text = wide_to_utf8(pattern_wide);
    PatternParseResult parsed = parse_pattern(text);
    if (!parsed.ok) {
        error = "invalid pattern: " + parsed.error;
        return false;
    }
    source = PatternSource{};
    source.pattern = parsed.pattern;
    source.canonical = parsed.pattern.to_string();
    return true;
}

bool load_pattern_file(const std::wstring& path, PatternSource& source, std::string& error) {
    std::string text;
    if (!read_text_file(path, text, error)) return false;
    source = PatternSource{};
    const std::string trimmed = trim_ascii(strip_utf8_bom(text));
    if (trimmed.rfind("SigLabSig", 0) == 0) {
        SigFile sig;
        if (!parse_sig(text, sig, error)) {
            error = wide_to_utf8(path) + ": " + error;
            return false;
        }
        PatternParseResult parsed = parse_pattern(sig.pattern);
        if (!parsed.ok) {
            error = wide_to_utf8(path) + ": invalid pattern in sig file: " + parsed.error;
            return false;
        }
        source.from_sig = true;
        source.sig = std::move(sig);
        source.pattern = parsed.pattern;
        source.canonical = parsed.pattern.to_string();
        return true;
    }
    PatternParseResult parsed = parse_pattern(text);
    if (!parsed.ok) {
        error = wide_to_utf8(path) + ": invalid pattern: " + parsed.error;
        return false;
    }
    source.pattern = parsed.pattern;
    source.canonical = parsed.pattern.to_string();
    return true;
}

void print_matches(const std::vector<ScanMatch>& matches, bool for_file) {
    if (for_file) {
        out_line("  " + pad_right("FILE_OFFSET", 18) + "ADDRESS");
        for (const auto& m : matches) {
            out_line("  " + pad_right(format_hex(m.file_offset), 18) + format_hex(m.address));
        }
        return;
    }
    out_line("  " + pad_right("ADDRESS", 20) + pad_right("MODULE", 24) +
             pad_right("RVA", 14) + "MODULE_SIZE");
    for (const auto& m : matches) {
        out_line("  " + pad_right(format_hex(m.address), 20) +
                 pad_right(m.module.empty() ? "-" : m.module, 24) +
                 pad_right(format_hex(m.rva), 14) +
                 (m.module_size != 0 ? format_hex(m.module_size) : "-"));
    }
}

void print_warnings(const std::vector<std::string>& warnings) {
    for (const auto& w : warnings) std::cerr << "siglab: warning: " << w << '\n';
}

void print_help() {
    out_line(std::string(kSigLabName) + " " + kSigLabVersion +
             " - AOB pattern scanner and x64 signature generator (read-only)");
    out_line(R"(
Usage:
  siglab <command> [options]
  siglab --help | --version

Commands:
  procs      List processes (PID, architecture, name, path)
  modules    List modules of a process
  regions    Show the memory map of a process
  scan       Scan a module, all modules, all readable regions, or a file
  gen        Generate a resilient x64 signature with automatic wildcards
  verify     Verify a pattern against one or more files/processes

Common options:
  --json PATH        Write a machine-readable JSON report
  --max-results N    Maximum stored matches (default 100)
  --help             Show help (also: siglab <command> --help)

procs [--filter TEXT] [--json PATH]
  Lists processes via Toolhelp32Snapshot. Path/architecture use query-only access.
  --filter is a case-insensitive substring match on PID, name or path.

modules --pid PID [--json PATH]
  Lists modules via EnumProcessModulesEx(LIST_MODULES_ALL).

regions --pid PID [--readable-only] [--json PATH]
  Shows VirtualQueryEx regions. --readable-only keeps committed readable regions
  (excluding PAGE_NOACCESS and PAGE_GUARD).

scan --pattern "48 8B 05 ?? ?? ?? ?? 48 85 C0" [target] [options]
scan --pattern-file sig.txt [target] [options]
  Target (exactly one kind):
    --pid PID --module NAME   scan one module (base name, path, or unique substring)
    --pid PID --all-modules   scan every module of the process (default with --pid)
    --pid PID --all-regions   scan all readable committed regions
    --file PATH               scan a file on disk
  Pattern:
    --pattern TEXT            inline IDA-style pattern
    --pattern-file PATH       text pattern file or a SigLabSig v1 .sig file
  With --pid and no selector, a module recorded in a .sig pattern file is used;
  otherwise all modules are scanned.
  Exit code is 0 when the scan completes (even with 0 matches), 2 on errors.

gen --pid PID (--address VA | --module NAME --rva RVA) [options]
  Required:
    --pid PID                 target process (opened read-only)
    --address VA              absolute target address
    --module NAME --rva RVA   resolve target as module base + RVA (also fixes scope)
  Options:
    --instructions N          initial instruction count (default 8)
    --max-bytes N             signature size cap, 1..128 (default 64)
    --context N               fixed raw bytes captured before the target address
                              (counted inside --max-bytes; default 0)
    --wildcard-abs            wildcard 4/8-byte immediate/moffs fields too
    --mask "OFFSET:BYTES"     manual mask overlay, repeatable, e.g. "8:?? ???? ??"
    --all-regions             force uniqueness scope to all readable regions
                              (not allowed together with --module)
    --verify                  perform an explicit final verification scan
    --name TEXT               signature name for JSON/.sig
    --comment TEXT            comment for .sig
    --json PATH               JSON report
    --sig PATH                write SigLabSig v1 .sig file
  Without --module, uniqueness is checked in the module containing the address;
  if the address is not in a module, all readable regions are scanned.
  Expansion continues instruction by instruction until the pattern is unique or
  --max-bytes is reached. Exit code is 0 when a signature was produced (check
  "unique" in output), 2 on errors.

verify (--file PATH | --pid PID)... [--module NAME] [--max-results N] [--json PATH]
       (--pattern TEXT | --pattern-file PATH)
  --file is repeatable; --pid is repeatable. --module applies to every --pid
  target (without it, all readable regions of each process are scanned).
  Prints per-target match count and addresses. Exit code 0 if every target has
  exactly one match and was fully scanned; 2 otherwise (broken/non-unique/error).

Pattern syntax (IDA-style, case-insensitive):
  48 8B 05 ?? ?? ?? ?? 48 85 C0    whitespace separated bytes
  488B05????????4885C0             compact even-length tokens
  ? or ??                          fully wildcard byte
  4? / ?F                          nibble masks (high / low nibble fixed)
  Arguments and pattern files use UTF-8; UTF-16LE files with BOM are accepted.

Hex addresses and RVAs are printed as 0x%llX (uppercase). JSON output uses
uppercase 0x strings for addresses/RVAs and numbers for counts.

Examples:
  siglab procs
  siglab modules --pid 1234
  siglab regions --pid 1234 --readable-only
  siglab scan --pid 1234 --module game.exe --pattern "48 8B 05 ?? ?? ?? ?? 48 85 C0"
  siglab scan --pid 1234 --all-regions --pattern-file sig.sig --json out.json
  siglab scan --file game.exe --pattern-file sig.txt
  siglab gen --pid 1234 --address 0x7FF612345678 --instructions 8 --max-bytes 64
  siglab gen --pid 1234 --module game.exe --rva 0x12345 --verify --json sig.json --sig out.sig
  siglab verify --pattern-file out.sig --file v1.exe --file v2.exe

Security:
  SigLab opens foreign processes with PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
  and uses ReadProcessMemory/VirtualQueryEx/EnumProcessModulesEx only. It never
  writes process memory, injects code, installs hooks, or bypasses protections.
  Access denied on protected processes is reported as an error.
)");
}

void print_scan_help() {
    out_line(R"(siglab scan - scan for an AOB pattern

Usage:
  siglab scan --pid PID (--module NAME | --all-modules | --all-regions) --pattern TEXT [options]
  siglab scan --pid PID --all-regions --pattern-file sig.txt [--json out.json]
  siglab scan --file PATH --pattern-file sig.sig [--max-results N] [--json out.json]

Options:
  --pattern TEXT | --pattern-file PATH   pattern source (text or SigLabSig v1 .sig)
  --module NAME                          module name, path, or unique substring
  --all-modules                          scan all modules (default for --pid)
  --all-regions                          scan all readable committed regions
  --file PATH                            scan a file
  --max-results N                        stored matches limit (default 100)
  --json PATH                            write JSON report
)");
}

void print_gen_help() {
    out_line(R"(siglab gen - generate a resilient x64 signature

Usage:
  siglab gen --pid PID --address VA [--instructions N] [--max-bytes N] [options]
  siglab gen --pid PID --module NAME --rva RVA [--verify] [--json sig.json] [--sig out.sig]

Options:
  --instructions N     initial instructions to decode (default 8)
  --max-bytes N        maximum signature size, 1..128 (default 64)
  --context N          fixed bytes before target (default 0)
  --wildcard-abs       wildcard 4/8-byte immediate/moffs fields
  --mask "OFF:BYTES"   manual wildcard overlay, repeatable (e.g. "8:?? ???? ??")
  --all-regions        force all-regions uniqueness scope
  --verify             explicit final verification pass
  --name TEXT          signature name
  --comment TEXT       signature comment
  --max-results N      stored matches in report (default 100)
  --json PATH          JSON report
  --sig PATH           SigLabSig v1 .sig file

Automatic wildcards: RIP-relative disp32, SIB no-base disp32, rel8/rel32 branches
(E8, E9, EB, 70-7F, E0-E3, 0F 8x). --wildcard-abs additionally wildcards 4/8-byte
immediates and moffs. Unknown/invalid x64 encodings fail with
"cannot decode at address 0x...".
)");
}

void print_verify_help() {
    out_line(R"(siglab verify - verify a pattern against files/processes

Usage:
  siglab verify (--pattern TEXT | --pattern-file PATH)
                [--file PATH]... [--pid PID]... [--module NAME] [--max-results N] [--json PATH]

Options:
  --file PATH          file target, repeatable
  --pid PID            process target, repeatable (all readable regions by default)
  --module NAME        module to scan for every --pid target
  --max-results N      stored matches per target (default 100)
  --json PATH          write aggregated JSON report
  --pattern-file PATH  plain pattern file or SigLabSig v1 .sig

Exit code is 0 only when every target has exactly one match and was fully scanned;
otherwise 2 (broken signature, non-unique, missing file, access error, ...).
)");
}

// --------------------------------------------------------------------------
// procs / modules / regions
// --------------------------------------------------------------------------

int cmd_procs(const std::vector<std::wstring>& args) {
    if (args.size() == 2 && (args[1] == L"--help" || args[1] == L"-h")) {
        out_line("Usage: siglab procs [--filter TEXT] [--json PATH]");
        return 0;
    }
    std::wstring filter_wide;
    std::wstring json_path;
    std::string error;
    OptionGuard once;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::wstring& a = args[i];
        if (a == L"--filter") {
            if (!once.once(L"--filter", error)) return fail(error, true);
            if (!take_value(args, i, "--filter", filter_wide, error)) return fail(error, true);
        } else if (a == L"--json") {
            if (!once.once(L"--json", error)) return fail(error, true);
            if (!take_path_value(args, i, "--json", json_path, error)) return fail(error, true);
        } else {
            return fail("unknown option or argument '" + wide_to_utf8(a) + "' for procs", true);
        }
    }

    std::vector<ProcessInfo> processes;
    if (!list_processes(processes, error)) return fail(error);

    const std::wstring filter = lower_wide(trim_wide(filter_wide));
    std::vector<const ProcessInfo*> shown;
    for (const auto& p : processes) {
        if (!filter.empty()) {
            const std::wstring hay =
                lower_wide(std::to_wstring(p.pid) + L" " + p.name + L" " + p.path);
            if (hay.find(filter) == std::wstring::npos) continue;
        }
        shown.push_back(&p);
    }

    out_line(pad_right("PID", 9) + pad_right("ARCH", 12) + pad_right("NAME", 28) + "PATH");
    for (const ProcessInfo* p : shown) {
        out_line(pad_right(std::to_string(p->pid), 9) +
                 pad_right(wide_to_utf8(process_arch_name(p->arch)), 12) +
                 pad_right(wide_to_utf8(p->name), 28) +
                 (p->path.empty() ? "-" : wide_to_utf8(p->path)));
    }
    out_line("Total: " + std::to_string(shown.size()) + " process(es)" +
             (filter.empty() ? "" : " (filtered from " + std::to_string(processes.size()) + ")"));

    if (!json_path.empty()) {
        JsonReport report;
        report.target_type = "processes";
        report.target_description = std::to_string(shown.size()) + " process(es)";
        report.complete = true;
        for (const ProcessInfo* p : shown) {
            JsonProcessEntry e;
            e.pid = p->pid;
            e.arch = wide_to_utf8(process_arch_name(p->arch));
            e.name = wide_to_utf8(p->name);
            e.path = wide_to_utf8(p->path);
            report.processes.push_back(std::move(e));
        }
        if (!write_json_report(json_path, report, error)) return fail(error);
    }
    return 0;
}

int cmd_modules(const std::vector<std::wstring>& args) {
    if (args.size() == 2 && (args[1] == L"--help" || args[1] == L"-h")) {
        out_line("Usage: siglab modules --pid PID [--json PATH]");
        return 0;
    }
    uint32_t pid = 0;
    bool have_pid = false;
    std::wstring json_path;
    std::string error;
    OptionGuard once;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::wstring& a = args[i];
        if (a == L"--pid") {
            if (!once.once(L"--pid", error)) return fail(error, true);
            std::wstring value;
            if (!take_value(args, i, "--pid", value, error)) return fail(error, true);
            if (!parse_pid_arg(value, pid, error)) return fail(error, true);
            have_pid = true;
        } else if (a == L"--json") {
            if (!once.once(L"--json", error)) return fail(error, true);
            if (!take_path_value(args, i, "--json", json_path, error)) return fail(error, true);
        } else {
            return fail("unknown option or argument '" + wide_to_utf8(a) + "' for modules", true);
        }
    }
    if (!have_pid) return fail("modules requires --pid PID", true);

    std::optional<Process> process = Process::open(pid, error);
    if (!process) return fail(error);
    std::vector<ModuleInfo> modules;
    if (!process->modules(modules, error)) return fail(error);

    out_line("PID " + std::to_string(pid) + ": " + std::to_string(modules.size()) + " module(s)");
    out_line(pad_right("BASE", 20) + pad_right("SIZE", 14) + pad_right("MODULE", 28) + "PATH");
    for (const auto& m : modules) {
        out_line(pad_right(format_hex(m.base), 20) + pad_right(format_hex(m.size), 14) +
                 pad_right(wide_to_utf8(m.name), 28) +
                 (m.path.empty() ? "-" : wide_to_utf8(m.path)));
    }

    if (!json_path.empty()) {
        JsonReport report;
        report.target_type = "modules";
        report.target_description = "modules of PID " + std::to_string(pid);
        report.has_pid = true;
        report.pid = pid;
        report.complete = true;
        for (const auto& m : modules) {
            JsonModuleEntry e;
            e.name = wide_to_utf8(m.name);
            e.path = wide_to_utf8(m.path);
            e.base = m.base;
            e.size = m.size;
            report.modules.push_back(std::move(e));
        }
        if (!write_json_report(json_path, report, error)) return fail(error);
    }
    return 0;
}

int cmd_regions(const std::vector<std::wstring>& args) {
    if (args.size() == 2 && (args[1] == L"--help" || args[1] == L"-h")) {
        out_line("Usage: siglab regions --pid PID [--readable-only] [--json PATH]");
        return 0;
    }
    uint32_t pid = 0;
    bool have_pid = false;
    bool readable_only = false;
    std::wstring json_path;
    std::string error;
    OptionGuard once;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::wstring& a = args[i];
        if (a == L"--pid") {
            if (!once.once(L"--pid", error)) return fail(error, true);
            std::wstring value;
            if (!take_value(args, i, "--pid", value, error)) return fail(error, true);
            if (!parse_pid_arg(value, pid, error)) return fail(error, true);
            have_pid = true;
        } else if (a == L"--readable-only") {
            readable_only = true;
        } else if (a == L"--json") {
            if (!once.once(L"--json", error)) return fail(error, true);
            if (!take_path_value(args, i, "--json", json_path, error)) return fail(error, true);
        } else {
            return fail("unknown option or argument '" + wide_to_utf8(a) + "' for regions", true);
        }
    }
    if (!have_pid) return fail("regions requires --pid PID", true);

    std::optional<Process> process = Process::open(pid, error);
    if (!process) return fail(error);
    std::vector<RegionInfo> regions;
    if (!process->regions(regions, error)) return fail(error);

    size_t readable_count = 0;
    std::vector<const RegionInfo*> shown;
    for (const auto& r : regions) {
        if (is_region_readable(r)) ++readable_count;
        if (readable_only && !is_region_readable(r)) continue;
        shown.push_back(&r);
    }

    out_line("PID " + std::to_string(pid) + ": " + std::to_string(regions.size()) +
             " region(s), " + std::to_string(readable_count) + " readable committed" +
             (readable_only ? " (showing readable only)" : ""));
    out_line(pad_right("BASE", 20) + pad_right("SIZE", 14) + pad_right("STATE", 10) +
             pad_right("PROTECT", 16) + pad_right("TYPE", 10) + "R");
    for (const RegionInfo* r : shown) {
        out_line(pad_right(format_hex(r->base), 20) + pad_right(format_hex(r->size), 14) +
                 pad_right(region_state_name(r->state), 10) +
                 pad_right(region_protect_name(r->protect), 16) +
                 pad_right(region_type_name(r->type), 10) +
                 (is_region_readable(*r) ? "yes" : "no"));
    }

    if (!json_path.empty()) {
        JsonReport report;
        report.target_type = "regions";
        report.target_description = "regions of PID " + std::to_string(pid) +
                                    (readable_only ? " (readable only)" : "");
        report.has_pid = true;
        report.pid = pid;
        report.complete = true;
        for (const RegionInfo* r : shown) {
            JsonRegionEntry e;
            e.base = r->base;
            e.size = r->size;
            e.state = region_state_name(r->state);
            e.protect = region_protect_name(r->protect);
            e.protect_value = r->protect;
            e.type = region_type_name(r->type);
            e.readable = is_region_readable(*r);
            report.regions.push_back(std::move(e));
        }
        if (!write_json_report(json_path, report, error)) return fail(error);
    }
    return 0;
}

// --------------------------------------------------------------------------
// scan
// --------------------------------------------------------------------------

int cmd_scan(const std::vector<std::wstring>& args) {
    if (args.size() == 2 && (args[1] == L"--help" || args[1] == L"-h")) {
        print_scan_help();
        return 0;
    }

    uint32_t pid = 0;
    bool have_pid = false;
    std::wstring module_name;
    bool have_module = false;
    bool all_modules = false;
    bool all_regions = false;
    std::wstring file_path;
    std::wstring pattern_text;
    bool have_pattern_text = false;
    std::wstring pattern_file;
    bool have_pattern_file = false;
    std::wstring json_path;
    size_t max_results = kDefaultMaxResults;
    std::string error;
    OptionGuard once;

    for (size_t i = 1; i < args.size(); ++i) {
        const std::wstring& a = args[i];
        if (a == L"--pid") {
            if (!once.once(L"--pid", error)) return fail(error, true);
            std::wstring value;
            if (!take_value(args, i, "--pid", value, error)) return fail(error, true);
            if (!parse_pid_arg(value, pid, error)) return fail(error, true);
            have_pid = true;
        } else if (a == L"--module") {
            if (!once.once(L"--module", error)) return fail(error, true);
            if (!take_value(args, i, "--module", module_name, error)) return fail(error, true);
            have_module = true;
        } else if (a == L"--all-modules") {
            all_modules = true;
        } else if (a == L"--all-regions") {
            all_regions = true;
        } else if (a == L"--file") {
            if (!once.once(L"--file", error)) return fail(error, true);
            if (!take_path_value(args, i, "--file", file_path, error)) return fail(error, true);
        } else if (a == L"--pattern") {
            if (!once.once(L"--pattern", error)) return fail(error, true);
            if (!take_value(args, i, "--pattern", pattern_text, error)) return fail(error, true);
            have_pattern_text = true;
        } else if (a == L"--pattern-file") {
            if (!once.once(L"--pattern-file", error)) return fail(error, true);
            if (!take_path_value(args, i, "--pattern-file", pattern_file, error)) {
                return fail(error, true);
            }
            have_pattern_file = true;
        } else if (a == L"--json") {
            if (!once.once(L"--json", error)) return fail(error, true);
            if (!take_path_value(args, i, "--json", json_path, error)) return fail(error, true);
        } else if (a == L"--max-results") {
            if (!once.once(L"--max-results", error)) return fail(error, true);
            std::wstring value;
            if (!take_value(args, i, "--max-results", value, error)) return fail(error, true);
            if (!parse_size_arg(value, "--max-results", 1, 1000000, max_results, error)) {
                return fail(error, true);
            }
        } else {
            return fail("unknown option or argument '" + wide_to_utf8(a) + "' for scan", true);
        }
    }

    const bool scan_file_mode = !file_path.empty();
    if (have_pattern_text && have_pattern_file) {
        return fail("use either --pattern or --pattern-file, not both", true);
    }
    if (!have_pattern_text && !have_pattern_file) {
        return fail("scan requires --pattern TEXT or --pattern-file PATH", true);
    }
    if (!json_path.empty()) {
        if (scan_file_mode && same_path(json_path, file_path)) {
            return fail("--json must not overwrite the scanned --file");
        }
        if (have_pattern_file && same_path(json_path, pattern_file)) {
            return fail("--json must not overwrite the --pattern-file");
        }
    }
    PatternSource source;
    if (have_pattern_text) {
        if (!load_pattern_text(pattern_text, source, error)) return fail(error, true);
    } else {
        if (!load_pattern_file(pattern_file, source, error)) return fail(error);
    }

    ScanOptions options;
    options.max_results = max_results;

    if (scan_file_mode) {
        if (have_pid || have_module || all_modules || all_regions) {
            return fail("--file cannot be combined with --pid/--module/--all-modules/--all-regions",
                        true);
        }
        ScanResult result = scan_file(file_path, source.pattern, options);
        if (!result.error.empty()) return fail(result.error);
        const std::string file_utf8 = wide_to_utf8(file_path);

        JsonReport report;
        report.target_type = "file";
        report.target_description = "file " + file_utf8;
        report.file = file_utf8;
        report.has_pattern = true;
        report.pattern = source.canonical;
        report.unique = result.unique;
        report.total_matches = result.total_matches;
        report.truncated = result.truncated;
        report.complete = result.complete;
        report.matches = result.matches;
        report.warnings = result.warnings;
        if (!json_path.empty()) {
            if (!write_json_report(json_path, report, error)) return fail(error);
        }

        out_line("Target:   file " + file_utf8);
        out_line("Pattern:  " + source.canonical);
        out_line("Matches:  " + std::to_string(result.total_matches) +
                 " (unique: " + bool_word(result.unique) + ", complete: " +
                 bool_word(result.complete) + ", bytes scanned: " +
                 format_hex(result.bytes_scanned) + ")");
        if (result.matches.empty()) {
            out_line("No matches.");
        } else {
            print_matches(result.matches, true);
            if (result.truncated) {
                out_line("Showing first " + std::to_string(result.matches.size()) + " of " +
                         std::to_string(result.total_matches) +
                         " matches (limit --max-results " + std::to_string(max_results) + ")");
            }
        }
        print_warnings(result.warnings);
        return 0;
    }

    if (!have_pid) {
        return fail("scan requires --pid PID with --module/--all-modules/--all-regions, or --file PATH",
                    true);
    }
    int selectors = (have_module ? 1 : 0) + (all_modules ? 1 : 0) + (all_regions ? 1 : 0);
    if (selectors > 1) {
        return fail("use only one of --module, --all-modules, --all-regions", true);
    }
    enum class Scope { Module, AllModules, AllRegions };
    Scope scope = Scope::AllModules;
    if (have_module) {
        scope = Scope::Module;
    } else if (all_regions) {
        scope = Scope::AllRegions;
    } else if (all_modules) {
        scope = Scope::AllModules;
    } else if (source.from_sig && !source.sig.module.empty()) {
        scope = Scope::Module;
        module_name = utf8_to_wide(source.sig.module);
    }

    std::optional<Process> process = Process::open(pid, error);
    if (!process) return fail(error);
    std::vector<ModuleInfo> modules;
    std::string module_error;
    const bool have_modules = process->modules(modules, module_error);
    if (!have_modules && scope == Scope::Module) return fail(module_error);

    ScanResult result;
    JsonReport report;
    report.has_pattern = true;
    report.pattern = source.canonical;
    report.has_pid = true;
    report.pid = pid;
    report.target_type = "process";

    if (scope == Scope::Module) {
        if (!have_modules) return fail(module_error);
        const ModuleInfo* mod = nullptr;
        if (!find_module_by_name(modules, module_name, mod, error)) return fail(error);
        result = scan_process_module(process->handle(), *mod, source.pattern, options);
        if (!result.error.empty()) return fail(result.error);
        report.target_type = "module";
        report.target_description = "PID " + std::to_string(pid) + " module " +
                                    wide_to_utf8(mod->name) + " base=" + format_hex(mod->base) +
                                    " size=" + format_hex(mod->size);
        report.has_module = true;
        report.module = wide_to_utf8(mod->name);
        report.module_base = mod->base;
        report.module_size = mod->size;
        out_line("Target:   PID " + std::to_string(pid) + " module " + wide_to_utf8(mod->name) +
                 " (base " + format_hex(mod->base) + ", size " + format_hex(mod->size) + ")");
    } else if (scope == Scope::AllRegions) {
        std::vector<RegionInfo> all_regions_list;
        if (!process->regions(all_regions_list, error)) return fail(error);
        std::vector<RegionInfo> readable = readable_regions(all_regions_list);
        if (readable.empty()) return fail("no readable committed regions found in PID " + std::to_string(pid));
        result = scan_process_regions(process->handle(), readable, modules, source.pattern, options);
        if (!result.error.empty()) return fail(result.error);
        if (!have_modules) {
            result.warnings.insert(result.warnings.begin(), "module list unavailable: " + module_error);
        }
        report.target_description = "PID " + std::to_string(pid) + " all readable regions (" +
                                    std::to_string(readable.size()) + " region(s))";
        out_line("Target:   PID " + std::to_string(pid) + " all readable regions (" +
                 std::to_string(readable.size()) + " of " + std::to_string(all_regions_list.size()) +
                 " region(s))");
    } else {
        if (!have_modules) return fail(module_error);
        if (modules.empty()) return fail("process has no modules to scan");
        for (const auto& mod : modules) {
            const size_t remaining = max_results > result.matches.size()
                                         ? max_results - result.matches.size()
                                         : 0;
            ScanOptions per = options;
            per.max_results = remaining;
            ScanResult one = scan_process_module(process->handle(), mod, source.pattern, per);
            if (!one.error.empty()) {
                result.warnings.push_back("module " + wide_to_utf8(mod.name) + ": " + one.error);
                result.complete = false;
                continue;
            }
            result.total_matches += one.total_matches;
            result.bytes_scanned += one.bytes_scanned;
            result.complete = result.complete && one.complete;
            if (!one.cancelled) {
                result.matches.insert(result.matches.end(), one.matches.begin(), one.matches.end());
            } else {
                result.cancelled = true;
                result.complete = false;
            }
            result.warnings.insert(result.warnings.end(), one.warnings.begin(), one.warnings.end());
        }
        result.unique = result.complete && !result.cancelled && result.total_matches == 1;
        result.truncated = result.total_matches > result.matches.size();
        report.target_description = "PID " + std::to_string(pid) + " all modules (" +
                                    std::to_string(modules.size()) + " module(s))";
        out_line("Target:   PID " + std::to_string(pid) + " all modules (" +
                 std::to_string(modules.size()) + " module(s))");
    }

    report.unique = result.unique;
    report.total_matches = result.total_matches;
    report.truncated = result.truncated;
    report.complete = result.complete;
    report.matches = result.matches;
    report.warnings = result.warnings;
    if (!json_path.empty()) {
        if (!write_json_report(json_path, report, error)) return fail(error);
    }

    out_line("Pattern:  " + source.canonical);
    out_line("Matches:  " + std::to_string(result.total_matches) +
             " (unique: " + bool_word(result.unique) + ", complete: " +
             bool_word(result.complete) + ", bytes scanned: " + format_hex(result.bytes_scanned) + ")");
    if (result.matches.empty()) {
        out_line("No matches.");
    } else {
        print_matches(result.matches, false);
        if (result.total_matches > result.matches.size()) {
            out_line("Showing first " + std::to_string(result.matches.size()) + " of " +
                     std::to_string(result.total_matches) + " matches (limit --max-results " +
                     std::to_string(max_results) + ")");
        }
    }
    print_warnings(result.warnings);
    return 0;
}

// --------------------------------------------------------------------------
// gen
// --------------------------------------------------------------------------

int cmd_gen(const std::vector<std::wstring>& args) {
    if (args.size() == 2 && (args[1] == L"--help" || args[1] == L"-h")) {
        print_gen_help();
        return 0;
    }

    uint32_t pid = 0;
    bool have_pid = false;
    std::wstring address_text;
    bool have_address = false;
    std::wstring module_name;
    bool have_module = false;
    std::wstring rva_text;
    bool have_rva = false;
    bool all_regions_scope = false;
    bool wildcard_abs = false;
    bool verify_flag = false;
    std::wstring name_text;
    std::wstring comment_text;
    std::wstring json_path;
    std::wstring sig_path;
    std::vector<std::wstring> mask_texts;
    size_t instructions = 8;
    size_t max_bytes = 64;
    size_t context_bytes = 0;
    size_t max_results = kDefaultMaxResults;
    std::string error;
    OptionGuard once;

    for (size_t i = 1; i < args.size(); ++i) {
        const std::wstring& a = args[i];
        std::wstring value;
        if (a == L"--pid") {
            if (!once.once(L"--pid", error)) return fail(error, true);
            if (!take_value(args, i, "--pid", value, error)) return fail(error, true);
            if (!parse_pid_arg(value, pid, error)) return fail(error, true);
            have_pid = true;
        } else if (a == L"--address") {
            if (!once.once(L"--address", error)) return fail(error, true);
            if (!take_value(args, i, "--address", address_text, error)) return fail(error, true);
            have_address = true;
        } else if (a == L"--module") {
            if (!once.once(L"--module", error)) return fail(error, true);
            if (!take_value(args, i, "--module", module_name, error)) return fail(error, true);
            have_module = true;
        } else if (a == L"--rva") {
            if (!once.once(L"--rva", error)) return fail(error, true);
            if (!take_value(args, i, "--rva", rva_text, error)) return fail(error, true);
            have_rva = true;
        } else if (a == L"--all-regions") {
            all_regions_scope = true;
        } else if (a == L"--instructions") {
            if (!once.once(L"--instructions", error)) return fail(error, true);
            if (!take_value(args, i, "--instructions", value, error)) return fail(error, true);
            if (!parse_size_arg(value, "--instructions", 1, 512, instructions, error)) {
                return fail(error, true);
            }
        } else if (a == L"--max-bytes") {
            if (!once.once(L"--max-bytes", error)) return fail(error, true);
            if (!take_value(args, i, "--max-bytes", value, error)) return fail(error, true);
            if (!parse_size_arg(value, "--max-bytes", 1, 128, max_bytes, error)) {
                return fail(error, true);
            }
        } else if (a == L"--context") {
            if (!once.once(L"--context", error)) return fail(error, true);
            if (!take_value(args, i, "--context", value, error)) return fail(error, true);
            if (!parse_size_arg(value, "--context", 0, 127, context_bytes, error)) {
                return fail(error, true);
            }
        } else if (a == L"--wildcard-abs") {
            wildcard_abs = true;
        } else if (a == L"--mask") {
            if (!take_value(args, i, "--mask", value, error)) return fail(error, true);
            mask_texts.push_back(value);
        } else if (a == L"--verify") {
            verify_flag = true;
        } else if (a == L"--name") {
            if (!once.once(L"--name", error)) return fail(error, true);
            if (!take_value(args, i, "--name", name_text, error)) return fail(error, true);
        } else if (a == L"--comment") {
            if (!once.once(L"--comment", error)) return fail(error, true);
            if (!take_value(args, i, "--comment", comment_text, error)) return fail(error, true);
        } else if (a == L"--json") {
            if (!once.once(L"--json", error)) return fail(error, true);
            if (!take_path_value(args, i, "--json", json_path, error)) return fail(error, true);
        } else if (a == L"--sig") {
            if (!once.once(L"--sig", error)) return fail(error, true);
            if (!take_path_value(args, i, "--sig", sig_path, error)) return fail(error, true);
        } else if (a == L"--max-results") {
            if (!once.once(L"--max-results", error)) return fail(error, true);
            if (!take_value(args, i, "--max-results", value, error)) return fail(error, true);
            if (!parse_size_arg(value, "--max-results", 1, 1000000, max_results, error)) {
                return fail(error, true);
            }
        } else {
            return fail("unknown option or argument '" + wide_to_utf8(a) + "' for gen", true);
        }
    }

    if (!have_pid) return fail("gen requires --pid PID", true);
    if (have_address && have_rva) return fail("use either --address or --rva, not both", true);
    if (!have_address && !have_rva) return fail("gen requires --address VA or --module NAME --rva RVA", true);
    if (have_rva && !have_module) return fail("--rva requires --module NAME", true);
    if (have_module && all_regions_scope) {
        return fail("--module cannot be combined with --all-regions", true);
    }
    if (context_bytes >= max_bytes) {
        return fail("--context must be smaller than --max-bytes", true);
    }
    if (!json_path.empty() && !sig_path.empty() && same_path(json_path, sig_path)) {
        return fail("--json and --sig must not point to the same file");
    }

    SignatureOptions sig_options;
    sig_options.instructions = instructions;
    sig_options.max_bytes = max_bytes;
    sig_options.context_bytes = context_bytes;
    sig_options.wildcard_abs = wildcard_abs;
    sig_options.all_regions = all_regions_scope;
    sig_options.scan.max_results = max_results;
    sig_options.name = wide_to_utf8(name_text);
    sig_options.comment = wide_to_utf8(comment_text);
    for (const auto& mask_wide : mask_texts) {
        const std::string mask_utf8 = wide_to_utf8(mask_wide);
        ManualMaskParseResult parsed = parse_manual_mask(mask_utf8);
        if (!parsed.ok) {
            return fail("invalid --mask \"" + mask_utf8 + "\": " + parsed.error, true);
        }
        sig_options.manual_masks.push_back(std::move(parsed.mask));
    }

    std::optional<Process> process = Process::open(pid, error);
    if (!process) return fail(error);
    std::vector<ModuleInfo> modules;
    if (!process->modules(modules, error)) return fail(error);

    uint64_t target_address = 0;
    std::wstring module_scope;
    if (have_rva) {
        uint64_t rva = 0;
        if (!parse_u64_option(rva_text, "--rva", rva, error)) return fail(error, true);
        const ModuleInfo* mod = nullptr;
        if (!find_module_by_name(modules, module_name, mod, error)) return fail(error);
        if (rva >= mod->size) {
            return fail("RVA " + format_hex(rva) + " is outside module '" + wide_to_utf8(mod->name) +
                        "' (size " + format_hex(mod->size) + ")");
        }
        target_address = mod->base + rva;
        module_scope = mod->name;
    } else {
        if (!parse_u64_option(address_text, "--address", target_address, error)) {
            return fail(error, true);
        }
        if (have_module) {
            const ModuleInfo* mod = nullptr;
            if (!find_module_by_name(modules, module_name, mod, error)) return fail(error);
            module_scope = mod->name;
        }
    }

    Signature signature;
    if (!generate_process_signature(*process, modules, target_address, module_scope, sig_options,
                                    signature, error, verify_flag)) {
        return fail(error);
    }

    if (signature.name.empty()) {
        if (signature.has_module) {
            signature.name = signature.module + "+" + format_hex(signature.rva);
        } else {
            signature.name = "sig_" + format_hex(signature.address);
        }
    }

    SigFile sig_file;
    sig_file.name = signature.name;
    sig_file.module = signature.module;
    sig_file.rva = signature.has_module ? signature.rva : 0;
    sig_file.pattern = signature.pattern;
    sig_file.comment = signature.comment;

    JsonReport report;
    report.target_type = (signature.has_module && !all_regions_scope) ? "module" : "process";
    report.target_description =
        "PID " + std::to_string(pid) +
        (all_regions_scope
             ? " all readable regions, pattern_start=" + format_hex(signature.address)
             : (signature.has_module
                    ? " module " + signature.module + " pattern_start=" +
                          format_hex(signature.address)
                    : " all readable regions, pattern_start=" + format_hex(signature.address)));
    report.has_pid = true;
    report.pid = pid;
    report.has_module = signature.has_module;
    report.module = signature.module;
    report.module_base = signature.module_base;
    report.module_size = signature.module_size;
    report.has_pattern = true;
    report.pattern = signature.pattern;
    report.unique = signature.unique;
    report.total_matches = signature.match_count;
    report.truncated = signature.match_count > signature.matches.size();
    report.complete = signature.complete;
    report.matches = signature.matches;
    report.warnings = signature.warnings;
    report.has_signature = true;
    report.signature = signature;

    if (!json_path.empty()) {
        if (!write_json_report(json_path, report, error)) return fail(error);
    }
    if (!sig_path.empty()) {
        if (!write_sig_file(sig_path, sig_file, error)) return fail(error);
    }

    out_line("PID:          " + std::to_string(pid));
    out_line("Address:      " + format_hex(signature.address) + "  (pattern start)");
    if (signature.target_address != signature.address) {
        out_line("Anchor:       " + format_hex(signature.target_address) +
                 "  (first decoded instruction)");
    }
    if (signature.has_module) {
        out_line("Module:       " + signature.module + " + " + format_hex(signature.rva) +
                 "  (module base " + format_hex(signature.module_base) + ", size " +
                 format_hex(signature.module_size) + ")");
        if (signature.target_rva != signature.rva) {
            out_line("Target RVA:   " + format_hex(signature.target_rva));
        }
    } else {
        out_line("Module:       (none)");
    }
    out_line("Pattern:      " + signature.pattern);
    out_line("Size:         " + std::to_string(signature.bytes_count) + " bytes, " +
             std::to_string(signature.instructions_count) + " instruction(s), " +
             std::to_string(signature.fixed_bytes) + " fixed, " +
             std::to_string(signature.wildcard_count) + " wildcard(s)" +
             (signature.nibble_wildcard_count != 0
                  ? ", " + std::to_string(signature.nibble_wildcard_count) + " nibble mask(s)"
                  : ""));
    out_line("Unique:       " + bool_word(signature.unique) + "  (matches: " +
             std::to_string(signature.match_count) + ", complete: " + bool_word(signature.complete) +
             ")");
    out_line("Quality:      " + signature.quality + " (score " + std::to_string(signature.score) +
             "/100)");
    if (verify_flag) {
        out_line("Verify:       explicit final verification completed, unique: " +
                 bool_word(signature.unique) + ", matches: " +
                 std::to_string(signature.match_count));
    }
    if (!signature.matches.empty()) {
        out_line("Matches:");
        print_matches(signature.matches, false);
    }
    if (!json_path.empty()) out_line("JSON report:  " + wide_to_utf8(json_path));
    if (!sig_path.empty()) out_line("Sig file:     " + wide_to_utf8(sig_path));
    print_warnings(signature.warnings);
    return 0;
}

// --------------------------------------------------------------------------
// verify
// --------------------------------------------------------------------------

int cmd_verify(const std::vector<std::wstring>& args) {
    if (args.size() == 2 && (args[1] == L"--help" || args[1] == L"-h")) {
        print_verify_help();
        return 0;
    }

    std::vector<std::wstring> files;
    std::vector<uint32_t> pids;
    std::wstring module_name;
    bool have_module = false;
    std::wstring pattern_text;
    bool have_pattern_text = false;
    std::wstring pattern_file;
    bool have_pattern_file = false;
    std::wstring json_path;
    size_t max_results = kDefaultMaxResults;
    std::string error;
    OptionGuard once;

    for (size_t i = 1; i < args.size(); ++i) {
        const std::wstring& a = args[i];
        std::wstring value;
        if (a == L"--file") {
            if (!take_path_value(args, i, "--file", value, error)) return fail(error, true);
            files.push_back(value);
        } else if (a == L"--pid") {
            if (!take_value(args, i, "--pid", value, error)) return fail(error, true);
            uint32_t pid = 0;
            if (!parse_pid_arg(value, pid, error)) return fail(error, true);
            pids.push_back(pid);
        } else if (a == L"--module") {
            if (!once.once(L"--module", error)) return fail(error, true);
            if (!take_value(args, i, "--module", module_name, error)) return fail(error, true);
            have_module = true;
        } else if (a == L"--pattern") {
            if (!once.once(L"--pattern", error)) return fail(error, true);
            if (!take_value(args, i, "--pattern", pattern_text, error)) return fail(error, true);
            have_pattern_text = true;
        } else if (a == L"--pattern-file") {
            if (!once.once(L"--pattern-file", error)) return fail(error, true);
            if (!take_path_value(args, i, "--pattern-file", pattern_file, error)) {
                return fail(error, true);
            }
            have_pattern_file = true;
        } else if (a == L"--json") {
            if (!once.once(L"--json", error)) return fail(error, true);
            if (!take_path_value(args, i, "--json", json_path, error)) return fail(error, true);
        } else if (a == L"--max-results") {
            if (!once.once(L"--max-results", error)) return fail(error, true);
            if (!take_value(args, i, "--max-results", value, error)) return fail(error, true);
            if (!parse_size_arg(value, "--max-results", 1, 1000000, max_results, error)) {
                return fail(error, true);
            }
        } else {
            return fail("unknown option or argument '" + wide_to_utf8(a) + "' for verify", true);
        }
    }

    if (files.empty() && pids.empty()) {
        return fail("verify requires at least one --file PATH or --pid PID target", true);
    }
    if (have_module && pids.empty()) {
        return fail("--module can only be used with --pid targets", true);
    }
    if (have_pattern_text && have_pattern_file) {
        return fail("use either --pattern or --pattern-file, not both", true);
    }
    if (!have_pattern_text && !have_pattern_file) {
        return fail("verify requires --pattern TEXT or --pattern-file PATH", true);
    }
    if (!json_path.empty()) {
        if (have_pattern_file && same_path(json_path, pattern_file)) {
            return fail("--json must not overwrite the --pattern-file");
        }
        for (const auto& file : files) {
            if (same_path(json_path, file)) {
                return fail("--json must not overwrite a --file target");
            }
        }
    }
    PatternSource source;
    if (have_pattern_text) {
        if (!load_pattern_text(pattern_text, source, error)) return fail(error, true);
    } else {
        if (!load_pattern_file(pattern_file, source, error)) return fail(error);
    }

    ScanOptions options;
    options.max_results = max_results;

    std::vector<JsonVerifyResult> results;
    results.reserve(files.size() + pids.size());

    for (const auto& file : files) {
        JsonVerifyResult item;
        item.target_type = "file";
        item.file = wide_to_utf8(file);
        item.description = "file " + item.file;
        item.pattern = source.canonical;
        item.scan = scan_file(file, source.pattern, options);
        item.ok = item.scan.error.empty();
        item.error = item.scan.error;
        results.push_back(std::move(item));
    }

    for (uint32_t pid : pids) {
        JsonVerifyResult item;
        item.has_pid = true;
        item.pid = pid;
        item.target_type = have_module ? "module" : "process";
        item.module = have_module ? wide_to_utf8(module_name) : "";
        item.description = "PID " + std::to_string(pid) +
                           (have_module ? " module " + wide_to_utf8(module_name)
                                        : " all readable regions");
        item.pattern = source.canonical;

        std::string open_error;
        std::optional<Process> process = Process::open(pid, open_error);
        if (!process) {
            item.ok = false;
            item.error = open_error;
            results.push_back(std::move(item));
            continue;
        }
        std::vector<ModuleInfo> modules;
        std::string module_error;
        const bool have_modules = process->modules(modules, module_error);
        if (have_module) {
            if (!have_modules) {
                item.ok = false;
                item.error = module_error;
            } else {
                const ModuleInfo* mod = nullptr;
                std::string find_error;
                if (!find_module_by_name(modules, module_name, mod, find_error)) {
                    item.ok = false;
                    item.error = find_error;
                } else {
                    item.module = wide_to_utf8(mod->name);
                    item.scan = scan_process_module(process->handle(), *mod, source.pattern, options);
                    item.ok = item.scan.error.empty();
                    item.error = item.scan.error;
                }
            }
        } else {
            std::vector<RegionInfo> all_regions;
            std::string region_error;
            if (!process->regions(all_regions, region_error)) {
                item.ok = false;
                item.error = region_error;
            } else {
                std::vector<RegionInfo> readable = readable_regions(all_regions);
                if (readable.empty()) {
                    item.ok = false;
                    item.error = "no readable committed regions found";
                } else {
                    item.scan = scan_process_regions(process->handle(), readable, modules,
                                                     source.pattern, options);
                    if (!have_modules) {
                        item.scan.warnings.insert(item.scan.warnings.begin(),
                                                  "module list unavailable: " + module_error);
                    }
                    item.ok = item.scan.error.empty();
                    item.error = item.scan.error;
                }
            }
        }
        results.push_back(std::move(item));
    }

    // A target with a fatal error was not scanned at all; make that explicit in
    // the JSON representation as well.
    for (auto& item : results) {
        if (!item.ok) {
            item.scan.complete = false;
            item.scan.unique = false;
        }
    }

    size_t ok_unique = 0;
    size_t broken = 0;
    size_t not_unique = 0;
    size_t incomplete = 0;
    size_t errors = 0;

    out_line("Pattern: " + source.canonical);
    for (const auto& item : results) {
        if (!item.ok) {
            ++errors;
            err_line("[ERROR] " + item.description + ": " + item.error);
            for (const auto& w : item.scan.warnings) err_line("  warning: " + w);
            continue;
        }
        const ScanResult& scan = item.scan;
        std::string status;
        if (scan.unique) {
            status = "[OK]";
            ++ok_unique;
        } else if (scan.cancelled) {
            status = "[CANCELLED]";
            ++incomplete;
        } else if (!scan.complete) {
            status = scan.total_matches == 0 ? "[BROKEN/INCOMPLETE]" : "[INCOMPLETE]";
            ++incomplete;
        } else if (scan.total_matches == 0) {
            status = "[BROKEN]";
            ++broken;
        } else {
            status = "[NOT UNIQUE]";
            ++not_unique;
        }
        out_line(status + " " + item.description + ": " + std::to_string(scan.total_matches) +
                 " match(es), unique=" + bool_word(scan.unique) +
                 ", complete=" + bool_word(scan.complete));
        if (!scan.matches.empty()) {
            print_matches(scan.matches, item.target_type == "file");
            if (scan.truncated) {
                out_line("  Showing first " + std::to_string(scan.matches.size()) + " of " +
                         std::to_string(scan.total_matches) + " matches");
            }
        }
        for (const auto& w : scan.warnings) out_line("  warning: " + w);
    }
    out_line("Verify summary: " + std::to_string(results.size()) + " target(s), OK " +
             std::to_string(ok_unique) + ", broken " + std::to_string(broken) + ", not unique " +
             std::to_string(not_unique) + ", incomplete " + std::to_string(incomplete) +
             ", errors " + std::to_string(errors));

    const bool all_ok = errors == 0 && ok_unique == results.size();
    if (!json_path.empty()) {
        JsonReport report;
        report.target_type = "verify";
        report.target_description = "verify " + std::to_string(results.size()) + " target(s)";
        report.has_pattern = true;
        report.pattern = source.canonical;
        report.unique = all_ok;
        report.complete = errors == 0;
        report.results = results;
        for (const auto& item : results) {
            for (const auto& w : item.scan.warnings) {
                report.warnings.push_back(item.description + ": " + w);
            }
            if (!item.ok) report.complete = false;
            if (item.ok) {
                report.total_matches += item.scan.total_matches;
                if (item.scan.truncated) report.truncated = true;
                if (!item.scan.complete) report.complete = false;
                for (ScanMatch m : item.scan.matches) {
                    m.source = item.description;
                    report.matches.push_back(std::move(m));
                }
            }
        }
        if (report.total_matches > report.matches.size()) report.truncated = true;
        if (!write_json_report(json_path, report, error)) return fail(error);
    }
    return all_ok ? 0 : 2;
}

int run(int argc, wchar_t** argv) {
    std::ios::sync_with_stdio(false);
    SetConsoleOutputCP(CP_UTF8);

    std::vector<std::wstring> args;
    args.reserve(static_cast<size_t>(argc > 0 ? argc - 1 : 0));
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);

    if (args.empty()) {
        print_help();
        return 0;
    }
    const std::wstring& command = args[0];
    if (command == L"--help" || command == L"-h" || command == L"help") {
        if (args.size() == 2 && args[1] != L"--help" && args[1] != L"-h") {
            const std::wstring& sub = args[1];
            if (sub == L"scan") { print_scan_help(); return 0; }
            if (sub == L"gen") { print_gen_help(); return 0; }
            if (sub == L"verify") { print_verify_help(); return 0; }
        }
        print_help();
        return 0;
    }
    if (command == L"--version" || command == L"-V" || command == L"version") {
        out_line(std::string(kSigLabName) + " " + kSigLabVersion);
        return 0;
    }
    if (command == L"procs") return cmd_procs(args);
    if (command == L"modules") return cmd_modules(args);
    if (command == L"regions") return cmd_regions(args);
    if (command == L"scan") return cmd_scan(args);
    if (command == L"gen") return cmd_gen(args);
    if (command == L"verify") return cmd_verify(args);
    return fail("unknown command '" + wide_to_utf8(command) + "'", true);
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        return run(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "siglab: error: unexpected exception: " << e.what() << '\n';
        return 2;
    } catch (...) {
        std::cerr << "siglab: error: unexpected unknown exception\n";
        return 2;
    }
}
