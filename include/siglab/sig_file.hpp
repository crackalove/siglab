#pragma once

#include "siglab/process.hpp"
#include "siglab/scanner.hpp"
#include "siglab/signature.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace siglab {

// SigLabSig v1 is a small human-readable text format. It is intentionally NOT
// the binary IDA .sig format.
struct SigFile {
    std::string name = "unnamed";
    std::string module;
    uint64_t rva = 0;
    std::string pattern;
    std::string comment;
};

std::string serialize_sig(const SigFile& sig);
bool parse_sig(std::string_view text, SigFile& out, std::string& error);
bool read_sig_file(const std::wstring& path, SigFile& out, std::string& error);
bool write_sig_file(const std::wstring& path, const SigFile& sig, std::string& error);

struct JsonProcessEntry {
    uint32_t pid = 0;
    std::string arch;
    std::string name;
    std::string path;
};

struct JsonModuleEntry {
    std::string name;
    std::string path;
    uint64_t base = 0;
    uint64_t size = 0;
};

struct JsonRegionEntry {
    uint64_t base = 0;
    uint64_t size = 0;
    std::string state;
    std::string protect;
    DWORD protect_value = 0;
    std::string type;
    bool readable = false;
};

struct JsonVerifyResult {
    std::string target_type = "file";
    std::string description;
    std::string file;
    bool has_pid = false;
    uint32_t pid = 0;
    std::string module;
    std::string pattern;
    bool ok = true;
    std::string error;
    ScanResult scan;
};

struct JsonReport {
    std::string target_type = "none";
    std::string target_description;
    bool has_pid = false;
    uint32_t pid = 0;
    bool has_module = false;
    std::string module;
    uint64_t module_base = 0;
    uint64_t module_size = 0;
    std::string file;

    bool has_pattern = false;
    std::string pattern;
    bool unique = false;
    uint64_t total_matches = 0;
    bool truncated = false;
    bool complete = true;
    std::vector<ScanMatch> matches;
    std::vector<std::string> warnings;

    bool has_signature = false;
    Signature signature;

    std::vector<JsonVerifyResult> results;
    std::vector<JsonProcessEntry> processes;
    std::vector<JsonModuleEntry> modules;
    std::vector<JsonRegionEntry> regions;
};

// Serializes the JSON report described in README.md. Addresses and RVAs are
// uppercase 0x-prefixed strings; counts are JSON numbers.
std::string serialize_json_report(const JsonReport& report);
bool write_json_report(const std::wstring& path, const JsonReport& report, std::string& error);

// Strict syntax validator used by the test suite.
bool validate_json(std::string_view text, std::string& error);

} // namespace siglab
