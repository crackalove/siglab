#include "test_framework.hpp"

#include "siglab/sig_file.hpp"
#include "siglab/string_util.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

using namespace siglab;

namespace {

std::wstring temp_path(const wchar_t* suffix) {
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

bool write_raw_file(const std::wstring& path, std::string_view bytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written,
                              nullptr);
    CloseHandle(file);
    return ok && written == bytes.size();
}

bool contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

} // namespace

SL_TEST(sigfile_round_trip_preserves_wildcards) {
    SigFile s;
    s.name = "find_player";
    s.module = "game.exe";
    s.rva = 0x12345;
    s.pattern = "48 8B 05 ?? ?? ?? ?? 48 85 C0 4? ?F";
    s.comment = "line1\nline2\\tail";
    const std::string text = serialize_sig(s);
    SL_CHECK(text.rfind("SigLabSig v1\n", 0) == 0);
    SL_CHECK(contains(text, "name=find_player\n"));
    SL_CHECK(contains(text, "module=game.exe\n"));
    SL_CHECK(contains(text, "rva=0x12345\n"));
    SL_CHECK(contains(text, "pattern=48 8B 05 ?? ?? ?? ?? 48 85 C0 4? ?F\n"));
    SL_CHECK(contains(text, "comment=line1\\nline2\\\\tail\n"));

    SigFile parsed;
    std::string error;
    SL_CHECK_MSG(parse_sig(text, parsed, error), error);
    SL_EQ(parsed.name, s.name);
    SL_EQ(parsed.module, s.module);
    SL_EQ(parsed.rva, s.rva);
    SL_EQ(parsed.pattern, s.pattern);
    SL_EQ(parsed.comment, s.comment);
}

SL_TEST(sigfile_parse_variants_and_defaults) {
    SigFile s;
    std::string error;
    const std::string text =
        "\xEF\xBB\xBFSigLabSig v1\r\n"
        "# free-form line\r\n"
        "\r\n"
        "pattern=4? ?F\r\n"
        "rva=4660\r\n";
    SL_CHECK_MSG(parse_sig(text, s, error), error);
    SL_EQ(s.name, std::string("unnamed"));
    SL_EQ(s.module, std::string(""));
    SL_EQ(s.rva, uint64_t{4660});
    SL_EQ(s.pattern, std::string("4? ?F")); // canonical, nibble masks preserved
    SL_EQ(s.comment, std::string(""));

    const std::string compact =
        "SigLabSig v1\nname=n\nmodule=m.dll\nrva=0x10\npattern=488B05????????4885C0\n";
    SL_CHECK_MSG(parse_sig(compact, s, error), error);
    SL_EQ(s.name, std::string("n"));
    SL_EQ(s.pattern, std::string("48 8B 05 ?? ?? ?? ?? 48 85 C0"));
    SL_EQ(s.rva, uint64_t{0x10});
}

SL_TEST(sigfile_parse_errors) {
    SigFile s;
    std::string error;
    SL_FALSE(parse_sig("", s, error));
    SL_CHECK(contains(error, "header"));

    SL_FALSE(parse_sig("SigLabSig v2\npattern=90\n", s, error));
    SL_CHECK(contains(error, "line 1"));
    SL_CHECK(contains(error, "SigLabSig v1"));

    SL_FALSE(parse_sig("name=x\npattern=90\n", s, error));
    SL_CHECK(contains(error, "line 1"));

    SL_FALSE(parse_sig("SigLabSig v1\nname=x\n", s, error));
    SL_CHECK(contains(error, "pattern"));

    SL_FALSE(parse_sig("SigLabSig v1\npattern=4G\n", s, error));
    SL_CHECK(contains(error, "pattern"));
    SL_CHECK(contains(error, "position"));

    SL_FALSE(parse_sig("SigLabSig v1\npattern=90\nbogus=1\n", s, error));
    SL_CHECK(contains(error, "line 3"));
    SL_CHECK(contains(error, "bogus"));

    SL_FALSE(parse_sig("SigLabSig v1\npattern=90\nnot_a_pair\n", s, error));
    SL_CHECK(contains(error, "line 3"));
    SL_CHECK(contains(error, "key=value"));

    SL_FALSE(parse_sig("SigLabSig v1\npattern=90\nrva=xyz\n", s, error));
    SL_CHECK(contains(error, "line 3"));
    SL_CHECK(contains(error, "rva"));

    SL_FALSE(parse_sig("SigLabSig v1\npattern=90\ncomment=bad\\xescape\n", s, error));
    SL_CHECK(contains(error, "line 3"));
    SL_CHECK(contains(error, "escape"));

    SL_FALSE(parse_sig("SigLabSig v1\npattern=90\npattern=91\n", s, error));
    SL_CHECK(contains(error, "line 3"));
    SL_CHECK(contains(error, "duplicate"));

    // Header comparison is exact; surrounding whitespace is not accepted.
    SL_FALSE(parse_sig(" SigLabSig v1\npattern=90\n", s, error));
    SL_CHECK(contains(error, "header"));

    // Pattern parse errors report the field's line number.
    SL_FALSE(parse_sig("SigLabSig v1\nname=x\npattern=4G\n", s, error));
    SL_CHECK(contains(error, "line 3"));
    SL_CHECK(contains(error, "position"));
}

SL_TEST(sigfile_encoding_validation) {
    SigFile s;
    std::string error;
    const std::wstring utf8_path = temp_path(L"bad_utf8.sig");
    const std::string bad_utf8 = "SigLabSig v1\nname=\xFF\xFE\npattern=90\n";
    SL_TRUE(write_raw_file(utf8_path, bad_utf8));
    SL_FALSE(read_sig_file(utf8_path, s, error));
    SL_CHECK(contains(error, "UTF-8"));
    DeleteFileW(utf8_path.c_str());

    const std::wstring odd16_path = temp_path(L"odd16.sig");
    std::string odd16 = "\xFF\xFE";
    const std::string body = "SigLabSig v1\npattern=90\n";
    for (char c : body) {
        odd16.push_back(c);
        odd16.push_back('\0');
    }
    odd16.push_back('X'); // odd byte length
    SL_TRUE(write_raw_file(odd16_path, odd16));
    SL_FALSE(read_sig_file(odd16_path, s, error));
    SL_CHECK(contains(error, "UTF-16LE"));
    DeleteFileW(odd16_path.c_str());

    const std::wstring bad_surrogate_path = temp_path(L"bad_surrogate.sig");
    std::string bad_sur = "\xFF\xFE";
    bad_sur.push_back('\x00');
    bad_sur.push_back('\xD8'); // lone high surrogate
    SL_TRUE(write_raw_file(bad_surrogate_path, bad_sur));
    SL_FALSE(read_sig_file(bad_surrogate_path, s, error));
    SL_CHECK(contains(error, "UTF-16LE"));
    DeleteFileW(bad_surrogate_path.c_str());
}

SL_TEST(sigfile_disk_round_trip_and_missing_file) {
    const std::wstring path = temp_path(L"roundtrip.sig");
    SigFile in;
    in.name = "disk_test";
    in.module = "test.dll";
    in.rva = 0xABC;
    in.pattern = "E8 ?? ?? ?? ?? 48 85 C0";
    in.comment = "disk round trip";
    std::string error;
    SL_CHECK_MSG(write_sig_file(path, in, error), error);
    SigFile out;
    SL_CHECK_MSG(read_sig_file(path, out, error), error);
    SL_EQ(out.name, in.name);
    SL_EQ(out.module, in.module);
    SL_EQ(out.rva, in.rva);
    SL_EQ(out.pattern, in.pattern);
    SL_EQ(out.comment, in.comment);
    DeleteFileW(path.c_str());

    SL_FALSE(read_sig_file(path, out, error));
    SL_CHECK(contains(error, "cannot open"));
}

SL_TEST(json_validation_accepts_reports_and_rejects_broken_json) {
    std::string error;
    SL_TRUE(validate_json(R"({"a":1,"b":[true,false,null,"x\n\u0041"],"c":{"d":-1.5e+2}})", error));
    SL_FALSE(validate_json("", error));
    SL_FALSE(validate_json("{\"a\":1,}", error));
    SL_FALSE(validate_json("{a:1}", error));
    SL_FALSE(validate_json("{\"a\":01}", error));
    SL_FALSE(validate_json("{\"a\":\"unterminated}", error));
    SL_FALSE(validate_json("{\"a\":\"bad\\q\"}", error));
    SL_FALSE(validate_json("{\"a\":\"\\u12G4\"}", error));
    SL_FALSE(validate_json("[1,2,]", error));
    SL_FALSE(validate_json("{\"a\":1} trailing", error));
    SL_FALSE(validate_json("{\"a\":[1 2]}", error));
    SL_FALSE(validate_json("{\"a\":tru}", error));
    SL_FALSE(validate_json("{\"a\":1", error));

    JsonReport report;
    report.target_type = "module";
    report.target_description = "PID 1234 module game.exe";
    report.has_pid = true;
    report.pid = 1234;
    report.has_module = true;
    report.module = "game.exe";
    report.module_base = 0x7FF600000000ull;
    report.module_size = 0x200000;
    report.has_pattern = true;
    report.pattern = "48 8B 05 ?? ?? ?? ?? 48 85 C0";
    report.unique = true;
    report.total_matches = 1;
    report.complete = true;
    ScanMatch m;
    m.address = 0x7FF600012345ull;
    m.module = "game.exe";
    m.rva = 0x12345;
    m.module_size = 0x200000;
    report.matches.push_back(m);
    report.warnings.push_back("quote \" backslash \\ newline \n tab \t");
    report.warnings.push_back("second warning");

    const std::string json = serialize_json_report(report);
    error.clear();
    SL_CHECK_MSG(validate_json(json, error), error);
    SL_CHECK(contains(json, "\"tool\": \"SigLab\""));
    SL_CHECK(contains(json, std::string("\"version\": \"") + kSigLabVersion + "\""));
    SL_CHECK(contains(json, "\"type\": \"module\""));
    SL_CHECK(contains(json, "\"pid\": 1234"));
    SL_CHECK(contains(json, "\"pattern\": \"48 8B 05 ?? ?? ?? ?? 48 85 C0\""));
    SL_CHECK(contains(json, "\"unique\": true"));
    SL_CHECK(contains(json, "\"total_matches\": 1"));
    SL_CHECK(contains(json, "\"truncated\": false"));
    SL_CHECK(contains(json, "\"address\": \"0x7FF600012345\""));
    SL_CHECK(contains(json, "\"rva\": \"0x12345\""));
    SL_CHECK(contains(json, "\"module_size\": 2097152"));
    SL_CHECK(contains(json, "\"signature\": null"));
    SL_CHECK(contains(json, "\"warnings\": ["));
    SL_CHECK(contains(json, "quote \\\" backslash \\\\ newline \\n tab \\t"));
}

SL_TEST(json_report_with_signature_and_verify_results) {
    JsonReport report;
    report.target_type = "module";
    report.target_description = "PID 7 module game.exe";
    report.has_pid = true;
    report.pid = 7;
    report.has_module = true;
    report.module = "game.exe";
    report.module_base = 0x140000000ull;
    report.module_size = 0x10000;
    report.has_pattern = true;
    report.pattern = "48 8B 05 ?? ?? ?? ?? 48 85 C0";
    report.unique = true;
    report.total_matches = 1;
    report.complete = true;
    ScanMatch m;
    m.address = 0x140001234;
    m.module = "game.exe";
    m.rva = 0x1234;
    m.module_size = 0x10000;
    report.matches.push_back(m);

    Signature s;
    s.name = "sig_1";
    s.pattern = report.pattern;
    s.module = "game.exe";
    s.rva = 0x1234;
    s.address = 0x140001234;
    s.target_address = 0x140001234;
    s.module_base = 0x140000000ull;
    s.module_size = 0x10000;
    s.bytes_count = 10;
    s.wildcard_count = 4;
    s.fixed_bytes = 6;
    s.instructions_count = 2;
    s.unique = true;
    s.match_count = 1;
    s.score = 77;
    s.quality = "good";
    s.verified = true;
    s.expansion_bytes = {7, 10};
    s.warnings.push_back("a warning");
    report.has_signature = true;
    report.signature = s;
    report.warnings = s.warnings;

    const std::string json = serialize_json_report(report);
    std::string error;
    SL_CHECK_MSG(validate_json(json, error), error);
    SL_CHECK(contains(json, "\"signature\": {"));
    SL_CHECK(contains(json, "\"bytes\": 10"));
    SL_CHECK(contains(json, "\"wildcards\": 4"));
    SL_CHECK(contains(json, "\"instructions\": 2"));
    SL_CHECK(contains(json, "\"quality\": \"good\""));
    SL_CHECK(contains(json, "\"score\": 77"));
    SL_CHECK(contains(json, "\"rva\": \"0x1234\""));
    SL_CHECK(contains(json, "\"verified\": true"));

    // Verify report with per-target results and file offsets.
    JsonReport verify;
    verify.target_type = "verify";
    verify.target_description = "verify 2 target(s)";
    verify.has_pattern = true;
    verify.pattern = "DE AD BE EF";
    verify.unique = true;
    verify.complete = true;
    JsonVerifyResult r1;
    r1.target_type = "file";
    r1.description = "file v1.exe";
    r1.file = "v1.exe";
    r1.pattern = "DE AD BE EF";
    r1.ok = true;
    r1.scan.complete = true;
    r1.scan.unique = true;
    r1.scan.total_matches = 1;
    ScanMatch fm;
    fm.address = 0x200;
    fm.file_offset = 0x200;
    fm.has_file_offset = true;
    r1.scan.matches.push_back(fm);
    JsonVerifyResult r2 = r1;
    r2.description = "file v2.exe";
    r2.file = "v2.exe";
    r2.scan.unique = false;
    r2.scan.total_matches = 0;
    r2.scan.matches.clear();
    verify.results = {r1, r2};
    verify.total_matches = 1;
    const std::string vjson = serialize_json_report(verify);
    SL_CHECK_MSG(validate_json(vjson, error), error);
    SL_CHECK(contains(vjson, "\"results\": ["));
    SL_CHECK(contains(vjson, "\"file_offset\": \"0x200\""));
    SL_CHECK(contains(vjson, "\"file\": \"v2.exe\""));
    SL_CHECK(contains(vjson, "\"unique\": false"));
    SL_CHECK(contains(vjson, "\"status\": \"ok\""));
    SL_CHECK(contains(vjson, "\"status\": \"broken\""));
    SL_CHECK(contains(vjson, "\"truncated\": false"));

    // Failed target: ok=false, status=error, complete=false in JSON.
    JsonVerifyResult bad;
    bad.target_type = "file";
    bad.description = "file missing.exe";
    bad.file = "missing.exe";
    bad.pattern = "DE AD BE EF";
    bad.ok = false;
    bad.error = "cannot open";
    bad.scan.complete = false;
    verify.results.push_back(bad);
    const std::string bad_json = serialize_json_report(verify);
    SL_CHECK_MSG(validate_json(bad_json, error), error);
    SL_CHECK(contains(bad_json, "\"status\": \"error\""));
    SL_CHECK(contains(bad_json, "\"ok\": false"));

    // Invalid UTF-8 in a warning is replaced with \ufffd so JSON stays valid.
    JsonReport enc;
    enc.target_type = "file";
    enc.target_description = "file x";
    enc.complete = true;
    enc.warnings.push_back(std::string("bad \xFF\xFE bytes"));
    const std::string enc_json = serialize_json_report(enc);
    SL_CHECK_MSG(validate_json(enc_json, error), error);
    SL_CHECK(contains(enc_json, "\\ufffd"));
}

SL_TEST(json_report_extras_and_disk_write) {
    JsonReport report;
    report.target_type = "regions";
    report.target_description = "regions of PID 1";
    report.has_pid = true;
    report.pid = 1;
    report.complete = true;
    JsonRegionEntry re;
    re.base = 0x1000;
    re.size = 0x2000;
    re.state = "COMMIT";
    re.protect = "RW";
    re.protect_value = PAGE_READWRITE;
    re.type = "PRIVATE";
    re.readable = true;
    report.regions.push_back(re);
    const std::string json = serialize_json_report(report);
    std::string error;
    SL_CHECK_MSG(validate_json(json, error), error);
    SL_CHECK(contains(json, "\"regions\": ["));
    SL_CHECK(contains(json, "\"protect_value\": 4"));
    SL_CHECK(contains(json, "\"readable\": true"));
    SL_CHECK(contains(json, "\"pattern\": null"));

    const std::wstring path = temp_path(L"report.json");
    SL_CHECK_MSG(write_json_report(path, report, error), error);
    std::string disk;
    SL_CHECK_MSG(read_text_file(path, disk, error), error);
    SL_EQ(disk, json);
    SL_TRUE(validate_json(disk, error));
    DeleteFileW(path.c_str());

    // Writing into a non-existent directory must fail cleanly.
    const std::wstring bad = temp_path(L"no_such_dir\\report.json");
    SL_FALSE(write_json_report(bad, report, error));
    SL_CHECK(contains(error, "cannot create"));

    // A failed replacement must leave the previous file intact.
    const std::wstring keep = temp_path(L"atomic.json");
    SL_CHECK_MSG(write_json_report(keep, report, error), error);
    std::string before;
    SL_CHECK_MSG(read_text_file(keep, before, error), error);
    HANDLE lock = CreateFileW(keep.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    SL_TRUE(lock != INVALID_HANDLE_VALUE);
    JsonReport other = report;
    other.target_description = "changed";
    const bool replaced_while_locked = write_json_report(keep, other, error);
    if (lock != INVALID_HANDLE_VALUE) CloseHandle(lock);
    std::string after;
    SL_CHECK_MSG(read_text_file(keep, after, error), error);
    SL_FALSE(replaced_while_locked);
    SL_EQ(after, before);
    DeleteFileW(keep.c_str());
}
