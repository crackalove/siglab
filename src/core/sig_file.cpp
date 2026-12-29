#include "siglab/sig_file.hpp"

#include "siglab/string_util.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <string>

namespace siglab {

namespace {

std::string sig_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 4);
    for (char c : text) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

bool sig_unescape(std::string_view text, std::string& out) {
    out.clear();
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c != '\\') {
            out.push_back(c);
            continue;
        }
        if (i + 1 >= text.size()) return false;
        const char next = text[++i];
        switch (next) {
        case '\\': out.push_back('\\'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        default: return false;
        }
    }
    return true;
}

std::string json_string(std::string_view text) {
    return "\"" + json_escape(text) + "\"";
}

std::string json_bool(bool value) {
    return value ? "true" : "false";
}

std::string json_u64(uint64_t value) {
    return std::to_string(value);
}

std::string json_hex(uint64_t value) {
    return json_string(format_hex(value));
}

std::string indent(size_t level) {
    return std::string(level * 2, ' ');
}

void append_match_lines(std::string& out, const ScanMatch& match, size_t level) {
    const std::string pad = indent(level);
    out += pad + "{\n";
    out += pad + "  \"address\": " + json_hex(match.address) + ",\n";
    out += pad + "  \"module\": " + json_string(match.module) + ",\n";
    out += pad + "  \"rva\": " + json_hex(match.rva) + ",\n";
    out += pad + "  \"module_size\": " + json_u64(match.module_size);
    if (match.has_file_offset) {
        out += ",\n" + pad + "  \"file_offset\": " + json_hex(match.file_offset);
    }
    if (!match.source.empty()) {
        out += ",\n" + pad + "  \"source\": " + json_string(match.source);
    }
    out += "\n" + pad + "}";
}

void append_matches_array(std::string& out, const std::vector<ScanMatch>& matches, size_t level) {
    if (matches.empty()) {
        out += "[]";
        return;
    }
    out += "[\n";
    for (size_t i = 0; i < matches.size(); ++i) {
        append_match_lines(out, matches[i], level + 1);
        if (i + 1 != matches.size()) out += ",";
        out += "\n";
    }
    out += indent(level) + "]";
}

void append_warnings_array(std::string& out, const std::vector<std::string>& warnings, size_t level) {
    if (warnings.empty()) {
        out += "[]";
        return;
    }
    out += "[\n";
    for (size_t i = 0; i < warnings.size(); ++i) {
        out += indent(level + 1) + json_string(warnings[i]);
        if (i + 1 != warnings.size()) out += ",";
        out += "\n";
    }
    out += indent(level) + "]";
}

void append_target(std::string& out, const JsonReport& report, size_t level) {
    const std::string pad = indent(level);
    const std::string ip = indent(level + 1);
    out += pad + "\"target\": {\n";
    out += ip + "\"type\": " + json_string(report.target_type) + ",\n";
    out += ip + "\"description\": " + json_string(report.target_description);
    if (report.has_pid) {
        out += ",\n" + ip + "\"pid\": " + json_u64(report.pid);
    }
    if (report.has_module) {
        out += ",\n" + ip + "\"module\": " + json_string(report.module);
        out += ",\n" + ip + "\"module_base\": " + json_hex(report.module_base);
        out += ",\n" + ip + "\"module_size\": " + json_u64(report.module_size);
    }
    if (!report.file.empty()) {
        out += ",\n" + ip + "\"file\": " + json_string(report.file);
    }
    out += "\n" + pad + "}";
}

void append_signature(std::string& out, const Signature& sig, size_t level) {
    const std::string pad = indent(level);
    const std::string ip = indent(level + 1);
    out += pad + "\"signature\": {\n";
    out += ip + "\"name\": " + json_string(sig.name) + ",\n";
    out += ip + "\"pattern\": " + json_string(sig.pattern) + ",\n";
    out += ip + "\"bytes\": " + json_u64(sig.bytes_count) + ",\n";
    out += ip + "\"wildcards\": " + json_u64(sig.wildcard_count) + ",\n";
    out += ip + "\"fixed_bytes\": " + json_u64(sig.fixed_bytes) + ",\n";
    out += ip + "\"nibble_wildcards\": " + json_u64(sig.nibble_wildcard_count) + ",\n";
    out += ip + "\"instructions\": " + json_u64(sig.instructions_count) + ",\n";
    out += ip + "\"module\": " + json_string(sig.module) + ",\n";
    out += ip + "\"module_base\": " + json_hex(sig.module_base) + ",\n";
    out += ip + "\"module_size\": " + json_u64(sig.module_size) + ",\n";
    out += ip + "\"rva\": " + json_hex(sig.rva) + ",\n";
    out += ip + "\"address\": " + json_hex(sig.address) + ",\n";
    out += ip + "\"target_address\": " + json_hex(sig.target_address) + ",\n";
    out += ip + "\"target_rva\": " + json_hex(sig.target_rva) + ",\n";
    out += ip + "\"unique\": " + json_bool(sig.unique) + ",\n";
    out += ip + "\"complete\": " + json_bool(sig.complete) + ",\n";
    out += ip + "\"matches\": " + json_u64(sig.match_count) + ",\n";
    out += ip + "\"quality\": " + json_string(sig.quality) + ",\n";
    out += ip + "\"score\": " + json_u64(static_cast<uint64_t>(sig.score)) + ",\n";
    out += ip + "\"verified\": " + json_bool(sig.verified) + ",\n";
    out += ip + "\"expansion_bytes\": [";
    for (size_t i = 0; i < sig.expansion_bytes.size(); ++i) {
        if (i != 0) out += ", ";
        out += json_u64(sig.expansion_bytes[i]);
    }
    out += "]\n";
    out += pad + "}";
}

// Mirrors the CLI/GUI status classification. JSON `ok` is true only for an
// unambiguous [OK] target (unique, complete, no fatal error).
std::string verify_status_text(const JsonVerifyResult& item) {
    if (!item.ok) return "error";
    const ScanResult& scan = item.scan;
    if (scan.unique) return "ok";
    if (scan.cancelled) return "cancelled";
    if (!scan.complete) return scan.total_matches == 0 ? "broken_incomplete" : "incomplete";
    if (scan.total_matches == 0) return "broken";
    return "not_unique";
}

std::string make_verify_result_json(const JsonVerifyResult& item, size_t level) {
    std::string out;
    const std::string pad = indent(level);
    const std::string ip = indent(level + 1);
    const std::string status = verify_status_text(item);
    out += pad + "{\n";
    out += ip + "\"target\": {\n";
    out += ip + "  \"type\": " + json_string(item.target_type) + ",\n";
    out += ip + "  \"description\": " + json_string(item.description);
    if (item.has_pid) out += ",\n" + ip + "  \"pid\": " + json_u64(item.pid);
    if (!item.module.empty()) out += ",\n" + ip + "  \"module\": " + json_string(item.module);
    if (!item.file.empty()) out += ",\n" + ip + "  \"file\": " + json_string(item.file);
    out += "\n" + ip + "},\n";
    out += ip + "\"pattern\": " + json_string(item.pattern) + ",\n";
    out += ip + "\"ok\": " + json_bool(status == "ok") + ",\n";
    out += ip + "\"status\": " + json_string(status) + ",\n";
    if (!item.error.empty()) out += ip + "\"error\": " + json_string(item.error) + ",\n";
    out += ip + "\"unique\": " + json_bool(item.scan.unique) + ",\n";
    out += ip + "\"complete\": " + json_bool(item.ok && item.scan.complete) + ",\n";
    out += ip + "\"truncated\": " + json_bool(item.scan.truncated) + ",\n";
    out += ip + "\"total_matches\": " + json_u64(item.scan.total_matches) + ",\n";
    out += ip + "\"matches\": ";
    append_matches_array(out, item.scan.matches, level + 1);
    out += ",\n" + ip + "\"warnings\": ";
    append_warnings_array(out, item.scan.warnings, level + 1);
    out += "\n" + pad + "}";
    return out;
}

// ------------------------- JSON syntax validator -------------------------

class JsonValidator {
public:
    explicit JsonValidator(std::string_view text) : text_(text) {}

    bool validate(std::string& error) {
        skip_ws();
        if (!parse_value(0)) {
            error = error_;
            return false;
        }
        skip_ws();
        if (pos_ != text_.size()) {
            error = make_error("unexpected trailing characters");
            return false;
        }
        return true;
    }

private:
    std::string_view text_;
    size_t pos_ = 0;
    std::string error_;

    std::string make_error(const std::string& message) const {
        return "JSON error at byte " + std::to_string(pos_) + ": " + message;
    }
    bool fail(const std::string& message) {
        if (error_.empty()) error_ = make_error(message);
        return false;
    }
    void skip_ws() {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }
    bool parse_value(size_t depth) {
        if (depth > 256) return fail("nesting is too deep");
        skip_ws();
        if (pos_ >= text_.size()) return fail("unexpected end of input");
        const char c = text_[pos_];
        if (c == '{') return parse_object(depth);
        if (c == '[') return parse_array(depth);
        if (c == '"') return parse_string();
        if (c == 't') return parse_literal("true");
        if (c == 'f') return parse_literal("false");
        if (c == 'n') return parse_literal("null");
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        return fail("unexpected character");
    }
    bool parse_literal(std::string_view literal) {
        if (text_.substr(pos_, literal.size()) != literal) return fail("invalid literal");
        pos_ += literal.size();
        return true;
    }
    bool parse_string() {
        if (pos_ >= text_.size() || text_[pos_] != '"') return fail("expected string");
        ++pos_;
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') return true;
            if (c < 0x20) return fail("unescaped control character in string");
            if (c == '\\') {
                if (pos_ >= text_.size()) return fail("unterminated escape sequence");
                const char esc = text_[pos_++];
                switch (esc) {
                case '"': case '\\': case '/': case 'b': case 'f': case 'n': case 'r': case 't':
                    break;
                case 'u': {
                    if (pos_ + 4 > text_.size()) return fail("short \\u escape");
                    for (int i = 0; i < 4; ++i) {
                        const char h = text_[pos_ + static_cast<size_t>(i)];
                        const bool hex = (h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') ||
                                         (h >= 'A' && h <= 'F');
                        if (!hex) return fail("invalid \\u escape");
                    }
                    pos_ += 4;
                    break;
                }
                default: return fail("invalid escape sequence");
                }
            }
        }
        return fail("unterminated string");
    }
    bool parse_number() {
        if (text_[pos_] == '-') ++pos_;
        if (pos_ >= text_.size()) return fail("invalid number");
        if (text_[pos_] == '0') {
            ++pos_;
            if (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
                return fail("leading zero in number");
            }
        } else if (text_[pos_] >= '1' && text_[pos_] <= '9') {
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        } else {
            return fail("invalid number");
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
                return fail("invalid number fraction");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') {
                return fail("invalid number exponent");
            }
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        return true;
    }
    bool parse_array(size_t depth) {
        ++pos_; // '['
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            if (!parse_value(depth + 1)) return false;
            skip_ws();
            if (pos_ >= text_.size()) return fail("unterminated array");
            if (text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (text_[pos_] == ']') {
                ++pos_;
                return true;
            }
            return fail("expected ',' or ']' in array");
        }
    }
    bool parse_object(size_t depth) {
        ++pos_; // '{'
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            skip_ws();
            if (!parse_string()) return false;
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != ':') {
                return fail("expected ':' after object key");
            }
            ++pos_;
            if (!parse_value(depth + 1)) return false;
            skip_ws();
            if (pos_ >= text_.size()) return fail("unterminated object");
            if (text_[pos_] == ',') {
                ++pos_;
                continue;
            }
            if (text_[pos_] == '}') {
                ++pos_;
                return true;
            }
            return fail("expected ',' or '}' in object");
        }
    }
};

} // namespace

std::string serialize_sig(const SigFile& sig) {
    std::string out;
    out += "SigLabSig v1\n";
    out += "name=" + sig_escape(sig.name.empty() ? "unnamed" : sig.name) + "\n";
    out += "module=" + sig_escape(sig.module) + "\n";
    out += "rva=" + format_hex(sig.rva) + "\n";
    out += "pattern=" + sig_escape(sig.pattern) + "\n";
    out += "comment=" + sig_escape(sig.comment) + "\n";
    return out;
}

bool parse_sig(std::string_view text, SigFile& out, std::string& error) {
    out = SigFile{};
    error.clear();
    const std::string body = strip_utf8_bom(text);

    bool have_header = false;
    bool have_pattern = false;
    bool have_name = false;
    std::string raw_pattern;
    std::map<std::string, std::string> seen;
    size_t pattern_line_no = 0;
    size_t line_no = 0;
    size_t start = 0;
    while (start <= body.size()) {
        size_t end = body.find('\n', start);
        if (end == std::string::npos) end = body.size();
        std::string_view raw_line(body.data() + start, end - start);
        if (!raw_line.empty() && raw_line.back() == '\r') raw_line.remove_suffix(1);
        start = end == body.size() ? body.size() + 1 : end + 1;
        ++line_no;
        const std::string trimmed = trim_ascii(raw_line);
        if (trimmed.empty()) continue;
        if (!have_header) {
            // The header line itself must match exactly; surrounding whitespace
            // is not accepted.
            if (raw_line != "SigLabSig v1") {
                error = "line " + std::to_string(line_no) +
                        ": expected 'SigLabSig v1' header, got '" + trimmed + "'";
                return false;
            }
            have_header = true;
            continue;
        }
        const std::string line = trimmed;
        if (line[0] == '#') continue; // optional free-form comment line
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            error = "line " + std::to_string(line_no) + ": expected key=value";
            return false;
        }
        const std::string key = trim_ascii(line.substr(0, eq));
        const std::string raw_value = trim_ascii(line.substr(eq + 1));
        if (key.empty()) {
            error = "line " + std::to_string(line_no) + ": empty key";
            return false;
        }
        if (key != "name" && key != "module" && key != "rva" && key != "pattern" &&
            key != "comment") {
            error = "line " + std::to_string(line_no) + ": unknown field '" + key + "'";
            return false;
        }
        if (seen.find(key) != seen.end()) {
            error = "line " + std::to_string(line_no) + ": duplicate field '" + key + "'";
            return false;
        }
        std::string value;
        if (!sig_unescape(raw_value, value)) {
            error = "line " + std::to_string(line_no) + ": invalid escape sequence in '" + key + "'";
            return false;
        }
        seen.emplace(key, value);
        if (key == "pattern") {
            raw_pattern = value;
            have_pattern = true;
            pattern_line_no = line_no;
        } else if (key == "name") {
            out.name = value.empty() ? "unnamed" : value;
            have_name = true;
        } else if (key == "module") {
            out.module = value;
        } else if (key == "comment") {
            out.comment = value;
        } else if (key == "rva") {
            const std::string rva_text = trim_ascii(value);
            if (rva_text.empty()) {
                error = "line " + std::to_string(line_no) + ": empty rva";
                return false;
            }
            uint64_t rva = 0;
            size_t i = 0;
            unsigned base = 10;
            if (rva_text.size() > 2 && rva_text[0] == '0' &&
                (rva_text[1] == 'x' || rva_text[1] == 'X')) {
                base = 16;
                i = 2;
            }
            if (i >= rva_text.size()) {
                error = "line " + std::to_string(line_no) + ": invalid rva '" + rva_text + "'";
                return false;
            }
            for (; i < rva_text.size(); ++i) {
                const char c = rva_text[i];
                unsigned digit = 0;
                if (c >= '0' && c <= '9') {
                    digit = static_cast<unsigned>(c - '0');
                } else if (base == 16 && c >= 'a' && c <= 'f') {
                    digit = static_cast<unsigned>(c - 'a' + 10);
                } else if (base == 16 && c >= 'A' && c <= 'F') {
                    digit = static_cast<unsigned>(c - 'A' + 10);
                } else {
                    digit = 99;
                }
                if (digit >= base ||
                    rva > (UINT64_MAX - digit) / base) {
                    error = "line " + std::to_string(line_no) + ": invalid rva '" + rva_text + "'";
                    return false;
                }
                rva = rva * base + digit;
            }
            out.rva = rva;
        }
    }
    if (!have_header) {
        error = "missing 'SigLabSig v1' header";
        return false;
    }
    if (!have_pattern) {
        error = "missing required 'pattern' field";
        return false;
    }
    PatternParseResult parsed = parse_pattern(raw_pattern);
    if (!parsed.ok) {
        error = "line " + std::to_string(pattern_line_no) + ": invalid 'pattern' field: " +
                parsed.error;
        return false;
    }
    out.pattern = parsed.pattern.to_string();
    if (!have_name) out.name = "unnamed";
    return true;
}

bool read_sig_file(const std::wstring& path, SigFile& out, std::string& error) {
    std::string text;
    if (!read_text_file(path, text, error)) return false;
    if (!parse_sig(text, out, error)) {
        error = wide_to_utf8(path) + ": " + error;
        return false;
    }
    return true;
}

bool write_sig_file(const std::wstring& path, const SigFile& sig, std::string& error) {
    return write_text_file(path, serialize_sig(sig), error);
}

std::string serialize_json_report(const JsonReport& report) {
    std::string out;
    out += "{\n";
    out += "  \"tool\": " + json_string(kSigLabName) + ",\n";
    out += "  \"version\": " + json_string(kSigLabVersion) + ",\n";
    append_target(out, report, 1);
    out += ",\n";
    out += "  \"pattern\": " + (report.has_pattern ? json_string(report.pattern) : "null") + ",\n";
    out += "  \"unique\": " + json_bool(report.unique) + ",\n";
    out += "  \"total_matches\": " + json_u64(report.total_matches) + ",\n";
    out += "  \"truncated\": " + json_bool(report.truncated) + ",\n";
    out += "  \"complete\": " + json_bool(report.complete) + ",\n";
    out += "  \"matches\": ";
    append_matches_array(out, report.matches, 1);
    out += ",\n";
    if (report.has_signature) {
        append_signature(out, report.signature, 1);
    } else {
        out += "  \"signature\": null";
    }
    out += ",\n  \"warnings\": ";
    append_warnings_array(out, report.warnings, 1);

    if (!report.results.empty()) {
        out += ",\n  \"results\": [\n";
        for (size_t i = 0; i < report.results.size(); ++i) {
            out += make_verify_result_json(report.results[i], 2);
            if (i + 1 != report.results.size()) out += ",";
            out += "\n";
        }
        out += "  ]";
    }
    if (!report.processes.empty() || report.target_type == "processes") {
        out += ",\n  \"processes\": ";
        if (report.processes.empty()) {
            out += "[]";
        } else {
            out += "[\n";
            for (size_t i = 0; i < report.processes.size(); ++i) {
                const auto& p = report.processes[i];
                out += "    {\n";
                out += "      \"pid\": " + json_u64(p.pid) + ",\n";
                out += "      \"arch\": " + json_string(p.arch) + ",\n";
                out += "      \"name\": " + json_string(p.name) + ",\n";
                out += "      \"path\": " + json_string(p.path) + "\n";
                out += "    }";
                if (i + 1 != report.processes.size()) out += ",";
                out += "\n";
            }
            out += "  ]";
        }
    }
    if (!report.modules.empty() || report.target_type == "modules") {
        out += ",\n  \"modules\": ";
        if (report.modules.empty()) {
            out += "[]";
        } else {
            out += "[\n";
            for (size_t i = 0; i < report.modules.size(); ++i) {
                const auto& m = report.modules[i];
                out += "    {\n";
                out += "      \"name\": " + json_string(m.name) + ",\n";
                out += "      \"path\": " + json_string(m.path) + ",\n";
                out += "      \"base\": " + json_hex(m.base) + ",\n";
                out += "      \"size\": " + json_u64(m.size) + "\n";
                out += "    }";
                if (i + 1 != report.modules.size()) out += ",";
                out += "\n";
            }
            out += "  ]";
        }
    }
    if (!report.regions.empty() || report.target_type == "regions") {
        out += ",\n  \"regions\": ";
        if (report.regions.empty()) {
            out += "[]";
        } else {
            out += "[\n";
            for (size_t i = 0; i < report.regions.size(); ++i) {
                const auto& r = report.regions[i];
                out += "    {\n";
                out += "      \"base\": " + json_hex(r.base) + ",\n";
                out += "      \"size\": " + json_u64(r.size) + ",\n";
                out += "      \"state\": " + json_string(r.state) + ",\n";
                out += "      \"protect\": " + json_string(r.protect) + ",\n";
                out += "      \"protect_value\": " + json_u64(r.protect_value) + ",\n";
                out += "      \"type\": " + json_string(r.type) + ",\n";
                out += "      \"readable\": " + json_bool(r.readable) + "\n";
                out += "    }";
                if (i + 1 != report.regions.size()) out += ",";
                out += "\n";
            }
            out += "  ]";
        }
    }
    out += "\n}\n";
    return out;
}

bool write_json_report(const std::wstring& path, const JsonReport& report, std::string& error) {
    std::string error_check;
    const std::string json = serialize_json_report(report);
    if (!validate_json(json, error_check)) {
        error = "internal error: generated invalid JSON: " + error_check;
        return false;
    }
    return write_text_file(path, json, error);
}

bool validate_json(std::string_view text, std::string& error) {
    JsonValidator validator(text);
    return validator.validate(error);
}

} // namespace siglab
