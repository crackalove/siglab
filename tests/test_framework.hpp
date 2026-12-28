#pragma once

#include "siglab/string_util.hpp"

#include <cstdint>
#include <exception>
#include <functional>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace siglab_test {

struct TestCase {
    std::string name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(std::string name, std::function<void()> fn) {
        registry().push_back(TestCase{std::move(name), std::move(fn)});
    }
};

inline int& failure_count() {
    static int failures = 0;
    return failures;
}

inline void report_failure(const char* file, int line, const std::string& message) {
    ++failure_count();
    std::ostringstream ss;
    ss << "    FAIL " << file << ":" << line << ": " << message << "\n";
    std::string text = ss.str();
    std::fwrite(text.data(), 1, text.size(), stdout);
}

inline std::string val_str(const std::string& s) {
    return "\"" + s + "\"";
}
inline std::string val_str(std::string_view s) {
    return "\"" + std::string(s) + "\"";
}
inline std::string val_str(const char* s) {
    return s != nullptr ? "\"" + std::string(s) + "\"" : "(null)";
}
inline std::string val_str(const std::wstring& s) {
    return "\"" + siglab::wide_to_utf8(s) + "\"";
}
template <typename T>
    requires std::is_arithmetic_v<T>
std::string val_str(const T& v) {
    if constexpr (std::is_same_v<T, bool>) {
        return v ? "true" : "false";
    } else if constexpr (std::is_signed_v<T>) {
        return std::to_string(static_cast<long long>(v));
    } else {
        return std::to_string(static_cast<unsigned long long>(v));
    }
}
template <typename T>
std::string val_str(const T&) {
    return "<value>";
}

} // namespace siglab_test

#define SL_TEST(name)                                                                     \
    static void sl_test_##name();                                                         \
    static ::siglab_test::Registrar sl_reg_##name(#name, sl_test_##name);                 \
    static void sl_test_##name()

#define SL_CHECK(cond)                                                                    \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            ::siglab_test::report_failure(__FILE__, __LINE__, "CHECK failed: " #cond);    \
        }                                                                                 \
    } while (0)

#define SL_CHECK_MSG(cond, msg)                                                           \
    do {                                                                                  \
        if (!(cond)) {                                                                    \
            ::siglab_test::report_failure(__FILE__, __LINE__,                             \
                                          std::string("CHECK failed: " #cond " | ") + (msg)); \
        }                                                                                 \
    } while (0)

#define SL_EQ(actual, expected)                                                           \
    do {                                                                                  \
        const auto& sl_a = (actual);                                                      \
        const auto& sl_b = (expected);                                                    \
        if (!(sl_a == sl_b)) {                                                            \
            ::siglab_test::report_failure(                                                \
                __FILE__, __LINE__,                                                       \
                std::string("EQ failed: " #actual " == " #expected " | actual=") +        \
                    ::siglab_test::val_str(sl_a) + " expected=" +                         \
                    ::siglab_test::val_str(sl_b));                                        \
        }                                                                                 \
    } while (0)

#define SL_TRUE(cond) SL_CHECK((cond))
#define SL_FALSE(cond) SL_CHECK(!(cond))
