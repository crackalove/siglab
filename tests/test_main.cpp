#include "test_framework.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdio>
#include <exception>
#include <string>

int main() {
    SetConsoleOutputCP(CP_UTF8);
    auto& tests = siglab_test::registry();
    int passed = 0;
    int failed = 0;
    for (const auto& test : tests) {
        const int before = siglab_test::failure_count();
        std::printf("[ RUN  ] %s\n", test.name.c_str());
        std::fflush(stdout);
        try {
            test.fn();
        } catch (const std::exception& e) {
            siglab_test::report_failure(__FILE__, __LINE__,
                                        std::string("uncaught std::exception: ") + e.what());
        } catch (...) {
            siglab_test::report_failure(__FILE__, __LINE__, "uncaught unknown exception");
        }
        if (siglab_test::failure_count() == before) {
            ++passed;
            std::printf("[  OK  ] %s\n", test.name.c_str());
        } else {
            ++failed;
            std::printf("[ FAIL ] %s\n", test.name.c_str());
        }
        std::fflush(stdout);
    }
    std::printf("\n%d test(s): %d passed, %d failed, %d check failure(s)\n",
                static_cast<int>(tests.size()), passed, failed, siglab_test::failure_count());
    if (tests.empty()) {
        std::printf("No tests were registered!\n");
        return 1;
    }
    return failed == 0 ? 0 : 1;
}
