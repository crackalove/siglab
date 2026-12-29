cmake_minimum_required(VERSION 3.20)

project(SigLab VERSION 1.0.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "SigLab targets Windows 10/11 x64 only")
endif()
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "SigLab requires a 64-bit (x64) toolchain; configure with -A x64")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    # Link the C/C++ runtime statically so release binaries have no VC++
    # Redistributable dependency (the release zip is self-contained).
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    add_compile_options(/W4 /permissive- /utf-8 /Zc:__cplusplus /EHsc)
endif()

# ---------------------------------------------------------------------------
# siglab_core: pattern parser, scanner, x64 length decoder, signature generator,
# .sig/JSON serialization, read-only process access. No GUI dependencies.
# ---------------------------------------------------------------------------
add_library(siglab_core STATIC
    src/core/string_util.cpp
    src/core/pattern.cpp
    src/core/x64_length.cpp
    src/core/scanner.cpp
    src/core/process.cpp
    src/core/signature.cpp
    src/core/sig_file.cpp
)
target_include_directories(siglab_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(siglab_core PUBLIC UNICODE _UNICODE _WIN32_WINNT=0x0A00 NOMINMAX
    SIGLAB_VERSION_STRING="${PROJECT_VERSION}")
target_link_libraries(siglab_core PUBLIC psapi kernel32 advapi32 user32 gdi32)

# ---------------------------------------------------------------------------
# siglab: console front-end
# ---------------------------------------------------------------------------
add_executable(siglab src/cli/main.cpp)
target_link_libraries(siglab PRIVATE siglab_core)

# ---------------------------------------------------------------------------
# siglab_tests: self-contained test runner (no external framework)
# ---------------------------------------------------------------------------
add_executable(siglab_tests
    tests/test_main.cpp
    tests/test_pattern.cpp
    tests/test_scanner.cpp
    tests/test_x64.cpp
    tests/test_signature.cpp
    tests/test_sig_file.cpp
    tests/test_process.cpp
)
target_link_libraries(siglab_tests PRIVATE siglab_core)

# ---------------------------------------------------------------------------
# siglab-gui: Win32 + GDI front-end
# ---------------------------------------------------------------------------
add_executable(siglab-gui WIN32 src/gui/main.cpp)
target_link_libraries(siglab-gui PRIVATE siglab_core comdlg32 comctl32)

enable_testing()
add_test(NAME siglab_tests COMMAND siglab_tests)
