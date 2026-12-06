# Common toolchain settings for QNX cross-compilation
#
# Checked without SDP (2026-11-10, CMake 4.4.5 on the dev Mac):
#   - CMake ships Modules/Platform/QNX.cmake and Modules/Compiler/QCC*.cmake.
#   - Compiler/QCC.cmake turns CMAKE_<LANG>_COMPILER_TARGET into "-V<target>"
#     and CMAKE_SYSROOT into "-Wc,-isysroot,<path>".
#   - liboqs 0.16.0 .CMake/compiler_opts.cmake only adds flags for compiler IDs
#     Clang|GNU, so a compiler identified as QCC gets none of them (check in QX10).
# Checked with SDP 8.0 for x86_64 (round 20261116-223856-r1, build.log): CMake
# finds qcc under QNX_HOST and identifies it as "QCC 12.2.0". aarch64le is not
# built with these files yet (qnx-aarch64le.cmake keeps its UNVERIFIED marks).

if(NOT DEFINED ENV{QNX_HOST} OR NOT DEFINED ENV{QNX_TARGET})
    message(FATAL_ERROR "source qnxsdp-env.sh first")
endif()

set(CMAKE_SYSTEM_NAME "QNX")

set(CMAKE_C_COMPILER "$ENV{QNX_HOST}/usr/bin/qcc")
set(CMAKE_CXX_COMPILER "$ENV{QNX_HOST}/usr/bin/q++")

set(CMAKE_SYSROOT "$ENV{QNX_TARGET}")
set(CMAKE_FIND_ROOT_PATH "$ENV{QNX_TARGET}")

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
