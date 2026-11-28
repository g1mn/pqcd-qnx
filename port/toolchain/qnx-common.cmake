# Common toolchain settings for QNX cross-compilation
#
# Checked without SDP (2026-11-10, CMake 4.4.5 on the dev Mac):
#   - CMake ships Modules/Platform/QNX.cmake and Modules/Compiler/QCC*.cmake.
#   - Compiler/QCC.cmake turns CMAKE_<LANG>_COMPILER_TARGET into "-V<target>"
#     and CMAKE_SYSROOT into "-Wc,-isysroot,<path>".
#   - liboqs 0.16.0 .CMake/compiler_opts.cmake only adds flags for compiler IDs
#     Clang|GNU, so a compiler identified as QCC gets none of them (check in QX10).
# Not checked yet: qcc/q++ paths under QNX_HOST, accepted -V target names,
# and whether CMake identifies qcc as QCC with SDP 8.0.

if(NOT DEFINED ENV{QNX_HOST} OR NOT DEFINED ENV{QNX_TARGET})
    message(FATAL_ERROR "source qnxsdp-env.sh first")
endif()

set(CMAKE_SYSTEM_NAME "QNX")

set(CMAKE_C_COMPILER "$ENV{QNX_HOST}/usr/bin/qcc") # UNVERIFIED (needs SDP)
set(CMAKE_CXX_COMPILER "$ENV{QNX_HOST}/usr/bin/q++") # UNVERIFIED (needs SDP)

set(CMAKE_SYSROOT "$ENV{QNX_TARGET}") # UNVERIFIED (needs SDP)
set(CMAKE_FIND_ROOT_PATH "$ENV{QNX_TARGET}") # UNVERIFIED (needs SDP)

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
