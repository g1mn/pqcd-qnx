# QNX x86_64 toolchain definition

set(CMAKE_SYSTEM_PROCESSOR "x86_64")
set(CMAKE_C_COMPILER_TARGET "gcc_ntox86_64")
set(CMAKE_CXX_COMPILER_TARGET "gcc_ntox86_64")

include("${CMAKE_CURRENT_LIST_DIR}/qnx-common.cmake")
