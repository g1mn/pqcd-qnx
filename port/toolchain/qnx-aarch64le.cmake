# QNX aarch64le toolchain definition

set(CMAKE_SYSTEM_PROCESSOR "aarch64le") # UNVERIFIED (needs SDP)
set(CMAKE_C_COMPILER_TARGET "gcc_ntoaarch64le") # UNVERIFIED (needs SDP)
set(CMAKE_CXX_COMPILER_TARGET "gcc_ntoaarch64le") # UNVERIFIED (needs SDP)

include("${CMAKE_CURRENT_LIST_DIR}/qnx-common.cmake")
