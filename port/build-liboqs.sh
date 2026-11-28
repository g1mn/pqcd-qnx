#!/usr/bin/env bash
# Build liboqs with minimal generic C configuration for Linux or QNX targets.
# Usage:
#   port/build-liboqs.sh --host linux|qnx-x86_64|qnx-aarch64le [--src DIR] [--build-dir DIR] [--jobs N] [--no-tests] [--print-config] [-h]

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
HOST_TARGET=""
SRC_DIR=""
BUILD_DIR=""
JOBS=2
NO_TESTS=0
PRINT_CONFIG=0

usage() {
    cat << 'EOF'
Usage: port/build-liboqs.sh --host linux|qnx-x86_64|qnx-aarch64le [OPTIONS]

Options:
  --host TARGET       Target host: linux, qnx-x86_64, or qnx-aarch64le (required)
  --src DIR           Path to liboqs source tree (default: ext/liboqs-0.16.0)
  --build-dir DIR     Path to build directory (default: build-<host>)
  --jobs N            Parallel build jobs (default: 2)
  --no-tests          Build library only, skipping upstream test binaries
  --print-config      Print CMake configuration arguments and exit
  -h, --help          Show this help message and exit
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --host)
            [ $# -ge 2 ] || { echo "ERROR: --host requires an argument" >&2; exit 64; }
            HOST_TARGET="$2"
            shift 2
            ;;
        --src)
            [ $# -ge 2 ] || { echo "ERROR: --src requires an argument" >&2; exit 64; }
            SRC_DIR="$2"
            shift 2
            ;;
        --build-dir)
            [ $# -ge 2 ] || { echo "ERROR: --build-dir requires an argument" >&2; exit 64; }
            BUILD_DIR="$2"
            shift 2
            ;;
        --jobs)
            [ $# -ge 2 ] || { echo "ERROR: --jobs requires an argument" >&2; exit 64; }
            JOBS="$2"
            shift 2
            ;;
        --no-tests)
            NO_TESTS=1
            shift
            ;;
        --print-config)
            PRINT_CONFIG=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: Unknown option: $1" >&2
            exit 64
            ;;
    esac
done

if [ -z "$HOST_TARGET" ]; then
    echo "ERROR: --host is required (linux, qnx-x86_64, qnx-aarch64le)" >&2
    exit 64
fi

case "$HOST_TARGET" in
    linux|qnx-x86_64|qnx-aarch64le) ;;
    *)
        echo "ERROR: Unsupported --host '$HOST_TARGET'. Choose linux, qnx-x86_64, or qnx-aarch64le" >&2
        exit 64
        ;;
esac

# Validate QNX environment if building for QNX targets
if [[ "$HOST_TARGET" == qnx-* ]]; then
    if [ -z "${QNX_HOST:-}" ]; then
        echo "ERROR: QNX_HOST environment variable is not set. Source qnxsdp-env.sh first." >&2
        exit 2
    fi
    if [ -z "${QNX_TARGET:-}" ]; then
        echo "ERROR: QNX_TARGET environment variable is not set. Source qnxsdp-env.sh first." >&2
        exit 2
    fi
    if [ ! -x "$QNX_HOST/usr/bin/qcc" ]; then # UNVERIFIED (needs SDP)
        echo "ERROR: qcc compiler not found or not executable at $QNX_HOST/usr/bin/qcc" >&2 # UNVERIFIED (needs SDP)
        exit 2
    fi
fi

if [ -z "$SRC_DIR" ]; then
    SRC_DIR="$REPO_ROOT/ext/liboqs-0.16.0"
fi

if [ ! -d "$SRC_DIR" ]; then
    echo "liboqs source tree not found at $SRC_DIR. Invoking port/fetch-liboqs.sh..."
    "$REPO_ROOT/port/fetch-liboqs.sh"
fi

if [ ! -f "$SRC_DIR/CMakeLists.txt" ]; then
    echo "ERROR: Valid CMakeLists.txt not found in $SRC_DIR" >&2
    exit 2
fi

if [ -z "$BUILD_DIR" ]; then
    BUILD_DIR="$REPO_ROOT/build-$HOST_TARGET"
fi

CMAKE_BIN="${CMAKE:-cmake}"
if ! command -v "$CMAKE_BIN" >/dev/null 2>&1; then
    echo "ERROR: CMake executable '$CMAKE_BIN' not found" >&2
    exit 2
fi

# Determine CMake generator: Ninja if available, else Unix Makefiles
if command -v ninja >/dev/null 2>&1; then
    GENERATOR="Ninja"
else
    GENERATOR="Unix Makefiles"
fi

# Assemble CMake configuration array
cmake_args=()
cmake_args+=("-DCMAKE_BUILD_TYPE=Release")
cmake_args+=("-DBUILD_SHARED_LIBS=OFF")
cmake_args+=("-DOQS_MINIMAL_BUILD=KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87")
cmake_args+=("-DOQS_USE_OPENSSL=OFF")
cmake_args+=("-DOQS_DIST_BUILD=OFF")
cmake_args+=("-DOQS_OPT_TARGET=generic")

# Explicitly disable architecture-specific implementations (12 options)
cmake_args+=("-DOQS_ENABLE_KEM_ml_kem_512_x86_64=OFF")
cmake_args+=("-DOQS_ENABLE_KEM_ml_kem_768_x86_64=OFF")
cmake_args+=("-DOQS_ENABLE_KEM_ml_kem_1024_x86_64=OFF")
cmake_args+=("-DOQS_ENABLE_KEM_ml_kem_512_aarch64=OFF")
cmake_args+=("-DOQS_ENABLE_KEM_ml_kem_768_aarch64=OFF")
cmake_args+=("-DOQS_ENABLE_KEM_ml_kem_1024_aarch64=OFF")
cmake_args+=("-DOQS_ENABLE_SIG_ml_dsa_44_x86_64=OFF")
cmake_args+=("-DOQS_ENABLE_SIG_ml_dsa_65_x86_64=OFF")
cmake_args+=("-DOQS_ENABLE_SIG_ml_dsa_87_x86_64=OFF")
cmake_args+=("-DOQS_ENABLE_SIG_ml_dsa_44_aarch64=OFF")
cmake_args+=("-DOQS_ENABLE_SIG_ml_dsa_65_aarch64=OFF")
cmake_args+=("-DOQS_ENABLE_SIG_ml_dsa_87_aarch64=OFF")

if [ "$NO_TESTS" -eq 1 ]; then
    cmake_args+=("-DOQS_BUILD_ONLY_LIB=ON")
else
    cmake_args+=("-DOQS_BUILD_ONLY_LIB=OFF")
fi

if [[ "$HOST_TARGET" == qnx-* ]]; then
    TOOLCHAIN_FILE="$REPO_ROOT/port/toolchain/$HOST_TARGET.cmake"
    if [ ! -f "$TOOLCHAIN_FILE" ]; then
        echo "ERROR: Toolchain file not found: $TOOLCHAIN_FILE" >&2
        exit 2
    fi
    cmake_args+=("-DCMAKE_TOOLCHAIN_FILE=$TOOLCHAIN_FILE")
fi

if [ "$PRINT_CONFIG" -eq 1 ]; then
    for arg in "${cmake_args[@]}"; do
        echo "$arg"
    done
    exit 0
fi

# Prepare source tree: apply patches if port/patches contains .patch files
SRC_TO_BUILD="$SRC_DIR"
shopt -s nullglob
patch_files=("$REPO_ROOT/port/patches"/*.patch)
shopt -u nullglob

if [ ${#patch_files[@]} -gt 0 ]; then
    echo "Found ${#patch_files[@]} patch file(s). Preparing patched source tree..."
    PATCHED_SRC="$BUILD_DIR/src-patched"
    rm -rf "$PATCHED_SRC"
    mkdir -p "$(dirname "$PATCHED_SRC")"
    cp -R "$SRC_DIR" "$PATCHED_SRC"
    for p in "${patch_files[@]}"; do
        echo "Applying patch: $(basename "$p")"
        (cd "$PATCHED_SRC" && patch -p1 < "$p")
    done
    SRC_TO_BUILD="$PATCHED_SRC"
fi

mkdir -p "$BUILD_DIR"

# Configure liboqs
echo "Configuring liboqs with generator '$GENERATOR'..."
"$CMAKE_BIN" -S "$SRC_TO_BUILD" -B "$BUILD_DIR" -G "$GENERATOR" "${cmake_args[@]}"

# Verify oqsconfig.h header
CONFIG_HEADER="$BUILD_DIR/include/oqs/oqsconfig.h"
if [ ! -f "$CONFIG_HEADER" ]; then
    echo "ERROR: Configuration header $CONFIG_HEADER was not generated." >&2
    exit 3
fi

echo "Verifying $CONFIG_HEADER..."

# Check (a): all 6 algorithm macros present
REQUIRED_MACROS=(
    "OQS_ENABLE_KEM_ml_kem_512"
    "OQS_ENABLE_KEM_ml_kem_768"
    "OQS_ENABLE_KEM_ml_kem_1024"
    "OQS_ENABLE_SIG_ml_dsa_44"
    "OQS_ENABLE_SIG_ml_dsa_65"
    "OQS_ENABLE_SIG_ml_dsa_87"
)

for m in "${REQUIRED_MACROS[@]}"; do
    if ! grep -q "^#define ${m} 1" "$CONFIG_HEADER"; then
        echo "CHECK FAILED: Missing required macro $m in $CONFIG_HEADER" >&2
        exit 3
    fi
done

# Check (b): no architecture-specific macros ending in _x86_64 or _aarch64
if grep -E "^#define OQS_ENABLE_(KEM_ml_kem|SIG_ml_dsa).*_(x86_64|aarch64)" "$CONFIG_HEADER"; then
    echo "CHECK FAILED: Architecture-specific macros found in $CONFIG_HEADER" >&2
    exit 3
fi

# Check (c): exactly the 8 expected OQS_ENABLE_ defines
ACTUAL_ENABLES=$(grep '^#define OQS_ENABLE_' "$CONFIG_HEADER" | sort)
EXPECTED_ENABLES=$(cat << 'EOF' | sort
#define OQS_ENABLE_KEM_ML_KEM 1
#define OQS_ENABLE_KEM_ml_kem_512 1
#define OQS_ENABLE_KEM_ml_kem_768 1
#define OQS_ENABLE_KEM_ml_kem_1024 1
#define OQS_ENABLE_SIG_ML_DSA 1
#define OQS_ENABLE_SIG_ml_dsa_44 1
#define OQS_ENABLE_SIG_ml_dsa_65 1
#define OQS_ENABLE_SIG_ml_dsa_87 1
EOF
)

if [ "$ACTUAL_ENABLES" != "$EXPECTED_ENABLES" ]; then
    echo "CHECK FAILED: OQS_ENABLE_ defines mismatch." >&2
    echo "Actual:" >&2
    echo "$ACTUAL_ENABLES" >&2
    echo "Expected:" >&2
    echo "$EXPECTED_ENABLES" >&2
    exit 3
fi

echo "Configuration check passed: exactly 8 expected OQS_ENABLE_ macros."

# Build liboqs
echo "Building liboqs..."
"$CMAKE_BIN" --build "$BUILD_DIR" --parallel "$JOBS"

# Compile acvp_oqs binary
echo "Compiling ACVP harness binary (acvp_oqs)..."
mkdir -p "$BUILD_DIR/acvp"
ACVP_SRC="$REPO_ROOT/conformance/acvp/acvp_oqs.c"

if [ "$HOST_TARGET" = "linux" ]; then
    C_COMPILER="${CC:-cc}"
    "$C_COMPILER" -std=c11 -O2 -Wall -Wextra "$ACVP_SRC" \
        -I"$BUILD_DIR/include" \
        "$BUILD_DIR/lib/liboqs.a" \
        -lpthread -lm \
        -o "$BUILD_DIR/acvp/acvp_oqs"
else
    ARCH_SUFFIX="${HOST_TARGET#qnx-}"
    # Target names follow qnx-ports common.mk (gcc_nto$(CPUVARDIR)); not yet checked against 'qcc -V' output.
    COMPILER_TARGET="gcc_nto$ARCH_SUFFIX" # UNVERIFIED (needs SDP)
    "$QNX_HOST/usr/bin/qcc" "-V$COMPILER_TARGET" -std=c11 -O2 -Wall -Wextra "$ACVP_SRC" \
        -I"$BUILD_DIR/include" \
        "$BUILD_DIR/lib/liboqs.a" \
        -o "$BUILD_DIR/acvp/acvp_oqs" # UNVERIFIED (needs SDP)
fi

sha256_calc() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

# Report built binaries
echo "Build complete. Artifact report:"
CANDIDATE_PATHS=(
    "tests/test_kem"
    "tests/test_sig"
    "tests/kat_kem"
    "tests/kat_sig"
    "tests/speed_kem"
    "tests/speed_sig"
    "tests/vectors_kem"
    "tests/vectors_sig"
    "acvp/acvp_oqs"
    "lib/liboqs.a"
)

for rel_path in "${CANDIDATE_PATHS[@]}"; do
    full_path="$BUILD_DIR/$rel_path"
    if [ -f "$full_path" ]; then
        sz=$(wc -c < "$full_path" | tr -d ' ')
        sha=$(sha256_calc "$full_path")
        echo "BIN $full_path $sz $sha"
    else
        echo "MISSING $(basename "$rel_path")"
    fi
done
