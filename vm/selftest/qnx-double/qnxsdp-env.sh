# Test double for the QNX SDP qnxsdp-env.sh (vm/selftest/qnx-double). Reads an unset variable on purpose,
# as an SDP script may, so a caller under 'set -u' that does not turn it off fails here first.
QNX_BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export QNX_HOST="$QNX_BASE/host"
export QNX_TARGET="$QNX_BASE/target"
export PATH="$QNX_HOST/usr/bin:$PATH"
export QNX_DOUBLE_UNSET_PROBE="$QNX_DOUBLE_NEVER_SET"
echo "QNX_HOST=$QNX_HOST"
echo "QNX_TARGET=$QNX_TARGET"
