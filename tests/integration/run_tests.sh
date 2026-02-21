#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# Determine library extension
if [ -z "$LIB_EXT" ]; then
    case "$(uname -s)" in
        Darwin*) LIB_EXT="dylib" ;;
        *)       LIB_EXT="so" ;;
    esac
fi

# Generate certificates if they don't exist
if [ ! -f certs/server.crt ]; then
    echo "Generating test certificates..."
    ./certs/generate_certs.sh
fi

# Export certificate directory for test apps
export TLS_CERT_DIR="$SCRIPT_DIR/certs"

# Track all PIDs for cleanup
PIDS=()

cleanup() {
    echo "Cleaning up..."
    for pid in "${PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            echo "  Stopping PID $pid"
            kill -TERM "$pid" 2>/dev/null || true
            # Also kill any children
            pkill -TERM -P "$pid" 2>/dev/null || true
        fi
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Wait for a server to become ready
wait_for_server() {
    local url=$1
    local max_attempts=${2:-30}
    local attempt=0
    local insecure=${3:-}

    while [ $attempt -lt $max_attempts ]; do
        if curl --silent --fail $insecure --output /dev/null "$url" 2>/dev/null; then
            echo "  $url is ready"
            return 0
        fi
        echo "  Waiting for $url..."
        sleep 1
        attempt=$((attempt + 1))
    done
    echo "  ERROR: $url did not become ready"
    return 1
}

LIB_PATH="./target/debug/libintegration_suite_app.$LIB_EXT"

# Check if library exists
if [ ! -f "$LIB_PATH" ]; then
    echo "ERROR: Library not found at $LIB_PATH"
    echo "Please build the test app first: cargo build -p integration_suite_app"
    exit 1
fi

echo "=== Starting HTTP server ==="
tarantool-runner run -p "$LIB_PATH" -e run_server &
PIDS+=($!)

echo "=== Starting TLS server ==="
tarantool-runner run -p "$LIB_PATH" -e run_tls_server &
PIDS+=($!)

echo "=== Starting mTLS server ==="
tarantool-runner run -p "$LIB_PATH" -e run_mtls_server &
PIDS+=($!)

echo "=== Starting TLS server with encrypted key ==="
tarantool-runner run -p "$LIB_PATH" -e run_tls_password_server &
PIDS+=($!)

echo "=== Waiting for servers to be ready ==="
wait_for_server "http://localhost:18989/echo"
wait_for_server "https://localhost:18990/tls/echo" 30 "--insecure"
# mTLS server will reject without client cert, but we can check if it's listening
wait_for_server "https://localhost:18991/mtls/whoami" 30 "--insecure" || true
wait_for_server "https://localhost:18992/encrypted/ping" 30 "--insecure"

echo ""
echo "=== All servers ready. Running tests ==="
echo ""

# Run pytest with verbose output
pytest -v "$@"

echo ""
echo "=== Tests completed successfully ==="
