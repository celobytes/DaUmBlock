#!/usr/bin/env bash
# Builds and runs the host unit tests with AddressSanitizer + UBSan.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/daumblock-tests.XXXXXX")"
trap 'rm -rf "$OUT"' EXIT

CXX="${CXX:-c++}"
"$CXX" -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
  "$HERE/test_core.cpp" -o "$OUT/test_core"
"$OUT/test_core"

# Cross-check the PBKDF2 known answers against an independent implementation.
if command -v python3 >/dev/null 2>&1; then
  python3 - <<'EOF'
import hashlib
expected = {
    1: "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
    2: "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
    4096: "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
}
for it, want in expected.items():
    got = hashlib.pbkdf2_hmac("sha256", b"password", b"salt", it, 32).hex()
    assert got == want, (it, got, want)
print("pbkdf2 vectors confirmed by hashlib")
EOF
fi
