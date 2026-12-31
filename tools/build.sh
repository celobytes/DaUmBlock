#!/usr/bin/env bash
# Build DaUmBlock for every supported board with arduino-cli (macOS / Linux).
#
#   tools/build.sh                 compile all targets and print a size table
#   tools/build.sh esp32c3 esp32   compile only the listed targets
#   tools/build.sh --publish       also copy the binaries into docs/firmware/
#
# Requires: arduino-cli with the esp32:esp32 core installed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# DAUMBLOCK_SRC builds another checkout (e.g. a baseline) with this script.
SRC="${DAUMBLOCK_SRC:-$ROOT}"
APP_PARTITION_BYTES=$((0x190000))
MAX_APP_PERCENT=95

PUBLISH=0
TARGETS=()
for arg in "$@"; do
  case "$arg" in
    --publish) PUBLISH=1 ;;
    -h|--help) sed -n '2,9p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) TARGETS+=("$arg") ;;
  esac
done
if [ ${#TARGETS[@]} -eq 0 ]; then
  TARGETS=(esp32c3 esp32 esp32s2 esp32s3 esp32c6)
fi

fqbn_for() {
  case "$1" in
    esp32)   echo "esp32:esp32:esp32:FlashMode=dio,PartitionScheme=custom" ;;
    esp32c3) echo "esp32:esp32:esp32c3:CDCOnBoot=cdc,FlashMode=dio,PartitionScheme=custom" ;;
    esp32s2) echo "esp32:esp32:esp32s2:FlashMode=dio,PartitionScheme=custom" ;;
    esp32s3) echo "esp32:esp32:esp32s3:CDCOnBoot=cdc,FlashMode=dio,PartitionScheme=custom" ;;
    esp32c6) echo "esp32:esp32:esp32c6:CDCOnBoot=cdc,FlashMode=dio,PartitionScheme=custom" ;;
    *) echo "unknown target: $1" >&2; return 1 ;;
  esac
}

command -v arduino-cli >/dev/null || { echo "arduino-cli not found (brew install arduino-cli)" >&2; exit 1; }

# The firmware version lives in profile.h; the web installer manifest must agree,
# otherwise the installer would advertise one version and flash another.
FW_VERSION="$(sed -n 's/^#define DAUMBLOCK_VERSION *"\([^"]*\)".*/\1/p' "$SRC/profile.h" | head -1)"
MANIFEST_VERSION="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$ROOT/docs/manifest.json" | head -1)"
if [ "$PUBLISH" -eq 1 ] && [ "$FW_VERSION" != "$MANIFEST_VERSION" ]; then
  echo "version mismatch: profile.h has '$FW_VERSION', docs/manifest.json has '$MANIFEST_VERSION'" >&2
  exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/daumblock-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# arduino-cli needs the sketch folder to be named after the .ino file.
STAGE="$WORK/AdBlock"
mkdir -p "$STAGE"
cp "$SRC"/*.ino "$SRC"/*.h "$STAGE"/
cp "$SRC/partitions.csv" "$STAGE"/

BOOT_APP0=""
if [ "$PUBLISH" -eq 1 ]; then
  DATA_DIR="$(arduino-cli config get directories.data)"
  BOOT_APP0="$(find "$DATA_DIR/packages/esp32/hardware/esp32" -path '*/tools/partitions/boot_app0.bin' 2>/dev/null | sort | tail -1)"
  [ -n "$BOOT_APP0" ] || { echo "boot_app0.bin not found in the esp32 core" >&2; exit 1; }
fi

REPORT="$WORK/report.txt"
: > "$REPORT"
FAILED=0

for target in "${TARGETS[@]}"; do
  fqbn="$(fqbn_for "$target")"
  out="$WORK/out_$target"
  log="$WORK/$target.log"
  echo "--- compiling $target ($fqbn)"
  if ! arduino-cli compile --fqbn "$fqbn" \
      --build-property "compiler.c.extra_flags=-ffile-prefix-map=$HOME=." \
      --build-property "compiler.cpp.extra_flags=-ffile-prefix-map=$HOME=. ${DAUMBLOCK_EXTRA_CPPFLAGS:-}" \
      --output-dir "$out" "$STAGE" >"$log" 2>&1; then
    echo "BUILD FAILED for $target:" >&2
    grep -E "error|Error|overflowed" "$log" | head -40 >&2 || tail -40 "$log" >&2
    printf '%-8s FAILED\n' "$target" >> "$REPORT"
    FAILED=1
    continue
  fi

  bin="$out/AdBlock.ino.bin"
  size=$(wc -c < "$bin" | tr -d ' ')
  pct=$(( size * 100 / APP_PARTITION_BYTES ))
  free=$(( APP_PARTITION_BYTES - size ))
  ram=$(grep -Eo 'Global variables use [0-9]+ bytes' "$log" | grep -Eo '[0-9]+' | head -1 || true)
  status="ok"
  if [ "$pct" -ge "$MAX_APP_PERCENT" ]; then
    status="OVER ${MAX_APP_PERCENT}%"
    FAILED=1
  fi
  # The image must really be the version we think it is.
  if [ -n "$FW_VERSION" ] && ! grep -aq "DaUmBlock/$FW_VERSION" "$bin"; then
    status="$status VERSION-STRING-MISSING"
    FAILED=1
  fi
  printf '%-8s flash %8d B (%2d%% of app partition, %7d B free)  static RAM %7s B  %s\n' \
    "$target" "$size" "$pct" "$free" "${ram:-?}" "$status" >> "$REPORT"

  if [ "$PUBLISH" -eq 1 ] && [ "$status" = "ok" ]; then
    dest="$ROOT/docs/firmware/$target"
    mkdir -p "$dest"
    cp "$out/AdBlock.ino.bootloader.bin" "$dest/bootloader.bin"
    cp "$out/AdBlock.ino.partitions.bin" "$dest/partitions.bin"
    cp "$bin" "$dest/daumblock.bin"
    cp "$BOOT_APP0" "$dest/boot_app0.bin"
  fi
done

echo
echo "=== size report (firmware ${FW_VERSION:-?}, app partition: $APP_PARTITION_BYTES B) ==="
cat "$REPORT"
exit "$FAILED"
