#!/usr/bin/env bash
set -euo pipefail

# Run this script on any Ubuntu/Debian cloud VM (e.g., Google Cloud Shell, GCE, Codespaces)
# to build loader.uf2, xous.uf2, and apps.uf2 without touching local laptop resources.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${WORK_DIR:-/tmp/baofrost-cloud-build}"
XOUS_DIR="$WORK_DIR/xous-core"

mkdir -p "$WORK_DIR" "$ROOT_DIR/dist"

if [ ! -d "$XOUS_DIR" ]; then
  git clone --filter=blob:none https://github.com/betrusted-io/xous-core.git "$XOUS_DIR"
fi

pushd "$XOUS_DIR" >/dev/null
git reset --hard HEAD
git fetch --tags
popd >/dev/null

python3 "$ROOT_DIR/scripts/apply_to_xous.py" --baofrost "$ROOT_DIR" --xous "$XOUS_DIR"

pushd "$XOUS_DIR" >/dev/null
cargo xtask install-toolkit --force --no-verify
cargo xtask dabao baofrost --no-verify
cp target/riscv32imac-unknown-xous-elf/release/loader.uf2 "$ROOT_DIR/dist/"
cp target/riscv32imac-unknown-xous-elf/release/xous.uf2 "$ROOT_DIR/dist/"
cp target/riscv32imac-unknown-xous-elf/release/apps.uf2 "$ROOT_DIR/dist/"
popd >/dev/null

echo "Done! UF2 images written to $ROOT_DIR/dist/"
ls -lh "$ROOT_DIR/dist/"*.uf2
