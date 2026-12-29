#!/usr/bin/env bash
# Installs the extension set the conformance suite expects into a directory:
#   install-conformance-extensions.sh <cargo target profile dir> <extension dir>
# reference-kv, reference-null, the inventory-ledger example (Scenario O), the fixture executable
# once per conformance-fixture-<mode>, and the WASM fixture. The mode list is read from the
# testkit's FIXTURE_MODES, the one list the in-process tests install, so the two cannot diverge.
# Build first (from the repository root):
#   cargo build --release -p openaevc-ext-reference-kv -p openaevc-ext-reference-null \
#     -p openaevc-ext-conformance-fixtures
#   cargo build --release -p openaevc-examples --bin openaevc-example-inventory-ledger
#   RUSTFLAGS='--cfg getrandom_backend="unsupported"' cargo build --release \
#     --target wasm32-unknown-unknown --manifest-path extensions/wasm-fixture/Cargo.toml \
#     --target-dir target/release/wasm-fixture
# Any missing artifact fails the install; nothing is skipped silently.
set -euo pipefail
src=$1 dst=$2
root=$(cd "$(dirname "$0")/.." && pwd)
exe=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) exe=".exe" ;; esac
mkdir -p "$dst"
for name in openaevc-ext-reference-kv openaevc-ext-reference-null openaevc-example-inventory-ledger; do
  cp "$src/$name$exe" "$dst/$name$exe"
done
modes=$(sed -n '/^pub const FIXTURE_MODES/,/^];/p' "$root/crates/openaevc-testkit/src/lib.rs" \
  | grep -o '"[a-z0-9-]*"' | tr -d '"')
[ -n "$modes" ] || { echo "no FIXTURE_MODES found" >&2; exit 1; }
for mode in $modes; do
  cp "$src/openaevc-ext-conformance-fixtures$exe" "$dst/conformance-fixture-$mode$exe"
done
cp "$src/wasm-fixture/wasm32-unknown-unknown/release/openaevc_ext_wasm_fixture.wasm" \
  "$dst/conformance-fixture-wasm.wasm"
