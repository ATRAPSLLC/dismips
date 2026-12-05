#!/usr/bin/env bash
#
# Regenerates everything derived from LLVM, from the commit pinned in
# research/PIN:
#
#   1. research/fetch.sh           sparse checkout of llvm-project (if absent)
#   2. llvm-tblgen                 the MIPS backends, with the flags of
#                                  llvm/lib/Target/Mips/CMakeLists.txt, into
#                                  research/upstream/tblgen/
#   3. mipsgen extract             tblgen output -> gen/isa.json
#   4. mipsgen emit                gen/isa.json and the hand-written
#                                  gen/supplement.json -> src/generated/
#
# Usage:
#   scripts/regen.sh            regenerate in place
#   scripts/regen.sh --check    fail if any committed generated file would change

set -euo pipefail

readonly REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=/dev/null
source <(grep -E '^[A-Z_]+=' research/PIN)

readonly TBLGEN="${LLVM_TBLGEN:-/usr/lib/llvm-23/bin/llvm-tblgen}"
readonly LLVM="research/upstream/llvm-project/llvm"
readonly OUT="research/upstream/tblgen"

check=0
[ "${1:-}" = "--check" ] && check=1

research/fetch.sh

version="$("$TBLGEN" --version | sed -nE 's/.*LLVM version ([0-9.]+).*/\1/p')"
[ "$version" = "$TBLGEN_VERSION" ] || {
    printf 'regen: %s is LLVM %s, PIN needs %s (set LLVM_TBLGEN)\n' "$TBLGEN" "$version" "$TBLGEN_VERSION" >&2
    exit 1
}

mkdir -p "$OUT"
tblgen() {
    "$TBLGEN" -I "$LLVM/include" -I "$LLVM/lib/Target/Mips" "$LLVM/lib/Target/Mips/Mips.td" "$@"
}
tblgen -gen-disassembler -ignore-non-decodable-operands -o "$OUT/MipsGenDisassemblerTables.inc"
tblgen -gen-instr-info -o "$OUT/MipsGenInstrInfo.inc"
tblgen -gen-register-info -o "$OUT/MipsGenRegisterInfo.inc"
tblgen -gen-subtarget -o "$OUT/MipsGenSubtargetInfo.inc"
tblgen -gen-asm-writer -o "$OUT/MipsGenAsmWriter.inc"
tblgen --dump-json -o "$OUT/Mips.json"

flags=()
[ "$check" -eq 1 ] && flags=(--check)
cargo run --quiet --release -p mipsgen -- extract --tblgen "$OUT" --out gen/isa.json "${flags[@]}"
cargo run --quiet --release -p mipsgen -- emit --isa gen/isa.json --supplement gen/supplement.json "${flags[@]}"
printf 'regen: done (%s)\n' "$LLVM_TAG"
