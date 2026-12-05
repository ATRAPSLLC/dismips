#!/usr/bin/env bash
# Builds the oracle against the installed LLVM 23 (the version pinned in
# research/PIN), linked statically with the MIPS components so that it can
# call MipsInstPrinter::printInstruction, which libLLVM.so does not export.
# The binary goes to tools/oracle/build/ (gitignored).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
config="${LLVM_CONFIG:-/usr/lib/llvm-23/bin/llvm-config}"
want="$(sed -n 's/^TBLGEN_VERSION=//p' "$here/../../research/PIN")"
have="$("$config" --version)"
if [[ "$have" != "$want" ]]; then
    echo "oracle: llvm-config reports $have, the pin is $want" >&2
    exit 1
fi
mips="$here/../../research/upstream/llvm-project/llvm/lib/Target/Mips/MCTargetDesc"
[[ -f "$mips/MipsInstPrinter.h" ]] || {
    echo "oracle: run research/fetch.sh first ($mips)" >&2
    exit 1
}
mkdir -p "$here/build"
# shellcheck disable=SC2046 # llvm-config prints flags meant to be split
c++ -O2 -std=c++17 $("$config" --cxxflags) -fexceptions -I"$mips" "$here/oracle.cpp" \
    -o "$here/build/oracle" $("$config" --ldflags) \
    $("$config" --link-static --libs mipsdisassembler mipsdesc mipsinfo mc) \
    $("$config" --link-static --system-libs)
