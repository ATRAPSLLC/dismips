# dismips

A MIPS instruction decoder generated from LLVM's MIPS target description.

`dismips` decodes every encoding LLVM 23.1.6 disassembles: MIPS I to V,
MIPS32 and MIPS64 Releases 1 to 6, microMIPS (16- and 32-bit units, Release 6
included), the DSP, MSA, MT, VIRT, EVA, CRC, GINV and MIPS-3D extensions, and
the Octeon and R5900 machines. Its decoder tables are LLVM's, compiled from
`llvm-tblgen` output into Rust, and its operand decoders are a line-by-line
port of LLVM's `MipsDisassembler.cpp`, so for a given configuration it accepts
and rejects the same bytes as `llvm-mc --disassemble`, with the same opcode
and operands.

On top of LLVM it decodes a small supplement of architected encodings that
LLVM's MIPS target lacks or reads as another instruction, each taken from its
page in the MIPS manuals:

| Instructions | Architected in | LLVM 23 |
|---|---|---|
| `bc2f`, `bc2t`, `bc2fl`, `bc2tl` | MIPS I to Release 5, microMIPS | no record |
| `c2` (the COP2 operation) | every release, microMIPS | no record |
| `rdhwr` of hardware registers other than 29 | Release 2 on, microMIPS | refuses them |
| `llwp`, `llwpe`, `scwp`, `scwpe`, `lldp`, `scdp` | Release 6, microMIPS R6 | refuses the EVA forms; reads the others as `ll`, `sc`, `lld`, `scd` |
| `rdpgpr`, `wrpgpr` | Release 2 on, microMIPS Release 2 to 5 | no record (decodes only the microMIPS Release 6 forms) |

It is on by default; `Config::with_supplement(false)` gives exactly LLVM's
decoder.

## Features

- **Pure Rust, `no_std`, no allocation, no `unsafe`.** A decode reads at most
  4 bytes and never loops or recurses on input-controlled counts.
- **Configured like the target.** A `Config` names the ISA, ASEs, FPU mode,
  encoding (standard or microMIPS), byte order, ABI and machine, and
  `Config::from_elf` builds one from an ELF header's `e_flags` and
  `.MIPS.abiflags`.
- **16-byte instructions.** An `Instruction` holds the raw unit, its address
  and its opcode; operands are decoded again when asked for.
- **LLVM's assembly text.** The formatter prints what `llvm-mc` prints,
  aliases included, or a token stream for hosts that render their own.
  With branch addresses on it prints the target each branch and jump
  reaches, where `llvm-objdump` is wrong in places: it cuts branch targets
  to 32 bits on 64-bit cores, prints some microMIPS branches 2 or 4 bytes
  short, and prints a jump's index within its 256 MiB region.
- **Semantics for analysis.** Control flow, delay slots, architectural branch
  targets, memory accesses, register reads and writes, and the
  floating-point, MSA and DSP formats of each instruction.

## Quick start

```rust
use dismips::{Config, Decoder, Endian, Flow, FormatOptions, Isa};

let decoder = Decoder::new(Config::new(Isa::Mips32R2, Endian::Big))?;
let formatter = decoder.formatter(FormatOptions::new());

// addiu $sp, $sp, -32; jal 0x400100; nop
let code = [
    0x27, 0xbd, 0xff, 0xe0, 0x0c, 0x10, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00,
];
for insn in decoder.iter(&code, 0x40_0000) {
    let insn = insn?;
    println!("{:#x}  {}", insn.address(), formatter.display(&insn));
    if let Flow::Branch { .. } | Flow::Jump { .. } = insn.flow() {
        println!("    target {:x?}", insn.branch_target());
    }
}
# Ok::<(), Box<dyn core::error::Error>>(())
```

## How it is checked

- `tests/llvm_mc.rs` decodes every encoding of LLVM's MIPS MC disassembler
  tests, under the configuration each test runs, and compares the opcode,
  operands and text with what `llvm-mc` printed (`tests/fixtures/llvm-mc/`).
- `tools/sweep` compares dismips with LLVM's disassembler over every 32-bit
  word of a configuration, through the C++ oracle in `tools/oracle`, with
  the supplement off. It runs locally: it needs LLVM 23 and hours per
  configuration. With branch addresses it accepts exactly LLVM's known
  target errors and counts them separately. Its `supplement` mode decodes every word with the supplement
  on and off and lists each change, which must be only the supplement's own
  words.
- `tests/supplement.rs` builds each supplement encoding from the fields of its
  manual page and checks where it decodes, its text and its semantics.
- `tests/semantics.rs` checks the semantics layer against LLVM's instruction
  flags and against branch-target formulas taken from the MIPS manuals.

## Regenerating

`src/generated/` is produced by `mipsgen` from `gen/isa.json`, which is
extracted from `llvm-tblgen` output at the pinned LLVM release, and from the
hand-written supplement `gen/supplement.json`.
`scripts/regen.sh` runs the whole chain; `mipsgen/tests/committed.rs` checks
that the committed sources match the model.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE)
for the LLVM Project, whose MIPS target description the decoder is generated
from.
