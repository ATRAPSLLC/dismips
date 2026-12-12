# Changelog

All notable changes to this crate are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-11

### Added

- `rdpgpr` and `wrpgpr`, which move a register to or from the previous
  shadow register set, in the supplement wherever LLVM 23 lacks them (it
  decodes only the microMIPS Release 6 forms): the standard encoding of
  Release 2 on (`Opcode::RDPGPR`, `Opcode::WRPGPR`) and the microMIPS
  encoding of Releases 2 to 5 (`Opcode::RDPGPR_MM`, `Opcode::WRPGPR_MM`).
  As in the Release 6 forms, the register of the previous shadow set is
  neither read nor written in the running context.

### Changed

- Breaking: `Opcode` has the four variants above, so `Opcode::COUNT` is
  2008 and `Opcode::ALL` is a `[Opcode; 2008]`. Opcodes are declared in name
  order, so the discriminant (`opcode as u16`) of every opcode after
  `RDPGPR` changes, and so does the variant index that non-self-describing
  `serde` formats store. Opcodes kept by name (`Opcode::name`, looked up
  again through `Opcode::ALL`, or a self-describing `serde` format such as
  JSON) read the same across versions.

## [0.1.0] - 2026-12-05

### Added

- The decoder: every encoding LLVM 23.1.6 disassembles for MIPS I to V,
  MIPS32/MIPS64 Releases 1 to 6, microMIPS, the DSP, MSA, MT, VIRT, EVA, CRC,
  GINV and MIPS-3D extensions, and the Octeon and R5900 machines.
- `Config`, with `Config::from_elf` and `AbiFlags` for configuring from an
  ELF image.
- The formatter: LLVM's assembly text, with or without aliases, and a token
  stream. With `FormatOptions::branch_addresses` every branch and jump target
  is the address the instruction reaches (`Instruction::branch_target`),
  unlike `llvm-objdump`, which cuts branch targets to 32 bits on MIPS64,
  prints the 16-bit microMIPS branches 2 short and `bc`, `balc` (microMIPS
  Release 6) and `bposge32c` 4 short, and prints region jumps as the index
  within the region.
- The semantics layer: control flow, delay slots, branch targets, memory
  accesses, register reads and writes, and instruction formats. A register
  of another context is neither read nor written, unlike in LLVM's operand
  lists: `fork`'s `rd` in the thread context it starts (and its `rs`, which
  it reads), `mftr`'s and `mttr`'s register of the target thread context,
  and `rdpgpr`'s and `wrpgpr`'s of the previous shadow register set.
- The supplement, on by default (`Config::with_supplement`): the COP2
  condition branches and operation (`bc2f`, `bc2t`, `bc2fl`, `bc2tl`, `c2`),
  `rdhwr` of every hardware register, and Release 6's paired `llwp`,
  `llwpe`, `scwp`, `scwpe`, `lldp` and `scdp`, which LLVM 23 lacks or reads
  as other instructions.

[Unreleased]: https://github.com/ATRAPSLLC/dismips/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/ATRAPSLLC/dismips/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ATRAPSLLC/dismips/releases/tag/v0.1.0
