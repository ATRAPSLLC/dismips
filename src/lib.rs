//! A MIPS instruction decoder generated from LLVM's MIPS target description.
//!
//! `dismips` decodes every encoding LLVM 23.1.6 disassembles: MIPS I to V,
//! MIPS32 and MIPS64 Releases 1 to 6, microMIPS (16- and 32-bit units,
//! including Release 6), and the DSP, MSA, MT, VIRT, EVA, CRC, GINV and
//! MIPS-3D extensions, plus the Octeon and R5900 machines. Its decoder
//! tables are LLVM's, compiled from `llvm-tblgen` output into Rust, and its
//! operand decoders are a line-by-line port of LLVM's `MipsDisassembler.cpp`,
//! so for any configuration and any bytes it accepts and rejects exactly
//! what `llvm-mc --disassemble` does, with the same opcode and operands.
//!
//! On top of LLVM it decodes a small supplement of architected encodings
//! LLVM's MIPS target lacks or reads as another instruction, each from its
//! page in the MIPS manuals: the COP2 condition branches (`bc2f`, `bc2t`,
//! `bc2fl`, `bc2tl`), the COP2 operation (`c2`), `rdhwr` of every hardware
//! register (LLVM decodes only 29), Release 6's paired `llwp`, `llwpe`,
//! `scwp`, `scwpe`, `lldp` and `scdp` (LLVM reads `llwp`, `scwp`, `lldp` and
//! `scdp` as `ll`, `sc`, `lld` and `scd`), and `rdpgpr` and `wrpgpr` in the
//! standard encoding and in microMIPS before Release 6 (LLVM decodes only
//! the microMIPS Release 6 forms). [`Config::with_supplement`]`(false)`
//! turns it off and leaves LLVM's decoder exactly.
//!
//! ```
//! use dismips::{Config, Decoder, Endian, Isa, McOperand, Opcode, Reg};
//!
//! let decoder = Decoder::new(Config::new(Isa::Mips32R2, Endian::Big))?;
//! // addiu $sp, $sp, -32
//! let insn = decoder.decode(&[0x27, 0xbd, 0xff, 0xe0], 0x400000)?;
//! assert_eq!(insn.opcode(), Opcode::ADDiu);
//! assert_eq!(
//!     insn.mc_operands().as_slice(),
//!     [McOperand::Reg(Reg::SP), McOperand::Reg(Reg::SP), McOperand::Imm(-32)]
//! );
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Resource use
//!
//! The crate is `no_std`, does not allocate and has no `unsafe`. A decode
//! reads at most 4 bytes, runs at most one 16-bit and one 32-bit table
//! chain, and never loops or recurses on input-controlled counts, so no
//! input can make it slow or large.

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::missing_docs_in_private_items
    )
)]

mod bits;
mod config;
mod decode;
mod decoder;
mod error;
mod format;
mod generated;
mod instruction;
mod operand;
mod semantics;

pub use crate::{
    config::{Abi, AbiFlags, Ase, Ases, Config, Encoding, Endian, Fpu, Isa, Machine},
    decoder::{Decoder, Iter},
    error::{ConfigError, DecodeError},
    format::{Display, FormatOptions, Formatter, Token, TokenSink},
    generated::{
        mnemonic::Mnemonic,
        opcode::{Flags, Opcode},
        reg::{Reg, RegClass},
    },
    instruction::Instruction,
    operand::{McOperand, McOperands},
    semantics::{
        AccessKind, Alignment, Atomicity, DelaySlot, DspFormat, Extension, Flow, FpCondition,
        FpFormat, MemoryAccess, MsaFormat, Operand, Operands, RegList, RegSet, RegSetIter,
    },
};
