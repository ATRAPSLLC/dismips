//! The decode engine: LLVM's `MipsDisassembler::getInstruction` over the
//! compiled decoder tables.
//!
//! A table returns a decode entry, which names the LLVM opcode the table
//! matched and the operand decoder that finishes the decode. The operand
//! decoder runs on an [`McInst`], the stand-in for LLVM's `MCInst`: it may
//! reject the unit (the table then fails, and the chain moves on, as in
//! LLVM), add operands, or replace the opcode.

mod custom;

use crate::{
    generated::{
        features::{Preds, bit},
        opcode::{Opcode, from_llvm},
        tables,
    },
    operand::{McOperand, McOperands},
};

/// The subtarget facts LLVM's custom decoders read besides the unit itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ctx(u8);

impl Ctx {
    /// 64-bit GPRs (`isGP64`, read by `DecodePtrRegisterClass`).
    const GP64: u8 = 1 << 0;
    /// Release 6 (`hasMips32r6`, read by `DecodeMovePOperands`).
    const R6: u8 = 1 << 1;
    /// The supplement ([`Config::supplement`](crate::Config::supplement)),
    /// read by `DecodeHWRegsRegisterClass`.
    const SUPPLEMENT: u8 = 1 << 2;
    /// The bits a context uses.
    const MASK: u8 = Self::GP64 | Self::R6 | Self::SUPPLEMENT;

    /// The context of the feature set `features`, with or without the
    /// supplement.
    #[must_use]
    pub const fn new(features: u64, supplement: bool) -> Self {
        let mut bits = 0;
        if supplement {
            bits |= Self::SUPPLEMENT;
        }
        if features & bit::GP64BIT != 0 {
            bits |= Self::GP64;
        }
        if features & bit::MIPS32R6 != 0 {
            bits |= Self::R6;
        }
        Self(bits)
    }

    /// The context as three bits, for storing in an `Instruction`.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether the GPRs are 64 bits wide.
    #[must_use]
    pub const fn gp64(self) -> bool {
        self.0 & Self::GP64 != 0
    }

    /// Whether the supplement decodes.
    #[must_use]
    pub const fn supplement(self) -> bool {
        self.0 & Self::SUPPLEMENT != 0
    }

    /// The context stored as [`Ctx::bits`].
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & Self::MASK)
    }
}

/// LLVM's `MCInst` while an operand decoder runs: the opcode, the operands
/// added so far, and the context the decoder reads.
#[derive(Clone, Copy, Debug)]
pub struct McInst {
    /// The LLVM opcode number.
    opcode: u16,
    /// The operands.
    operands: McOperands,
    /// Whether an operand did not fit: the decode then fails.
    overflow: bool,
    /// The subtarget facts.
    ctx: Ctx,
}

impl McInst {
    /// An instruction with LLVM opcode `opcode` and no operands.
    #[must_use]
    pub const fn new(opcode: u16, ctx: Ctx) -> Self {
        Self {
            opcode,
            operands: McOperands::new(),
            overflow: false,
            ctx,
        }
    }

    /// Appends an immediate operand (`MCOperand::createImm`).
    pub fn add_imm(&mut self, value: i64) {
        self.add(McOperand::Imm(value));
    }

    /// Appends an operand.
    fn add(&mut self, op: McOperand) {
        if !self.operands.push(op) {
            self.overflow = true;
        }
    }
}

/// A decode: the opcode and the entry that produced it. The operands are
/// decoded again from the unit when asked for ([`run_entry`]).
#[derive(Clone, Copy, Debug)]
pub struct Decoded {
    /// The final opcode.
    pub opcode: Opcode,
    /// The decode entry.
    pub entry: u16,
}

/// Runs decode entry `entry` on the unit `w`: the operand decoder, from the
/// LLVM opcode the table named.
///
/// Returns `None` when the operand decoder rejects the unit or the result is
/// not an opcode a decode can produce.
#[must_use]
pub fn run_entry(entry: u16, w: u32, ctx: Ctx) -> Option<McOperands> {
    let (opcode, decoder) = tables::entry(entry)?;
    let mut mi = McInst::new(opcode, ctx);
    if !mi.run_decoder(decoder, w) || mi.overflow {
        return None;
    }
    from_llvm(mi.opcode)?;
    Some(mi.operands)
}

/// [`run_entry`] for the decode path: the same checks, returning only the
/// opcode and the entry, so the operands are not copied out.
#[must_use]
pub fn check_entry(entry: u16, w: u32, ctx: Ctx) -> Option<Decoded> {
    let (opcode, decoder) = tables::entry(entry)?;
    let mut mi = McInst::new(opcode, ctx);
    if !mi.run_decoder(decoder, w) || mi.overflow {
        return None;
    }
    Some(Decoded {
        opcode: from_llvm(mi.opcode)?,
        entry,
    })
}

/// The tables of `getInstruction`'s chain that a configuration consults,
/// beyond the ones it always consults (`Mips32`, `MicroMips16`,
/// `MicroMips32`), and whether the supplement's come first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Chain(u16);

impl Chain {
    /// `COP3_32`: neither MIPS32 nor MIPS III (`hasCOP3`).
    const COP3: u16 = 1 << 0;
    /// `Mips32r6_64r6_GP6432`: Release 6 with 64-bit GPRs.
    const R6_GP64: u16 = 1 << 1;
    /// `Mips32r6_64r6_PTR6432`: Release 6 with 64-bit pointers.
    const R6_PTR64: u16 = 1 << 2;
    /// `Mips32r6_64r632` and the microMIPS R6 tables: Release 6.
    const R6: u16 = 1 << 3;
    /// `Mips32_64_PTR6432`: MIPS II or later with 64-bit pointers.
    const PTR64: u16 = 1 << 4;
    /// `CnMips32`: Octeon.
    const CNMIPS: u16 = 1 << 5;
    /// `CnMipsP32`: Octeon+.
    const CNMIPSP: u16 = 1 << 6;
    /// `Mips6432`: 64-bit GPRs.
    const GP64: u16 = 1 << 7;
    /// `MipsFP6432` and `MicroMipsFP6432`: 64-bit FPRs.
    const FP64: u16 = 1 << 8;
    /// microMIPS rather than the standard encoding.
    const MICROMIPS: u16 = 1 << 9;
    /// `Supplement32` and `SupplementMicroMips32`, tried before LLVM's
    /// tables.
    const SUPPLEMENT: u16 = 1 << 10;

    /// The chain of the feature set `f`, with the conditions of
    /// `getInstruction`, and the supplement's tables when `supplement`.
    #[must_use]
    pub const fn new(f: u64, supplement: bool) -> Self {
        let r6 = f & bit::MIPS32R6 != 0;
        let ptr64 = f & bit::PTR64BIT != 0;
        let mut bits = 0;
        if f & (bit::MIPS32 | bit::MIPS3) == 0 {
            bits |= Self::COP3;
        }
        if r6 && f & bit::GP64BIT != 0 {
            bits |= Self::R6_GP64;
        }
        if r6 && ptr64 {
            bits |= Self::R6_PTR64;
        }
        if r6 {
            bits |= Self::R6;
        }
        if f & bit::MIPS2 != 0 && ptr64 {
            bits |= Self::PTR64;
        }
        if f & bit::CNMIPS != 0 {
            bits |= Self::CNMIPS;
        }
        if f & bit::CNMIPSP != 0 {
            bits |= Self::CNMIPSP;
        }
        if f & bit::GP64BIT != 0 {
            bits |= Self::GP64;
        }
        if f & bit::FP64BIT != 0 {
            bits |= Self::FP64;
        }
        if f & bit::MICROMIPS != 0 {
            bits |= Self::MICROMIPS;
        }
        if supplement {
            bits |= Self::SUPPLEMENT;
        }
        Self(bits)
    }

    /// Whether the chain has the tables of `flag`.
    const fn has(self, flag: u16) -> bool {
        self.0 & flag != 0
    }

    /// Whether the chain is microMIPS.
    #[must_use]
    pub const fn is_micromips(self) -> bool {
        self.has(Self::MICROMIPS)
    }

    /// The standard-encoding chain on the word `w`: the supplement first,
    /// whose entries take words LLVM refuses or reads as another
    /// instruction, then LLVM's tables in `getInstruction`'s order.
    #[must_use]
    pub fn standard(self, w: u32, p: &Preds, ctx: Ctx) -> Option<Decoded> {
        let try_table = |cond: bool, table: fn(u32, &Preds) -> Option<u16>| {
            if cond {
                table(w, p).and_then(|e| check_entry(e, w, ctx))
            } else {
                None
            }
        };
        try_table(self.has(Self::SUPPLEMENT), tables::supplement32)
            .or_else(|| try_table(self.has(Self::COP3), tables::cop3_32))
            .or_else(|| try_table(self.has(Self::R6_GP64), tables::mips32r6_64r6_gp6432))
            .or_else(|| try_table(self.has(Self::R6_PTR64), tables::mips32r6_64r6_ptr6432))
            .or_else(|| try_table(self.has(Self::R6), tables::mips32r6_64r632))
            .or_else(|| try_table(self.has(Self::PTR64), tables::mips32_64_ptr6432))
            .or_else(|| try_table(self.has(Self::CNMIPS), tables::cnmips32))
            .or_else(|| try_table(self.has(Self::CNMIPSP), tables::cnmipsp32))
            .or_else(|| try_table(self.has(Self::GP64), tables::mips6432))
            .or_else(|| try_table(self.has(Self::FP64), tables::mipsfp6432))
            .or_else(|| try_table(true, tables::mips32))
    }

    /// The microMIPS 16-bit tables on the halfword `h`.
    #[must_use]
    pub fn micromips16(self, h: u32, p: &Preds, ctx: Ctx) -> Option<Decoded> {
        let r6 = if self.has(Self::R6) {
            tables::micromipsr616(h, p).and_then(|e| check_entry(e, h, ctx))
        } else {
            None
        };
        r6.or_else(|| tables::micromips16(h, p).and_then(|e| check_entry(e, h, ctx)))
    }

    /// The microMIPS 32-bit tables on the unit `w` (first halfword in the
    /// high bits): the supplement first, then LLVM's.
    #[must_use]
    pub fn micromips32(self, w: u32, p: &Preds, ctx: Ctx) -> Option<Decoded> {
        let try_table = |cond: bool, table: fn(u32, &Preds) -> Option<u16>| {
            if cond {
                table(w, p).and_then(|e| check_entry(e, w, ctx))
            } else {
                None
            }
        };
        try_table(self.has(Self::SUPPLEMENT), tables::supplementmicromips32)
            .or_else(|| try_table(self.has(Self::R6), tables::micromipsr632))
            .or_else(|| try_table(true, tables::micromips32))
            .or_else(|| try_table(self.has(Self::FP64), tables::micromipsfp6432))
    }
}
