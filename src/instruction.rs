//! [`Instruction`]: a decoded unit, as a 16-byte view of its raw bits.

use crate::{
    decode::{Ctx, run_entry},
    generated::{mnemonic::Mnemonic, opcode::Opcode, tables::ENTRY_COUNT},
    operand::McOperands,
};

/// One decoded instruction.
///
/// It holds the raw unit, its address, the opcode and the decode entry that
/// produced it: 16 bytes, no operands. Operand accessors decode the operands
/// again from the raw unit on each call, which is a few shifts and masks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Instruction {
    /// The address of the first byte.
    address: u64,
    /// The unit: the 32-bit word, or the halfword for a 16-bit microMIPS
    /// instruction.
    raw: u32,
    /// The opcode.
    opcode: Opcode,
    /// The decode entry (bits 0-11) and the [`Ctx`] bits (bits 12-14).
    meta: u16,
}

const _: () = assert!(size_of::<Instruction>() == 16);

/// The mask of the entry in [`Instruction::meta`], which every decode entry
/// fits (checked where the mask is defined, so that Rust 1.88, which does not
/// count a use in an anonymous `const _`, sees `ENTRY_COUNT` used).
const ENTRY_MASK: u16 = {
    let mask: u16 = 0x0fff;
    assert!(
        ENTRY_COUNT as u32 <= mask as u32 + 1,
        "decode entries fit 12 bits"
    );
    mask
};

/// The instruction at `address` with unit `raw`, decoded to `opcode` by
/// decode entry `entry` under `ctx`.
#[must_use]
pub const fn decoded(address: u64, raw: u32, opcode: Opcode, entry: u16, ctx: Ctx) -> Instruction {
    Instruction {
        address,
        raw,
        opcode,
        meta: (entry & ENTRY_MASK) | (ctx.bits() as u16).wrapping_shl(12),
    }
}

/// The context `insn` was decoded under.
#[must_use]
pub const fn context(insn: &Instruction) -> Ctx {
    Ctx::from_bits(insn.meta.wrapping_shr(12) as u8)
}

impl Instruction {
    /// The opcode, as LLVM names it (`Opcode::ADDiu_MM`).
    #[must_use]
    pub const fn opcode(&self) -> Opcode {
        self.opcode
    }

    /// The mnemonic, shared by every encoding of the operation.
    #[must_use]
    pub const fn mnemonic(&self) -> Mnemonic {
        self.opcode.mnemonic()
    }

    /// The size in bytes: 2 or 4.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.opcode.size() as usize
    }

    /// The raw unit: the 32-bit word (for microMIPS, the first halfword in
    /// the high bits), or the halfword of a 16-bit microMIPS instruction.
    #[must_use]
    pub const fn raw(&self) -> u32 {
        self.raw
    }

    /// The address of the first byte.
    #[must_use]
    pub const fn address(&self) -> u64 {
        self.address
    }

    /// The MC operands, exactly as LLVM's `MCInst` holds them after
    /// decoding.
    #[must_use]
    pub fn mc_operands(&self) -> McOperands {
        let entry = self.meta & ENTRY_MASK;
        let ctx = Ctx::from_bits(self.meta.wrapping_shr(12) as u8);
        run_entry(entry, self.raw, ctx).unwrap_or_default()
    }
}
