//! Operands as LLVM's `MCInst` holds them.

use core::{iter::Copied, slice::Iter};

use crate::generated::reg::Reg;

/// One MC operand, exactly as LLVM's `MCOperand`: a register or an
/// immediate. Branch and jump operands are the immediates LLVM stores (the
/// offset, not the resolved target).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum McOperand {
    /// A register.
    Reg(Reg),
    /// An immediate.
    Imm(i64),
}

/// The most MC operands any decode produces: `lwm32`/`swm32` (microMIPS)
/// with the longest register list of `DecodeRegListOperand`, `$s0`-`$s7`,
/// `$fp` and `$ra`, then the base and offset of the memory operand. Every
/// fixed-shape instruction has at most 5. A decode that would overflow
/// fails instead, which the exhaustive sweeps show never happens.
pub const CAPACITY: usize = 12;

// A size change is a reviewed change (PLAN.md 5.2).
const _: () = assert!(size_of::<McOperands>() == 200);

/// The MC operands of one instruction, in LLVM's order: a `Copy` value on
/// the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct McOperands {
    /// The operands; only the first `len` are set.
    ops: [McOperand; CAPACITY],
    /// How many operands are set.
    len: u8,
}

impl McOperands {
    /// No operands.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ops: [McOperand::Imm(0); CAPACITY],
            len: 0,
        }
    }

    /// Appends `op`. Returns false, leaving the list unchanged, when it is
    /// full.
    pub fn push(&mut self, op: McOperand) -> bool {
        match self.ops.get_mut(usize::from(self.len)) {
            Some(slot) => {
                *slot = op;
                self.len = self.len.wrapping_add(1);
                true
            }
            None => false,
        }
    }

    /// The operands.
    #[must_use]
    pub fn as_slice(&self) -> &[McOperand] {
        self.ops.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The number of operands.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether there are no operands.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Operand `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<McOperand> {
        self.as_slice().get(index).copied()
    }

    /// The operands, in order.
    pub fn iter(&self) -> Copied<Iter<'_, McOperand>> {
        self.as_slice().iter().copied()
    }
}

impl Default for McOperands {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> IntoIterator for &'a McOperands {
    type Item = McOperand;
    type IntoIter = Copied<Iter<'a, McOperand>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
