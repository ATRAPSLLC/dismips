//! LLVM's known branch target errors, which dismips does not copy.
//!
//! With `branch_addresses` dismips prints the target an instruction reaches,
//! [`Instruction::branch_target`]. LLVM's printer is off for four families,
//! and a line that differs from the oracle's only there is accepted:
//!
//! - it cuts branch targets to 32 bits on every MIPS32 or later core, 64-bit
//!   cores included;
//! - it leaves the 2 of the 16-bit microMIPS branches' base out;
//! - it leaves the 4 of `bc` and `balc` of microMIPS Release 6 and of
//!   `bposge32c` out;
//! - it prints a region jump's index within its region, not the address.

use dismips::{Decoder, Flow, Instruction, Opcode};

/// What LLVM leaves out of the target of a branch of `op`.
const fn llvm_shortfall(op: Opcode) -> u64 {
    match op {
        Opcode::B16_MM
        | Opcode::BC16_MMR6
        | Opcode::BEQZ16_MM
        | Opcode::BNEZ16_MM
        | Opcode::BEQZC16_MMR6
        | Opcode::BNEZC16_MMR6 => 2,
        Opcode::BC_MMR6 | Opcode::BALC_MMR6 | Opcode::BPOSGE32C_MMR3 => 4,
        _ => 0,
    }
}

/// Whether LLVM's printed target `llvm` is its known misreading of the
/// target `insn` reaches.
fn is_llvm_reading(insn: &Instruction, llvm: u64) -> bool {
    let Some(target) = insn.branch_target() else {
        return false;
    };
    match insn.flow() {
        Flow::Jump {
            indirect: false, ..
        } => llvm == target & 0x0fff_ffff || llvm == target & 0x07ff_ffff,
        Flow::Branch { .. } => {
            llvm.wrapping_add(llvm_shortfall(insn.opcode())) & 0xffff_ffff == target & 0xffff_ffff
        }
        _ => false,
    }
}

/// The hex number starting at `at` in `text`, and where it ends.
fn hex_at(text: &str, at: usize) -> Option<(u64, usize)> {
    let digits = text.get(at..)?.strip_prefix("0x")?;
    let len = digits.bytes().take_while(u8::is_ascii_hexdigit).count();
    let value = u64::from_str_radix(digits.get(..len)?, 16).ok()?;
    Some((value, at + 2 + len))
}

/// Whether the oracle's line `llvm` and dismips's line `ours` for `bytes`
/// differ only in a branch target LLVM prints wrong.
pub fn only_llvm_target_error(
    decoder: &Decoder,
    bytes: &[u8],
    address: u64,
    llvm: &str,
    ours: &str,
) -> bool {
    let Ok(insn) = decoder.decode(bytes, address) else {
        return false;
    };
    let Some(target) = insn.branch_target() else {
        return false;
    };
    // The texts agree up to the first difference, which starts a number
    // in both, and agree again after it.
    let common = llvm
        .bytes()
        .zip(ours.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let start = llvm
        .get(..common)
        .and_then(|head| head.rfind("0x"))
        .filter(|&at| {
            llvm.get(at + 2..common)
                .is_some_and(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))
        });
    let Some(start) = start else {
        return false;
    };
    let (Some((theirs, llvm_end)), Some((mine, ours_end))) =
        (hex_at(llvm, start), hex_at(ours, start))
    else {
        return false;
    };
    mine == target && llvm.get(llvm_end..) == ours.get(ours_end..) && is_llvm_reading(&insn, theirs)
}
