//! Assembly text, as LLVM's `MipsInstPrinter` prints it.
//!
//! The print programs (one per opcode, from its `AsmString`) and the alias
//! patterns (from `printAliasInstr`) are generated; this module is the port
//! of `MipsInstPrinter.cpp` and of `MCInstPrinter::matchAliasPatterns` that
//! runs them.

use core::fmt;

use crate::{
    decoder::Decoder,
    generated::{
        format::{aliases, asm},
        opcode::Opcode,
        reg::{Reg, RegClass},
    },
    instruction::Instruction,
    operand::{McOperand, McOperands},
    semantics::target_operand,
};

/// How an operand is printed: one `MipsInstPrinter` method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Print {
    /// `printOperand`.
    Operand,
    /// `printBranchOperand`.
    Branch,
    /// `printJumpOperand`.
    Jump,
    /// `printMemOperand`: `offset(base)` from two operands.
    Mem,
    /// `printRegisterList`.
    RegList,
    /// `printUImm<bits, offset>`.
    UImm {
        /// The field width.
        bits: u8,
        /// The value the field is biased by.
        offset: u8,
    },
}

/// One piece of a print program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Piece {
    /// The mnemonic, the program's first piece.
    Mnemonic(&'static str),
    /// Literal text.
    Text(&'static str),
    /// MC operand `n`, printed by a method.
    Op(u8, Print),
}

/// One alias pattern of `printAliasInstr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alias {
    /// The MC operand count the pattern needs.
    pub operands: u8,
    /// The conditions, in order.
    pub conds: &'static [Cond],
    /// The alias text.
    pub asm: &'static [Piece],
}

/// One `AliasPatternCond`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    /// The feature bit is set (consumes no operand).
    Feature(u64),
    /// The feature bit is clear (consumes no operand).
    NegFeature(u64),
    /// Any operand.
    Ignore,
    /// This register.
    Reg(Reg),
    /// The same register as operand `n`.
    TiedReg(u8),
    /// An immediate equal to this value.
    Imm(i32),
    /// A register of this class.
    RegClass(RegClass),
}

/// How [`Formatter`] prints.
///
/// The default is LLVM's: aliases on, decimal immediates, branch targets as
/// offsets, which is the text of `llvm-mc --disassemble`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FormatOptions {
    /// Print aliases (`move`, `b`, `nop`, `jr`) where LLVM does. Off, every
    /// instruction prints in its own `AsmString` form (`addu`, `beq`, `sll`,
    /// `jalr`), which LLVM's printer never does for MIPS.
    pub aliases: bool,
    /// Print immediates in hex, as `llvm-objdump --print-imm-hex` does.
    pub hex_immediates: bool,
    /// Print branch and jump targets as the absolute addresses the
    /// instructions reach (`0x400020`),
    /// [`Instruction::branch_target`](crate::Instruction::branch_target),
    /// as `llvm-objdump` does, instead of LLVM MC's offsets. Where LLVM's
    /// printer is wrong the text is not LLVM's: it cuts branch targets to 32
    /// bits on every MIPS32 or later core, MIPS64 included, prints the 16-bit
    /// microMIPS branches 2 short and `bc` and `balc` of microMIPS Release 6
    /// and `bposge32c` 4 short, and prints a region jump (`j`, `jal`, `jalx`,
    /// `jals`) as its index within the region rather than the address in
    /// the region of its delay slot.
    pub branch_addresses: bool,
}

impl FormatOptions {
    /// LLVM MC's text: aliases on, decimal immediates, branch offsets.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            aliases: true,
            hex_immediates: false,
            branch_addresses: false,
        }
    }

    /// With aliases on or off.
    #[must_use]
    pub const fn with_aliases(mut self, on: bool) -> Self {
        self.aliases = on;
        self
    }

    /// With hex or decimal immediates.
    #[must_use]
    pub const fn with_hex_immediates(mut self, on: bool) -> Self {
        self.hex_immediates = on;
        self
    }

    /// With branch targets as absolute addresses or as offsets.
    #[must_use]
    pub const fn with_branch_addresses(mut self, on: bool) -> Self {
        self.branch_addresses = on;
        self
    }
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// One token of assembly text, for a [`TokenSink`].
///
/// Its [`Display`](fmt::Display) is the exact text it stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Token {
    /// The mnemonic (`addiu`, `c.eq.s`).
    Mnemonic(&'static str),
    /// Separators and punctuation: a tab, `, `, `(`, `)`, `[`, `]`.
    Text(&'static str),
    /// A register, printed as `$` and its LLVM name (`$sp`, `$f0`).
    Reg(Reg),
    /// An immediate, in decimal or in C-style signed hex (`-0x10`).
    Imm {
        /// The value.
        value: i64,
        /// Whether it prints in hex.
        hex: bool,
    },
    /// An absolute branch target, printed `0x` and lower-case hex.
    Address(u64),
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Mnemonic(text) | Self::Text(text) => f.write_str(text),
            Self::Reg(reg) => write!(f, "${}", reg.asm_name()),
            Self::Imm { value, hex: false } => write!(f, "{value}"),
            Self::Imm { value, hex: true } => {
                if value < 0 {
                    write!(f, "-0x{:x}", value.unsigned_abs())
                } else {
                    write!(f, "0x{value:x}")
                }
            }
            Self::Address(address) => write!(f, "0x{address:x}"),
        }
    }
}

/// Receives the tokens of one instruction's text, in order.
pub trait TokenSink {
    /// Takes the next token.
    ///
    /// # Errors
    ///
    /// Whatever the sink reports; printing stops at the first error.
    fn token(&mut self, token: Token) -> fmt::Result;
}

/// The sink that writes each token's text.
struct Writer<'a, 'b>(&'a mut fmt::Formatter<'b>);

impl TokenSink for Writer<'_, '_> {
    fn token(&mut self, token: Token) -> fmt::Result {
        fmt::Display::fmt(&token, self.0)
    }
}

/// Prints instructions decoded by one [`Decoder`].
///
/// Alias choice depends on the subtarget (`move` is `or` or `addu` with
/// `$zero` only where LLVM prints it), so the formatter carries the
/// decoder's feature set. Build it with [`Decoder::formatter`].
///
/// The text is the instruction line of `MipsInstPrinter::printInst` without
/// its leading tab: the mnemonic, a tab, and the operands. It differs from
/// LLVM in two places: `rdhwr` prints without the `.set push`/`.set
/// mips32r2`/`.set pop` lines LLVM wraps it in, and microMIPS `rdhwr`
/// (`RDHWR_MM`), which LLVM's printer cannot print, prints as `rdhwr $rt,
/// $rd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Formatter {
    /// The decoder's LLVM feature bits.
    features: u64,
    /// The options.
    options: FormatOptions,
}

impl Decoder {
    /// A formatter for the instructions this decoder produces.
    #[must_use]
    pub const fn formatter(&self, options: FormatOptions) -> Formatter {
        // `Decoder::new` accepted the config, so its feature set exists.
        let features = match self.config().features() {
            Ok(features) => features,
            Err(_) => 0,
        };
        Formatter { features, options }
    }
}

/// The text of one instruction, from [`Formatter::display`].
#[derive(Clone, Copy, Debug)]
pub struct Display<'a> {
    /// The formatter.
    formatter: &'a Formatter,
    /// The instruction.
    insn: &'a Instruction,
}

impl fmt::Display for Display<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.formatter.write_tokens(self.insn, &mut Writer(f))
    }
}

impl Formatter {
    /// The options.
    #[must_use]
    pub const fn options(&self) -> FormatOptions {
        self.options
    }

    /// The text of `insn`.
    #[must_use]
    pub const fn display<'a>(&'a self, insn: &'a Instruction) -> Display<'a> {
        Display {
            formatter: self,
            insn,
        }
    }

    /// Sends the tokens of `insn`'s text to `sink`.
    ///
    /// # Errors
    ///
    /// The first error `sink` returns.
    pub fn write_tokens<S: TokenSink + ?Sized>(
        &self,
        insn: &Instruction,
        sink: &mut S,
    ) -> fmt::Result {
        let ops = insn.mc_operands();
        let mut out = Out {
            formatter: self,
            ops: &ops,
            opcode: insn.opcode(),
            target: if self.options.branch_addresses {
                target_operand(insn)
            } else {
                None
            },
            sink,
        };
        if self.options.aliases {
            if let Some(alias) = match_alias(insn.opcode(), &ops, self.features) {
                return out.program(alias);
            }
            if out.print_alias()? {
                return Ok(());
            }
        }
        out.program(asm(insn.opcode()))
    }
}

/// `matchAliasPatterns`: the first pattern of `opcode` whose conditions
/// hold. A pattern with another operand count ends the search.
fn match_alias(opcode: Opcode, ops: &McOperands, features: u64) -> Option<&'static [Piece]> {
    for pattern in aliases(opcode) {
        if ops.len() != usize::from(pattern.operands) {
            return None;
        }
        let mut next = 0;
        if pattern
            .conds
            .iter()
            .all(|cond| matches_cond(*cond, ops, features, &mut next))
        {
            return Some(pattern.asm);
        }
    }
    None
}

/// `matchAliasCondition`. Feature conditions consume no operand; every other
/// one consumes the operand at `next`.
fn matches_cond(cond: Cond, ops: &McOperands, features: u64, next: &mut usize) -> bool {
    match cond {
        Cond::Feature(bit) => return features & bit != 0,
        Cond::NegFeature(bit) => return features & bit == 0,
        Cond::Ignore | Cond::Reg(_) | Cond::TiedReg(_) | Cond::Imm(_) | Cond::RegClass(_) => {}
    }
    let operand = ops.get(*next);
    *next = next.wrapping_add(1);
    match (cond, operand) {
        (Cond::Ignore, Some(_)) => true,
        (Cond::Imm(want), Some(McOperand::Imm(v))) => v == i64::from(want),
        (Cond::Reg(want), Some(McOperand::Reg(r))) => r == want,
        (Cond::TiedReg(n), Some(McOperand::Reg(r))) => {
            ops.get(usize::from(n)) == Some(McOperand::Reg(r))
        }
        (Cond::RegClass(class), Some(McOperand::Reg(r))) => class.members().contains(&r),
        (
            Cond::Feature(_)
            | Cond::NegFeature(_)
            | Cond::Ignore
            | Cond::Imm(_)
            | Cond::Reg(_)
            | Cond::TiedReg(_)
            | Cond::RegClass(_),
            _,
        ) => false,
    }
}

/// One instruction being printed.
struct Out<'a, S: TokenSink + ?Sized> {
    /// The formatter.
    formatter: &'a Formatter,
    /// The MC operands.
    ops: &'a McOperands,
    /// The opcode.
    opcode: Opcode,
    /// With `branch_addresses`, the operand stating the target and the
    /// target the instruction reaches.
    target: Option<(usize, u64)>,
    /// The sink.
    sink: &'a mut S,
}

impl<S: TokenSink + ?Sized> Out<'_, S> {
    /// Runs a print program. An operand the decode did not produce is left
    /// out with the text before it: LLVM's `RDHWR_MM` lacks the `sel` its
    /// `AsmString` prints, and prints as `rdhwr $rt, $rd`, the alias LLVM
    /// defines for `sel` 0 (LLVM's own printer reads past the operands).
    fn program(&mut self, pieces: &[Piece]) -> fmt::Result {
        let mut pending = None;
        for piece in pieces {
            match *piece {
                Piece::Mnemonic(text) => self.sink.token(Token::Mnemonic(text))?,
                Piece::Text(text) => {
                    if let Some(before) = pending.replace(text) {
                        self.sink.token(Token::Text(before))?;
                    }
                }
                Piece::Op(n, print) => {
                    let before = pending.take();
                    if self.ops.get(usize::from(n)).is_none() {
                        continue;
                    }
                    if let Some(before) = before {
                        self.sink.token(Token::Text(before))?;
                    }
                    self.operand(usize::from(n), print)?;
                }
            }
        }
        if let Some(text) = pending {
            self.sink.token(Token::Text(text))?;
        }
        Ok(())
    }

    /// Prints operand `n` with `print`.
    fn operand(&mut self, n: usize, print: Print) -> fmt::Result {
        match print {
            Print::Operand => self.print_operand(n),
            Print::Branch | Print::Jump => self.print_target_operand(n),
            Print::Mem => self.print_mem_operand(n),
            Print::RegList => self.print_register_list(n),
            Print::UImm { bits, offset } => self.print_uimm(n, bits, offset),
        }
    }

    /// An immediate as `formatImm` prints it.
    fn imm(&mut self, value: i64) -> fmt::Result {
        self.sink.token(Token::Imm {
            value,
            hex: self.formatter.options.hex_immediates,
        })
    }

    /// `printOperand`. An operand the decoder did not produce prints nothing
    /// (LLVM would assert).
    fn print_operand(&mut self, n: usize) -> fmt::Result {
        match self.ops.get(n) {
            Some(McOperand::Reg(reg)) => self.sink.token(Token::Reg(reg)),
            Some(McOperand::Imm(value)) => self.imm(value),
            None => Ok(()),
        }
    }

    /// `printBranchOperand` and `printJumpOperand`: with `branch_addresses`
    /// the address the instruction reaches, which LLVM computes wrong in
    /// places (see [`FormatOptions::branch_addresses`]); without, the
    /// operand as `printOperand` prints it. Every operand either prints is
    /// the one the semantics resolve the target from.
    fn print_target_operand(&mut self, n: usize) -> fmt::Result {
        match self.target {
            Some((at, target)) if at == n => self.sink.token(Token::Address(target)),
            Some(_) | None => self.print_operand(n),
        }
    }

    /// `printUImm<bits, offset>`: the value less the offset, cut to `bits`,
    /// plus the offset.
    fn print_uimm(&mut self, n: usize, bits: u8, offset: u8) -> fmt::Result {
        match self.ops.get(n) {
            Some(McOperand::Imm(value)) => {
                let mask = 1u64
                    .checked_shl(u32::from(bits))
                    .map_or(u64::MAX, |b| b.wrapping_sub(1));
                let v = (value.cast_unsigned().wrapping_sub(u64::from(offset)) & mask)
                    .wrapping_add(u64::from(offset));
                self.imm(v.cast_signed())
            }
            Some(McOperand::Reg(_)) | None => self.print_operand(n),
        }
    }

    /// `printMemOperand`: `offset(base)`, from operands `n + 1` and `n`. For
    /// the microMIPS load/store-multiple forms the memory operand is the
    /// last two operands, after the register list.
    fn print_mem_operand(&mut self, n: usize) -> fmt::Result {
        let multiple = matches!(
            self.opcode,
            Opcode::SWM32_MM
                | Opcode::LWM32_MM
                | Opcode::SWM16_MM
                | Opcode::SWM16_MMR6
                | Opcode::LWM16_MM
                | Opcode::LWM16_MMR6
        );
        let n = if multiple {
            self.ops.len().wrapping_sub(2)
        } else {
            n
        };
        self.print_operand(n.wrapping_add(1))?;
        self.sink.token(Token::Text("("))?;
        self.print_operand(n)?;
        self.sink.token(Token::Text(")"))
    }

    /// `printRegisterList`: operands `n` up to the memory operand, comma
    /// separated.
    fn print_register_list(&mut self, n: usize) -> fmt::Result {
        let end = self.ops.len().saturating_sub(2);
        for i in n..end {
            if i != n {
                self.sink.token(Token::Text(", "))?;
            }
            self.print_operand(i)?;
        }
        Ok(())
    }

    /// The one-operand form of `MipsInstPrinter::printAlias`.
    fn alias1(&mut self, mnemonic: &'static str, n: usize, branch: bool) -> fmt::Result {
        self.sink.token(Token::Mnemonic(mnemonic))?;
        self.sink.token(Token::Text("\t"))?;
        if branch {
            self.print_target_operand(n)
        } else {
            self.print_operand(n)
        }
    }

    /// The two-operand form of `MipsInstPrinter::printAlias`.
    fn alias2(&mut self, mnemonic: &'static str, a: usize, b: usize, branch: bool) -> fmt::Result {
        self.alias1(mnemonic, a, branch)?;
        self.sink.token(Token::Text(", "))?;
        if branch {
            self.print_target_operand(b)
        } else {
            self.print_operand(b)
        }
    }

    /// Whether operand `n` is `reg`.
    fn is(&self, n: usize, reg: Reg) -> bool {
        self.ops.get(n) == Some(McOperand::Reg(reg))
    }

    /// `MipsInstPrinter::printAlias`: the hand-written aliases. Returns
    /// whether one was printed. LLVM's cases for `BEQ64`, `BNE64` and
    /// `NOR64` are left out: no decode produces those opcodes.
    fn print_alias(&mut self) -> Result<bool, fmt::Error> {
        let op = self.opcode;
        if matches!(op, Opcode::BEQ | Opcode::BEQ_MM) {
            // beq $zero, $zero, $L2 => b $L2
            // beq $r0, $zero, $L2 => beqz $r0, $L2
            if self.is(0, Reg::ZERO) && self.is(1, Reg::ZERO) {
                self.alias1("b", 2, true)?;
                return Ok(true);
            }
            if self.is(1, Reg::ZERO) {
                self.alias2("beqz", 0, 2, true)?;
                return Ok(true);
            }
        } else if matches!(op, Opcode::BNE | Opcode::BNE_MM) {
            // bne $r0, $zero, $L2 => bnez $r0, $L2
            if self.is(1, Reg::ZERO) {
                self.alias2("bnez", 0, 2, true)?;
                return Ok(true);
            }
        } else if op == Opcode::BGEZAL {
            // bgezal $zero, $L1 => bal $L1
            if self.is(0, Reg::ZERO) {
                self.alias1("bal", 1, true)?;
                return Ok(true);
            }
        } else if op == Opcode::BC1T {
            // bc1t $fcc0, $L1 => bc1t $L1
            if self.is(0, Reg::FCC0) {
                self.alias1("bc1t", 1, true)?;
                return Ok(true);
            }
        } else if op == Opcode::BC1F {
            // bc1f $fcc0, $L1 => bc1f $L1
            if self.is(0, Reg::FCC0) {
                self.alias1("bc1f", 1, true)?;
                return Ok(true);
            }
        } else if matches!(op, Opcode::JALR | Opcode::JALR64) {
            // jalr $zero, $r1 => jr $r1
            // jalr $ra, $r1 => jalr $r1
            let (zero, ra) = if op == Opcode::JALR {
                (Reg::ZERO, Reg::RA)
            } else {
                (Reg::ZERO_64, Reg::RA_64)
            };
            if self.is(0, zero) {
                self.alias1("jr", 1, false)?;
                return Ok(true);
            }
            if self.is(0, ra) {
                self.alias1("jalr", 1, false)?;
                return Ok(true);
            }
        } else if matches!(op, Opcode::NOR | Opcode::NOR_MM | Opcode::NOR_MMR6) {
            // nor $r0, $r1, $zero => not $r0, $r1
            if self.is(2, Reg::ZERO) {
                self.alias2("not", 0, 1, false)?;
                return Ok(true);
            }
        } else if matches!(op, Opcode::OR | Opcode::ADDu) {
            // or $r0, $r1, $zero => move $r0, $r1
            // addu $r0, $r1, $zero => move $r0, $r1
            if self.is(2, Reg::ZERO) {
                self.alias2("move", 0, 1, false)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use core::iter;
    use std::{
        string::{String, ToString},
        vec::Vec,
    };

    use super::*;
    use crate::{
        config::{Config, Endian, Isa},
        generated::semantics::operand_specs,
        semantics::OpSpec,
    };

    /// The text of the big-endian MIPS32r2 `word` at `address` (expected
    /// strings from the oracle).
    fn text(word: u32, address: u64, options: FormatOptions) -> String {
        let decoder = Decoder::new(Config::new(Isa::Mips32R2, Endian::Big)).unwrap();
        let insn = decoder.decode_word(word, address).unwrap();
        decoder.formatter(options).display(&insn).to_string()
    }

    #[test]
    fn llvm_mc_text() {
        let o = FormatOptions::new();
        assert_eq!(text(0x27bd_ffe0, 0, o), "addiu\t$sp, $sp, -32");
        assert_eq!(text(0x0000_0000, 0, o), "nop");
        assert_eq!(text(0x00a0_1025, 0, o), "move\t$2, $5");
        assert_eq!(text(0x03e0_f809, 0, o), "jalr\t$ra");
        assert_eq!(text(0x0320_f809, 0, o), "jalr\t$25");
        assert_eq!(text(0x1000_ffff, 0, o), "b\t0");
        assert_eq!(text(0x0c10_0004, 0, o), "jal\t4194320");
        assert_eq!(text(0x7c03_e83b, 0, o), "rdhwr\t$3, $29");
    }

    #[test]
    fn objdump_style_options() {
        let o = FormatOptions::new()
            .with_hex_immediates(true)
            .with_branch_addresses(true);
        assert_eq!(text(0x1000_ffff, 0x40_0000, o), "b\t0x400000");
        assert_eq!(text(0x0c10_0004, 0x40_0000, o), "jal\t0x400010");
        assert_eq!(text(0x2402_ffff, 0x40_0000, o), "addiu\t$2, $zero, -0x1");
        // MIPS32 cuts the target to 32 bits.
        assert_eq!(text(0x1000_0000, 0xffff_fffc, o), "b\t0x0");
    }

    /// **Targets are the addresses reached, also where LLVM prints them
    /// wrong.** On MIPS64 a branch wraps at 2^64, where LLVM cuts it to 32
    /// bits, through the alias forms the printer writes by hand as well; a
    /// region jump keeps the high bits of its delay slot's address, where
    /// LLVM prints the index within the region.
    #[test]
    fn targets_are_the_addresses_reached() {
        let decoder = Decoder::new(Config::new(Isa::Mips64R2, Endian::Big)).unwrap();
        let o = FormatOptions::new().with_branch_addresses(true);
        let at = |word: u32, address: u64| {
            let insn = decoder.decode_word(word, address).unwrap();
            decoder.formatter(o).display(&insn).to_string()
        };
        // Offset -0x20000 from 0x10: 0x10 + 4 - 0x20000.
        let back = "0xfffffffffffe0014";
        assert_eq!(at(0x1022_8000, 0x10), ["beq\t$1, $2, ", back].concat());
        assert_eq!(at(0x1000_8000, 0x10), ["b\t", back].concat());
        assert_eq!(at(0x1020_8000, 0x10), ["beqz\t$1, ", back].concat());
        assert_eq!(at(0x1420_8000, 0x10), ["bnez\t$1, ", back].concat());
        assert_eq!(at(0x0411_8000, 0x10), ["bal\t", back].concat());
        assert_eq!(at(0x4501_8000, 0x10), ["bc1t\t", back].concat());
        assert_eq!(at(0x4500_8000, 0x10), ["bc1f\t", back].concat());
        // Above 4 GiB.
        assert_eq!(at(0x1000_0001, 0x1_2000_0000), "b\t0x120000008");
        assert_eq!(at(0x0800_0040, 0x1_2000_0000), "j\t0x120000100");
        assert_eq!(at(0x0c00_0040, 0x1_2fff_fffc), "jal\t0x130000100");
    }

    #[test]
    fn aliases_off_prints_the_asm_string() {
        let o = FormatOptions::new().with_aliases(false);
        assert_eq!(text(0x00a0_1025, 0, o), "or\t$2, $5, $zero");
        assert_eq!(text(0x1000_ffff, 0, o), "beq\t$zero, $zero, 0");
        assert_eq!(text(0x0000_0000, 0, o), "sll\t$zero, $zero, 0");
    }

    /// LLVM's microMIPS `rdhwr` lacks the `sel` operand its `AsmString`
    /// prints; it prints as the `sel` 0 alias, without a dangling `, `.
    #[test]
    fn missing_operand_is_left_out_with_its_separator() {
        use crate::config::Encoding;
        let decoder = Decoder::new(
            Config::new(Isa::Mips32R2, Endian::Big).with_encoding(Encoding::MicroMips),
        )
        .unwrap();
        let insn = decoder.decode(&[0x00, 0xbd, 0x6b, 0x3c], 0).unwrap();
        assert_eq!(insn.opcode(), Opcode::RDHWR_MM);
        assert_eq!(insn.mc_operands().len(), 2);
        for aliases in [true, false] {
            let f = decoder.formatter(FormatOptions::new().with_aliases(aliases));
            assert_eq!(f.display(&insn).to_string(), "rdhwr\t$5, $29");
        }
    }

    #[test]
    fn tokens_spell_the_text() {
        struct Collect(Vec<Token>);
        impl TokenSink for Collect {
            fn token(&mut self, token: Token) -> fmt::Result {
                self.0.push(token);
                Ok(())
            }
        }
        let decoder = Decoder::new(Config::new(Isa::Mips32R2, Endian::Big)).unwrap();
        let insn = decoder.decode_word(0x8fbf_0010, 0).unwrap();
        let mut sink = Collect(Vec::new());
        decoder
            .formatter(FormatOptions::new())
            .write_tokens(&insn, &mut sink)
            .unwrap();
        assert_eq!(
            sink.0,
            [
                Token::Mnemonic("lw"),
                Token::Text("\t"),
                Token::Reg(Reg::RA),
                Token::Text(", "),
                Token::Imm {
                    value: 16,
                    hex: false
                },
                Token::Text("("),
                Token::Reg(Reg::SP),
                Token::Text(")"),
            ]
        );
    }

    /// **Every operand printed as a target is one the semantics resolve.**
    /// Each `printBranchOperand` and `printJumpOperand` operand of every
    /// opcode's text and alias texts is the operand of its branch or region
    /// jump target, so the formatter prints the target the instruction
    /// reaches and never computes one of its own.
    #[test]
    fn every_target_operand_is_the_semantics_target() {
        let mut missing = Vec::new();
        for op in Opcode::ALL {
            let specs = operand_specs(op);
            let programs = iter::once(asm(op)).chain(aliases(op).iter().map(|alias| alias.asm));
            for piece in programs.flatten() {
                if let Piece::Op(n, Print::Branch | Print::Jump) = *piece
                    && !specs.iter().any(|spec| {
                        matches!(*spec, OpSpec::Branch(m, _) | OpSpec::Region(m, _) if m == n)
                    })
                {
                    missing.push(operand_name(op, n));
                }
            }
        }
        assert!(missing.is_empty(), "{missing:?}");
    }

    /// `op` and operand `n`, for a failure message.
    fn operand_name(op: Opcode, n: u8) -> String {
        let mut s = String::from(op.name());
        s.push(' ');
        s.push_str(&n.to_string());
        s
    }
}
