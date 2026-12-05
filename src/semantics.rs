//! What an instruction does: control flow, delay slots, branch targets,
//! memory access, the registers it reads and writes, and the typed facets of
//! its mnemonic.
//!
//! The per-opcode facts are curated in `mipsgen/src/semantics.rs`, each with
//! the manual page it comes from, cross-checked there against LLVM's
//! descriptor flags, and emitted into `generated/semantics.rs`. This module
//! adds what depends on the operands of one instruction: which registers a
//! branch compares, which register a jump goes through, the resolved
//! targets, and the length of a register list.

use core::{fmt, iter::Copied, ops::Range, slice::Iter};

use crate::{
    decode::Ctx,
    generated::{
        mnemonic::Mnemonic,
        opcode::Opcode,
        reg::{self, Reg},
        semantics as table,
    },
    instruction::{Instruction, context},
    operand::{McOperand, McOperands},
};

/// How an instruction moves the program counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Flow {
    /// Falls through to the next instruction (after the delay slot, if any).
    ///
    /// This includes `nal`, which writes `$ra` and falls through, `wait` and
    /// `pause`, which resume at the next instruction, and the Release 6 FP
    /// compares that LLVM marks `IsCTI`.
    Sequential,
    /// A PC-relative branch; [`Instruction::branch_target`] is its target.
    Branch {
        /// Whether it depends on a condition. False for the unconditional
        /// forms (`b`, `bc`, `bal`) and for the conditional encodings whose
        /// condition always holds: `beq` and `beql` with the same register
        /// twice, and the `bgez`, `blez` and `beqzc` families on `$zero`.
        conditional: bool,
        /// Whether it writes a link register (`$ra`), taken or not.
        link: bool,
    },
    /// A jump: to a region target ([`Instruction::branch_target`]) or
    /// through a register.
    Jump {
        /// Whether the target comes from a register.
        indirect: bool,
        /// Whether it writes a link register.
        link: bool,
    },
    /// A jump through `$ra` that does not link: `jr $ra`, `jrc $ra`,
    /// `jalr $zero, $ra`, `jic $ra, 0`, and `jraddiusp`/`jrcaddiusp`.
    Return,
    /// A trap (`teq`, `tgei`, ...).
    Trap {
        /// False when the condition always holds: `teq`, `tge` and `tgeu`
        /// with the same register twice.
        conditional: bool,
    },
    /// A system or hypervisor call: `syscall`, `hypcall`.
    Syscall,
    /// An unconditional exception: `break`, `sdbbp`, `sigrie`.
    Break,
    /// An exception return: `eret`, `eretnc`, `deret`.
    ExceptionReturn,
}

/// The delay-slot behaviour of an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DelaySlot {
    /// No delay slot.
    None,
    /// The next instruction always executes before the transfer.
    Always,
    /// Branch likely: the next instruction executes only when the branch is
    /// taken.
    Likely,
    /// A Release 6 compact branch: no delay slot, and the next instruction
    /// must not be a control transfer.
    Forbidden,
}

/// The direction of a memory access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AccessKind {
    /// Reads memory.
    Load,
    /// Writes memory.
    Store,
    /// Reads and writes memory atomically (Octeon `saa`, `saad`).
    LoadStore,
    /// A prefetch hint (`pref`, `prefx`, `prefe`): no architectural access.
    Prefetch,
    /// A cache operation (`cache`, `cachee`, `synci`).
    Cache,
}

/// The alignment rule of a memory access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Alignment {
    /// The address must be aligned to the width.
    Natural,
    /// The most-significant part of an unaligned word (`lwl`, `swl`, `ldl`,
    /// `sdl`): the bytes from the address to the end of its aligned word.
    Left,
    /// The least-significant part of an unaligned word (`lwr`, `swr`, `ldr`,
    /// `sdr`).
    Right,
    /// The low bits of the address are ignored (`luxc1`, `suxc1`).
    AlignDown,
}

/// The atomicity of a memory access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Atomicity {
    /// A plain access.
    None,
    /// Load linked (`ll`, `lld`, `lle`).
    LoadLinked,
    /// Store conditional (`sc`, `scd`, `sce`): writes 1 or 0 to its register.
    StoreConditional,
    /// Atomic add (Octeon `saa`, `saad`).
    Add,
}

/// What a memory access does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryAccess {
    /// The direction.
    pub kind: AccessKind,
    /// The bytes moved per register (16 for an MSA vector, 0 for prefetch
    /// and cache operations).
    pub width: u8,
    /// Whether a load sign-extends to the register width.
    pub signed: bool,
    /// The alignment rule.
    pub alignment: Alignment,
    /// The atomicity.
    pub atomic: Atomicity,
    /// Whether the access goes through the user address map from kernel
    /// mode (the EVA forms, `lbe` ... `cachee`).
    pub user: bool,
    /// The element size in bytes of an MSA vector access.
    pub element: Option<u8>,
    /// How many registers move: 1, 2 for `lwp`/`swp`, the list length for
    /// `lwm`/`swm`. The access covers `width * count` consecutive bytes.
    pub count: u8,
}

/// The extension an instruction belongs to (the base ISA, at whatever
/// revision, is [`Extension::Base`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Extension {
    /// The base instruction set, FPU included.
    Base,
    /// The DSP module.
    Dsp,
    /// DSP revision 2.
    DspR2,
    /// DSP revision 3.
    DspR3,
    /// The MIPS SIMD Architecture.
    Msa,
    /// The MT module.
    Mt,
    /// The virtualization module.
    Virt,
    /// Enhanced virtual addressing.
    Eva,
    /// The CRC instructions.
    Crc,
    /// The global invalidate instructions.
    Ginv,
    /// MIPS-3D.
    Mips3d,
    /// Cavium Octeon.
    CnMips,
    /// Cavium Octeon+.
    CnMipsP,
}

/// A floating-point format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FpFormat {
    /// Single (`.s`).
    S,
    /// Double (`.d`).
    D,
    /// 32-bit integer (`.w`).
    W,
    /// 64-bit integer (`.l`).
    L,
    /// Paired single (`.ps`).
    Ps,
    /// Paired word (`.pw`, MIPS-3D).
    Pw,
    /// The lower single of a pair (`.pl`).
    Pl,
    /// The upper single of a pair (`.pu`).
    Pu,
}

/// The condition of an FP compare: the 16 of `c.cond.fmt` and the 16 of
/// the Release 6 `cmp.cond.fmt` (which share `eq`, `un`, `ueq`, `ult`,
/// `ule`, `lt`, `le`, `seq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FpCondition {
    /// `f`: false.
    F,
    /// `un`: unordered.
    Un,
    /// `eq`: equal.
    Eq,
    /// `ueq`: unordered or equal.
    Ueq,
    /// `olt`: ordered less than.
    Olt,
    /// `ult`: unordered or less than.
    Ult,
    /// `ole`: ordered less than or equal.
    Ole,
    /// `ule`: unordered or less than or equal.
    Ule,
    /// `sf`: signaling false.
    Sf,
    /// `ngle`: not greater than, less than or equal (signaling unordered).
    Ngle,
    /// `seq`: signaling equal.
    Seq,
    /// `ngl`: not greater than or less than (signaling unordered or equal).
    Ngl,
    /// `lt`: less than (signaling).
    Lt,
    /// `nge`: not greater than or equal.
    Nge,
    /// `le`: less than or equal (signaling).
    Le,
    /// `ngt`: not greater than.
    Ngt,
    /// `af`: always false (Release 6).
    Af,
    /// `saf`: signaling always false.
    Saf,
    /// `sun`: signaling unordered.
    Sun,
    /// `sueq`: signaling unordered or equal.
    Sueq,
    /// `slt`: signaling less than.
    Slt,
    /// `sult`: signaling unordered or less than.
    Sult,
    /// `sle`: signaling less than or equal.
    Sle,
    /// `sule`: signaling unordered or less than or equal.
    Sule,
}

/// The data format of an MSA instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MsaFormat {
    /// Bytes.
    B,
    /// Halfwords.
    H,
    /// Words.
    W,
    /// Doublewords.
    D,
    /// The whole vector.
    V,
}

/// The data format of a DSP instruction: the first format suffix of its
/// mnemonic, which is the format of the result (`precrq.qb.ph` is
/// [`DspFormat::Qb`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DspFormat {
    /// Quad byte.
    Qb,
    /// Paired halfword.
    Ph,
    /// Word.
    W,
    /// Doubleword (`.l`).
    L,
}

/// How an opcode moves the PC, as curated (the operand-independent part of
/// [`Flow`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// Falls through.
    Sequential,
    /// `nal`: links and falls through.
    Link,
    /// A PC-relative branch.
    Branch {
        /// Whether its encoding has a condition.
        conditional: bool,
        /// Whether it links.
        link: bool,
    },
    /// A region jump.
    Region {
        /// Whether it links.
        link: bool,
        /// The low bits the instruction supplies: 28 or 27.
        bits: u8,
        /// Whether it switches the ISA mode (`jalx`).
        switches: bool,
    },
    /// A jump through a register.
    Indirect {
        /// Whether it links (subject to an explicit `rd` of `$zero`).
        link: bool,
        /// Whether it always returns through `$ra`.
        returns: bool,
    },
    /// A trap.
    Trap,
    /// A system call.
    Syscall,
    /// An unconditional exception.
    Break,
    /// An exception return.
    ExceptionReturn,
}

/// How a PC-relative value is formed (Release 6 Vol. II-A and microMIPS:
/// ADDIUPC, LWPC, LWUPC, LDPC, AUIPC, ALUIPC). LLVM's immediate is already
/// scaled for `Word` and `Double`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcRel {
    /// The aligned word of the PC plus the immediate.
    Word,
    /// The aligned doubleword of the PC plus the immediate.
    Double,
    /// The PC plus the immediate shifted left by 16.
    Upper,
    /// As `Upper`, with the low 16 bits cleared.
    UpperAligned,
}

/// How one logical operand is read from the MC operands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpSpec {
    /// The MC operand as it is.
    Plain(u8),
    /// An immediate printed by `printUImm<bits, offset>`.
    UImm(u8, u8, u8),
    /// `offset(base)`: the base, then the offset.
    Mem(u8),
    /// `index(base)`: the base, then the index.
    Indexed(u8, u8),
    /// `(base)`.
    Base(u8),
    /// A branch offset, and the distance from the branch to the address
    /// LLVM's offset is relative to (2 or 4 for the microMIPS families whose
    /// decoder leaves the base out; see `mipsgen/src/semantics.rs`).
    Branch(u8, u8),
    /// A region jump target and its region bits.
    Region(u8, u8),
    /// A register list that runs to the memory operand.
    RegList(u8),
    /// A PC-relative value.
    PcRel(u8, PcRel),
}

/// The longest register list: `lwm32`/`swm32` with `$s0`-`$s7`, `$fp` and
/// `$ra`.
const LIST_CAPACITY: usize = 10;

/// A register list (microMIPS `lwm`/`swm`), in LLVM's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegList {
    /// The registers; only the first `len` are set.
    regs: [Reg; LIST_CAPACITY],
    /// How many are set.
    len: u8,
}

impl RegList {
    /// The registers.
    #[must_use]
    pub fn as_slice(&self) -> &[Reg] {
        self.regs.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The number of registers.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether the list is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The registers, in order.
    pub fn iter(&self) -> Copied<Iter<'_, Reg>> {
        self.as_slice().iter().copied()
    }
}

impl<'a> IntoIterator for &'a RegList {
    type Item = Reg;
    type IntoIter = Copied<Iter<'a, Reg>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

// A size change is a reviewed change (PLAN.md 5.2).
const _: () = assert!(size_of::<Operand>() == 24);
const _: () = assert!(size_of::<Operands>() == 152);
const _: () = assert!(size_of::<RegSet>() == 56);

/// A logical operand: what the assembly text shows, with memory operands
/// grouped and PC-relative values resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operand {
    /// A register.
    Reg(Reg),
    /// An immediate as the text shows it.
    Imm(i64),
    /// A memory operand: `offset(base)`, `index(base)` or `(base)`.
    Mem {
        /// The base register.
        base: Reg,
        /// The index register of the indexed forms (`lwx`, `lwxc1`, ...).
        index: Option<Reg>,
        /// The offset.
        offset: i64,
    },
    /// A resolved address: a branch or jump target, or a PC-relative value
    /// (`addiupc`, `lwpc`, `auipc`, ...).
    Target(u64),
    /// A register list.
    RegList(RegList),
}

/// The most logical operands of any instruction.
const OPERANDS_CAPACITY: usize = 6;

/// The logical operands of one instruction: a `Copy` value on the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Operands {
    /// The operands; only the first `len` are set.
    ops: [Operand; OPERANDS_CAPACITY],
    /// How many are set.
    len: u8,
}

impl Operands {
    /// Appends `op`, or drops it when full (which the tests show never
    /// happens).
    fn push(&mut self, op: Operand) {
        if let Some(slot) = self.ops.get_mut(usize::from(self.len)) {
            *slot = op;
            self.len = self.len.wrapping_add(1);
        }
    }

    /// The operands.
    #[must_use]
    pub fn as_slice(&self) -> &[Operand] {
        self.ops.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The number of operands.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether there are none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The operand at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<Operand> {
        self.as_slice().get(index).copied()
    }

    /// The operands, by value.
    pub fn iter(&self) -> Copied<Iter<'_, Operand>> {
        self.as_slice().iter().copied()
    }
}

impl<'a> IntoIterator for &'a Operands {
    type Item = Operand;
    type IntoIter = Copied<Iter<'a, Operand>>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// The words of a [`RegSet`]: one bit per LLVM register number, which runs
/// from 1 to [`Reg::COUNT`].
const SET_WORDS: usize = (Reg::COUNT + 1).div_ceil(64);

/// A set of registers, as a bit set over LLVM register numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegSet {
    /// The bits.
    bits: [u64; SET_WORDS],
}

impl RegSet {
    /// The empty set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bits: [0; SET_WORDS],
        }
    }

    /// Adds `reg`.
    pub fn insert(&mut self, reg: Reg) {
        let n = reg as usize;
        if let Some(word) = self.bits.get_mut(n / 64) {
            *word |= 1u64.wrapping_shl((n % 64) as u32);
        }
    }

    /// Removes `reg`.
    pub fn remove(&mut self, reg: Reg) {
        let n = reg as usize;
        if let Some(word) = self.bits.get_mut(n / 64) {
            *word &= !1u64.wrapping_shl((n % 64) as u32);
        }
    }

    /// Whether `reg` is in the set (exactly; see [`RegSet::overlaps`]).
    #[must_use]
    pub fn contains(&self, reg: Reg) -> bool {
        let n = reg as usize;
        self.bits
            .get(n / 64)
            .is_some_and(|w| w & 1u64.wrapping_shl((n % 64) as u32) != 0)
    }

    /// Whether any register in the set shares storage with `reg`.
    #[must_use]
    pub fn overlaps(&self, reg: Reg) -> bool {
        self.iter().any(|r| r.overlaps(reg))
    }

    /// Adds every register of `other`.
    pub fn union(&mut self, other: &Self) {
        for (a, b) in self.bits.iter_mut().zip(other.bits) {
            *a |= b;
        }
    }

    /// The number of registers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bits.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|w| *w == 0)
    }

    /// The registers, in LLVM's numbering order.
    #[must_use]
    pub const fn iter(&self) -> RegSetIter {
        RegSetIter {
            bits: self.bits,
            word: 0,
        }
    }
}

impl Extend<Reg> for RegSet {
    fn extend<I: IntoIterator<Item = Reg>>(&mut self, regs: I) {
        for r in regs {
            self.insert(r);
        }
    }
}

impl FromIterator<Reg> for RegSet {
    fn from_iter<I: IntoIterator<Item = Reg>>(regs: I) -> Self {
        let mut set = Self::new();
        set.extend(regs);
        set
    }
}

impl IntoIterator for RegSet {
    type Item = Reg;
    type IntoIter = RegSetIter;

    fn into_iter(self) -> RegSetIter {
        self.iter()
    }
}

impl IntoIterator for &RegSet {
    type Item = Reg;
    type IntoIter = RegSetIter;

    fn into_iter(self) -> RegSetIter {
        self.iter()
    }
}

/// The registers of a [`RegSet`].
#[derive(Clone, Debug)]
pub struct RegSetIter {
    /// The bits not yet produced.
    bits: [u64; SET_WORDS],
    /// The word being read.
    word: usize,
}

impl Iterator for RegSetIter {
    type Item = Reg;

    fn next(&mut self) -> Option<Reg> {
        while let Some(w) = self.bits.get_mut(self.word) {
            if *w == 0 {
                self.word = self.word.wrapping_add(1);
                continue;
            }
            let bit = w.trailing_zeros();
            *w &= w.wrapping_sub(1);
            let n = self.word.wrapping_mul(64).wrapping_add(bit as usize);
            if let Some(r) = u16::try_from(n).ok().and_then(reg::from_number) {
                return Some(r);
            }
        }
        None
    }
}

impl Reg {
    /// Whether `other` is this register or one of its sub-registers, at any
    /// depth (`A0_64` contains `A0`; `AC0` contains `HI0` and `LO0`; the FR=0
    /// pair `D0` contains `F0` and `F1`).
    #[must_use]
    pub fn contains(self, other: Self) -> bool {
        self == other || self.sub_regs().iter().any(|s| s.contains(other))
    }

    /// Whether the two registers share any storage: one contains the other,
    /// or they have a sub-register in common. From LLVM's sub-register
    /// lists, so it covers the 32/64-bit GPR views, the FR=0 pairs, the
    /// FPR/MSA aliasing, the accumulators and the DSPControl fields.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        if self.sub_regs().is_empty() {
            return other.contains(self);
        }
        self.sub_regs().iter().any(|s| s.overlaps(other)) || other.contains(self)
    }
}

impl fmt::Display for Reg {
    /// The register as `llvm-mc` prints it (`$4`, `$f0`, `$w31`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "${}", self.asm_name())
    }
}

impl Opcode {
    /// The extension the opcode belongs to.
    #[must_use]
    pub const fn extension(self) -> Extension {
        table::extension(self)
    }

    /// The delay-slot behaviour.
    #[must_use]
    pub const fn delay_slot(self) -> DelaySlot {
        table::delay_slot(self)
    }

    /// The FP format of an FPU operation (a conversion's source format).
    #[must_use]
    pub const fn fp_format(self) -> Option<FpFormat> {
        table::fp_format(self)
    }

    /// The condition of an FP compare (`c.cond.fmt`, `cmp.cond.fmt`).
    #[must_use]
    pub const fn fp_condition(self) -> Option<FpCondition> {
        table::fp_condition(self)
    }

    /// The (to, from) formats of a conversion (`cvt`, `round`, `trunc`,
    /// `ceil`, `floor`).
    #[must_use]
    pub const fn cvt_formats(self) -> Option<(FpFormat, FpFormat)> {
        table::cvt_formats(self)
    }

    /// The data format of an MSA operation.
    #[must_use]
    pub const fn msa_format(self) -> Option<MsaFormat> {
        table::msa_format(self)
    }

    /// The data format of a DSP operation.
    #[must_use]
    pub const fn dsp_format(self) -> Option<DspFormat> {
        table::dsp_format(self)
    }

    /// The registers the opcode reads beyond its operands (`$hi`/`$lo` for
    /// `madd`, FCSR for FP arithmetic, `$sp` for `addiusp`, ...).
    #[must_use]
    pub const fn implicit_reads(self) -> &'static [Reg] {
        table::implicit_reads(self)
    }

    /// The registers the opcode writes beyond its operands (`$ra` for a
    /// linking branch, `$hi`/`$lo` for `mult`, DSPControl fields, ...).
    #[must_use]
    pub const fn implicit_writes(self) -> &'static [Reg] {
        table::implicit_writes(self)
    }
}

/// Whether `reg` is `$zero` at either width.
const fn is_zero(reg: Reg) -> bool {
    matches!(reg, Reg::ZERO | Reg::ZERO_64)
}

/// Whether `reg` is `$ra` at either width.
const fn is_ra(reg: Reg) -> bool {
    matches!(reg, Reg::RA | Reg::RA_64)
}

/// The register at `index`.
fn reg_at(ops: &McOperands, index: usize) -> Option<Reg> {
    match ops.get(index) {
        Some(McOperand::Reg(r)) => Some(r),
        Some(McOperand::Imm(_)) | None => None,
    }
}

/// Whether bit `index` of the operand mask `mask` is set.
const fn mask_has(mask: u8, index: usize) -> bool {
    index < 8 && mask & 1u8.wrapping_shl(index as u32) != 0
}

/// The immediate at `index`.
fn imm_at(ops: &McOperands, index: usize) -> Option<i64> {
    match ops.get(index) {
        Some(McOperand::Imm(v)) => Some(v),
        Some(McOperand::Reg(_)) | None => None,
    }
}

/// The MC operand that states the target of a PC-relative branch or a
/// region jump, with the target it resolves to: what
/// [`Instruction::branch_target`] returns, and the operand the formatter
/// prints it for.
pub fn target_operand(insn: &Instruction) -> Option<(usize, u64)> {
    let ops = insn.mc_operands();
    let ctx = context(insn);
    table::operand_specs(insn.opcode()).iter().find_map(|s| {
        if let OpSpec::Branch(n, base) = *s {
            let n = usize::from(n);
            imm_at(&ops, n).map(|v| {
                let target = insn
                    .address()
                    .wrapping_add(u64::from(base))
                    .wrapping_add_signed(v);
                (n, wrap(ctx, target))
            })
        } else if let OpSpec::Region(n, bits) = *s {
            let n = usize::from(n);
            imm_at(&ops, n).map(|v| {
                let low = 1u64.wrapping_shl(u32::from(bits)).wrapping_sub(1);
                let target = (insn.address().wrapping_add(4) & !low) | (v.cast_unsigned() & low);
                (n, wrap(ctx, target))
            })
        } else {
            None
        }
    })
}

/// `address` cut to the address width: 32 bits without 64-bit GPRs.
const fn wrap(ctx: Ctx, address: u64) -> u64 {
    if ctx.gp64() {
        address
    } else {
        address & 0xffff_ffff
    }
}

/// Where the register list of an opcode starts, if it has one.
fn list_start(op: Opcode) -> Option<usize> {
    table::operand_specs(op).iter().find_map(|s| {
        if let OpSpec::RegList(n) = s {
            Some(usize::from(*n))
        } else {
            None
        }
    })
}

/// The MC indices of a register list starting at `n`: up to the base and
/// offset of the memory operand that ends the operands (`printRegisterList`).
fn list_range(ops: &McOperands, n: usize) -> Range<usize> {
    n..ops.len().saturating_sub(2).max(n)
}

impl Instruction {
    /// How the instruction moves the program counter.
    #[must_use]
    pub fn flow(&self) -> Flow {
        let ops = self.mc_operands();
        let defs = usize::from(table::defs(self.opcode()).0);
        match table::control(self.opcode()) {
            Control::Sequential | Control::Link => Flow::Sequential,
            Control::Branch { conditional, link } => Flow::Branch {
                conditional: conditional && !self.condition_holds(&ops),
                link,
            },
            Control::Region { link, .. } => Flow::Jump {
                indirect: false,
                link,
            },
            Control::Indirect { link, returns } => {
                // `jalr $zero, $rs` (the Release 6 `jr`) does not link.
                let link = link && (defs == 0 || reg_at(&ops, 0).is_some_and(|r| !is_zero(r)));
                let through_ra = reg_at(&ops, defs).is_some_and(is_ra)
                    && imm_at(&ops, defs.wrapping_add(1)).is_none_or(|v| v == 0);
                if returns || (!link && through_ra) {
                    Flow::Return
                } else {
                    Flow::Jump {
                        indirect: true,
                        link,
                    }
                }
            }
            Control::Trap => Flow::Trap {
                conditional: !self.condition_holds(&ops),
            },
            Control::Syscall => Flow::Syscall,
            Control::Break => Flow::Break,
            Control::ExceptionReturn => Flow::ExceptionReturn,
        }
    }

    /// Whether the condition of a conditional branch or trap always holds
    /// for these operands (Vol. II-A: BEQ, BEQL, TEQ, TGE, TGEU with
    /// `rs == rt`; BGEZ, BGEZL, BGEZAL, BGEZALL, BLEZ, BLEZL with `$zero`;
    /// microMIPS BGEZALS and BEQZC with `$zero`).
    fn condition_holds(&self, ops: &McOperands) -> bool {
        let first = reg_at(ops, 0);
        let m = self.mnemonic();
        if matches!(
            m,
            Mnemonic::Beq | Mnemonic::Beql | Mnemonic::Teq | Mnemonic::Tge | Mnemonic::Tgeu
        ) {
            first.is_some() && first == reg_at(ops, 1)
        } else if matches!(
            m,
            Mnemonic::Bgez
                | Mnemonic::Bgezl
                | Mnemonic::Bgezal
                | Mnemonic::Bgezall
                | Mnemonic::Bgezals
                | Mnemonic::Blez
                | Mnemonic::Blezl
                | Mnemonic::Beqzc
        ) {
            first.is_some_and(is_zero)
        } else {
            false
        }
    }

    /// The delay-slot behaviour.
    #[must_use]
    pub const fn delay_slot(&self) -> DelaySlot {
        table::delay_slot(self.opcode())
    }

    /// The target of a PC-relative branch or a region jump, resolved
    /// against the instruction's address. `None` for jumps through a
    /// register and for everything else.
    ///
    /// Branches are relative to the instruction after the branch (`pc + 4`,
    /// or `pc + 2` after a 16-bit microMIPS branch), as the manuals define
    /// them. Region jumps (`j`, `jal`, `jalx`, and the microMIPS
    /// `j`, `jal`, `jals`) keep the high bits of the delay-slot address
    /// above 256 MiB (128 MiB for the microMIPS forms). The result wraps at
    /// 2^32 without 64-bit GPRs and at 2^64 with them. This is the address
    /// the formatter prints with
    /// [`FormatOptions::branch_addresses`](crate::FormatOptions::branch_addresses),
    /// where LLVM's printer is wrong for some families.
    #[must_use]
    pub fn branch_target(&self) -> Option<u64> {
        target_operand(self).map(|(_, target)| target)
    }

    /// Whether the instruction switches between the standard and microMIPS
    /// encodings: `jalx`. (A jump through a register switches when the
    /// register's low bit says so, which decoding cannot know.)
    #[must_use]
    pub const fn switches_isa_mode(&self) -> bool {
        matches!(
            table::control(self.opcode()),
            Control::Region { switches: true, .. }
        )
    }

    /// The memory access, if the instruction makes one. The address is the
    /// [`Operand::Mem`] (or, for `lwpc` and its family, the
    /// [`Operand::Target`]) of [`Instruction::operands`].
    #[must_use]
    pub fn memory_access(&self) -> Option<MemoryAccess> {
        let mut access = table::access(self.opcode())?;
        if access.count == 0 {
            let ops = self.mc_operands();
            let n = list_start(self.opcode()).unwrap_or(0);
            access.count = u8::try_from(list_range(&ops, n).len()).unwrap_or(u8::MAX);
        }
        Some(access)
    }

    /// The registers the instruction reads beyond its operands.
    #[must_use]
    pub const fn implicit_reads(&self) -> &'static [Reg] {
        table::implicit_reads(self.opcode())
    }

    /// The registers the instruction writes beyond its operands.
    #[must_use]
    pub const fn implicit_writes(&self) -> &'static [Reg] {
        table::implicit_writes(self.opcode())
    }

    /// Every register the instruction reads: its source operands, the base
    /// and index of a memory operand, the destinations it also reads (`lwl`,
    /// `ins`, the DSP accumulators), and the implicit reads. `$zero` is
    /// included where the encoding names it. A register of another context
    /// is not among them: the target thread context's that `mftr` reads, the
    /// previous shadow set's that `rdpgpr` reads.
    #[must_use]
    pub fn reads(&self) -> RegSet {
        let ops = self.mc_operands();
        let (defs, defs_read, elsewhere) = table::defs(self.opcode());
        let list = self.def_list(&ops, defs);
        let mut set = RegSet::new();
        for (i, op) in ops.iter().enumerate() {
            let McOperand::Reg(r) = op else { continue };
            let is_def = i < usize::from(defs) || list.contains(&i);
            let read_def = mask_has(defs_read, i);
            if mask_has(elsewhere, i) {
                continue;
            }
            if !is_def || read_def {
                set.insert(r);
            }
        }
        set.extend(self.implicit_reads().iter().copied());
        set
    }

    /// Every register the instruction writes: its destination operands (a
    /// loaded register list included) and the implicit writes. `$zero` is
    /// included where the encoding names it, although the write has no
    /// effect. A register of another context is not among them: the one
    /// `fork` sets in the thread context it starts, the target thread
    /// context's that `mttr` writes, the previous shadow set's that `wrpgpr`
    /// writes.
    #[must_use]
    pub fn writes(&self) -> RegSet {
        let ops = self.mc_operands();
        let (defs, _, elsewhere) = table::defs(self.opcode());
        let list = self.def_list(&ops, defs);
        let mut set = RegSet::new();
        for (i, op) in ops.iter().enumerate() {
            if let McOperand::Reg(r) = op
                && (i < usize::from(defs) || list.contains(&i))
                && !mask_has(elsewhere, i)
            {
                set.insert(r);
            }
        }
        set.extend(self.implicit_writes().iter().copied());
        set
    }

    /// The MC indices of a register list the instruction writes (`lwm`).
    fn def_list(&self, ops: &McOperands, defs: u8) -> Range<usize> {
        match list_start(self.opcode()) {
            Some(n) if n < usize::from(defs) => list_range(ops, n),
            Some(_) | None => 0..0,
        }
    }

    /// The logical operands, in the order the assembly text shows them, with
    /// memory operands grouped and PC-relative values resolved. Immediates
    /// are LLVM's values: shift amounts as encoded, `lui` unshifted, the
    /// `printUImm` operands as printed.
    #[must_use]
    pub fn operands(&self) -> Operands {
        let ops = self.mc_operands();
        let ctx = context(self);
        let pc = self.address();
        let list = list_start(self.opcode());
        let mut out = Operands {
            ops: [Operand::Imm(0); OPERANDS_CAPACITY],
            len: 0,
        };
        let plain = |i: usize| match ops.get(i) {
            Some(McOperand::Reg(r)) => Some(Operand::Reg(r)),
            Some(McOperand::Imm(v)) => Some(Operand::Imm(v)),
            None => None,
        };
        for spec in table::operand_specs(self.opcode()) {
            let op = match *spec {
                OpSpec::Plain(n) => plain(usize::from(n)),
                OpSpec::UImm(n, bits, offset) => imm_at(&ops, usize::from(n)).map(|v| {
                    let mask = 1u64
                        .checked_shl(u32::from(bits))
                        .map_or(u64::MAX, |b| b.wrapping_sub(1));
                    let v = (v.cast_unsigned().wrapping_sub(u64::from(offset)) & mask)
                        .wrapping_add(u64::from(offset));
                    Operand::Imm(v.cast_signed())
                }),
                OpSpec::Mem(n) => {
                    // After a register list, the memory operand is the last
                    // two MC operands (`printMemOperand` for LWM/SWM).
                    let n = match list {
                        Some(_) => ops.len().saturating_sub(2),
                        None => usize::from(n),
                    };
                    match (reg_at(&ops, n), imm_at(&ops, n.wrapping_add(1))) {
                        (Some(base), Some(offset)) => Some(Operand::Mem {
                            base,
                            index: None,
                            offset,
                        }),
                        _ => None,
                    }
                }
                OpSpec::Indexed(base, index) => {
                    match (
                        reg_at(&ops, usize::from(base)),
                        reg_at(&ops, usize::from(index)),
                    ) {
                        (Some(base), Some(index)) => Some(Operand::Mem {
                            base,
                            index: Some(index),
                            offset: 0,
                        }),
                        _ => None,
                    }
                }
                OpSpec::Base(n) => reg_at(&ops, usize::from(n)).map(|base| Operand::Mem {
                    base,
                    index: None,
                    offset: 0,
                }),
                OpSpec::Branch(..) | OpSpec::Region(..) => {
                    self.branch_target().map(Operand::Target)
                }
                OpSpec::RegList(n) => {
                    let mut regs = RegList {
                        regs: [Reg::ZERO; LIST_CAPACITY],
                        len: 0,
                    };
                    for i in list_range(&ops, usize::from(n)) {
                        if let (Some(r), Some(slot)) =
                            (reg_at(&ops, i), regs.regs.get_mut(usize::from(regs.len)))
                        {
                            *slot = r;
                            regs.len = regs.len.wrapping_add(1);
                        }
                    }
                    Some(Operand::RegList(regs))
                }
                OpSpec::PcRel(n, form) => imm_at(&ops, usize::from(n)).map(|v| {
                    let value = match form {
                        PcRel::Word => (pc & !3).wrapping_add_signed(v),
                        PcRel::Double => (pc & !7).wrapping_add_signed(v),
                        PcRel::Upper => pc.wrapping_add_signed(v.wrapping_shl(16)),
                        PcRel::UpperAligned => pc.wrapping_add_signed(v.wrapping_shl(16)) & !0xffff,
                    };
                    Operand::Target(wrap(ctx, value))
                }),
            };
            if let Some(op) = op {
                out.push(op);
            }
        }
        out
    }
}
