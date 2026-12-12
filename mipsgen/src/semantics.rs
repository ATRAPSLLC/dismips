//! What each instruction does, beyond what LLVM's tables say: control flow,
//! delay slots, memory access, register effects and the typed facets.
//!
//! The facts are curated here by mnemonic or opcode, each table citing the
//! manual it comes from, and then cross-checked against LLVM's own marks
//! (`MCID` flags, `TSFlags`, implicit registers). LLVM's marks are a
//! compiler's view and are known to differ from the architecture in a few
//! named places; every such difference is listed in an exception set here,
//! and generation fails if the set of differences changes. The manuals:
//!
//! - MIPS32/MIPS64 Vol. II-A, the instruction set (MD00086, MD00087), and
//!   for Release 6 the same volumes at revision 6.
//! - microMIPS32/microMIPS64 instruction sets (MD00582, MD00594).
//! - The MIPS DSP module (MD00374), the MSA module (MD00866), MIPS MT
//!   (MD00378), the VZ module (MD00846), and EVA in Vol. II-A.
//! - Cavium Octeon Hardware Reference Manual (BBIT0/1, SAA, SAAD).

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Error,
    model::{AsmPiece, Instruction, Isa},
};

/// How an instruction moves the program counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Control {
    /// Falls through.
    Sequential,
    /// `nal`: writes the link register and falls through (Vol. II-A, NAL).
    Link,
    /// A PC-relative branch.
    Branch {
        /// Whether it depends on a condition.
        conditional: bool,
        /// Whether it writes a link register.
        link: bool,
    },
    /// A jump within the current region (J, JAL, JALX).
    Region {
        /// Whether it writes `$ra`.
        link: bool,
        /// The low bits that come from the instruction: 28 (`instr_index <<
        /// 2`) or 27 (microMIPS, `instr_index << 1`).
        bits: u8,
        /// Whether it switches between the standard and microMIPS encodings.
        switches: bool,
    },
    /// A jump through a register.
    Indirect {
        /// Whether it writes a link register.
        link: bool,
        /// Whether it is a return through `$ra` whatever its operand
        /// (`jraddiusp`).
        returns: bool,
    },
    /// A conditional trap (`teq`, `tgei`, ...).
    Trap,
    /// A system or hypervisor call.
    Syscall,
    /// An unconditional exception: `break`, `sdbbp`, `sigrie`.
    Break,
    /// An exception return: `eret`, `eretnc`, `deret`.
    ExceptionReturn,
}

/// The delay-slot behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Delay {
    /// No delay slot.
    None,
    /// The next instruction always executes.
    Always,
    /// The next instruction executes only when the branch is taken.
    Likely,
    /// A Release 6 compact branch: the next instruction must not be a CTI.
    Forbidden,
}

/// What a memory access does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Reads memory.
    Load,
    /// Writes memory.
    Store,
    /// Reads and writes atomically.
    LoadStore,
    /// A prefetch hint.
    Prefetch,
    /// A cache operation.
    Cache,
}

/// The alignment rule of an access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Align {
    /// Must be aligned to its width.
    Natural,
    /// The left part of an unaligned word (`lwl`, `swl`, ...).
    Left,
    /// The right part of an unaligned word (`lwr`, `swr`, ...).
    Right,
    /// The low bits of the address are ignored (`luxc1`, `suxc1`).
    AlignDown,
}

/// The atomicity of an access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Atomic {
    /// Plain.
    None,
    /// Load linked.
    LoadLinked,
    /// Store conditional.
    StoreConditional,
    /// Atomic add (Octeon `saa`, `saad`).
    Add,
}

/// One curated memory access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Access {
    /// The direction.
    pub kind: Kind,
    /// Bytes per register transferred (0 for prefetch and cache).
    pub width: u8,
    /// Whether a load sign-extends.
    pub signed: bool,
    /// The alignment rule.
    pub align: Align,
    /// The atomicity.
    pub atomic: Atomic,
    /// Whether it uses the user address space from kernel mode (EVA).
    pub user: bool,
    /// The MSA element size in bytes.
    pub element: u8,
    /// How many registers move: 1, 2 for `lwp`/`swp`, 0 for a register
    /// list (counted when decoded).
    pub count: u8,
}

/// The access of a mnemonic, from Vol. II-A and the module manuals (each
/// mnemonic names its instruction page).
fn access(mnemonic: &str) -> Option<Access> {
    let plain = |kind, width, signed| Access {
        kind,
        width,
        signed,
        align: Align::Natural,
        atomic: Atomic::None,
        user: false,
        element: 0,
        count: 1,
    };
    use Kind::{Cache, Load, LoadStore, Prefetch, Store};
    let (base, user) = match mnemonic {
        // EVA: the same accesses through the user mapping (Vol. II-A, LBE...).
        "lbe" | "lbue" | "lhe" | "lhue" | "lwe" | "sbe" | "she" | "swe" | "lwle" | "lwre"
        | "swle" | "swre" | "lle" | "sce" | "cachee" | "prefe" | "llwpe" | "scwpe" => {
            (mnemonic.strip_suffix('e').unwrap_or(mnemonic), true)
        }
        _ => (mnemonic, false),
    };
    let mut a = match base {
        "lb" => plain(Load, 1, true),
        "lbu" | "lbu16" | "lbux" => plain(Load, 1, false),
        "lh" | "lhx" => plain(Load, 2, true),
        "lhu" | "lhu16" => plain(Load, 2, false),
        "lw" | "lw16" | "lwx" | "lwxs" | "lwpc" => plain(Load, 4, true),
        // microMIPS32, LWP/SWP and LWM32/SWM32/LWM16/SWM16.
        "lwp" => Access {
            count: 2,
            ..plain(Load, 4, true)
        },
        "lwm16" | "lwm32" => Access {
            count: 0,
            ..plain(Load, 4, true)
        },
        "swp" => Access {
            count: 2,
            ..plain(Store, 4, false)
        },
        "swm16" | "swm32" => Access {
            count: 0,
            ..plain(Store, 4, false)
        },
        "lwu" | "lwupc" => plain(Load, 4, false),
        "ld" | "ldpc" => plain(Load, 8, false),
        "sb" | "sb16" => plain(Store, 1, false),
        "sh" | "sh16" => plain(Store, 2, false),
        "sw" | "sw16" | "swsp" => plain(Store, 4, false),
        "sd" => plain(Store, 8, false),
        "lwl" | "lwr" | "swl" | "swr" | "ldl" | "ldr" | "sdl" | "sdr" => {
            let kind = if base.starts_with('l') { Load } else { Store };
            let width = if base.contains('d') { 8 } else { 4 };
            let mut a = plain(kind, width, kind == Load && width == 4);
            a.align = if base.ends_with('l') {
                Align::Left
            } else {
                Align::Right
            };
            a
        }
        "ll" => Access {
            atomic: Atomic::LoadLinked,
            ..plain(Load, 4, true)
        },
        "lld" => Access {
            atomic: Atomic::LoadLinked,
            ..plain(Load, 8, false)
        },
        "sc" => Access {
            atomic: Atomic::StoreConditional,
            ..plain(Store, 4, false)
        },
        "scd" => Access {
            atomic: Atomic::StoreConditional,
            ..plain(Store, 8, false)
        },
        // Release 6, LLWP, LLDP, SCWP, SCDP (the supplement): two registers
        // to or from two consecutive words or doublewords.
        "llwp" => Access {
            atomic: Atomic::LoadLinked,
            count: 2,
            ..plain(Load, 4, true)
        },
        "lldp" => Access {
            atomic: Atomic::LoadLinked,
            count: 2,
            ..plain(Load, 8, false)
        },
        "scwp" => Access {
            atomic: Atomic::StoreConditional,
            count: 2,
            ..plain(Store, 4, false)
        },
        "scdp" => Access {
            atomic: Atomic::StoreConditional,
            count: 2,
            ..plain(Store, 8, false)
        },
        // Octeon HRM: store atomic add.
        "saa" => Access {
            atomic: Atomic::Add,
            ..plain(LoadStore, 4, false)
        },
        "saad" => Access {
            atomic: Atomic::Add,
            ..plain(LoadStore, 8, false)
        },
        "lwc1" | "lwxc1" | "lwc2" | "lwc3" => plain(Load, 4, false),
        "ldc1" | "ldxc1" | "ldc2" | "ldc3" => plain(Load, 8, false),
        "swc1" | "swxc1" | "swc2" | "swc3" => plain(Store, 4, false),
        "sdc1" | "sdxc1" | "sdc2" | "sdc3" => plain(Store, 8, false),
        "luxc1" | "suxc1" => Access {
            align: Align::AlignDown,
            ..plain(if base == "luxc1" { Load } else { Store }, 8, false)
        },
        // MSA module: LD.df, ST.df move a whole vector.
        "ld.b" | "ld.h" | "ld.w" | "ld.d" | "st.b" | "st.h" | "st.w" | "st.d" => {
            let kind = if base.starts_with('l') { Load } else { Store };
            Access {
                element: match base.as_bytes().last() {
                    Some(b'b') => 1,
                    Some(b'h') => 2,
                    Some(b'w') => 4,
                    _ => 8,
                },
                ..plain(kind, 16, false)
            }
        }
        "pref" | "prefx" => plain(Prefetch, 0, false),
        "cache" | "synci" => plain(Cache, 0, false),
        _ => return None,
    };
    a.user = user;
    Some(a)
}

/// The control class of an opcode, by mnemonic (Vol. II-A and the
/// microMIPS, MSA, DSP and Octeon manuals, one instruction page each).
fn control(i: &Instruction, mnemonic: &str) -> Control {
    let link = i.implicit_defs.iter().any(|r| r == "RA");
    match mnemonic {
        "nal" => Control::Link,
        "j" => Control::Region {
            link: false,
            bits: if i.name.ends_with("_MM") { 27 } else { 28 },
            switches: false,
        },
        "jal" | "jals" => Control::Region {
            link: true,
            bits: if i.name.ends_with("_MM") { 27 } else { 28 },
            switches: false,
        },
        // JALX: both encodings jump to a word-aligned standard/microMIPS
        // target with `instr_index << 2`.
        "jalx" => Control::Region {
            link: true,
            bits: 28,
            switches: true,
        },
        "jr" | "jr.hb" | "jr16" | "jrc" | "jrc16" | "jic" => Control::Indirect {
            link: false,
            returns: false,
        },
        "jraddiusp" | "jrcaddiusp" => Control::Indirect {
            link: false,
            returns: true,
        },
        "jalr" | "jalr.hb" | "jalrc" | "jalrc.hb" | "jalrs" | "jalrs16" | "jialc" => {
            Control::Indirect {
                link: true,
                returns: false,
            }
        }
        "teq" | "teqi" | "tge" | "tgei" | "tgeiu" | "tgeu" | "tlt" | "tlti" | "tltiu" | "tltu"
        | "tne" | "tnei" => Control::Trap,
        "syscall" | "hypcall" => Control::Syscall,
        "break" | "break16" | "sdbbp" | "sdbbp16" | "sigrie" => Control::Break,
        "eret" | "eretnc" | "deret" => Control::ExceptionReturn,
        _ if i
            .operands
            .iter()
            .any(|o| o.print_method == "printBranchOperand") =>
        {
            Control::Branch {
                conditional: !matches!(mnemonic, "b16" | "bc" | "bc16" | "bal" | "balc"),
                link,
            }
        }
        _ => Control::Sequential,
    }
}

/// The branch-likely opcodes (Vol. II-A, BEQL ... BC1TL, and the
/// supplement's BC2FL and BC2TL): the delay slot is nullified when the
/// branch is not taken.
const LIKELY: &[&str] = &[
    "BC1FL", "BC1TL", "BC2FL", "BC2TL", "BEQL", "BGEZALL", "BGEZL", "BGTZL", "BLEZL", "BLTZALL",
    "BLTZL", "BNEL",
];

/// A floating-point operand format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FpFormat {
    /// Single.
    S,
    /// Double.
    D,
    /// Word.
    W,
    /// Long.
    L,
    /// Paired single.
    Ps,
    /// Paired word (MIPS-3D).
    Pw,
    /// The lower single of a pair.
    Pl,
    /// The upper single of a pair.
    Pu,
}

impl FpFormat {
    /// The format a mnemonic suffix names.
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "s" => Self::S,
            "d" => Self::D,
            "w" => Self::W,
            "l" => Self::L,
            "ps" => Self::Ps,
            "pw" => Self::Pw,
            "pl" => Self::Pl,
            "pu" => Self::Pu,
            _ => return None,
        })
    }

    /// The variant name.
    pub fn name(self) -> &'static str {
        match self {
            Self::S => "S",
            Self::D => "D",
            Self::W => "W",
            Self::L => "L",
            Self::Ps => "Ps",
            Self::Pw => "Pw",
            Self::Pl => "Pl",
            Self::Pu => "Pu",
        }
    }
}

/// The FP condition names of `c.cond.fmt` (Vol. II-A, C.cond.fmt) and
/// `cmp.cond.fmt` (Release 6, CMP.cond.fmt), as variant names.
fn fp_condition(mnemonic: &str) -> Option<&'static str> {
    let cond = mnemonic
        .strip_prefix("c.")
        .or_else(|| mnemonic.strip_prefix("cmp."))?
        .split('.')
        .next()?;
    Some(match cond {
        "f" => "F",
        "un" => "Un",
        "eq" => "Eq",
        "ueq" => "Ueq",
        "olt" => "Olt",
        "ult" => "Ult",
        "ole" => "Ole",
        "ule" => "Ule",
        "sf" => "Sf",
        "ngle" => "Ngle",
        "seq" => "Seq",
        "ngl" => "Ngl",
        "lt" => "Lt",
        "nge" => "Nge",
        "le" => "Le",
        "ngt" => "Ngt",
        "af" => "Af",
        "saf" => "Saf",
        "sun" => "Sun",
        "sueq" => "Sueq",
        "slt" => "Slt",
        "sult" => "Sult",
        "sle" => "Sle",
        "sule" => "Sule",
        _ => return None,
    })
}

/// The DSPControl fields (DSP module, RDDSP/WRDSP: the mask selects among
/// them, so both are taken to touch all of them).
const DSP_CONTROL: &[&str] = &[
    "DSPPos",
    "DSPSCount",
    "DSPCarry",
    "DSPOutFlag",
    "DSPCCond",
    "DSPEFI",
];

/// The implicit registers LLVM's descriptors leave out, as (reads, writes).
///
/// - `addiusp`, `addiur1sp`, `jraddiusp`, `jrcaddiusp` (microMIPS32, ADDIUSP,
///   ADDIUR1SP, JRADDIUSP; Release 6 microMIPS, JRCADDIUSP): `$sp` is
///   implied by the encoding, and the returns read `$ra`.
/// - `bposge32`, `bposge32c` (DSP module, BPOSGE32): branch on DSPControl's
///   `pos` field.
/// - `rddsp`, `wrdsp` (DSP module, RDDSP, WRDSP): read or write the
///   DSPControl fields; LLVM models them as memory instead.
fn implicit_extra(mnemonic: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match mnemonic {
        "addiusp" => (&["SP"], &["SP"]),
        "addiur1sp" => (&["SP"], &[]),
        "jraddiusp" | "jrcaddiusp" => (&["RA", "SP"], &["SP"]),
        "bposge32" | "bposge32c" => (&["DSPPos"], &[]),
        "rddsp" => (DSP_CONTROL, &[]),
        "wrdsp" => (&[], DSP_CONTROL),
        _ => (&[], &[]),
    }
}

/// The extension an opcode belongs to, from its LLVM predicates.
fn extension(i: &Instruction) -> Result<&'static str, Error> {
    let mut found = BTreeSet::new();
    for p in &i.predicates {
        let ext = match p.as_str() {
            "HasDSP" => "Dsp",
            "HasDSPR2" => "DspR2",
            "HasDSPR3" => "DspR3",
            "HasMSA" => "Msa",
            "HasMT" => "Mt",
            "HasVirt" => "Virt",
            "HasEVA" => "Eva",
            "HasCRC" => "Crc",
            "HasGINV" => "Ginv",
            "HasMips3D" => "Mips3d",
            "HasCnMips" => "CnMips",
            "HasCnMipsP" => "CnMipsP",
            _ => continue,
        };
        found.insert(ext);
    }
    match found.len() {
        0 => Ok("Base"),
        1 => Ok(found.into_iter().next().unwrap_or("Base")),
        _ => Err(Error::new(format!("{}: extensions {found:?}", i.name))),
    }
}

/// A logical operand: how `operands()` reads MC operands.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum OpSpec {
    /// A register or immediate as it is.
    Plain(u8),
    /// An immediate printed by `printUImm<bits, offset>`.
    UImm(u8, u8, u8),
    /// `offset(base)`: base at `n`, offset at `n + 1`.
    Mem(u8),
    /// `index(base)`.
    Indexed {
        /// The base operand.
        base: u8,
        /// The index operand.
        index: u8,
    },
    /// `(base)`, no offset.
    Base(u8),
    /// A PC-relative branch offset, and what to add to LLVM's offset to
    /// make it relative to the branch itself (see [`branch_base`]).
    Branch(u8, u8),
    /// A region jump: the operand and the region bits.
    Region(u8, u8),
    /// A register list.
    RegList(u8),
    /// A PC-relative data address or value: the operand and how it is
    /// formed (`Word`: PC + imm; `Double`: (PC & !7) + imm; `Upper`: PC +
    /// (imm << 16); `UpperAligned`: (PC + (imm << 16)) & !0xffff).
    PcRel(u8, &'static str),
}

/// What LLVM's decoder leaves out of a branch offset, by target operand:
/// the distance from the branch to the address its offset is relative to.
///
/// LLVM's `DecodeBranchTarget*` functions mostly store `target - pc`
/// (`brtarget`: `offset * 4 + 4`). Four store only the scaled field:
///
/// - `brtarget7_mm`, `brtarget10_mm` (`b16`, `beqz16`, `bnez16`, `bc16`,
///   `beqzc16`, `bnezc16`): "added to the address of the instruction
///   following the branch", which is `pc + 2` (microMIPS32 Rev. 5.04,
///   B16 and BEQZ16; microMIPS32 Rev. 6.04, BC16: `PC <- PC + 2 +
///   target_offset`). GNU as agrees (`md_pcrel_from`: the delay slot at
///   `addr + 2` for the 7- and 10-bit relocations).
/// - `brtarget26_mm` (`bc`, `balc`, microMIPS Release 6): `PC <- PC + 4 +
///   sign_extend(target_offset)` (microMIPS32 Rev. 6.04, BC and BALC).
/// - `brtarget1SImm16` (`bposge32c`): LLVM's own encoder biases it by 4
///   (`getBranchTargetOpValue1SImm16`), as every 32-bit microMIPS branch.
///
/// LLVM's printer prints `address + offset` for all of them, so its text is
/// 2 or 4 short for these families; the formatter keeps LLVM's text, and
/// `branch_target()` adds the base.
fn branch_base(name: &str, record: &str) -> Result<u8, Error> {
    match record {
        "brtarget" | "brtarget21" | "brtarget21_mm" | "brtarget26" | "brtarget_mm"
        | "brtarget_lsl2_mm" | "brtargetr6" => Ok(0),
        "brtarget7_mm" | "brtarget10_mm" => Ok(2),
        "brtarget26_mm" | "brtarget1SImm16" => Ok(4),
        _ => Err(Error::new(format!(
            "{name}: unknown branch target operand {record}"
        ))),
    }
}

/// The PC-relative forms (Release 6 Vol. II-A, ADDIUPC ... LWUPC; microMIPS32
/// Rev. 5.04, ADDIUPC: `(PC[GPRLEN-1..2] || 0^2) + sign_extend(immediate ||
/// 0^2)`; microMIPS32 Rev. 6.04, ADDIUPC and LWPC: `PC & ~0x3 + ...`). The
/// word forms add to the aligned word of the PC, which only matters for the
/// halfword-aligned microMIPS encodings.
fn pc_relative(mnemonic: &str) -> Option<&'static str> {
    Some(match mnemonic {
        "addiupc" | "lwpc" | "lwupc" => "Word",
        "ldpc" => "Double",
        "auipc" => "Upper",
        "aluipc" => "UpperAligned",
        _ => return None,
    })
}

/// The logical operands of an instruction, from its print program.
fn op_specs(
    i: &Instruction,
    pieces: &[AsmPiece],
    control: Control,
    mnemonic: &str,
) -> Result<Vec<OpSpec>, Error> {
    let mut specs = Vec::new();
    let mut n = 0;
    while let Some(piece) = pieces.get(n) {
        n += 1;
        let AsmPiece::Operand { index, method } = piece else {
            continue;
        };
        let index = *index;
        // `${index}(${base})` and `(${rs})`.
        let text = |k: usize| match pieces.get(k) {
            Some(AsmPiece::Text(t)) => Some(t.as_str()),
            _ => None,
        };
        let operand = |k: usize| match pieces.get(k) {
            Some(AsmPiece::Operand { index, .. }) => Some(*index),
            _ => None,
        };
        if text(n).is_some_and(|t| t.starts_with('('))
            && let Some(base) = operand(n + 1)
            && text(n + 2).is_some_and(|t| t.starts_with(')'))
            && method == "printOperand"
        {
            specs.push(OpSpec::Indexed { base, index });
            n += 2;
            continue;
        }
        if n >= 2 && text(n - 2).is_some_and(|t| t.ends_with('(')) && method == "printOperand" {
            specs.push(OpSpec::Base(index));
            continue;
        }
        let spec = match method.as_str() {
            "printOperand" => match pc_relative(mnemonic) {
                Some(form)
                    if i.operands
                        .get(usize::from(index))
                        .is_some_and(|o| o.reg_class.is_none()) =>
                {
                    OpSpec::PcRel(index, form)
                }
                _ => OpSpec::Plain(index),
            },
            "printBranchOperand" => {
                let record = i
                    .operands
                    .get(usize::from(index))
                    .map_or("", |o| o.record.as_str());
                OpSpec::Branch(index, branch_base(&i.name, record)?)
            }
            "printJumpOperand" => match control {
                Control::Region { bits, .. } => OpSpec::Region(index, bits),
                _ => {
                    return Err(Error::new(format!(
                        "{}: jump operand without a region",
                        i.name
                    )));
                }
            },
            "printMemOperand" => OpSpec::Mem(index),
            "printRegisterList" => OpSpec::RegList(index),
            _ => {
                let args = method
                    .strip_prefix("printUImm<")
                    .and_then(|m| m.strip_suffix('>'))
                    .ok_or_else(|| Error::new(format!("{}: print method {method}", i.name)))?;
                let (bits, offset) = args.split_once(',').unwrap_or((args, "0"));
                let bits = bits
                    .trim()
                    .parse()
                    .map_err(|_| Error::new(method.clone()))?;
                let offset = offset
                    .trim()
                    .parse()
                    .map_err(|_| Error::new(method.clone()))?;
                OpSpec::UImm(index, bits, offset)
            }
        };
        specs.push(spec);
    }
    Ok(specs)
}

/// Everything curated about one opcode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sem {
    /// The control class.
    pub control: Control,
    /// The delay slot.
    pub delay: Delay,
    /// The memory access.
    pub access: Option<Access>,
    /// The extension variant name.
    pub extension: &'static str,
    /// The FP format (the source format of a conversion).
    pub fp_format: Option<FpFormat>,
    /// A conversion's (to, from) formats.
    pub cvt: Option<(FpFormat, FpFormat)>,
    /// The FP condition variant name.
    pub fp_condition: Option<&'static str>,
    /// The MSA data format variant name.
    pub msa_format: Option<&'static str>,
    /// The DSP data format variant name.
    pub dsp_format: Option<&'static str>,
    /// The logical operands.
    pub operands: Vec<OpSpec>,
    /// The architectural implicit reads.
    pub implicit_reads: Vec<String>,
    /// The architectural implicit writes.
    pub implicit_writes: Vec<String>,
    /// The MC operands that are written (the defs).
    pub defs: u8,
    /// The defs that are also read (tied to a use, such as `lwl`'s `rt`).
    pub defs_read: u8,
    /// The MC operands that name a register of another context, neither
    /// read nor written in the running one ([`ELSEWHERE`]).
    pub elsewhere: u8,
}

/// The register classes of the FPU.
const FP_CLASSES: &[&str] = &["FGR32", "FGR64", "AFGR64", "FGR32CC", "FGR64CC", "FCC"];

/// Derives the semantics of every opcode, in the order of `isa.instructions`,
/// and checks them against LLVM's marks.
///
/// # Errors
///
/// A cross-check whose set of differences from LLVM is not the documented
/// one, or a mnemonic a facet cannot parse.
pub fn derive(isa: &Isa, pieces: &BTreeMap<String, Vec<AsmPiece>>) -> Result<Vec<Sem>, Error> {
    let mut out = Vec::new();
    let mut load_flag_missing = BTreeSet::new();
    let mut flag_without_access = BTreeSet::new();
    let mut cti_sequential = BTreeSet::new();
    for i in &isa.instructions {
        let mnemonic = i.asm_string.split(['\t', ' ']).next().unwrap_or("");
        let flags: BTreeSet<&str> = i.flags.iter().map(String::as_str).collect();
        let control = control(i, mnemonic);

        // Control cross-checks.
        let marked = ["Branch", "Call", "IndirectBranch", "DelaySlot"]
            .iter()
            .any(|f| flags.contains(f))
            || i.ts_flags & (1 << 5) != 0;
        if marked && control == Control::Sequential {
            return Err(Error::new(format!(
                "{}: LLVM marks a CTI, curated sequential",
                i.name
            )));
        }
        if i.ts_flags & (1 << 4) != 0 && control == Control::Sequential {
            cti_sequential.insert(i.name.clone());
        }

        let delay = if LIKELY.contains(&i.name.as_str()) {
            if !flags.contains("DelaySlot") {
                return Err(Error::new(format!(
                    "{}: likely without a delay slot",
                    i.name
                )));
            }
            Delay::Likely
        } else if flags.contains("DelaySlot") {
            Delay::Always
        } else if i.ts_flags & (1 << 5) != 0 {
            Delay::Forbidden
        } else {
            Delay::None
        };
        if delay != Delay::None
            && matches!(
                control,
                Control::Sequential | Control::Trap | Control::Syscall | Control::Break
            )
        {
            return Err(Error::new(format!("{}: delay slot on {control:?}", i.name)));
        }

        // Memory cross-checks.
        let access = access(mnemonic);
        let prog = pieces
            .get(&i.name)
            .ok_or_else(|| Error::new(format!("{}: no print program", i.name)))?;
        let operands = op_specs(i, prog, control, mnemonic)?;
        let has_mem = operands.iter().any(|s| {
            matches!(s, OpSpec::Mem(_) | OpSpec::Indexed { .. } | OpSpec::Base(_))
                || matches!(s, OpSpec::PcRel(_, "Word" | "Double")) && mnemonic.starts_with('l')
        });
        if has_mem && access.is_none() {
            return Err(Error::new(format!("{}: memory operand, no access", i.name)));
        }
        if let Some(a) = access {
            if !has_mem {
                return Err(Error::new(format!(
                    "{}: access without a memory operand",
                    i.name
                )));
            }
            let flagged = match a.kind {
                Kind::Load => flags.contains("MayLoad"),
                Kind::Store => flags.contains("MayStore"),
                Kind::LoadStore => flags.contains("MayLoad") && flags.contains("MayStore"),
                Kind::Prefetch | Kind::Cache => true,
            };
            if !flagged {
                load_flag_missing.insert(i.name.clone());
            }
        } else if flags.contains("MayLoad") || flags.contains("MayStore") {
            flag_without_access.insert(i.name.clone());
        }

        // Facets.
        let ext = extension(i)?;
        let parts: Vec<&str> = mnemonic.split('.').collect();
        let fpu = i.operands.iter().any(|o| {
            o.reg_class
                .as_deref()
                .is_some_and(|c| FP_CLASSES.contains(&c))
        }) && !matches!(ext, "Msa");
        let (fp_format, cvt) = if fpu && parts.len() >= 2 {
            let last = parts.last().copied().and_then(FpFormat::parse);
            let conv = ["cvt", "round", "trunc", "ceil", "floor"].contains(&parts[0]);
            let cvt = if conv && parts.len() == 3 {
                let to = FpFormat::parse(parts[1])
                    .ok_or_else(|| Error::new(format!("{}: conversion {mnemonic}", i.name)))?;
                let from =
                    last.ok_or_else(|| Error::new(format!("{}: conversion {mnemonic}", i.name)))?;
                Some((to, from))
            } else {
                None
            };
            (last, cvt)
        } else {
            (None, None)
        };
        let fp_condition = if fpu || mnemonic.starts_with("cmp.") && ext == "Base" {
            fp_condition(mnemonic)
        } else {
            None
        };
        if (mnemonic.starts_with("c.") || mnemonic.starts_with("cmp."))
            && ext == "Base"
            && fp_condition.is_none()
        {
            return Err(Error::new(format!(
                "{}: FP condition of {mnemonic}",
                i.name
            )));
        }
        let msa_format = if ext == "Msa" {
            match parts.last().copied() {
                Some("b") => Some("B"),
                Some("h") => Some("H"),
                Some("w") => Some("W"),
                Some("d") => Some("D"),
                Some("v") => Some("V"),
                _ => None,
            }
        } else {
            None
        };

        // The DSP module names a format in a suffix after the operation and
        // any condition (`addu.qb`, `cmpu.eq.qb`, `muleu_s.ph.qbl`): the
        // first of `qb`, `ph`, `w`, `l` is the format of the result.
        let dsp_format = if ext.starts_with("Dsp") {
            parts.iter().skip(1).find_map(|p| match *p {
                "qb" => Some("Qb"),
                "ph" => Some("Ph"),
                "w" => Some("W"),
                "l" => Some("L"),
                _ => None,
            })
        } else {
            None
        };

        // Registers: LLVM's implicit lists without its codegen clobbers.
        // `AT` on branches and `jic` is the long-branch expansion's scratch
        // register; `RA` on the `jalr` forms is their explicit `rd`.
        let explicit_link =
            matches!(control, Control::Indirect { link: true, .. }) && i.num_defs > 0;
        let (extra_reads, extra_writes) = implicit_extra(mnemonic);
        let mut implicit_writes: Vec<String> = i
            .implicit_defs
            .iter()
            .filter(|r| !(r.as_str() == "AT" && control != Control::Sequential))
            .filter(|r| !(r.as_str() == "RA" && explicit_link))
            .cloned()
            .collect();
        let mut implicit_reads = i.implicit_uses.clone();
        for (list, extra) in [
            (&mut implicit_reads, extra_reads),
            (&mut implicit_writes, extra_writes),
        ] {
            for r in extra {
                if list.iter().any(|x| x == r) {
                    return Err(Error::new(format!("{}: LLVM already lists {r}", i.name)));
                }
                list.push((*r).to_string());
            }
        }
        // Every linking CTI writes `$ra`, implicitly or through its `rd`.
        let links = matches!(
            control,
            Control::Link
                | Control::Branch { link: true, .. }
                | Control::Region { link: true, .. }
                | Control::Indirect { link: true, .. }
        );
        if links && !explicit_link && !implicit_writes.iter().any(|r| r == "RA") {
            return Err(Error::new(format!("{}: links without writing RA", i.name)));
        }
        if !links && implicit_writes.iter().any(|r| r == "RA") {
            return Err(Error::new(format!("{}: writes RA without linking", i.name)));
        }
        let (defs, elsewhere) = match ELSEWHERE.iter().find(|e| e.0 == i.name) {
            Some(&(_, llvm_defs, defs, mask)) if llvm_defs == i.num_defs => (defs, mask),
            Some(&(_, llvm_defs, ..)) => {
                return Err(Error::new(format!(
                    "{}: LLVM now has {} defs, not {llvm_defs}",
                    i.name, i.num_defs
                )));
            }
            None => (i.num_defs, 0),
        };
        let mut defs_read = 0u8;
        for o in &i.operands {
            if let Some(t) = o.tied_to
                && t < i.num_defs
                && t < 8
            {
                defs_read |= 1 << t;
            }
        }

        out.push(Sem {
            control,
            delay,
            access,
            extension: ext,
            fp_format,
            cvt,
            fp_condition,
            msa_format,
            dsp_format,
            operands,
            implicit_reads,
            implicit_writes,
            defs,
            defs_read,
            elsewhere,
        });
    }
    check_set("IsCTI but sequential", &cti_sequential, LLVM_CTI_SEQUENTIAL)?;
    check_set(
        "accesses LLVM does not flag MayLoad/MayStore",
        &load_flag_missing,
        LLVM_UNFLAGGED_ACCESS,
    )?;
    check_set(
        "MayLoad/MayStore without a memory operand",
        &flag_without_access,
        LLVM_FLAGGED_WITHOUT_ACCESS,
    )?;
    Ok(out)
}

/// Fails unless `found` is exactly the documented `expected` set.
fn check_set(what: &str, found: &BTreeSet<String>, expected: &[&str]) -> Result<(), Error> {
    let expected: BTreeSet<String> = expected.iter().map(|s| (*s).to_string()).collect();
    if *found == expected {
        return Ok(());
    }
    let new: Vec<&String> = found.difference(&expected).collect();
    let gone: Vec<&String> = expected.difference(found).collect();
    Err(Error::new(format!(
        "{what}: new {new:?}, no longer {gone:?}"
    )))
}

/// Opcodes LLVM marks `IsCTI` that transfer no control. LLVM uses the mark
/// to keep instructions out of R6 forbidden slots, not only for CTIs.
const LLVM_CTI_SEQUENTIAL: &[&str] = &[
    "CMP_AF_D_MMR6",
    "CMP_AF_S_MMR6",
    "CMP_EQ_D",
    "CMP_EQ_D_MMR6",
    "CMP_EQ_S",
    "CMP_EQ_S_MMR6",
    "CMP_F_D",
    "CMP_F_S",
    "CMP_LE_D",
    "CMP_LE_D_MMR6",
    "CMP_LE_S",
    "CMP_LE_S_MMR6",
    "CMP_LT_D",
    "CMP_LT_D_MMR6",
    "CMP_LT_S",
    "CMP_LT_S_MMR6",
    "CMP_SAF_D",
    "CMP_SAF_D_MMR6",
    "CMP_SAF_S",
    "CMP_SAF_S_MMR6",
    "CMP_SEQ_D",
    "CMP_SEQ_D_MMR6",
    "CMP_SEQ_S",
    "CMP_SEQ_S_MMR6",
    "CMP_SLE_D",
    "CMP_SLE_D_MMR6",
    "CMP_SLE_S",
    "CMP_SLE_S_MMR6",
    "CMP_SLT_D",
    "CMP_SLT_D_MMR6",
    "CMP_SLT_S",
    "CMP_SLT_S_MMR6",
    "CMP_SUEQ_D",
    "CMP_SUEQ_D_MMR6",
    "CMP_SUEQ_S",
    "CMP_SUEQ_S_MMR6",
    "CMP_SULE_D",
    "CMP_SULE_D_MMR6",
    "CMP_SULE_S",
    "CMP_SULE_S_MMR6",
    "CMP_SULT_D",
    "CMP_SULT_D_MMR6",
    "CMP_SULT_S",
    "CMP_SULT_S_MMR6",
    "CMP_SUN_D",
    "CMP_SUN_D_MMR6",
    "CMP_SUN_S",
    "CMP_SUN_S_MMR6",
    "CMP_UEQ_D",
    "CMP_UEQ_D_MMR6",
    "CMP_UEQ_S",
    "CMP_UEQ_S_MMR6",
    "CMP_ULE_D",
    "CMP_ULE_D_MMR6",
    "CMP_ULE_S",
    "CMP_ULE_S_MMR6",
    "CMP_ULT_D",
    "CMP_ULT_D_MMR6",
    "CMP_ULT_S",
    "CMP_ULT_S_MMR6",
    "CMP_UN_D",
    "CMP_UN_D_MMR6",
    "CMP_UN_S",
    "CMP_UN_S_MMR6",
    "PAUSE",
    "WAIT",
];

/// Accesses LLVM's descriptors do not flag: the R6 PC-relative loads (no
/// memory operand in LLVM's model) and the indexed FP and microMIPS loads
/// and stores LLVM leaves unflagged.
const LLVM_UNFLAGGED_ACCESS: &[&str] = &[
    "LDPC",
    "LUXC1",
    "LUXC164",
    "LUXC1_MM",
    "LWPC",
    "LWPC_MMR6",
    "LWUPC",
    "LWXS_MM",
    "SAA",
    "SAAD",
    "SUXC1",
    "SUXC164",
    "SUXC1_MM",
];

/// The instructions an operand of which names a register of another context
/// than the running one: `(opcode, LLVM's def count, the def count, the mask
/// of those MC operands)`. Such a register is neither read nor written in
/// the running context, where LLVM's operand lists read or write it.
///
/// - `fork rd, rs, rt` (MD00378) sets `rd` of the thread context it starts to
///   `rt` and starts it at `rs`: it reads `rs` and `rt`. LLVM lists `rs` and
///   `rd` as defs (MC `[rs, rd, rt]`).
/// - `mftr rd, rt, u, sel, h` reads register `rt` of the target thread
///   context (MC `[rd, rt, ...]`); `mttr rt, rd, u, sel, h` writes `rd` of it
///   (MC `[rd, rt, ...]`).
/// - `rdpgpr rd, rt` reads `rt` of the previous shadow register set (MD00087,
///   "RDPGPR"), `wrpgpr rd, rt` writes `rd` of it (MC `[rd, rt]`), in the
///   microMIPS Release 6 encoding LLVM decodes, and in the standard encoding
///   of Release 2 on and the microMIPS encoding before Release 6, which the
///   supplement does (MD00086 and MD00582, "RDPGPR", "WRPGPR").
pub const ELSEWHERE: &[(&str, u8, u8, u8)] = &[
    ("FORK", 2, 0, 0b010),
    ("MFTR", 1, 1, 0b010),
    ("MTTR", 1, 0, 0b001),
    ("RDPGPR", 1, 1, 0b010),
    ("RDPGPR_MM", 1, 1, 0b010),
    ("RDPGPR_MMR6", 1, 1, 0b010),
    ("WRPGPR", 1, 0, 0b001),
    ("WRPGPR_MM", 1, 0, 0b001),
    ("WRPGPR_MMR6", 1, 0, 0b001),
];

/// Opcodes flagged `MayLoad`/`MayStore` that access no memory: DSP
/// instructions that read or write `DSPControl`, which LLVM models as memory.
const LLVM_FLAGGED_WITHOUT_ACCESS: &[&str] = &[
    "ABSQ_S_PH",
    "ABSQ_S_PH_MM",
    "ABSQ_S_QB",
    "ABSQ_S_QB_MMR2",
    "ABSQ_S_W",
    "ABSQ_S_W_MM",
    "ADDQ_S_W",
    "ADDQ_S_W_MM",
    "ADDSC",
    "ADDU_PH",
    "ADDU_PH_MMR2",
    "ADDU_S_PH",
    "ADDU_S_PH_MMR2",
    "ADDWC",
    "CMPGDU_EQ_QB",
    "CMPGDU_EQ_QB_MMR2",
    "CMPGDU_LE_QB",
    "CMPGDU_LE_QB_MMR2",
    "CMPGDU_LT_QB",
    "CMPGDU_LT_QB_MMR2",
    "CMPGU_EQ_QB",
    "CMPGU_EQ_QB_MM",
    "CMPGU_LE_QB",
    "CMPGU_LE_QB_MM",
    "CMPGU_LT_QB",
    "CMPGU_LT_QB_MM",
    "CMPU_EQ_QB",
    "CMPU_EQ_QB_MM",
    "CMPU_LE_QB",
    "CMPU_LE_QB_MM",
    "CMPU_LT_QB",
    "CMPU_LT_QB_MM",
    "CMP_EQ_PH",
    "CMP_EQ_PH_MM",
    "CMP_LE_PH",
    "CMP_LE_PH_MM",
    "CMP_LT_PH",
    "CMP_LT_PH_MM",
    "INSV",
    "INSV_MM",
    "MULEQ_S_W_PHL",
    "MULEQ_S_W_PHL_MM",
    "MULEQ_S_W_PHR",
    "MULEQ_S_W_PHR_MM",
    "MULEU_S_PH_QBL",
    "MULEU_S_PH_QBL_MM",
    "MULEU_S_PH_QBR",
    "MULEU_S_PH_QBR_MM",
    "MULQ_RS_PH",
    "MULQ_RS_PH_MM",
    "MULQ_RS_W",
    "MULQ_RS_W_MMR2",
    "MULQ_S_PH",
    "MULQ_S_PH_MMR2",
    "MULQ_S_W",
    "MULQ_S_W_MMR2",
    "MUL_PH",
    "MUL_S_PH",
    "MUL_S_PH_MMR2",
    "PICK_PH",
    "PICK_PH_MM",
    "PICK_QB",
    "PICK_QB_MM",
    "PRECRQU_S_QB_PH",
    "PRECRQU_S_QB_PH_MM",
    "PRECRQ_RS_PH_W",
    "PRECRQ_RS_PH_W_MM",
    "PRECR_QB_PH",
    "PRECR_QB_PH_MMR2",
    "RDDSP",
    "RDDSP_MM",
    "SHLLV_PH",
    "SHLLV_PH_MM",
    "SHLLV_QB",
    "SHLLV_QB_MM",
    "SHLLV_S_PH",
    "SHLLV_S_PH_MM",
    "SHLLV_S_W",
    "SHLLV_S_W_MM",
    "SHLL_S_PH",
    "SHLL_S_PH_MM",
    "SHLL_S_W",
    "SHLL_S_W_MM",
    "SUBQ_S_W",
    "SUBQ_S_W_MM",
    "SUBU_PH",
    "SUBU_PH_MMR2",
    "SUBU_S_PH",
    "SUBU_S_PH_MMR2",
    "WRDSP",
    "WRDSP_MM",
];
