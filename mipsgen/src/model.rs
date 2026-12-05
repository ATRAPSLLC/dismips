//! The intermediate model written to `gen/isa.json`.
//!
//! It holds everything dismips takes from LLVM's MIPS description, in a form
//! that no longer depends on TableGen's output format: `extract` builds it
//! from `llvm-tblgen` output, `emit` turns it into Rust. Every list is in a
//! deterministic order, so the committed JSON changes only when LLVM's data
//! does.

use serde::{Deserialize, Serialize};

/// The bytecode operation that starts a try/else-try frame.
pub const OPC_SCOPE: u8 = 1;
/// The bytecode operation that switches on an instruction field.
pub const OPC_SWITCH_FIELD: u8 = 2;
/// The bytecode operation that requires an instruction field to equal a value.
pub const OPC_CHECK_FIELD: u8 = 3;
/// The bytecode operation that requires a decoder predicate to hold.
pub const OPC_CHECK_PREDICATE: u8 = 4;
/// The bytecode operation that decodes to an opcode through an operand decoder.
pub const OPC_DECODE: u8 = 5;

/// Everything dismips is generated from.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Isa {
    /// The LLVM release tag the model was extracted from.
    pub llvm_tag: String,
    /// Every target register, in LLVM's enum order (number 1 upwards).
    pub registers: Vec<Register>,
    /// Every register class, in LLVM's class-ID order.
    pub reg_classes: Vec<RegClass>,
    /// Every subtarget feature, in LLVM's feature-enum order.
    pub features: Vec<Feature>,
    /// Every CPU `-mcpu` accepts, sorted by name.
    pub cpus: Vec<Cpu>,
    /// The decoder predicates, indexed by predicate number: each is a
    /// conjunction of possibly negated features.
    pub predicates: Vec<Vec<FeatureTerm>>,
    /// The decoder tables, sorted by name.
    pub tables: Vec<Table>,
    /// The operand-decoder bodies, indexed by decoder number.
    pub decoders: Vec<Vec<Stmt>>,
    /// Every instruction a decode can produce, sorted by name.
    pub instructions: Vec<Instruction>,
    /// Every LLVM opcode a chain table or custom decoder names, by number:
    /// the producible ones, the placeholders a rewriting decoder always
    /// replaces, and the opcodes the custom decoders compare against.
    pub table_opcodes: Vec<NamedOpcode>,
    /// The print aliases of the producible opcodes, sorted by opcode name.
    pub aliases: Vec<AliasSet>,
}

/// An LLVM opcode number with its name.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct NamedOpcode {
    /// LLVM's record name.
    pub name: String,
    /// LLVM's opcode-enum value.
    pub number: u16,
}

/// One target register.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Register {
    /// LLVM's record name, such as `A0` or `D0_64`.
    pub name: String,
    /// LLVM's register-enum value (`Mips::A0`).
    pub number: u16,
    /// The name `getRegisterName` returns: the `AsmName`, such as `4` or
    /// `zero`, or the record name where that is empty (`DSPCarry`).
    pub asm_name: String,
    /// The hardware encoding (`HWEncoding`).
    pub encoding: u16,
    /// The registers this one is made of, in LLVM's sub-register order.
    pub sub_regs: Vec<String>,
}

/// One register class.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RegClass {
    /// LLVM's class name, such as `GPR32`.
    pub name: String,
    /// LLVM's class ID (`Mips::GPR32RegClassID`).
    pub id: u16,
    /// The members in allocation order: `getRegister(n)` is `members[n]`.
    pub members: Vec<String>,
}

/// One subtarget feature.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Feature {
    /// LLVM's record name, such as `FeatureMips32r2`.
    pub name: String,
    /// LLVM's feature-enum value.
    pub index: u8,
    /// The `-mattr` spelling, such as `mips32r2`.
    pub key: String,
    /// The features it implies directly.
    pub implies: Vec<String>,
}

/// One CPU `-mcpu` accepts.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Cpu {
    /// The `-mcpu` spelling, such as `mips32r2`.
    pub name: String,
    /// The features it enables directly.
    pub features: Vec<String>,
}

/// One term of a decoder predicate.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FeatureTerm {
    /// The feature's record name.
    pub feature: String,
    /// Whether the term requires the feature to be absent.
    pub negated: bool,
}

/// One decoder table.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// The decoder namespace and width, such as `Mips32` or `MicroMips16`.
    pub name: String,
    /// The width of the instruction unit it decodes, 16 or 32.
    pub bits: u8,
    /// The bytecode in LLVM's layout, with the operations renumbered to the
    /// `OPC_*` constants of this module, as lowercase hex.
    pub program: String,
}

/// One statement of an operand-decoder body.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    /// `tmp = fieldFromInstruction(insn, start, len)`.
    Field {
        /// The field's lowest bit.
        start: u8,
        /// The field's width in bits.
        len: u8,
    },
    /// `tmp |= fieldFromInstruction(insn, start, len) << shift`.
    OrField {
        /// The field's lowest bit.
        start: u8,
        /// The field's width in bits.
        len: u8,
        /// Where the field lands in `tmp`.
        shift: u8,
    },
    /// `tmp = value`.
    Const(u64),
    /// `MI.addOperand(MCOperand::createImm(tmp))`.
    AddImm,
    /// `Check(S, function(MI, tmp or insn, Address, Decoder))`.
    Call {
        /// The C++ function with its template arguments, verbatim.
        function: String,
        /// Whether the function receives the whole instruction word rather
        /// than `tmp`.
        whole_insn: bool,
    },
}

/// One instruction a decoder table can produce.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    /// LLVM's record name, such as `ADDiu_MM`.
    pub name: String,
    /// LLVM's opcode-enum value.
    pub llvm_opcode: u16,
    /// The encoding size in bytes.
    pub size: u8,
    /// `MCInstrDesc::NumOperands`.
    pub num_operands: u8,
    /// `MCInstrDesc::NumDefs`.
    pub num_defs: u8,
    /// The `MCID::*` flags that are set, by name.
    pub flags: Vec<String>,
    /// `MCInstrDesc::TSFlags`.
    pub ts_flags: u64,
    /// Implicitly read registers.
    pub implicit_uses: Vec<String>,
    /// Implicitly written registers.
    pub implicit_defs: Vec<String>,
    /// The flat MC operands, in `MCInst` order.
    pub operands: Vec<Operand>,
    /// The `AsmString`, verbatim.
    pub asm_string: String,
    /// The `DecoderNamespace`.
    pub namespace: String,
    /// The `Predicates` records, by name.
    pub predicates: Vec<String>,
}

/// One flat MC operand of an instruction.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Operand {
    /// The `.td` operand name (`rt`, `addr`); a sub-operand of a complex
    /// operand carries its parent's name.
    pub name: String,
    /// The index of this operand within its complex operand, 0 for a simple one.
    pub sub_index: u8,
    /// The operand's record, such as `GPR32Opnd` or `simm16`.
    pub record: String,
    /// The record of the complex operand this belongs to, or `record` itself.
    pub parent_record: String,
    /// The register class, for a register operand.
    pub reg_class: Option<String>,
    /// The `MCOI::OperandType`, such as `OPERAND_REGISTER`.
    pub kind: String,
    /// The operand this one is tied to, if any.
    pub tied_to: Option<u8>,
    /// The print method of the operand (or of its complex parent).
    pub print_method: String,
}

/// The print aliases of one opcode (`printAliasInstr`), in LLVM's trial
/// order.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AliasSet {
    /// LLVM's record name of the opcode.
    pub opcode: String,
    /// The patterns, tried in order.
    pub patterns: Vec<AliasPattern>,
}

/// One `AliasPattern` with its conditions and string.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AliasPattern {
    /// The MC operand count the pattern needs; a pattern with another count
    /// ends the search for this opcode (`matchAliasPatterns`).
    pub num_operands: u8,
    /// The conditions, in order; operand conditions consume one operand each.
    pub conds: Vec<AliasCond>,
    /// The alias text: the mnemonic, then literal text and operands.
    pub asm: Vec<AsmPiece>,
}

/// One `AliasPatternCond`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum AliasCond {
    /// `K_Feature`: the feature (record name) is enabled.
    Feature(String),
    /// `K_NegFeature`: the feature is disabled.
    NegFeature(String),
    /// `K_Ignore`: any operand.
    Ignore,
    /// `K_Reg`: this register (record name).
    Reg(String),
    /// `K_TiedReg`: the same register as operand `n`.
    TiedReg(u8),
    /// `K_Imm`: an immediate equal to this value as `int32_t`.
    Imm(i32),
    /// `K_RegClass`: a register of this class (name).
    RegClass(String),
}

/// One piece of assembly text.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum AsmPiece {
    /// Literal text.
    Text(String),
    /// An MC operand printed by an `InstPrinter` method.
    Operand {
        /// The MC operand index.
        index: u8,
        /// The print method with its template arguments, as in the `.td`
        /// files (`printUImm<10>`).
        method: String,
    },
}

/// The instructions dismips decodes beyond LLVM's: architected encodings
/// LLVM's MIPS target lacks or reads as another instruction, written by
/// hand in `gen/supplement.json` from the MIPS manuals and merged into the
/// model by [`crate::supplement::merged`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Supplement {
    /// The tables, one per unit kind.
    pub tables: Vec<SupplementTable>,
}

/// One supplement table: entries tried in order, before LLVM's chain.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SupplementTable {
    /// The table name, such as `Supplement32`.
    pub name: String,
    /// The width of the unit it decodes, 32.
    pub bits: u8,
    /// The entries, tried in order.
    pub entries: Vec<SupplementEntry>,
}

/// One supplement encoding.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SupplementEntry {
    /// The manual and instruction page that define the encoding.
    pub source: String,
    /// The fields the encoding fixes.
    pub fields: Vec<FieldValue>,
    /// The features it needs, as one conjunction.
    pub predicate: Vec<FeatureTerm>,
    /// The operand decoder.
    pub decoder: Vec<Stmt>,
    /// The instruction, as LLVM would describe it. Its `llvm_opcode` is 0:
    /// the merge numbers it after LLVM's opcodes.
    pub instruction: Instruction,
    /// Its print aliases, in trial order.
    pub aliases: Vec<AliasPattern>,
}

/// A fixed field of an encoding.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct FieldValue {
    /// The field's lowest bit.
    pub start: u8,
    /// The field's width in bits.
    pub len: u8,
    /// The required value.
    pub value: u64,
}
