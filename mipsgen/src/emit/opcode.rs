//! Emits `opcode.rs` (the `Opcode` enum and its per-opcode data) and
//! `mnemonic.rs` (the `Mnemonic` enum).

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Error,
    emit::{Index, camel, header, lit},
    model::Isa,
};

/// `src/generated/opcode.rs`.
pub fn opcode(isa: &Isa, index: &Index<'_>) -> Result<String, Error> {
    let mut s = header(
        isa,
        "Every opcode a decode can produce, with LLVM's per-opcode data.",
    );
    s.push_str("use crate::generated::mnemonic::Mnemonic;\n\n");

    // The enum.
    s.push_str(
        "/// One MIPS instruction encoding, named as LLVM names it.\n\
         ///\n\
         /// The set is closed: it is every opcode `MipsDisassembler::getInstruction`\n\
         /// can return, for every configuration. The names are LLVM's verbatim\n\
         /// (`ADDiu`, `LWC1_MM`, `BEQZC_MMR6`), which makes them the key for\n\
         /// comparing against `llvm-mc` and `llvm-objdump`.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\n\
         #[cfg_attr(feature = \"serde\", derive(serde::Serialize, serde::Deserialize))]\n\
         #[repr(u16)]\n\
         #[allow(\n    non_camel_case_types,\n    \
         reason = \"LLVM opcode names verbatim: the conformance key\"\n)]\n\
         pub enum Opcode {\n",
    );
    for i in &index.opcodes {
        s.push_str(&format!(
            "    /// `{}`\n    {},\n",
            i.asm_string.replace('\t', " ").replace('`', "'"),
            i.name
        ));
    }
    s.push_str("}\n\n");

    let n = index.opcodes.len();
    s.push_str("impl Opcode {\n");
    s.push_str(&format!(
        "    /// The number of opcodes.\n    pub const COUNT: usize = {n};\n\n"
    ));
    s.push_str(&format!(
        "    /// Every opcode, in declaration order.\n    pub const ALL: [Self; {n}] = [\n"
    ));
    for i in &index.opcodes {
        s.push_str(&format!("        Self::{},\n", i.name));
    }
    s.push_str("    ];\n\n");

    // name()
    s.push_str(
        "    /// LLVM's name for the opcode, such as `\"ADDiu\"`.\n    \
         #[must_use]\n    pub const fn name(self) -> &'static str {\n        match self {\n",
    );
    for i in &index.opcodes {
        s.push_str(&format!(
            "            Self::{0} => {1},\n",
            i.name,
            lit(&i.name)
        ));
    }
    s.push_str("        }\n    }\n\n");

    // mnemonic()
    s.push_str(
        "    /// The assembly mnemonic, shared by every encoding of the same\n    \
         /// operation (`ADDiu` and `ADDiu_MM` are both [`Mnemonic::Addiu`]).\n    \
         #[must_use]\n    pub const fn mnemonic(self) -> Mnemonic {\n        match self {\n",
    );
    for i in &index.opcodes {
        let m = index
            .mnemonics
            .get(&i.name)
            .ok_or_else(|| Error::new(format!("{}: no mnemonic", i.name)))?;
        s.push_str(&format!(
            "            Self::{} => Mnemonic::{},\n",
            i.name,
            camel(m)
        ));
    }
    s.push_str("        }\n    }\n\n");

    // size()
    s.push_str(
        "    /// The encoding size in bytes: 2 or 4.\n    \
         #[must_use]\n    pub const fn size(self) -> u8 {\n        match self {\n",
    );
    group_arms(
        &mut s,
        index
            .opcodes
            .iter()
            .map(|i| (i.name.as_str(), i.size.to_string())),
    );
    s.push_str("        }\n    }\n\n");

    // asm_string()
    s.push_str(
        "    /// LLVM's `AsmString` for the opcode, verbatim (`\"addiu\\t$rt, $rs, $imm16\"`).\n    \
         #[must_use]\n    pub const fn asm_string(self) -> &'static str {\n        match self {\n",
    );
    for i in &index.opcodes {
        s.push_str(&format!(
            "            Self::{} => {},\n",
            i.name,
            lit(&i.asm_string)
        ));
    }
    s.push_str("        }\n    }\n\n");

    // flags()
    let flag_names: BTreeSet<&str> = index
        .opcodes
        .iter()
        .flat_map(|i| i.flags.iter().map(String::as_str))
        .collect();
    let flag_bit: BTreeMap<&str, usize> = flag_names
        .iter()
        .enumerate()
        .map(|(b, n)| (*n, b))
        .collect();
    if flag_names.len() > 32 {
        return Err(Error::new("more than 32 instruction flags"));
    }
    s.push_str(
        "    /// LLVM's `MCInstrDesc` flags for the opcode.\n    \
         #[must_use]\n    pub const fn flags(self) -> Flags {\n        match self {\n",
    );
    group_arms(
        &mut s,
        index.opcodes.iter().map(|i| {
            let bits: u32 = i
                .flags
                .iter()
                .filter_map(|f| flag_bit.get(f.as_str()))
                .fold(0, |acc, b| acc | (1 << b));
            (i.name.as_str(), format!("Flags({bits:#x})"))
        }),
    );
    s.push_str("        }\n    }\n\n");

    s.push_str("}\n\n");

    s.push_str(
        "/// The opcode with LLVM opcode number `number`, if a decode can produce it.\n\
         #[must_use]\npub const fn from_llvm(number: u16) -> Option<Opcode> {\n    match number {\n",
    );
    for i in &index.opcodes {
        s.push_str(&format!(
            "        llvm::{0} => Some(Opcode::{0}),\n",
            i.name
        ));
    }
    s.push_str("        _ => None,\n    }\n}\n\n");

    // Flags
    s.push_str(
        "/// LLVM's `MCInstrDesc` flags, as a set.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\n\
         pub struct Flags(u32);\n\n\
         impl Flags {\n",
    );
    for (name, bit) in &flag_bit {
        s.push_str(&format!(
            "    /// `MCID::{name}`.\n    pub const {}: Self = Self(1 << {bit});\n",
            upper_snake(name)
        ));
    }
    s.push_str(
        "\n    /// Whether every flag of `other` is set.\n    \
         #[must_use]\n    pub const fn contains(self, other: Self) -> bool {\n        \
         self.0 & other.0 == other.0\n    }\n}\n\n",
    );

    // llvm opcode numbers
    s.push_str(
        "/// LLVM's opcode numbers for every opcode a decoder table or custom decoder\n\
         /// names, as the decode engine works with them before it maps the result to\n\
         /// [`Opcode`].\n\
         #[allow(\n    dead_code,\n    non_upper_case_globals,\n    \
reason = \"LLVM's names verbatim, the full set of which the custom decoders name a few\"\n)]\n\
         pub mod llvm {\n",
    );
    for o in &isa.table_opcodes {
        s.push_str(&format!(
            "    /// `Mips::{0}`.\n    pub const {0}: u16 = {1};\n",
            o.name, o.number
        ));
    }
    s.push_str("}\n");
    Ok(s)
}

/// Writes match arms, joining opcodes with the same value into one or-pattern.
fn group_arms<'a>(s: &mut String, arms: impl Iterator<Item = (&'a str, String)>) {
    let mut by_value: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (name, value) in arms {
        by_value.entry(value).or_default().push(name);
    }
    for (value, names) in by_value {
        let pattern: Vec<String> = names.iter().map(|n| format!("Self::{n}")).collect();
        s.push_str(&format!(
            "            {} => {value},\n",
            pattern.join("\n            | ")
        ));
    }
}

/// `UnmodeledSideEffects` as `UNMODELED_SIDE_EFFECTS`.
fn upper_snake(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_uppercase());
    }
    out
}

/// `src/generated/mnemonic.rs`.
pub fn mnemonic(isa: &Isa, index: &Index<'_>) -> String {
    let mnemonics: BTreeSet<&str> = index.mnemonics.values().map(String::as_str).collect();
    let mut s = header(isa, "Every assembly mnemonic a decode can produce.");
    s.push_str("use core::fmt;\n\n");
    s.push_str(
        "/// An assembly mnemonic, the same for every encoding of an operation.\n\
         ///\n\
         /// The set is closed. `Display` writes the mnemonic as `llvm-mc` does.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\n\
         #[cfg_attr(feature = \"serde\", derive(serde::Serialize, serde::Deserialize))]\n\
         pub enum Mnemonic {\n",
    );
    for m in &mnemonics {
        s.push_str(&format!("    /// `{m}`\n    {},\n", camel(m)));
    }
    s.push_str("}\n\nimpl Mnemonic {\n");
    s.push_str(&format!(
        "    /// The number of mnemonics.\n    pub const COUNT: usize = {};\n\n",
        mnemonics.len()
    ));
    s.push_str(
        "    /// The mnemonic as written in assembly, such as `\"addiu\"`.\n    \
         #[must_use]\n    pub const fn as_str(self) -> &'static str {\n        match self {\n",
    );
    for m in &mnemonics {
        s.push_str(&format!("            Self::{} => {},\n", camel(m), lit(m)));
    }
    s.push_str("        }\n    }\n}\n\n");
    s.push_str(
        "impl fmt::Display for Mnemonic {\n    \
         fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {\n        \
         f.write_str(self.as_str())\n    }\n}\n",
    );
    s
}
