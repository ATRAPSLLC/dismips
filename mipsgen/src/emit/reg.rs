//! Emits `reg.rs`: the `Reg` and `RegClass` enums with their data.

use crate::{
    Error,
    emit::{header, lit},
    model::Isa,
};

/// `src/generated/reg.rs`.
pub fn reg(isa: &Isa) -> Result<String, Error> {
    let mut s = header(isa, "Every MIPS register and register class LLVM defines.");
    for (i, r) in isa.registers.iter().enumerate() {
        if usize::from(r.number) != i + 1 {
            return Err(Error::new(format!("register {} out of order", r.name)));
        }
    }
    let count = isa.registers.len();

    s.push_str(
        "/// A MIPS register, named as LLVM names it.\n\
         ///\n\
         /// The discriminant is LLVM's register number (`Mips::A0`), so the\n\
         /// register-enum arithmetic of LLVM's decoders carries over unchanged.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\n\
         #[cfg_attr(feature = \"serde\", derive(serde::Serialize, serde::Deserialize))]\n\
         #[repr(u16)]\n\
         #[allow(\n    non_camel_case_types,\n    \
         reason = \"LLVM register names verbatim: the conformance key\"\n)]\n\
         pub enum Reg {\n",
    );
    for r in &isa.registers {
        s.push_str(&format!(
            "    /// `${}`\n    {} = {},\n",
            r.asm_name.to_ascii_lowercase(),
            r.name,
            r.number
        ));
    }
    s.push_str("}\n\nimpl Reg {\n");
    s.push_str(&format!(
        "    /// The number of registers.\n    pub const COUNT: usize = {count};\n\n"
    ));
    s.push_str(&format!(
        "    /// Every register, in LLVM's order.\n    pub const ALL: [Self; {count}] = [\n"
    ));
    for r in &isa.registers {
        s.push_str(&format!("        Self::{},\n", r.name));
    }
    s.push_str("    ];\n\n");

    s.push_str(
        "    /// LLVM's name for the register, such as `\"A0\"` or `\"D0_64\"`.\n    \
         #[must_use]\n    pub const fn name(self) -> &'static str {\n        match self {\n",
    );
    for r in &isa.registers {
        s.push_str(&format!(
            "            Self::{} => {},\n",
            r.name,
            lit(&r.name)
        ));
    }
    s.push_str("        }\n    }\n\n");

    s.push_str(
        "    /// The name `llvm-mc` prints, without the `$`, such as `\"4\"`, `\"f0\"`\n    \
         /// or `\"zero\"`.\n    \
         #[must_use]\n    pub const fn asm_name(self) -> &'static str {\n        match self {\n",
    );
    for r in &isa.registers {
        s.push_str(&format!(
            "            Self::{} => {},\n",
            r.name,
            // `printRegName` prints the name in lower case.
            lit(&r.asm_name.to_ascii_lowercase())
        ));
    }
    s.push_str("        }\n    }\n\n");

    s.push_str(
        "    /// The hardware encoding (the register number within its file).\n    \
         #[must_use]\n    pub const fn encoding(self) -> u16 {\n        match self {\n",
    );
    for r in &isa.registers {
        s.push_str(&format!(
            "            Self::{} => {},\n",
            r.name, r.encoding
        ));
    }
    s.push_str("        }\n    }\n\n");

    s.push_str(
        "    /// The registers this one is made of, in LLVM's sub-register order\n    \
         /// (`D0_64` is made of `F0`; `A0_64` of `A0`).\n    \
         #[must_use]\n    pub const fn sub_regs(self) -> &'static [Self] {\n        match self {\n",
    );
    for r in &isa.registers {
        let subs: Vec<String> = r.sub_regs.iter().map(|x| format!("Self::{x}")).collect();
        s.push_str(&format!(
            "            Self::{} => &[{}],\n",
            r.name,
            subs.join(", ")
        ));
    }
    s.push_str("        }\n    }\n\n");

    s.push_str("}\n\n");
    s.push_str(
        "/// The register with LLVM register number `number`.\n\
         #[must_use]\npub const fn from_number(number: u16) -> Option<Reg> {\n    match number {\n",
    );
    for r in &isa.registers {
        s.push_str(&format!("        {} => Some(Reg::{}),\n", r.number, r.name));
    }
    s.push_str("        _ => None,\n    }\n}\n\n");

    // Register classes.
    for (i, c) in isa.reg_classes.iter().enumerate() {
        if usize::from(c.id) != i {
            return Err(Error::new(format!(
                "register class {} out of order",
                c.name
            )));
        }
    }
    s.push_str(
        "/// A register class, named as LLVM names it.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\n\
         #[allow(\n    non_camel_case_types,\n    \
         reason = \"LLVM register class names verbatim\"\n)]\n\
         pub enum RegClass {\n",
    );
    for c in &isa.reg_classes {
        s.push_str(&format!("    /// `{}`\n    {},\n", c.name, c.name));
    }
    s.push_str("}\n\nimpl RegClass {\n");
    s.push_str(
        "    /// LLVM's name for the class.\n    \
         #[must_use]\n    pub const fn name(self) -> &'static str {\n        match self {\n",
    );
    for c in &isa.reg_classes {
        s.push_str(&format!(
            "            Self::{} => {},\n",
            c.name,
            lit(&c.name)
        ));
    }
    s.push_str("        }\n    }\n\n");
    s.push_str(
        "    /// The members in LLVM's allocation order: a decoder's register\n    \
         /// number `n` in this class is `members()[n]` (`MCRegisterClass::getRegister`).\n    \
         #[must_use]\n    pub const fn members(self) -> &'static [Reg] {\n        match self {\n",
    );
    for c in &isa.reg_classes {
        let regs: Vec<String> = c.members.iter().map(|x| format!("Reg::{x}")).collect();
        s.push_str(&format!(
            "            Self::{} => &[{}],\n",
            c.name,
            regs.join(", ")
        ));
    }
    s.push_str("        }\n    }\n}\n");
    Ok(s)
}
