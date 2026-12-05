//! Emits `format.rs`: each opcode's `AsmString` as a print program, and the
//! alias patterns of `printAliasInstr`.

use std::collections::BTreeMap;

use crate::{
    Error,
    emit::{Index, features::const_name, header, lit},
    model::{AliasCond, AsmPiece, Instruction, Isa},
};

/// The pieces of an `AsmString` as `printInstruction` prints it: literal
/// text, `$$` as `$`, and `$name` or `${name}` as the operand `name` printed
/// by its print method at the index of its first MC operand.
///
/// # Errors
///
/// Syntax the MIPS strings do not use (variants, modifiers, escapes) or an
/// operand name the instruction does not have.
pub fn asm_pieces(i: &Instruction) -> Result<Vec<AsmPiece>, Error> {
    let bad = |why: &str| Error::new(format!("{}: AsmString {:?}: {why}", i.name, i.asm_string));
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut chars = i.asm_string.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '$' => {}
            '{' | '|' | '}' | '\\' => return Err(bad("variant or escape syntax")),
            _ => {
                text.push(c);
                continue;
            }
        }
        if chars.peek() == Some(&'$') {
            chars.next();
            text.push('$');
            continue;
        }
        let braced = chars.peek() == Some(&'{');
        if braced {
            chars.next();
        }
        let mut name = String::new();
        while let Some(&n) = chars.peek() {
            if n.is_ascii_alphanumeric() || n == '_' {
                name.push(n);
                chars.next();
            } else {
                break;
            }
        }
        if braced && chars.next() != Some('}') {
            return Err(bad("operand modifier"));
        }
        if name.is_empty() {
            return Err(bad("empty operand name"));
        }
        let (index, operand) = i
            .operands
            .iter()
            .enumerate()
            .find(|(_, o)| o.name == name && o.sub_index == 0)
            .ok_or_else(|| bad(&format!("no operand {name}")))?;
        if !text.is_empty() {
            pieces.push(AsmPiece::Text(std::mem::take(&mut text)));
        }
        pieces.push(AsmPiece::Operand {
            index: u8::try_from(index).map_err(|_| bad("operand index"))?,
            method: operand.print_method.clone(),
        });
    }
    if !text.is_empty() {
        pieces.push(AsmPiece::Text(text));
    }
    Ok(pieces)
}

/// The `Print` expression of a print method.
fn print(method: &str) -> Result<String, Error> {
    Ok(match method {
        "printOperand" => "Print::Operand".to_string(),
        "printBranchOperand" => "Print::Branch".to_string(),
        "printJumpOperand" => "Print::Jump".to_string(),
        "printMemOperand" => "Print::Mem".to_string(),
        "printRegisterList" => "Print::RegList".to_string(),
        _ => {
            let args = method
                .strip_prefix("printUImm<")
                .and_then(|m| m.strip_suffix('>'))
                .ok_or_else(|| Error::new(format!("print method {method} not ported")))?;
            let (bits, offset) = args.split_once(',').unwrap_or((args, "0"));
            let bits: u8 = bits
                .trim()
                .parse()
                .map_err(|_| Error::new(format!("print method {method}")))?;
            let offset: u8 = offset
                .trim()
                .parse()
                .map_err(|_| Error::new(format!("print method {method}")))?;
            if bits > 32 {
                return Err(Error::new(format!("print method {method}: too wide")));
            }
            format!("Print::UImm {{ bits: {bits}, offset: {offset} }}")
        }
    })
}

/// A Rust slice expression of `pieces`; the leading text up to its first
/// space or tab becomes the mnemonic.
fn pieces_expr(pieces: &[AsmPiece], what: &str) -> Result<String, Error> {
    let mut out = Vec::new();
    for (n, piece) in pieces.iter().enumerate() {
        match piece {
            AsmPiece::Text(text) if n == 0 => {
                let split = text.find([' ', '\t']).unwrap_or(text.len());
                let (mnemonic, rest) = text.split_at(split);
                if mnemonic.is_empty() {
                    return Err(Error::new(format!("{what}: no mnemonic")));
                }
                out.push(format!("Piece::Mnemonic({})", lit(mnemonic)));
                if !rest.is_empty() {
                    out.push(format!("Piece::Text({})", lit(rest)));
                }
            }
            AsmPiece::Text(text) => out.push(format!("Piece::Text({})", lit(text))),
            AsmPiece::Operand { index, method } => {
                if n == 0 {
                    return Err(Error::new(format!("{what}: starts with an operand")));
                }
                out.push(format!("Piece::Op({index}, {})", print(method)?));
            }
        }
    }
    Ok(format!("&[{}]", out.join(", ")))
}

/// `src/generated/format.rs`.
pub fn format(isa: &Isa, index: &Index<'_>) -> Result<String, Error> {
    let mut s = header(
        isa,
        "The print programs of LLVM's `printInstruction` and the alias patterns of\n\
         //! `printAliasInstr`.",
    );
    s.push_str(
        "use crate::{\n    \
         format::{Alias, Cond, Piece, Print},\n    \
         generated::{\n        features::bit,\n        opcode::Opcode,\n        \
         reg::{Reg, RegClass},\n    },\n};\n\n",
    );

    let mut arms = Vec::new();
    for i in &index.opcodes {
        arms.push((i.name.as_str(), pieces_expr(&asm_pieces(i)?, &i.name)?));
    }
    s.push_str(
        "/// The print program of `op`'s `AsmString` (`printInstruction`).\n\
         #[must_use]\npub const fn asm(op: Opcode) -> &'static [Piece] {\n    match op {\n",
    );
    arms_by_value(&mut s, arms);
    s.push_str("    }\n}\n\n");

    let feature = |name: &str| -> Result<String, Error> {
        if isa.features.iter().any(|f| f.name == name) {
            Ok(format!("bit::{}", const_name(name)))
        } else {
            Err(Error::new(format!(
                "alias condition: unknown feature {name}"
            )))
        }
    };
    let by_opcode: BTreeMap<&str, _> = isa.aliases.iter().map(|a| (a.opcode.as_str(), a)).collect();
    let mut arms = Vec::new();
    for i in &index.opcodes {
        let Some(set) = by_opcode.get(i.name.as_str()) else {
            arms.push((i.name.as_str(), "&[]".to_string()));
            continue;
        };
        let mut patterns = Vec::new();
        for p in &set.patterns {
            let mut conds = Vec::new();
            for c in &p.conds {
                conds.push(match c {
                    AliasCond::Feature(f) => format!("Cond::Feature({})", feature(f)?),
                    AliasCond::NegFeature(f) => format!("Cond::NegFeature({})", feature(f)?),
                    AliasCond::Ignore => "Cond::Ignore".to_string(),
                    AliasCond::Reg(r) => {
                        if !isa.registers.iter().any(|x| x.name == *r) {
                            return Err(Error::new(format!("alias condition: register {r}")));
                        }
                        format!("Cond::Reg(Reg::{r})")
                    }
                    AliasCond::TiedReg(n) => format!("Cond::TiedReg({n})"),
                    AliasCond::Imm(v) => format!("Cond::Imm({v})"),
                    AliasCond::RegClass(c) => {
                        if !isa.reg_classes.iter().any(|x| x.name == *c) {
                            return Err(Error::new(format!("alias condition: class {c}")));
                        }
                        format!("Cond::RegClass(RegClass::{c})")
                    }
                });
            }
            patterns.push(format!(
                "Alias {{\n                operands: {},\n                conds: &[{}],\n                \
                 asm: {},\n            }}",
                p.num_operands,
                conds.join(", "),
                pieces_expr(&p.asm, &format!("alias of {}", i.name))?
            ));
        }
        arms.push((
            i.name.as_str(),
            format!(
                "&[\n            {},\n        ]",
                patterns.join(",\n            ")
            ),
        ));
    }
    s.push_str(
        "/// The alias patterns of `op`, in the order `matchAliasPatterns` tries them.\n\
         #[must_use]\npub const fn aliases(op: Opcode) -> &'static [Alias] {\n    match op {\n",
    );
    arms_by_value(&mut s, arms);
    s.push_str("    }\n}\n");
    Ok(s)
}

/// Writes match arms over `op`, joining opcodes with the same value into one
/// or-pattern, in order of each value's first opcode.
fn arms_by_value(s: &mut String, arms: Vec<(&str, String)>) {
    let mut order: Vec<String> = Vec::new();
    let mut by_value: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (name, value) in arms {
        let names = by_value.entry(value.clone()).or_default();
        if names.is_empty() {
            order.push(value);
        }
        names.push(name);
    }
    for value in order {
        let names = by_value.get(&value).map(Vec::as_slice).unwrap_or_default();
        let pattern: Vec<String> = names.iter().map(|n| format!("Opcode::{n}")).collect();
        s.push_str(&format!(
            "        {} => {value},\n",
            pattern.join("\n        | ")
        ));
    }
}
