//! Emits `decoders.rs`: the `decodeToMCInst` bodies the chain tables use, as
//! one method of the decode-time `McInst`.

use std::collections::BTreeSet;

use crate::{
    Error,
    emit::{header, snake},
    extract::decoded_pairs,
    model::{Isa, Stmt},
    target,
};

/// The Rust call for a C++ decoder function, with template arguments as
/// const generics and C++'s default template arguments filled in.
///
/// # Errors
///
/// A template whose defaults the generator does not know.
pub fn rust_call(function: &str) -> Result<String, Error> {
    let Some((name, args)) = function.split_once('<') else {
        return Ok(snake(function));
    };
    let args: Vec<&str> = args
        .trim_end_matches('>')
        .split(',')
        .map(str::trim)
        .collect();
    let defaults = target::TEMPLATE_DEFAULTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, d)| *d)
        .ok_or_else(|| Error::new(format!("template {name}: defaults unknown")))?;
    if args.len() > defaults.len() {
        return Err(Error::new(format!(
            "template {function}: too many arguments"
        )));
    }
    let mut full = Vec::new();
    for (i, default) in defaults.iter().enumerate() {
        match args.get(i) {
            Some(a) => full.push((*a).to_string()),
            None if !default.is_empty() => full.push((*default).to_string()),
            None => {
                return Err(Error::new(format!(
                    "template {function}: argument {i} missing"
                )));
            }
        }
    }
    Ok(format!("{}::<{}>", snake(name), full.join(", ")))
}

/// The decoders the chain tables reach, in index order.
///
/// # Errors
///
/// A chain table that does not parse.
pub fn used_decoders(isa: &Isa) -> Result<BTreeSet<u32>, Error> {
    let mut used = BTreeSet::new();
    for table in &isa.tables {
        if !target::CHAIN.contains(&table.name.as_str()) {
            continue;
        }
        for (_, decoder) in decoded_pairs(table)? {
            used.insert(decoder);
        }
    }
    Ok(used)
}

/// `src/generated/decoders.rs`.
pub fn decoders(isa: &Isa) -> Result<String, Error> {
    let mut s = header(
        isa,
        "The operand decoders (`decodeToMCInst`) of the chain tables.",
    );
    s.push_str(
        "use crate::{bits::field, decode::McInst};\n\n\
         impl McInst {\n    \
         /// Runs operand decoder `decoder` on the unit `w`: LLVM's\n    \
         /// `decodeToMCInst(decoder, ...)`. Returns whether every operand decoded.\n    \
         #[must_use]\n    \
         pub fn run_decoder(&mut self, decoder: u16, w: u32) -> bool {\n        \
         match decoder {\n",
    );
    for index in used_decoders(isa)? {
        let body = isa
            .decoders
            .get(index as usize)
            .ok_or_else(|| Error::new(format!("decoder {index} missing")))?;
        s.push_str(&format!("            {index} => {{\n"));
        for (n, stmt) in body.iter().enumerate() {
            let last = n + 1 == body.len();
            let line = match stmt {
                Stmt::Field { start, len } => format!("let tmp = field::<{start}, {len}>(w);"),
                Stmt::OrField { start, len, shift } => {
                    if *shift == 0 {
                        format!("let tmp = tmp | field::<{start}, {len}>(w);")
                    } else {
                        format!("let tmp = tmp | field::<{start}, {len}>(w).wrapping_shl({shift});")
                    }
                }
                Stmt::Const(value) => {
                    let value = u32::try_from(*value)
                        .map_err(|_| Error::new(format!("decoder {index}: constant too wide")))?;
                    format!("let tmp: u32 = {value:#x};")
                }
                Stmt::AddImm => "self.add_imm(i64::from(tmp));".to_string(),
                // The last call's result is the body's.
                Stmt::Call {
                    function,
                    whole_insn,
                } if last => {
                    let arg = if *whole_insn { "w" } else { "tmp" };
                    format!("self.{}({arg})", rust_call(function)?)
                }
                Stmt::Call {
                    function,
                    whole_insn,
                } => {
                    let arg = if *whole_insn { "w" } else { "tmp" };
                    format!(
                        "if !self.{}({arg}) {{\n                    return false;\n                }}",
                        rust_call(function)?
                    )
                }
            };
            s.push_str(&format!("                {line}\n"));
        }
        if !matches!(body.last(), Some(Stmt::Call { .. })) {
            s.push_str("                true\n");
        }
        s.push_str("            }\n");
    }
    s.push_str("            _ => false,\n        }\n    }\n}\n");
    Ok(s)
}

/// Every C++ function the reached decoders call, as Rust method names
/// without generics, sorted.
///
/// # Errors
///
/// As [`used_decoders`].
pub fn called_functions(isa: &Isa) -> Result<BTreeSet<String>, Error> {
    let mut names = BTreeSet::new();
    for index in used_decoders(isa)? {
        if let Some(body) = isa.decoders.get(index as usize) {
            for stmt in body {
                if let Stmt::Call { function, .. } = stmt {
                    names.insert(function.clone());
                }
            }
        }
    }
    Ok(names)
}
