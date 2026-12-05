//! Emits `tables.rs`: each decoder table of the chain compiled from LLVM's
//! bytecode into nested `match`es and labelled blocks.
//!
//! The translation is one-to-one. A `CheckField` or `CheckPredicate` becomes
//! an `if` that fails, an `OPC_SwitchField` a `match` whose `_` arm fails, a
//! `Scope` a labelled block whose failures `break` to the code after it (the
//! else branch), and an `OPC_Decode` a `return` of the opcode and decoder.
//! Failing outside every scope returns `None`, as LLVM's interpreter returns
//! `Fail` on an empty scope stack.

use std::collections::BTreeMap;

use crate::{
    Error, bytecode, bytecode::Node, emit::header, extract::hex_bytes, model::Isa, target,
};

/// Where a failure goes.
#[derive(Clone)]
enum Fail {
    /// Out of the table: `return None`.
    Table,
    /// To the else branch of a scope: `break 'label`.
    Scope(String),
}

impl Fail {
    /// The statement that fails.
    fn statement(&self) -> String {
        match self {
            Self::Table => "return None;".to_string(),
            Self::Scope(label) => format!("break '{label};"),
        }
    }
}

/// The emitter's state for one table.
struct Compiler<'a> {
    /// The entry index of each `(LLVM opcode, decoder)` pair.
    entries: &'a BTreeMap<(u16, u32), usize>,
    /// The next scope label number.
    next_label: usize,
}

impl Compiler<'_> {
    /// Emits `nodes`, failing to `fail`, at `depth` levels of indentation.
    fn sequence(
        &mut self,
        nodes: &[Node],
        fail: &Fail,
        depth: usize,
        out: &mut String,
    ) -> Result<(), Error> {
        let pad = "    ".repeat(depth);
        for node in nodes {
            match node {
                Node::CheckField { start, len, value } => {
                    out.push_str(&format!(
                        "{pad}if field::<{start}, {len}>(w) != {value:#x} {{\n{pad}    {}\n{pad}}}\n",
                        fail.statement()
                    ));
                }
                Node::CheckPredicate(n) => {
                    let (word, bit) = if *n < 64 { ("lo", *n) } else { ("hi", n - 64) };
                    let mask = 1u64 << bit;
                    out.push_str(&format!(
                        "{pad}if p.{word} & {mask:#x} == 0 {{\n{pad}    {}\n{pad}}}\n",
                        fail.statement()
                    ));
                }
                Node::Decode { opcode, decoder } => {
                    let entry = self
                        .entries
                        .get(&(*opcode, *decoder))
                        .ok_or_else(|| Error::new(format!("opcode {opcode} has no entry")))?;
                    out.push_str(&format!("{pad}return Some({entry});\n"));
                }
                Node::Scope { body, otherwise } => {
                    let label = format!("s{}", self.next_label);
                    self.next_label += 1;
                    let mut inner = String::new();
                    self.sequence(body, &Fail::Scope(label.clone()), depth + 1, &mut inner)?;
                    if inner.contains(&format!("break '{label};")) {
                        out.push_str(&format!("{pad}'{label}: {{\n{inner}{pad}}}\n"));
                        self.sequence(otherwise, fail, depth, out)?;
                    } else {
                        // The body cannot fail, so the else branch is dead:
                        // LLVM's interpreter never pops this scope either.
                        let mut flat = String::new();
                        self.sequence(body, fail, depth, &mut flat)?;
                        out.push_str(&flat);
                    }
                }
                Node::Switch { start, len, cases } => {
                    out.push_str(&format!("{pad}match field::<{start}, {len}>(w) {{\n"));
                    for (value, body) in cases {
                        out.push_str(&format!("{pad}    {value:#x} => {{\n"));
                        self.sequence(body, fail, depth + 2, out)?;
                        out.push_str(&format!("{pad}    }}\n"));
                    }
                    out.push_str(&format!(
                        "{pad}    _ => {{\n{pad}        {}\n{pad}    }}\n{pad}}}\n",
                        fail.statement()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// The Rust function name of a table: `Mips32r6_64r632` as `mips32r6_64r632`.
pub fn function_name(table: &str) -> String {
    table.to_ascii_lowercase()
}

/// `src/generated/tables.rs`.
pub fn tables(isa: &Isa) -> Result<String, Error> {
    let mut s = header(
        isa,
        "The decoder tables of `getInstruction`'s chain, compiled.",
    );
    s.push_str("use crate::{bits::field, generated::{features::Preds, opcode::llvm}};\n");
    let names: BTreeMap<u16, String> = isa
        .table_opcodes
        .iter()
        .map(|o| (o.number, o.name.clone()))
        .collect();
    let sizes: BTreeMap<&str, u8> = isa
        .instructions
        .iter()
        .map(|i| (i.name.as_str(), i.size))
        .collect();

    // Each distinct (opcode, decoder) pair a chain table decodes to is one
    // entry; a decode is identified by its entry, which is what lets the
    // operands be decoded again later from the raw unit alone.
    let mut trees = Vec::new();
    let mut entries: BTreeMap<(u16, u32), usize> = BTreeMap::new();
    for name in target::CHAIN {
        let table = isa
            .tables
            .iter()
            .find(|t| t.name == *name)
            .ok_or_else(|| Error::new(format!("chain table {name} missing")))?;
        let tree = bytecode::parse(&hex_bytes(&table.program)?)
            .map_err(|e| Error::new(format!("table {name}: {e}")))?;
        let mut pairs = Vec::new();
        bytecode::decodes(&tree, &mut pairs);
        for (opcode, decoder) in pairs {
            let opcode_name = names
                .get(&opcode)
                .ok_or_else(|| Error::new(format!("opcode {opcode} has no name")))?;
            // A placeholder that a rewriting decoder replaces has no size of
            // its own to check; the opcodes it becomes are checked below.
            if let Some(size) = sizes.get(opcode_name.as_str())
                && u32::from(*size) * 8 != u32::from(table.bits)
            {
                return Err(Error::new(format!(
                    "{opcode_name}: size {size} in the {}-bit table {name}",
                    table.bits
                )));
            }
            let next = entries.len();
            entries.entry((opcode, decoder)).or_insert(next);
        }
        trees.push((name, table.bits, tree));
    }
    if entries.len() >= 1 << 12 {
        return Err(Error::new("more than 4096 decode entries"));
    }
    for name in target::CUSTOM_DECODER_OPCODES {
        let size = sizes
            .get(name)
            .ok_or_else(|| Error::new(format!("{name}: not an instruction")))?;
        if *size != 4 {
            return Err(Error::new(format!(
                "{name}: rewritten opcode of size {size}"
            )));
        }
    }

    let mut by_index: Vec<(usize, u16, u32)> =
        entries.iter().map(|((o, d), i)| (*i, *o, *d)).collect();
    by_index.sort_unstable();
    s.push_str(&format!(
        "\n/// The number of decode entries.\npub const ENTRY_COUNT: u16 = {};\n",
        by_index.len()
    ));
    s.push_str(
        "\n/// Decode entry `e`: the LLVM opcode a table names and the operand\n\
         /// decoder that finishes the decode.\n\
         #[must_use]\n\
         pub const fn entry(e: u16) -> Option<(u16, u16)> {\n    match e {\n",
    );
    for (i, opcode, decoder) in &by_index {
        let name = names
            .get(opcode)
            .ok_or_else(|| Error::new(format!("opcode {opcode} has no name")))?;
        s.push_str(&format!(
            "        {i} => Some((llvm::{name}, {decoder})),\n"
        ));
    }
    s.push_str("        _ => None,\n    }\n}\n");

    for (name, bits, tree) in trees {
        let mut compiler = Compiler {
            entries: &entries,
            next_label: 0,
        };
        let mut body = String::new();
        compiler.sequence(&tree, &Fail::Table, 1, &mut body)?;
        let what = if name.starts_with("Supplement") {
            format!("The supplement table `{name}` (`gen/supplement.json`)")
        } else {
            format!("LLVM's `DecoderTable{name}`")
        };
        s.push_str(&format!(
            "\n/// {what} on the {bits}-bit unit `w`: the matching decode\n\
             /// entry, if any.\n\
             #[must_use]\n\
             #[allow(\n    clippy::needless_return,\n    \
             reason = \"compiled one-to-one from LLVM's bytecode: every decode returns\"\n)]\n\
             pub fn {fname}(w: u32, p: &Preds) -> Option<u16> {{\n{body}}}\n",
            fname = function_name(name),
        ));
    }
    Ok(s)
}
