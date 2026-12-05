//! Merges the supplement (`gen/supplement.json`) into the model.
//!
//! The supplement holds the architected encodings LLVM's MIPS target lacks
//! or reads as another instruction, each from its page in the MIPS manuals.
//! Merged, each is an instruction like LLVM's own: it gets an opcode number
//! after LLVM's, its operand decoder joins the decoder list, and each
//! supplement table becomes bytecode in LLVM's layout, one scope per entry
//! in file order, so the emitters compile it with the same code as LLVM's
//! tables. The decoder tries a supplement table before LLVM's chain, which
//! is what lets an entry take a word LLVM reads as another instruction.

use std::{fs, path::Path};

use crate::{
    Error, bytecode,
    bytecode::Node,
    model::{AliasSet, Isa, NamedOpcode, Supplement, Table},
};

/// The most decoder predicates the generated `Preds` holds (two `u64`s).
const MAX_PREDICATES: usize = 128;

/// Reads `gen/isa.json` and `gen/supplement.json` under `root` and merges
/// them: the model every emitted file is generated from.
///
/// # Errors
///
/// A file that does not read or parse, or a supplement [`merged`] rejects.
pub fn load(root: &Path) -> Result<Isa, Error> {
    let read = |name: &str| {
        let path = root.join(name);
        fs::read_to_string(&path).map_err(|e| Error::new(format!("{}: {e}", path.display())))
    };
    let isa: Isa = serde_json::from_str(&read("gen/isa.json")?)
        .map_err(|e| Error::new(format!("gen/isa.json: {e}")))?;
    let supplement: Supplement = serde_json::from_str(&read("gen/supplement.json")?)
        .map_err(|e| Error::new(format!("gen/supplement.json: {e}")))?;
    merged(&isa, &supplement)
}

/// `isa` with `supplement` merged in.
///
/// # Errors
///
/// An entry the model cannot hold: an instruction whose name LLVM already
/// uses or whose `llvm_opcode` is not 0, a field outside the unit or a value
/// wider than its field, a feature the model does not have, a table name
/// LLVM already uses or a table without entries, or more decoder predicates
/// than the generated `Preds` holds.
pub fn merged(isa: &Isa, supplement: &Supplement) -> Result<Isa, Error> {
    let mut isa = isa.clone();
    let mut next = isa
        .table_opcodes
        .iter()
        .map(|o| o.number)
        .chain(isa.instructions.iter().map(|i| i.llvm_opcode))
        .max()
        .unwrap_or(0);
    for table in &supplement.tables {
        if isa.tables.iter().any(|t| t.name == table.name) {
            return Err(Error::new(format!("table {}: name taken", table.name)));
        }
        let mut sequences = Vec::new();
        for entry in &table.entries {
            let i = &entry.instruction;
            let what = format!("{} ({})", i.name, entry.source);
            if i.llvm_opcode != 0 {
                return Err(Error::new(format!("{what}: llvm_opcode is not 0")));
            }
            if isa.instructions.iter().any(|known| known.name == i.name) {
                return Err(Error::new(format!("{what}: name taken")));
            }
            if u32::from(i.size) * 8 != u32::from(table.bits) {
                return Err(Error::new(format!(
                    "{what}: size {} in a {}-bit table",
                    i.size, table.bits
                )));
            }
            for term in &entry.predicate {
                if !isa.features.iter().any(|f| f.name == term.feature) {
                    return Err(Error::new(format!("{what}: no feature {}", term.feature)));
                }
            }
            let mut nodes = Vec::new();
            let predicate = match isa.predicates.iter().position(|p| *p == entry.predicate) {
                Some(at) => at,
                None => {
                    isa.predicates.push(entry.predicate.clone());
                    isa.predicates.len() - 1
                }
            };
            nodes.push(Node::CheckPredicate(
                u32::try_from(predicate).map_err(|_| Error::new("predicate index too large"))?,
            ));
            for field in &entry.fields {
                if u32::from(field.start) + u32::from(field.len) > u32::from(table.bits)
                    || field.len == 0
                    || field.len < 64 && field.value >> field.len != 0
                {
                    return Err(Error::new(format!(
                        "{what}: field {}+{} = {:#x} does not fit",
                        field.start, field.len, field.value
                    )));
                }
                nodes.push(Node::CheckField {
                    start: field.start,
                    len: field.len,
                    value: field.value,
                });
            }
            next = next
                .checked_add(1)
                .ok_or_else(|| Error::new("opcode numbers exhausted"))?;
            let decoder = u32::try_from(isa.decoders.len())
                .map_err(|_| Error::new("decoder index too large"))?;
            isa.decoders.push(entry.decoder.clone());
            nodes.push(Node::Decode {
                opcode: next,
                decoder,
            });
            sequences.push(nodes);

            let mut instruction = i.clone();
            instruction.llvm_opcode = next;
            isa.instructions.push(instruction);
            isa.table_opcodes.push(NamedOpcode {
                name: i.name.clone(),
                number: next,
            });
            if !entry.aliases.is_empty() {
                isa.aliases.push(AliasSet {
                    opcode: i.name.clone(),
                    patterns: entry.aliases.clone(),
                });
            }
        }
        // Entry 1, else entry 2, ... else the last entry, else no match.
        let tree = sequences
            .into_iter()
            .rev()
            .reduce(|otherwise, body| vec![Node::Scope { body, otherwise }])
            .ok_or_else(|| Error::new(format!("table {}: no entries", table.name)))?;
        let program = bytecode::encode(&tree)?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        isa.tables.push(Table {
            name: table.name.clone(),
            bits: table.bits,
            program,
        });
    }
    if isa.predicates.len() > MAX_PREDICATES {
        return Err(Error::new(format!(
            "{} decoder predicates, at most {MAX_PREDICATES}",
            isa.predicates.len()
        )));
    }
    isa.instructions.sort_by(|a, b| a.name.cmp(&b.name));
    isa.table_opcodes.sort_by_key(|o| o.number);
    isa.aliases.sort_by(|a, b| a.opcode.cmp(&b.opcode));
    isa.tables.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(isa)
}
