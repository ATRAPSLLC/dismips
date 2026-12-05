//! Builds the [`Isa`] model from the output of `llvm-tblgen`.

mod asmwriter;
mod disasm;
mod instrinfo;
mod records;
mod reginfo;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use crate::{
    Error, bytecode,
    model::{
        Cpu, Feature, Instruction, Isa, NamedOpcode, Operand, RegClass, Register, Stmt, Table,
    },
    target,
};

/// Reads every TableGen output in `dir` and builds the model.
///
/// # Errors
///
/// A missing file, a file in a shape this reader does not know, or data that
/// disagrees between two outputs (an operand count, an opcode number).
pub fn extract(dir: &Path, llvm_tag: &str) -> Result<Isa, Error> {
    let read = |name: &str| -> Result<String, Error> {
        fs::read_to_string(dir.join(name))
            .map_err(|e| Error::new(format!("{}: {e}", dir.join(name).display())))
    };
    let disasm_text = read("MipsGenDisassemblerTables.inc")?;
    let instr_text = read("MipsGenInstrInfo.inc")?;
    let reg_enums = read("MipsGenRegisterInfoEnums.inc")?;
    let reg_mcdesc = read("MipsGenRegisterInfoMCDesc.inc")?;
    let subtarget_text = read("MipsGenSubtargetInfo.inc")?;
    let json_text = read("Mips.json")?;
    let asm_writer = read("MipsGenAsmWriter.inc")?;

    // Only the tables `getInstruction` consults can decode anything.
    let all_tables = disasm::tables(&disasm_text)?;
    let mut tables = Vec::new();
    for name in target::CHAIN {
        let table = all_tables
            .iter()
            .find(|t| t.name == *name)
            .ok_or_else(|| Error::new(format!("chain table {name} not generated")))?;
        tables.push(table.clone());
    }
    tables.sort_by(|a, b| a.name.cmp(&b.name));
    let decoders = disasm::decoders(&disasm_text)?;
    let predicates = disasm::predicates(&disasm_text)?;
    let info = instrinfo::parse(&instr_text)?;
    let regs = reginfo::parse(&reg_enums, &reg_mcdesc)?;
    let records = records::Records::parse(&json_text)?;

    let registers = registers(&regs, &records)?;
    let reg_classes: Vec<RegClass> = regs
        .classes
        .iter()
        .map(|(name, id, members)| RegClass {
            name: name.clone(),
            id: *id,
            members: members.clone(),
        })
        .collect();
    let features = features(&subtarget_text, &records)?;
    let cpus = cpus(&records)?;

    // The opcodes a decode can produce: each table opcode, unless its
    // decoder always replaces it, plus the opcodes those decoders set.
    let mut names = BTreeSet::new();
    let mut table_opcodes = BTreeMap::new();
    for table in &tables {
        for (opcode, decoder) in decoded_pairs(table)? {
            let llvm_name = info
                .opcodes
                .iter()
                .find(|(_, n)| **n == opcode)
                .map(|(name, _)| name.clone())
                .ok_or_else(|| Error::new(format!("table {}: opcode {opcode}", table.name)))?;
            table_opcodes.insert(opcode, llvm_name.clone());
            let body = decoders
                .get(decoder as usize)
                .ok_or_else(|| Error::new(format!("table {}: decoder {decoder}", table.name)))?;
            let rewrites = body.iter().any(|stmt| {
                matches!(stmt, Stmt::Call { function, .. }
                    if target::REWRITING_DECODERS.contains(&function.as_str()))
            });
            if rewrites {
                continue;
            }
            names.insert(llvm_name);
        }
    }
    for name in target::CUSTOM_DECODER_OPCODES {
        let number = *info
            .opcodes
            .get(*name)
            .ok_or_else(|| Error::new(format!("custom decoder opcode {name} unknown")))?;
        table_opcodes.insert(number, (*name).to_string());
        names.insert((*name).to_string());
    }
    for name in target::CUSTOM_DECODER_REFERENCES {
        let number = *info
            .opcodes
            .get(*name)
            .ok_or_else(|| Error::new(format!("custom decoder reference {name} unknown")))?;
        table_opcodes.insert(number, (*name).to_string());
    }
    let table_opcodes = table_opcodes
        .into_iter()
        .map(|(number, name)| NamedOpcode { name, number })
        .collect();
    let aliases = asmwriter::aliases(&asm_writer)?
        .into_values()
        .filter(|set| names.contains(&set.opcode))
        .collect();
    let mut instructions = Vec::new();
    for name in names {
        instructions.push(instruction(&name, &info, &regs, &records)?);
    }

    Ok(Isa {
        llvm_tag: llvm_tag.to_string(),
        registers,
        reg_classes,
        features,
        cpus,
        predicates,
        tables,
        decoders,
        instructions,
        table_opcodes,
        aliases,
    })
}

/// The registers, with their assembly names and sub-registers.
fn registers(regs: &reginfo::RegInfo, records: &records::Records) -> Result<Vec<Register>, Error> {
    regs.registers
        .iter()
        .map(|(name, number)| {
            Ok(Register {
                name: name.clone(),
                number: *number,
                // `getRegisterName` falls back to the record name.
                asm_name: match records.string(name, "AsmName")? {
                    asm if asm.is_empty() => name.clone(),
                    asm => asm,
                },
                encoding: u16::try_from(records.bits(name, "HWEncoding")?)
                    .map_err(|_| Error::new(format!("{name}: encoding too wide")))?,
                sub_regs: records.def_list(name, "SubRegs")?,
            })
        })
        .collect()
}

/// The features, in LLVM's feature-enum order.
fn features(subtarget: &str, records: &records::Records) -> Result<Vec<Feature>, Error> {
    let start = subtarget
        .find("enum {\n  Feature")
        .ok_or_else(|| Error::new("feature enum not found"))?;
    let tail = &subtarget[start..];
    let end = tail
        .find("NumSubtargetFeatures")
        .ok_or_else(|| Error::new("feature enum end not found"))?;
    let mut features = Vec::new();
    for line in tail[..end].lines() {
        let Some((name, index)) = line.trim().trim_end_matches(',').split_once(" = ") else {
            continue;
        };
        let index: u8 = index
            .parse()
            .map_err(|_| Error::new(format!("feature enum: `{line}`")))?;
        if usize::from(index) != features.len() {
            return Err(Error::new(format!("feature {name} out of order")));
        }
        features.push(Feature {
            name: name.to_string(),
            index,
            key: records.string(name, "Name")?,
            implies: records.def_list(name, "Implies")?,
        });
    }
    if features.len() > 64 {
        return Err(Error::new("more than 64 features; widen the feature set"));
    }
    Ok(features)
}

/// The CPUs, sorted by name.
fn cpus(records: &records::Records) -> Result<Vec<Cpu>, Error> {
    let mut cpus = Vec::new();
    for record in records.instances("Processor")? {
        cpus.push(Cpu {
            name: records.string(&record, "Name")?,
            features: records.def_list(&record, "Features")?,
        });
    }
    cpus.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(cpus)
}

/// One instruction, joined from the descriptor table and the records.
fn instruction(
    name: &str,
    info: &instrinfo::InstrInfo,
    regs: &reginfo::RegInfo,
    records: &records::Records,
) -> Result<Instruction, Error> {
    let desc = info
        .descs
        .get(name)
        .ok_or_else(|| Error::new(format!("{name}: no descriptor")))?;
    let llvm_opcode = *info
        .opcodes
        .get(name)
        .ok_or_else(|| Error::new(format!("{name}: no opcode")))?;
    let flat = records.flat_operands(name)?;
    if flat.len() != desc.operands.len() {
        return Err(Error::new(format!(
            "{name}: {} operands in the records, {} in the descriptor",
            flat.len(),
            desc.operands.len()
        )));
    }
    let operands = flat
        .into_iter()
        .zip(&desc.operands)
        .map(|(f, d)| {
            let reg_class = match &d.reg_class {
                instrinfo::ClassRef::None => None,
                instrinfo::ClassRef::HwMode(name) => Some(format!("hwmode:{name}")),
                instrinfo::ClassRef::Class(class) => {
                    if !regs.classes.iter().any(|c| c.0 == *class) {
                        return Err(Error::new(format!("{name}: unknown class {class}")));
                    }
                    Some(class.clone())
                }
            };
            Ok(Operand {
                name: f.name,
                sub_index: f.sub_index,
                record: f.record,
                parent_record: f.parent_record,
                reg_class,
                kind: d.kind.clone(),
                tied_to: d.tied_to,
                print_method: f.print_method,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Instruction {
        name: name.to_string(),
        llvm_opcode,
        size: desc.size,
        num_operands: desc.num_operands,
        num_defs: desc.num_defs,
        flags: desc.flags.clone(),
        ts_flags: desc.ts_flags,
        implicit_uses: desc.implicit_uses.clone(),
        implicit_defs: desc.implicit_defs.clone(),
        operands,
        asm_string: records.string(name, "AsmString")?,
        namespace: records.string(name, "DecoderNamespace")?,
        predicates: records.def_list(name, "Predicates")?,
    })
}

/// The `(LLVM opcode, decoder)` pairs a table's `OPC_Decode` operations name.
///
/// # Errors
///
/// A program that does not parse as LLVM's decoder bytecode.
pub fn decoded_pairs(table: &Table) -> Result<Vec<(u16, u32)>, Error> {
    let tree = bytecode::parse(&hex_bytes(&table.program)?)
        .map_err(|e| Error::new(format!("table {}: {e}", table.name)))?;
    let mut pairs = Vec::new();
    bytecode::decodes(&tree, &mut pairs);
    Ok(pairs)
}

/// Lowercase hex as bytes.
///
/// # Errors
///
/// Text that is not an even number of hex digits.
pub fn hex_bytes(hex: &str) -> Result<Vec<u8>, Error> {
    let digits = hex.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err(Error::new("odd hex length"));
    }
    digits
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|_| Error::new("bad hex"))?;
            u8::from_str_radix(text, 16).map_err(|_| Error::new("bad hex"))
        })
        .collect()
}
