//! Reads `MipsGenInstrInfo.inc`: the opcode enum and the `MCInstrDesc`
//! table with its implicit-register and operand-info arrays.
//!
//! These hold the final instruction flags. LLVM infers `mayLoad`,
//! `mayStore` and others from instruction patterns when it builds its
//! instruction model, so the raw records of `--dump-json` lack most of them.

use std::collections::BTreeMap;

use crate::Error;

/// One parsed `MCInstrDesc`.
#[derive(Debug, Clone)]
pub struct Desc {
    /// `NumOperands`.
    pub num_operands: u8,
    /// `NumDefs`.
    pub num_defs: u8,
    /// `Size` in bytes.
    pub size: u8,
    /// The implicitly read registers.
    pub implicit_uses: Vec<String>,
    /// The implicitly written registers.
    pub implicit_defs: Vec<String>,
    /// The `MCID::*` flag names that are set.
    pub flags: Vec<String>,
    /// `TSFlags`.
    pub ts_flags: u64,
    /// The operand infos, in operand order.
    pub operands: Vec<OperandInfo>,
}

/// One parsed `MCOperandInfo`.
#[derive(Debug, Clone)]
pub struct OperandInfo {
    /// The register class.
    pub reg_class: ClassRef,
    /// The operand type: an `MCOI::OperandType` name, or `MipsII::OPERAND_*`.
    pub kind: String,
    /// The operand it is tied to.
    pub tied_to: Option<u8>,
}

/// The register class of an operand.
#[derive(Debug, Clone)]
pub enum ClassRef {
    /// Not a register operand.
    None,
    /// A register class, by name (`GPR32` for `Mips::GPR32RegClassID`).
    Class(String),
    /// A class chosen by hardware mode, such as `mips_ptr_rc`.
    HwMode(String),
}

/// The instruction tables of `MipsGenInstrInfo.inc`.
#[derive(Debug, Clone)]
pub struct InstrInfo {
    /// Opcode number by instruction name.
    pub opcodes: BTreeMap<String, u16>,
    /// The descriptor of each opcode, by name.
    pub descs: BTreeMap<String, Desc>,
}

/// Parses the file.
///
/// # Errors
///
/// Any section in a shape other than LLVM 23's.
pub fn parse(text: &str) -> Result<InstrInfo, Error> {
    let opcodes = opcode_enum(text)?;
    let arrays = descriptor_arrays(text)?;
    let implicit = parse_implicit(arrays.implicit)?;
    let operand_infos = parse_operand_infos(arrays.operands)?;
    let mut descs = BTreeMap::new();
    for line in arrays.descs.lines() {
        let line = line.trim();
        if !line.starts_with("{ ") {
            continue;
        }
        let (fields, name) = line
            .split_once("},  // ")
            .ok_or_else(|| Error::new(format!("instr desc: `{line}`")))?;
        let fields: Vec<&str> = fields
            .trim_start_matches("{ ")
            .split(",\t")
            .map(str::trim)
            .collect();
        if fields.len() != 10 {
            return Err(Error::new(format!(
                "instr desc {name}: {} fields",
                fields.len()
            )));
        }
        let number = |i: usize| -> Result<u32, Error> {
            fields[i]
                .parse()
                .map_err(|_| Error::new(format!("instr desc {name}: field {i} `{}`", fields[i])))
        };
        let opcode = number(0)?;
        // The trailing comment is the record name, which equals the enum name
        // except for a few generic pseudo-instructions defined as anonymous
        // records (`anonymous_16458`). The enum is authoritative.
        let enum_name = opcodes
            .iter()
            .find(|(_, n)| u32::from(**n) == opcode)
            .map(|(n, _)| n.clone())
            .ok_or_else(|| Error::new(format!("instr desc {name}: opcode {opcode} not in enum")))?;
        if enum_name != name && !name.starts_with("anonymous_") {
            return Err(Error::new(format!(
                "instr desc {name}: opcode {opcode} is {enum_name} in the enum"
            )));
        }
        let name = enum_name.as_str();
        let num_operands = narrow(number(1)?, name)?;
        let num_defs = narrow(number(2)?, name)?;
        let size = narrow(number(3)?, name)?;
        let num_uses = number(5)? as usize;
        let num_imp_defs = number(6)? as usize;
        let op_offset: usize = fields[7]
            .strip_prefix("MipsOpInfoBase + ")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| Error::new(format!("instr desc {name}: op info `{}`", fields[7])))?;
        let imp_offset = number(8)? as usize;
        // The last field holds both the flags and, after `, `, TSFlags.
        let (flags_expr, ts) = fields[9]
            .rsplit_once(", ")
            .ok_or_else(|| Error::new(format!("instr desc {name}: `{}`", fields[9])))?;
        let ts = ts.trim();
        let ts_flags = u64::from_str_radix(ts.trim_start_matches("0x").trim_end_matches("ULL"), 16)
            .map_err(|_| Error::new(format!("instr desc {name}: TSFlags `{ts}`")))?;
        let flags = flags_expr
            .split('|')
            .filter_map(|f| {
                f.trim()
                    .strip_prefix("(1ULL<<MCID::")
                    .and_then(|s| s.strip_suffix(')'))
            })
            .map(str::to_string)
            .collect();
        let uses = implicit
            .get(imp_offset..imp_offset + num_uses)
            .ok_or_else(|| Error::new(format!("instr desc {name}: implicit uses")))?
            .to_vec();
        let defs = implicit
            .get(imp_offset + num_uses..imp_offset + num_uses + num_imp_defs)
            .ok_or_else(|| Error::new(format!("instr desc {name}: implicit defs")))?
            .to_vec();
        let operands = operand_infos
            .get(op_offset..op_offset + usize::from(num_operands))
            .ok_or_else(|| Error::new(format!("instr desc {name}: operand infos")))?
            .to_vec();
        descs.insert(
            name.to_string(),
            Desc {
                num_operands,
                num_defs,
                size,
                implicit_uses: uses,
                implicit_defs: defs,
                flags,
                ts_flags,
                operands,
            },
        );
    }
    if descs.len() != opcodes.len() {
        return Err(Error::new(format!(
            "{} descriptors for {} opcodes",
            descs.len(),
            opcodes.len()
        )));
    }
    Ok(InstrInfo { opcodes, descs })
}

/// A count that must fit a byte.
fn narrow(value: u32, name: &str) -> Result<u8, Error> {
    u8::try_from(value).map_err(|_| Error::new(format!("instr desc {name}: {value} too large")))
}

/// The `Mips::` opcode enum.
fn opcode_enum(text: &str) -> Result<BTreeMap<String, u16>, Error> {
    let start = text
        .find("namespace llvm::Mips {\n\n  enum {")
        .ok_or_else(|| Error::new("opcode enum not found"))?;
    let tail = &text[start..];
    let end = tail
        .find("INSTRUCTION_LIST_END")
        .ok_or_else(|| Error::new("opcode enum end not found"))?;
    let mut opcodes = BTreeMap::new();
    for line in tail[..end].lines() {
        let code = line.split("//").next().unwrap_or("").trim();
        let Some((name, value)) = code.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_end_matches(',');
        let value: u16 = value
            .parse()
            .map_err(|_| Error::new(format!("opcode enum: `{line}`")))?;
        opcodes.insert(name.trim().to_string(), value);
    }
    Ok(opcodes)
}

/// The three arrays of `MipsDescs`, as text.
struct Arrays<'a> {
    /// The `MCInstrDesc` entries.
    descs: &'a str,
    /// The implicit-register list.
    implicit: &'a str,
    /// The operand-info list.
    operands: &'a str,
}

/// Splits `MipsDescs` into its arrays.
fn descriptor_arrays(text: &str) -> Result<Arrays<'_>, Error> {
    let start = text
        .find("extern const MipsInstrTable MipsDescs = {")
        .ok_or_else(|| Error::new("MipsDescs not found"))?;
    let tail = &text[start..];
    let end = tail
        .find("\n};")
        .ok_or_else(|| Error::new("MipsDescs end not found"))?;
    let body = &tail[..end];
    let parts: Vec<&str> = body.split("\n  }, {").collect();
    if parts.len() != 4 {
        return Err(Error::new(format!("MipsDescs: {} parts", parts.len())));
    }
    Ok(Arrays {
        descs: parts[0],
        implicit: parts[1],
        operands: parts[3],
    })
}

/// The implicit-register list, as register names.
fn parse_implicit(text: &str) -> Result<Vec<String>, Error> {
    let mut regs = Vec::new();
    for line in text.lines() {
        let code = strip_index_comment(line, regs.len())?;
        for token in code.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let reg = token
                .strip_prefix("Mips::")
                .ok_or_else(|| Error::new(format!("implicit list: `{token}`")))?;
            regs.push(reg.to_string());
        }
    }
    Ok(regs)
}

/// The operand-info list.
fn parse_operand_infos(text: &str) -> Result<Vec<OperandInfo>, Error> {
    let mut infos = Vec::new();
    for line in text.lines() {
        let code = strip_index_comment(line, infos.len())?;
        for entry in code.split("},") {
            let entry = entry.trim().trim_start_matches('{').trim();
            if entry.is_empty() || entry == "}" {
                continue;
            }
            let fields: Vec<&str> = entry.split(", ").map(str::trim).collect();
            if fields.len() != 4 {
                return Err(Error::new(format!("operand info: `{entry}`")));
            }
            let reg_class = if fields[1].contains("LookupRegClassByHwMode") {
                let name = fields[0]
                    .strip_prefix("Mips::")
                    .ok_or_else(|| Error::new(format!("operand info class: `{entry}`")))?;
                ClassRef::HwMode(name.to_string())
            } else {
                match fields[0] {
                    "-1" => ClassRef::None,
                    id => ClassRef::Class(
                        id.strip_prefix("Mips::")
                            .and_then(|s| s.strip_suffix("RegClassID"))
                            .ok_or_else(|| Error::new(format!("operand info class: `{entry}`")))?
                            .to_string(),
                    ),
                }
            };
            // Generic types are `MCOI::X`; MIPS-specific ones keep their
            // `MipsII::` namespace so the two never collide.
            let kind = match fields[2].strip_prefix("MCOI::") {
                Some(kind) => kind.to_string(),
                None if fields[2].starts_with("MipsII::OPERAND_") => fields[2].to_string(),
                None => return Err(Error::new(format!("operand info type: `{entry}`"))),
            };
            let constraint = fields[3].trim_end_matches('}').trim();
            let tied_to = match constraint.strip_prefix("MCOI_TIED_TO(") {
                Some(n) => Some(
                    n.trim_end_matches(')')
                        .parse()
                        .map_err(|_| Error::new(format!("operand info tie: `{entry}`")))?,
                ),
                None if constraint == "0" => None,
                None => {
                    return Err(Error::new(format!("operand info constraint: `{entry}`")));
                }
            };
            infos.push(OperandInfo {
                reg_class,
                kind,
                tied_to,
            });
        }
    }
    Ok(infos)
}

/// The line without its leading `/* N */` index comment, checking that `N`
/// equals the running count.
fn strip_index_comment(line: &str, count: usize) -> Result<&str, Error> {
    let line = line.trim();
    let Some(rest) = line.strip_prefix("/* ") else {
        return Ok(line);
    };
    let (index, code) = rest
        .split_once(" */")
        .ok_or_else(|| Error::new(format!("index comment: `{line}`")))?;
    let index: usize = index
        .parse()
        .map_err(|_| Error::new(format!("index comment: `{line}`")))?;
    if index != count {
        return Err(Error::new(format!(
            "index comment {index}, expected {count}"
        )));
    }
    Ok(code)
}
