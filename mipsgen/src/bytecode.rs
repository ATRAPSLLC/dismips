//! LLVM's decoder bytecode as a tree.
//!
//! A table is a sequence of operations run from the start. `OPC_CheckField`
//! and `OPC_CheckPredicate` continue on success; `OPC_SwitchField`,
//! `OPC_Scope` and `OPC_Decode` end a sequence. A failed check or an
//! unmatched switch leaves the innermost scope's try branch for its else
//! branch, or fails the table when no scope is open. `OPC_Decode` ends the
//! table with the operand decoder's result: MIPS has no incomplete decoders
//! (`decodeToMCInst` sets `DecodeComplete = true` unconditionally), so a
//! failed operand decoder fails the table rather than backtracking. This is
//! the interpreter of `decodeInstruction` in `MipsGenDisassemblerTables.inc`,
//! read as structure.

use crate::{
    Error,
    model::{OPC_CHECK_FIELD, OPC_CHECK_PREDICATE, OPC_DECODE, OPC_SCOPE, OPC_SWITCH_FIELD},
};

/// One operation and everything it leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// A try branch with its else branch.
    Scope {
        /// Runs first.
        body: Vec<Node>,
        /// Runs when the body fails.
        otherwise: Vec<Node>,
    },
    /// A switch on `Inst[start + len - 1 : start]`.
    Switch {
        /// The field's lowest bit.
        start: u8,
        /// The field's width.
        len: u8,
        /// The cases in table order.
        cases: Vec<(u64, Vec<Node>)>,
    },
    /// Requires `Inst[start + len - 1 : start] == value`.
    CheckField {
        /// The field's lowest bit.
        start: u8,
        /// The field's width.
        len: u8,
        /// The required value.
        value: u64,
    },
    /// Requires a decoder predicate.
    CheckPredicate(u32),
    /// Decodes to an LLVM opcode with an operand decoder.
    Decode {
        /// The LLVM opcode number.
        opcode: u16,
        /// The operand-decoder number.
        decoder: u32,
    },
}

/// Parses a whole table.
///
/// # Errors
///
/// Bytes that are not well-formed bytecode: an unknown operation, a
/// truncated operand, a region that does not end where its size says, or a
/// sequence that continues after its terminal operation.
pub fn parse(bytes: &[u8]) -> Result<Vec<Node>, Error> {
    let mut reader = Reader { bytes };
    reader.sequence(0, bytes.len())
}

/// A cursor-free reader over one table's bytes.
struct Reader<'a> {
    /// The table.
    bytes: &'a [u8],
}

impl Reader<'_> {
    /// The byte at `at`.
    fn byte(&self, at: usize) -> Result<u8, Error> {
        self.bytes
            .get(at)
            .copied()
            .ok_or_else(|| Error::new("decoder bytecode truncated"))
    }

    /// The ULEB128 value at `*at`, advancing past it.
    fn uleb(&self, at: &mut usize) -> Result<u64, Error> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.byte(*at)?;
            *at += 1;
            if shift >= 64 {
                return Err(Error::new("ULEB128 too long"));
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    /// The operations in `[start, end)`.
    fn sequence(&mut self, start: usize, end: usize) -> Result<Vec<Node>, Error> {
        let mut nodes = Vec::new();
        let mut at = start;
        loop {
            if at >= end {
                return Err(Error::new(format!(
                    "decoder bytecode: sequence at {start} ends without a terminal"
                )));
            }
            let op = self.byte(at)?;
            at += 1;
            match op {
                OPC_CHECK_FIELD => {
                    let field_start = narrow(self.uleb(&mut at)?)?;
                    let len = self.byte(at)?;
                    at += 1;
                    let value = self.uleb(&mut at)?;
                    nodes.push(Node::CheckField {
                        start: field_start,
                        len,
                        value,
                    });
                }
                OPC_CHECK_PREDICATE => {
                    let index = u32::try_from(self.uleb(&mut at)?)
                        .map_err(|_| Error::new("predicate index too large"))?;
                    nodes.push(Node::CheckPredicate(index));
                }
                OPC_DECODE => {
                    let opcode = u16::try_from(self.uleb(&mut at)?)
                        .map_err(|_| Error::new("opcode too large"))?;
                    let decoder = u32::try_from(self.uleb(&mut at)?)
                        .map_err(|_| Error::new("decoder index too large"))?;
                    if at != end {
                        return Err(Error::new(format!(
                            "decoder bytecode: decode at {} is not the end of its region",
                            at
                        )));
                    }
                    nodes.push(Node::Decode { opcode, decoder });
                    return Ok(nodes);
                }
                OPC_SCOPE => {
                    let skip = usize::try_from(self.uleb(&mut at)?)
                        .map_err(|_| Error::new("scope too large"))?;
                    let skip_to = at + skip;
                    if skip_to > end {
                        return Err(Error::new("scope reaches past its region"));
                    }
                    let body = self.sequence(at, skip_to)?;
                    let otherwise = self.sequence(skip_to, end)?;
                    nodes.push(Node::Scope { body, otherwise });
                    return Ok(nodes);
                }
                OPC_SWITCH_FIELD => {
                    let field_start = narrow(self.uleb(&mut at)?)?;
                    let len = self.byte(at)?;
                    at += 1;
                    let mut cases = Vec::new();
                    loop {
                        let value = self.uleb(&mut at)?;
                        let size = usize::try_from(self.uleb(&mut at)?)
                            .map_err(|_| Error::new("case too large"))?;
                        if size == 0 {
                            cases.push((value, self.sequence(at, end)?));
                            break;
                        }
                        let case_end = at + size;
                        if case_end > end {
                            return Err(Error::new("case reaches past its region"));
                        }
                        cases.push((value, self.sequence(at, case_end)?));
                        at = case_end;
                    }
                    nodes.push(Node::Switch {
                        start: field_start,
                        len,
                        cases,
                    });
                    return Ok(nodes);
                }
                _ => {
                    return Err(Error::new(format!(
                        "decoder bytecode: unknown operation {op} at {}",
                        at - 1
                    )));
                }
            }
        }
    }
}

/// Encodes a tree as bytecode, the inverse of [`parse`]: ULEB128 values of
/// minimal length, a scope's skip counting its body's bytes, and a switch's
/// last case marked by size 0 and running to the end of its region.
///
/// # Errors
///
/// A tree [`parse`] could not have produced: a sequence that does not end
/// in a terminal (a decode, scope or switch), a node after a terminal, or a
/// switch without cases.
pub fn encode(nodes: &[Node]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    encode_sequence(nodes, &mut out)?;
    Ok(out)
}

/// Appends the ULEB128 encoding of `value`.
fn push_uleb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// Appends one sequence: checks, then exactly one terminal.
fn encode_sequence(nodes: &[Node], out: &mut Vec<u8>) -> Result<(), Error> {
    let Some((last, checks)) = nodes.split_last() else {
        return Err(Error::new("encode: empty sequence"));
    };
    for node in checks {
        match node {
            Node::CheckField { start, len, value } => {
                out.push(OPC_CHECK_FIELD);
                push_uleb(out, u64::from(*start));
                out.push(*len);
                push_uleb(out, *value);
            }
            Node::CheckPredicate(index) => {
                out.push(OPC_CHECK_PREDICATE);
                push_uleb(out, u64::from(*index));
            }
            Node::Decode { .. } | Node::Scope { .. } | Node::Switch { .. } => {
                return Err(Error::new("encode: a node follows a terminal"));
            }
        }
    }
    match last {
        Node::Decode { opcode, decoder } => {
            out.push(OPC_DECODE);
            push_uleb(out, u64::from(*opcode));
            push_uleb(out, u64::from(*decoder));
        }
        Node::Scope { body, otherwise } => {
            let mut inner = Vec::new();
            encode_sequence(body, &mut inner)?;
            out.push(OPC_SCOPE);
            push_uleb(out, inner.len() as u64);
            out.extend_from_slice(&inner);
            encode_sequence(otherwise, out)?;
        }
        Node::Switch { start, len, cases } => {
            let Some(((last_value, last_body), rest)) = cases.split_last() else {
                return Err(Error::new("encode: switch without cases"));
            };
            out.push(OPC_SWITCH_FIELD);
            push_uleb(out, u64::from(*start));
            out.push(*len);
            for (value, body) in rest {
                let mut inner = Vec::new();
                encode_sequence(body, &mut inner)?;
                push_uleb(out, *value);
                push_uleb(out, inner.len() as u64);
                out.extend_from_slice(&inner);
            }
            push_uleb(out, *last_value);
            push_uleb(out, 0);
            encode_sequence(last_body, out)?;
        }
        Node::CheckField { .. } | Node::CheckPredicate(_) => {
            return Err(Error::new("encode: a sequence ends without a terminal"));
        }
    }
    Ok(())
}

/// A bit position.
fn narrow(value: u64) -> Result<u8, Error> {
    u8::try_from(value).map_err(|_| Error::new("bit position too large"))
}

/// Every `(opcode, decoder)` pair a tree decodes to, in tree order.
pub fn decodes(nodes: &[Node], out: &mut Vec<(u16, u32)>) {
    for node in nodes {
        match node {
            Node::Scope { body, otherwise } => {
                decodes(body, out);
                decodes(otherwise, out);
            }
            Node::Switch { cases, .. } => {
                for (_, body) in cases {
                    decodes(body, out);
                }
            }
            Node::Decode { opcode, decoder } => out.push((*opcode, *decoder)),
            Node::CheckField { .. } | Node::CheckPredicate(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use super::{encode, parse};
    use crate::{extract::hex_bytes, model::Isa};

    /// Every table of the committed model parses and encodes back to the
    /// same bytes: the encoder is the parser's inverse on LLVM's own
    /// bytecode, down to its ULEB128 widths.
    #[test]
    fn llvm_tables_round_trip() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let isa: Isa =
            serde_json::from_str(&fs::read_to_string(root.join("gen/isa.json")).unwrap()).unwrap();
        for table in &isa.tables {
            let bytes = hex_bytes(&table.program).unwrap();
            let tree = parse(&bytes).unwrap();
            let encoded = encode(&tree).unwrap();
            assert_eq!(parse(&encoded).unwrap(), tree, "{}", table.name);
            assert_eq!(encoded, bytes, "{}: bytes", table.name);
        }
    }
}
