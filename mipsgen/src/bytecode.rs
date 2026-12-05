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
