//! The canonical line of `tools/oracle`, computed by dismips:
//!
//! ```text
//! <hex unit> <status> <size> <opcode> <operand>,...[\t<text>]
//! ```
//!
//! with status `ok` or `fail`, the opcode as LLVM names it (`-` on failure),
//! each operand as `r:<register name>` or `i:<immediate>`, and the text with
//! tab, newline and backslash escaped.

use std::fmt::Write as _;

use dismips::{DecodeError, Decoder, Formatter, McOperand, Opcode};

/// The opcodes LLVM decodes with fewer MC operands than their descriptor has
/// untied ones
/// and so cannot print (its printer reads past the operands and crashes);
/// the oracle prints `!unprintable` for them.
///
/// - `RDHWR_MM`: the microMIPS decoder adds `rt` and `rd` but
///   not `sel`, which the AsmString `rdhwr $rt, $rd, $sel` prints. dismips
///   prints `rdhwr $rt, $rd`, the alias LLVM defines for `sel` 0.
pub const UNPRINTABLE: &[Opcode] = &[Opcode::RDHWR_MM];

/// `text` with tab, newline and backslash escaped, as the oracle prints it.
pub fn escape(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
}

/// The canonical line for the unit at the start of `bytes` (all of which are
/// hex-printed), decoded at `address`, with the text of `text` if given.
pub fn line(
    decoder: &Decoder,
    bytes: &[u8],
    address: u64,
    text: Option<&Formatter>,
    out: &mut String,
) {
    out.clear();
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    match decoder.decode(bytes, address) {
        Ok(insn) => {
            let _ = write!(out, " ok {} {} ", insn.size(), insn.opcode().name());
            for (i, op) in insn.mc_operands().iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                match op {
                    McOperand::Reg(r) => {
                        let _ = write!(out, "r:{}", r.name());
                    }
                    McOperand::Imm(v) => {
                        let _ = write!(out, "i:{v}");
                    }
                }
            }
            if let Some(formatter) = text {
                out.push('\t');
                if UNPRINTABLE.contains(&insn.opcode()) {
                    out.push_str("!unprintable");
                } else {
                    escape(&formatter.display(&insn).to_string(), out);
                }
            }
        }
        Err(DecodeError::Invalid { size, .. }) => {
            let _ = write!(out, " fail {size} -");
        }
        Err(_) => out.push_str(" fail 0 -"),
    }
}
