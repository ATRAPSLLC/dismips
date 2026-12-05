//! Reads `printAliasInstr` from `MipsGenAsmWriter.inc`: the per-opcode
//! pattern ranges, the patterns, their conditions, the alias strings and the
//! custom operand printers.

use std::collections::BTreeMap;

use crate::{
    Error,
    model::{AliasCond, AliasPattern, AliasSet, AsmPiece},
};

/// The body of the static array `name` in `text`: the lines between its
/// opening line and the line `end` (`  };`, or `  ;` for a string).
fn array<'a>(text: &'a str, name: &str, end: &str) -> Result<&'a str, Error> {
    let start = text
        .find(&format!(" {name}[] ="))
        .ok_or_else(|| Error::new(format!("printAliasInstr: no {name}")))?;
    let tail = &text[start..];
    let open = tail
        .find('\n')
        .ok_or_else(|| Error::new(format!("printAliasInstr: {name} truncated")))?;
    let body = &tail[open + 1..];
    let end = body
        .find(&format!("\n{end}\n"))
        .ok_or_else(|| Error::new(format!("printAliasInstr: {name} unterminated")))?;
    Ok(&body[..end])
}

/// The comma-separated fields of a `{a, b, c },` line.
fn fields(line: &str) -> Option<Vec<&str>> {
    let inner = line.trim().strip_prefix('{')?.strip_suffix("},")?;
    Some(inner.split(',').map(str::trim).collect())
}

/// A decimal field.
fn number<T: std::str::FromStr>(field: &str, what: &str) -> Result<T, Error> {
    field
        .parse()
        .map_err(|_| Error::new(format!("printAliasInstr: {what} `{field}`")))
}

/// The `Mips::` name in `field`, with an optional suffix removed.
fn mips_name<'a>(field: &'a str, suffix: &str) -> Result<&'a str, Error> {
    field
        .strip_prefix("Mips::")
        .and_then(|n| n.strip_suffix(suffix))
        .ok_or_else(|| Error::new(format!("printAliasInstr: name `{field}`")))
}

/// One condition line.
fn cond(line: &str) -> Result<AliasCond, Error> {
    let f = fields(line).ok_or_else(|| Error::new(format!("cond line `{line}`")))?;
    let [kind, value] = f.as_slice() else {
        return Err(Error::new(format!("cond line `{line}`")));
    };
    Ok(match *kind {
        "AliasPatternCond::K_Feature" => AliasCond::Feature(mips_name(value, "")?.to_string()),
        "AliasPatternCond::K_NegFeature" => {
            AliasCond::NegFeature(mips_name(value, "")?.to_string())
        }
        "AliasPatternCond::K_Ignore" if *value == "0" => AliasCond::Ignore,
        "AliasPatternCond::K_Reg" => AliasCond::Reg(mips_name(value, "")?.to_string()),
        "AliasPatternCond::K_TiedReg" => AliasCond::TiedReg(number(value, "tied operand")?),
        "AliasPatternCond::K_Imm" => {
            let v = value
                .strip_prefix("uint32_t(")
                .and_then(|v| v.strip_suffix(')'))
                .ok_or_else(|| Error::new(format!("imm cond `{line}`")))?;
            // The condition compares with `int32_t(C.Value)`.
            let v: u32 = number(v, "imm")?;
            AliasCond::Imm(v.cast_signed())
        }
        "AliasPatternCond::K_RegClass" => {
            AliasCond::RegClass(mips_name(value, "RegClassID")?.to_string())
        }
        _ => return Err(Error::new(format!("unknown alias condition `{line}`"))),
    })
}

/// The bytes of the C string literals on one `/* n */ "..."` line, decoded.
fn c_string(line: &str) -> Result<(usize, Vec<u8>), Error> {
    let bad = || Error::new(format!("alias string line `{line}`"));
    let rest = line.trim().strip_prefix("/* ").ok_or_else(bad)?;
    let (offset, rest) = rest.split_once(" */ ").ok_or_else(bad)?;
    let offset: usize = number(offset, "string offset")?;
    let body = rest
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .ok_or_else(bad)?;
    let mut out = Vec::new();
    let mut chars = body.bytes().peekable();
    while let Some(c) = chars.next() {
        if c != b'\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(b'0') => out.push(0),
            Some(b'x') => {
                let hi = chars.next().ok_or_else(bad)?;
                let lo = chars.next().ok_or_else(bad)?;
                let hex = [hi, lo];
                let text = std::str::from_utf8(&hex).map_err(|_| bad())?;
                out.push(u8::from_str_radix(text, 16).map_err(|_| bad())?);
                // C reads every following hex digit into the escape.
                if chars.peek().is_some_and(u8::is_ascii_hexdigit) {
                    return Err(bad());
                }
            }
            Some(b'\\') => out.push(b'\\'),
            Some(b'"') => out.push(b'"'),
            _ => return Err(bad()),
        }
    }
    Ok((offset, out))
}

/// The print methods of `printCustomAliasOperand`, by index.
fn custom_methods(text: &str) -> Result<Vec<String>, Error> {
    let start = text
        .find("void MipsInstPrinter::printCustomAliasOperand(")
        .ok_or_else(|| Error::new("no printCustomAliasOperand"))?;
    let body = &text[start..];
    let end = body
        .find("\n}\n")
        .ok_or_else(|| Error::new("printCustomAliasOperand end"))?;
    let mut methods = Vec::new();
    let mut lines = body[..end].lines();
    while let Some(line) = lines.next() {
        let Some(case) = line.trim().strip_prefix("case ") else {
            continue;
        };
        let index: usize = number(case.trim_end_matches(':'), "custom case")?;
        if index != methods.len() {
            return Err(Error::new(format!(
                "custom alias case {index} out of order"
            )));
        }
        let call = lines
            .next()
            .ok_or_else(|| Error::new("custom case without call"))?;
        let method = call
            .trim()
            .split_once("(MI, ")
            .map(|(m, _)| m.to_string())
            .ok_or_else(|| Error::new(format!("custom call `{call}`")))?;
        methods.push(method);
    }
    Ok(methods)
}

/// The pieces of an alias string as `printAliasInstr` prints it: the text up
/// to the first space, tab or `$`, then (for a space or tab) one tab, then
/// the rest, where `$n` prints MC operand `n - 1` and `$\xff n m` prints
/// operand `n - 1` with custom method `m - 1`.
fn alias_pieces(bytes: &[u8], custom: &[String]) -> Result<Vec<AsmPiece>, Error> {
    let bad = || Error::new(format!("alias string {:?}", String::from_utf8_lossy(bytes)));
    let split = bytes
        .iter()
        .position(|b| matches!(b, b' ' | b'\t' | b'$'))
        .unwrap_or(bytes.len());
    let mut pieces = Vec::new();
    let mut text = String::from_utf8(bytes[..split].to_vec()).map_err(|_| bad())?;
    let mut i = split;
    if matches!(bytes.get(i), Some(b' ' | b'\t')) {
        text.push('\t');
        i += 1;
    }
    while let Some(&b) = bytes.get(i) {
        if b != b'$' {
            text.push(char::from(b));
            i += 1;
            continue;
        }
        if !text.is_empty() {
            pieces.push(AsmPiece::Text(std::mem::take(&mut text)));
        }
        let (index, method, next) = match bytes.get(i + 1) {
            Some(0xff) => {
                let op = *bytes.get(i + 2).ok_or_else(bad)?;
                let m = *bytes.get(i + 3).ok_or_else(bad)?;
                let method = custom
                    .get(usize::from(m).checked_sub(1).ok_or_else(bad)?)
                    .ok_or_else(bad)?
                    .clone();
                (op, method, i + 4)
            }
            Some(&op) => (op, "printOperand".to_string(), i + 2),
            None => return Err(bad()),
        };
        pieces.push(AsmPiece::Operand {
            index: index.checked_sub(1).ok_or_else(bad)?,
            method,
        });
        i = next;
    }
    if !text.is_empty() {
        pieces.push(AsmPiece::Text(text));
    }
    Ok(pieces)
}

/// Every alias set of `printAliasInstr`, keyed by opcode name.
///
/// # Errors
///
/// Any line of the four tables in a shape this reader does not know.
pub fn aliases(text: &str) -> Result<BTreeMap<String, AliasSet>, Error> {
    let custom = custom_methods(text)?;

    let mut conds = Vec::new();
    for line in array(text, "Conds", "  };")?.lines() {
        if line.trim().starts_with("//") {
            continue;
        }
        conds.push(cond(line)?);
    }

    let mut strings = BTreeMap::new();
    let mut next = 0;
    for line in array(text, "AsmStrings", "  ;")?.lines() {
        let (offset, bytes) = c_string(line)?;
        if offset != next {
            return Err(Error::new(format!(
                "alias string at {offset}, expected {next}"
            )));
        }
        next = offset + bytes.len();
        let text = bytes
            .strip_suffix(&[0])
            .ok_or_else(|| Error::new(format!("alias string {offset} unterminated")))?;
        if text.contains(&0) {
            return Err(Error::new(format!("alias string {offset}: two strings")));
        }
        strings.insert(offset, alias_pieces(text, &custom)?);
    }

    let mut patterns = Vec::new();
    for line in array(text, "Patterns", "  };")?.lines() {
        if line.trim().starts_with("//") {
            continue;
        }
        let f = fields(line).ok_or_else(|| Error::new(format!("pattern `{line}`")))?;
        let [asm, start, operands, count] = f.as_slice() else {
            return Err(Error::new(format!("pattern `{line}`")));
        };
        let asm: usize = number(asm, "pattern string")?;
        let start: usize = number(start, "pattern cond start")?;
        let count: usize = number(count, "pattern cond count")?;
        patterns.push(AliasPattern {
            num_operands: number(operands, "pattern operands")?,
            conds: conds
                .get(start..start + count)
                .ok_or_else(|| Error::new(format!("pattern `{line}`: conds out of range")))?
                .to_vec(),
            asm: strings
                .get(&asm)
                .ok_or_else(|| Error::new(format!("pattern `{line}`: no string {asm}")))?
                .clone(),
        });
    }

    let mut sets = BTreeMap::new();
    for line in array(text, "OpToPatterns", "  };")?.lines() {
        let f = fields(line).ok_or_else(|| Error::new(format!("op patterns `{line}`")))?;
        let [opcode, start, count] = f.as_slice() else {
            return Err(Error::new(format!("op patterns `{line}`")));
        };
        let opcode = mips_name(opcode, "")?.to_string();
        let start: usize = number(start, "op pattern start")?;
        let count: usize = number(count, "op pattern count")?;
        let set = AliasSet {
            opcode: opcode.clone(),
            patterns: patterns
                .get(start..start + count)
                .ok_or_else(|| Error::new(format!("op patterns `{line}`: out of range")))?
                .to_vec(),
        };
        if sets.insert(opcode.clone(), set).is_some() {
            return Err(Error::new(format!("op patterns: {opcode} twice")));
        }
    }
    Ok(sets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_string_with_custom_operand() {
        let custom = vec!["printBranchOperand".to_string()];
        let pieces = alias_pieces(b"beqzl $\x01, $\xff\x03\x01", &custom).unwrap();
        assert_eq!(
            pieces,
            vec![
                AsmPiece::Text("beqzl\t".into()),
                AsmPiece::Operand {
                    index: 0,
                    method: "printOperand".into()
                },
                AsmPiece::Text(", ".into()),
                AsmPiece::Operand {
                    index: 2,
                    method: "printBranchOperand".into()
                },
            ]
        );
        assert_eq!(
            alias_pieces(b"nop", &custom).unwrap(),
            vec![AsmPiece::Text("nop".into())]
        );
    }

    #[test]
    fn hex_escape_followed_by_hex_digit_is_rejected() {
        assert!(c_string(r#"/* 0 */ "a $\x01a\0""#).is_err());
        assert_eq!(
            c_string(r#"/* 4 */ "a $\x01\0""#).unwrap(),
            (4, b"a $\x01\0".to_vec())
        );
    }

    #[test]
    fn unknown_condition_kind_is_an_error() {
        assert!(cond("    {AliasPatternCond::K_Custom, 3},").is_err());
        assert_eq!(
            cond("    {AliasPatternCond::K_Imm, uint32_t(4294967295)},").unwrap(),
            AliasCond::Imm(-1)
        );
    }
}
