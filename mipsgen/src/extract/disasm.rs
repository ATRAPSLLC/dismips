//! Reads `MipsGenDisassemblerTables.inc`: the decoder tables, the
//! operand-decoder bodies of `decodeToMCInst` and the predicates of
//! `checkDecoderPredicate`.
//!
//! The reader accepts exactly the shapes LLVM 23's decoder emitter writes for
//! MIPS. Anything else, such as an operation it does not know or a statement
//! outside the closed vocabulary of `decodeToMCInst`, is an error, so a format
//! change between LLVM releases stops generation instead of being misread.

use crate::{
    Error,
    model::{
        FeatureTerm, OPC_CHECK_FIELD, OPC_CHECK_PREDICATE, OPC_DECODE, OPC_SCOPE, OPC_SWITCH_FIELD,
        Stmt, Table,
    },
};

/// The decoder tables, sorted by name.
///
/// # Errors
///
/// A table whose text is not a list of `OPC_*` names and byte values.
pub fn tables(text: &str) -> Result<Vec<Table>, Error> {
    let mut tables = Vec::new();
    let mut rest = text;
    let marker = "static const uint8_t DecoderTable";
    while let Some(at) = rest.find(marker) {
        let after = &rest[at + marker.len()..];
        let name_end = after
            .find('[')
            .ok_or_else(|| Error::new("decoder table without `[`"))?;
        let name = after[..name_end].to_string();
        let body_start = after
            .find('{')
            .ok_or_else(|| Error::new(format!("decoder table {name} without body")))?;
        let body_end = after
            .find("};")
            .ok_or_else(|| Error::new(format!("decoder table {name} without end")))?;
        let body = &after[body_start + 1..body_end];
        let bits = if name.ends_with("16") {
            16
        } else if name.ends_with("32") {
            32
        } else {
            return Err(Error::new(format!("decoder table {name}: unknown width")));
        };
        let mut program = Vec::new();
        for line in body.lines() {
            let code = line.split("//").next().unwrap_or("");
            for token in code.split(',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                program.push(byte_of(token, &name)?);
            }
        }
        tables.push(Table {
            name,
            bits,
            program: program.iter().map(|b| format!("{b:02x}")).collect(),
        });
        rest = &after[body_end..];
    }
    if tables.is_empty() {
        return Err(Error::new("no decoder tables found"));
    }
    tables.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(tables)
}

/// One token of a decoder table: an operation name or a byte value.
fn byte_of(token: &str, table: &str) -> Result<u8, Error> {
    Ok(match token {
        "OPC_Scope" => OPC_SCOPE,
        "OPC_SwitchField" => OPC_SWITCH_FIELD,
        "OPC_CheckField" => OPC_CHECK_FIELD,
        "OPC_CheckPredicate" => OPC_CHECK_PREDICATE,
        "OPC_Decode" => OPC_DECODE,
        _ if token.starts_with("OPC_") => {
            return Err(Error::new(format!(
                "decoder table {table}: operation {token} is not supported"
            )));
        }
        _ => token
            .parse::<u8>()
            .map_err(|_| Error::new(format!("decoder table {table}: bad byte {token}")))?,
    })
}

/// The bodies of `decodeToMCInst`, indexed by decoder number.
///
/// # Errors
///
/// A statement outside the vocabulary of [`Stmt`], a body that does not end
/// in `return S;`, or decoder numbers with gaps.
pub fn decoders(text: &str) -> Result<Vec<Vec<Stmt>>, Error> {
    let section = between(
        text,
        "static DecodeStatus decodeToMCInst(",
        "static bool checkDecoderPredicate(",
    )?;
    // A decode that fails must end the table, which holds only while every
    // decoder is complete.
    if section.matches("DecodeComplete = ").count() != 1
        || !section.contains("DecodeComplete = true;")
    {
        return Err(Error::new(
            "decodeToMCInst: DecodeComplete is not unconditionally true",
        ));
    }
    let mut decoders: Vec<Vec<Stmt>> = Vec::new();
    let mut current: Option<Vec<Stmt>> = None;
    for line in section.lines() {
        let line = line.trim();
        if let Some(index) = line.strip_prefix("case ").and_then(|s| s.strip_suffix(':')) {
            let index: usize = index
                .parse()
                .map_err(|_| Error::new(format!("decoder case {index}")))?;
            if index != decoders.len() || current.is_some() {
                return Err(Error::new(format!("decoder {index} out of order")));
            }
            current = Some(Vec::new());
            continue;
        }
        let Some(body) = current.as_mut() else {
            continue;
        };
        if line == "return S;" {
            if let Some(done) = current.take() {
                decoders.push(done);
            }
            continue;
        }
        body.push(statement(line)?);
    }
    if current.is_some() || decoders.is_empty() {
        return Err(Error::new("decodeToMCInst: unterminated or empty"));
    }
    Ok(decoders)
}

/// One statement of a `decodeToMCInst` body.
fn statement(line: &str) -> Result<Stmt, Error> {
    let bad = || Error::new(format!("decodeToMCInst: unsupported statement `{line}`"));
    if let Some(args) = line
        .strip_prefix("tmp = fieldFromInstruction(insn, ")
        .and_then(|s| s.strip_suffix(");"))
    {
        let (start, len) = two_numbers(args).ok_or_else(bad)?;
        return Ok(Stmt::Field { start, len });
    }
    if let Some(rest) = line.strip_prefix("tmp |= fieldFromInstruction(insn, ") {
        let (args, shift) = match rest.split_once(") << ") {
            Some((args, shift)) => (
                args,
                shift
                    .strip_suffix(';')
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(bad)?,
            ),
            None => (rest.strip_suffix(");").ok_or_else(bad)?, 0),
        };
        let (start, len) = two_numbers(args).ok_or_else(bad)?;
        return Ok(Stmt::OrField { start, len, shift });
    }
    if let Some(value) = line
        .strip_prefix("tmp = ")
        .and_then(|s| s.strip_suffix(';'))
    {
        let value = value.strip_prefix("0x").ok_or_else(bad)?;
        let value = u64::from_str_radix(value, 16).map_err(|_| bad())?;
        return Ok(Stmt::Const(value));
    }
    if line == "MI.addOperand(MCOperand::createImm(tmp));" {
        return Ok(Stmt::AddImm);
    }
    if let Some(call) = line
        .strip_prefix("if (!Check(S, ")
        .and_then(|s| s.strip_suffix("))) { return MCDisassembler::Fail; }"))
    {
        let (function, args) = call.split_once("(MI, ").ok_or_else(bad)?;
        let whole_insn = match args {
            "tmp, Address, Decoder" => false,
            "insn, Address, Decoder" => true,
            _ => return Err(bad()),
        };
        return Ok(Stmt::Call {
            function: function.to_string(),
            whole_insn,
        });
    }
    Err(bad())
}

/// `a, b` as two numbers.
fn two_numbers(args: &str) -> Option<(u8, u8)> {
    let (a, b) = args.split_once(", ")?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

/// The predicates of `checkDecoderPredicate`, indexed by predicate number.
///
/// # Errors
///
/// A predicate that is not a conjunction of `FB[Mips::X]` and
/// `!FB[Mips::X]` terms, or numbers with gaps.
pub fn predicates(text: &str) -> Result<Vec<Vec<FeatureTerm>>, Error> {
    let section = between(
        text,
        "static bool checkDecoderPredicate(",
        "static DecodeStatus decodeInstruction(",
    )?;
    let mut predicates = Vec::new();
    let mut expect_return = false;
    for line in section.lines() {
        let line = line.trim();
        if let Some(index) = line.strip_prefix("case ").and_then(|s| s.strip_suffix(':')) {
            let index: usize = index
                .parse()
                .map_err(|_| Error::new(format!("predicate case {index}")))?;
            if index != predicates.len() {
                return Err(Error::new(format!("predicate {index} out of order")));
            }
            expect_return = true;
            continue;
        }
        if !expect_return {
            continue;
        }
        let expr = line
            .strip_prefix("return ")
            .and_then(|s| s.strip_suffix(';'))
            .ok_or_else(|| Error::new(format!("predicate: unsupported `{line}`")))?;
        let mut terms = Vec::new();
        for term in expr.split(" && ") {
            let (negated, term) = match term.strip_prefix('!') {
                Some(t) => (true, t),
                None => (false, term),
            };
            let feature = term
                .strip_prefix("FB[Mips::")
                .and_then(|s| s.strip_suffix(']'))
                .ok_or_else(|| Error::new(format!("predicate: unsupported term `{term}`")))?;
            terms.push(FeatureTerm {
                feature: feature.to_string(),
                negated,
            });
        }
        predicates.push(terms);
        expect_return = false;
    }
    if predicates.is_empty() {
        return Err(Error::new("checkDecoderPredicate: no predicates"));
    }
    Ok(predicates)
}

/// The text from the first `start` up to the following `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> Result<&'a str, Error> {
    let from = text
        .find(start)
        .ok_or_else(|| Error::new(format!("missing `{start}`")))?;
    let tail = &text[from..];
    let to = tail
        .find(end)
        .ok_or_else(|| Error::new(format!("missing `{end}` after `{start}`")))?;
    Ok(&tail[..to])
}
