//! Reads the register enum, the register-class IDs and the class member
//! lists from `MipsGenRegisterInfo*.inc`.

use std::collections::BTreeMap;

use crate::Error;

/// The register tables.
#[derive(Debug, Clone)]
pub struct RegInfo {
    /// Register number by name, in enum order.
    pub registers: Vec<(String, u16)>,
    /// Classes in ID order: name, ID and members.
    pub classes: Vec<(String, u16, Vec<String>)>,
}

/// Parses `MipsGenRegisterInfoEnums.inc` and `MipsGenRegisterInfoMCDesc.inc`.
///
/// # Errors
///
/// Any section in a shape other than LLVM 23's, or class sizes that do not
/// add up to the member array.
pub fn parse(enums: &str, mcdesc: &str) -> Result<RegInfo, Error> {
    let registers = register_enum(enums)?;
    let class_ids = class_id_enum(enums)?;
    let members = member_array(mcdesc)?;
    let mut classes = Vec::new();
    let mut total = 0usize;
    for block in class_blocks(mcdesc)? {
        let offset: usize = block
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("offsetof(MipsRegisterClassStorage, Regs[")
                    .and_then(|s| s.split(']').next())
                    .and_then(|s| s.parse().ok())
            })
            .ok_or_else(|| Error::new("register class without Regs offset"))?;
        let numbers: Vec<usize> = block
            .lines()
            .filter_map(|l| l.trim().trim_end_matches(',').parse().ok())
            .collect();
        // `MCRegisterClass` lists, after the two offsets, `NameIdx`,
        // `RegSizeInBits` and `RegsSize` as plain numbers.
        let size = *numbers
            .get(2)
            .ok_or_else(|| Error::new("register class without size"))?;
        let id_name = block
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("Mips::")
                    .and_then(|s| s.strip_suffix("RegClassID,"))
            })
            .ok_or_else(|| Error::new("register class without ID"))?;
        let id = *class_ids
            .get(id_name)
            .ok_or_else(|| Error::new(format!("register class {id_name}: no ID")))?;
        let regs = members
            .get(offset..offset + size)
            .ok_or_else(|| Error::new(format!("register class {id_name}: members out of range")))?
            .to_vec();
        total += size;
        classes.push((id_name.to_string(), id, regs));
    }
    if total != members.len() {
        return Err(Error::new(format!(
            "register classes cover {total} of {} members",
            members.len()
        )));
    }
    classes.sort_by_key(|c| c.1);
    if classes
        .iter()
        .enumerate()
        .any(|(i, c)| usize::from(c.1) != i)
    {
        return Err(Error::new("register class IDs have gaps"));
    }
    Ok(RegInfo { registers, classes })
}

/// The `Mips::` register enum.
fn register_enum(text: &str) -> Result<Vec<(String, u16)>, Error> {
    let start = text
        .find("enum : unsigned {\n  NoRegister,")
        .ok_or_else(|| Error::new("register enum not found"))?;
    let tail = &text[start..];
    let end = tail
        .find("NUM_TARGET_REGS")
        .ok_or_else(|| Error::new("register enum end not found"))?;
    let mut regs = Vec::new();
    for line in tail[..end].lines() {
        let Some((name, value)) = line.trim().trim_end_matches(',').split_once(" = ") else {
            continue;
        };
        let value: u16 = value
            .parse()
            .map_err(|_| Error::new(format!("register enum: `{line}`")))?;
        if usize::from(value) != regs.len() + 1 {
            return Err(Error::new(format!(
                "register enum: {name} = {value} out of order"
            )));
        }
        regs.push((name.to_string(), value));
    }
    Ok(regs)
}

/// The `XRegClassID = n` enum.
fn class_id_enum(text: &str) -> Result<BTreeMap<String, u16>, Error> {
    let mut ids = BTreeMap::new();
    for line in text.lines() {
        let Some((name, value)) = line.trim().trim_end_matches(',').split_once(" = ") else {
            continue;
        };
        let Some(name) = name.strip_suffix("RegClassID") else {
            continue;
        };
        let value: u16 = value
            .parse()
            .map_err(|_| Error::new(format!("class ID enum: `{line}`")))?;
        ids.insert(name.to_string(), value);
    }
    if ids.is_empty() {
        return Err(Error::new("class ID enum not found"));
    }
    Ok(ids)
}

/// The text of each register class descriptor.
fn class_blocks(text: &str) -> Result<Vec<&str>, Error> {
    let start = text
        .find("using MipsRegisterClassStorage = ")
        .ok_or_else(|| Error::new("register class storage not found"))?;
    let tail = &text[start..];
    let end = tail
        .find("\n  },\n  {\n    /* 0 */")
        .ok_or_else(|| Error::new("register class descriptors end not found"))?;
    Ok(tail[..end].split("\n    {\n").skip(1).collect())
}

/// The class member array, as register names.
fn member_array(text: &str) -> Result<Vec<String>, Error> {
    let start = text
        .find("\n  },\n  {\n    /* 0 */")
        .ok_or_else(|| Error::new("register class members not found"))?;
    let tail = &text[start + "\n  },\n  {\n".len()..];
    let end = tail
        .find("\n  },")
        .ok_or_else(|| Error::new("register class members end not found"))?;
    let mut members = Vec::new();
    for line in tail[..end].lines() {
        let line = line.trim();
        let code = match line.strip_prefix("/* ") {
            Some(rest) => {
                let (index, code) = rest
                    .split_once(" */")
                    .ok_or_else(|| Error::new(format!("member line `{line}`")))?;
                if index.parse::<usize>().ok() != Some(members.len()) {
                    return Err(Error::new(format!("member index {index} out of order")));
                }
                code
            }
            None => line,
        };
        for token in code.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let reg = token
                .strip_prefix("Mips::")
                .ok_or_else(|| Error::new(format!("member `{token}`")))?;
            members.push(reg.to_string());
        }
    }
    Ok(members)
}
