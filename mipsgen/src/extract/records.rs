//! Reads the records of `llvm-tblgen --dump-json`: register assembly names
//! and sub-registers, features and CPUs, and each instruction's assembly
//! string, operand list, namespace and predicates.

use serde_json::Value;

use crate::Error;

/// The parsed JSON dump.
pub struct Records {
    /// The whole dump.
    root: Value,
}

/// An instruction's `(outs ...)` and `(ins ...)` operands, flattened.
#[derive(Debug, Clone)]
pub struct FlatOperand {
    /// The `.td` name.
    pub name: String,
    /// The index within a complex operand.
    pub sub_index: u8,
    /// The operand's record.
    pub record: String,
    /// The complex operand's record, or `record`.
    pub parent_record: String,
    /// The print method.
    pub print_method: String,
}

impl Records {
    /// Parses the dump.
    ///
    /// # Errors
    ///
    /// Text that is not JSON.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let root: Value =
            serde_json::from_str(text).map_err(|e| Error::new(format!("Mips.json: {e}")))?;
        Ok(Self { root })
    }

    /// The record named `name`.
    fn record(&self, name: &str) -> Result<&Value, Error> {
        self.root
            .get(name)
            .ok_or_else(|| Error::new(format!("record {name} not in Mips.json")))
    }

    /// The names of every record deriving from `class`.
    pub fn instances(&self, class: &str) -> Result<Vec<String>, Error> {
        self.root
            .get("!instanceof")
            .and_then(|v| v.get(class))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .ok_or_else(|| Error::new(format!("no instances of {class}")))
    }

    /// A string field.
    pub fn string(&self, record: &str, field: &str) -> Result<String, Error> {
        self.record(record)?
            .get(field)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error::new(format!("{record}.{field} is not a string")))
    }

    /// A list-of-records field, as record names.
    pub fn def_list(&self, record: &str, field: &str) -> Result<Vec<String>, Error> {
        let list = self
            .record(record)?
            .get(field)
            .and_then(Value::as_array)
            .ok_or_else(|| Error::new(format!("{record}.{field} is not a list")))?;
        list.iter()
            .map(|v| {
                v.get("def")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| Error::new(format!("{record}.{field}: not a record")))
            })
            .collect()
    }

    /// A `bits<N>` field as a number (the dump lists bits low first).
    pub fn bits(&self, record: &str, field: &str) -> Result<u64, Error> {
        let list = self
            .record(record)?
            .get(field)
            .and_then(Value::as_array)
            .ok_or_else(|| Error::new(format!("{record}.{field} is not bits")))?;
        let mut value = 0u64;
        for (i, bit) in list.iter().enumerate() {
            if bit.as_u64() == Some(1) {
                value |= 1 << i;
            }
        }
        Ok(value)
    }

    /// An instruction's operands in `MCInst` order, complex operands expanded
    /// into their sub-operands.
    ///
    /// # Errors
    ///
    /// An operand list whose shape is not `(outs ...)`/`(ins ...)` of
    /// `record:$name` pairs.
    pub fn flat_operands(&self, instruction: &str) -> Result<Vec<FlatOperand>, Error> {
        let mut flat = Vec::new();
        for list in ["OutOperandList", "InOperandList"] {
            let dag = self
                .record(instruction)?
                .get(list)
                .and_then(|d| d.get("args"))
                .and_then(Value::as_array)
                .ok_or_else(|| Error::new(format!("{instruction}.{list} is not a dag")))?;
            for arg in dag {
                // An operand is `record:$name`, or a complex operand written
                // out with named sub-operands, `(record ?:$a, ?:$b):$name`.
                let head = arg.get(0);
                let def = head
                    .and_then(|d| d.get("def").or_else(|| d.get("operator")?.get("def")))
                    .and_then(Value::as_str)
                    .ok_or_else(|| Error::new(format!("{instruction}.{list}: bad operand")))?;
                let name = arg.get(1).and_then(Value::as_str).unwrap_or("").to_string();
                let record = self.record(def)?;
                let print_method = record
                    .get("PrintMethod")
                    .and_then(Value::as_str)
                    .unwrap_or("printOperand")
                    .to_string();
                let subs = record
                    .get("MIOperandInfo")
                    .and_then(|m| m.get("args"))
                    .and_then(Value::as_array)
                    .filter(|a| !a.is_empty());
                match subs {
                    Some(subs) => {
                        for (i, sub) in subs.iter().enumerate() {
                            let sub_def = sub
                                .get(0)
                                .and_then(|d| d.get("def"))
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    Error::new(format!("{instruction}: bad sub-operand of {def}"))
                                })?;
                            flat.push(FlatOperand {
                                name: name.clone(),
                                sub_index: u8::try_from(i)
                                    .map_err(|_| Error::new("too many sub-operands"))?,
                                record: sub_def.to_string(),
                                parent_record: def.to_string(),
                                print_method: print_method.clone(),
                            });
                        }
                    }
                    None => flat.push(FlatOperand {
                        name,
                        sub_index: 0,
                        record: def.to_string(),
                        parent_record: def.to_string(),
                        print_method,
                    }),
                }
            }
        }
        Ok(flat)
    }
}
