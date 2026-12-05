//! Emits `features.rs`: LLVM's subtarget features as bits, their implication
//! closure, and the decoder predicates folded into a bitset.

use crate::{
    Error,
    emit::{header, lit},
    model::Isa,
};

/// The constant name of a feature record: `FeatureMips32r2` as `MIPS32R2`.
pub fn const_name(record: &str) -> String {
    record
        .strip_prefix("Feature")
        .unwrap_or(record)
        .to_ascii_uppercase()
}

/// `src/generated/features.rs`.
pub fn features(isa: &Isa) -> Result<String, Error> {
    let mut s = header(
        isa,
        "LLVM's MIPS subtarget features and the decoder predicates over them.",
    );
    let bit_of = |name: &str| -> Result<u8, Error> {
        isa.features
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.index)
            .ok_or_else(|| Error::new(format!("unknown feature {name}")))
    };

    s.push_str(
        "/// One bit per LLVM feature: bit `n` is the feature LLVM numbers `n`.\n\
         #[allow(dead_code, reason = \"LLVM's full feature set, of which a config maps a part\")]\n\
         pub mod bit {\n",
    );
    for f in &isa.features {
        s.push_str(&format!(
            "    /// `{}` (`-mattr={}`).\n    pub const {}: u64 = 1 << {};\n",
            f.name,
            f.key,
            const_name(&f.name),
            f.index
        ));
    }
    s.push_str("}\n\n");

    s.push_str(
        "/// `features` with every feature they imply added, as LLVM's\n\
         /// `SetImpliedBits` does. The loop ends within one pass per level of the\n\
         /// implication graph.\n\
         #[must_use]\n\
         pub const fn implied(features: u64) -> u64 {\n    \
         let mut current = features;\n    \
         loop {\n        \
         let mut next = current;\n",
    );
    for f in &isa.features {
        if f.implies.is_empty() {
            continue;
        }
        let mut mask = 0u64;
        for i in &f.implies {
            mask |= 1 << bit_of(i)?;
        }
        s.push_str(&format!(
            "        if current & bit::{} != 0 {{\n            next |= {mask:#x};\n        }}\n",
            const_name(&f.name)
        ));
    }
    s.push_str(
        "        if next == current {\n            return current;\n        }\n        \
         current = next;\n    }\n}\n\n",
    );

    let count = isa.predicates.len();
    if count > 128 {
        return Err(Error::new("more than 128 decoder predicates"));
    }
    s.push_str(&format!(
        "/// The {count} decoder predicates of `checkDecoderPredicate`, evaluated for one\n\
         /// feature set: predicate `n` holds when bit `n` of `lo` (n < 64) or\n\
         /// `hi` (n >= 64) is set.\n\
         #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\n\
         pub struct Preds {{\n    \
         /// Predicates 0 to 63.\n    pub lo: u64,\n    \
         /// Predicates 64 to 127.\n    pub hi: u64,\n}}\n\n"
    ));
    s.push_str(
        "/// Evaluates every decoder predicate for the feature set `f`.\n\
         #[must_use]\n\
         pub const fn predicates(f: u64) -> Preds {\n    \
         let mut lo = 0u64;\n    let mut hi = 0u64;\n",
    );
    for (n, terms) in isa.predicates.iter().enumerate() {
        let mut pos = 0u64;
        let mut neg = 0u64;
        for t in terms {
            let b = 1u64 << bit_of(&t.feature)?;
            if t.negated {
                neg |= b;
            } else {
                pos |= b;
            }
        }
        let desc: Vec<String> = terms
            .iter()
            .map(|t| format!("{}{}", if t.negated { "!" } else { "" }, t.feature))
            .collect();
        let word = if n < 64 { "lo" } else { "hi" };
        let shift = n % 64;
        let mut cond = Vec::new();
        if pos != 0 {
            cond.push(format!("f & {pos:#x} == {pos:#x}"));
        }
        if neg != 0 {
            cond.push(format!("f & {neg:#x} == 0"));
        }
        if cond.is_empty() {
            return Err(Error::new(format!("predicate {n} has no terms")));
        }
        s.push_str(&format!(
            "    // {n}: {}\n    if {} {{\n        {word} |= 1 << {shift};\n    }}\n",
            desc.join(" && "),
            cond.join(" && ")
        ));
    }
    s.push_str("    Preds { lo, hi }\n}\n\n");

    // CPUs, for the test-only LLVM configuration and for documentation.
    s.push_str(
        "/// Every CPU `llvm-mc -mcpu` accepts, with the features it enables directly.\n\
         #[allow(dead_code, reason = \"read by the tests that build LLVM's configurations\")]\n\
         pub const CPUS: &[(&str, u64)] = &[\n",
    );
    for c in &isa.cpus {
        let mut mask = 0u64;
        for f in &c.features {
            mask |= 1 << bit_of(f)?;
        }
        s.push_str(&format!("    ({}, {mask:#x}),\n", lit(&c.name)));
    }
    s.push_str("];\n");
    Ok(s)
}
