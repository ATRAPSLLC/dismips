//! Emits `semantics.rs`: the curated facts of `crate::semantics` per opcode.

use std::collections::BTreeMap;

use crate::{
    Error,
    emit::{Index, format::asm_pieces, header},
    model::Isa,
    semantics::{Access, Align, Atomic, Control, Delay, Kind, OpSpec, derive},
};

/// Writes a `const fn` over `op` whose arms group opcodes by value.
fn table(s: &mut String, doc: &str, name: &str, ty: &str, arms: Vec<(&str, String)>) {
    s.push_str(&format!(
        "/// {doc}\n#[must_use]\npub const fn {name}(op: Opcode) -> {ty} {{\n    match op {{\n"
    ));
    let mut order: Vec<String> = Vec::new();
    let mut by_value: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (opcode, value) in arms {
        let names = by_value.entry(value.clone()).or_default();
        if names.is_empty() {
            order.push(value);
        }
        names.push(opcode);
    }
    for value in order {
        let names = by_value.get(&value).map(Vec::as_slice).unwrap_or_default();
        let pattern: Vec<String> = names.iter().map(|n| format!("Opcode::{n}")).collect();
        s.push_str(&format!(
            "        {} => {value},\n",
            pattern.join("\n        | ")
        ));
    }
    s.push_str("    }\n}\n\n");
}

/// The Rust expression of a control class.
fn control(c: Control) -> String {
    match c {
        Control::Sequential => "Control::Sequential".into(),
        Control::Link => "Control::Link".into(),
        Control::Branch { conditional, link } => {
            format!("Control::Branch {{ conditional: {conditional}, link: {link} }}")
        }
        Control::Region {
            link,
            bits,
            switches,
        } => format!("Control::Region {{ link: {link}, bits: {bits}, switches: {switches} }}"),
        Control::Indirect { link, returns } => {
            format!("Control::Indirect {{ link: {link}, returns: {returns} }}")
        }
        Control::Trap => "Control::Trap".into(),
        Control::Syscall => "Control::Syscall".into(),
        Control::Break => "Control::Break".into(),
        Control::ExceptionReturn => "Control::ExceptionReturn".into(),
    }
}

/// The Rust expression of an access.
fn access(a: Option<Access>) -> String {
    let Some(a) = a else {
        return "None".into();
    };
    let kind = match a.kind {
        Kind::Load => "Load",
        Kind::Store => "Store",
        Kind::LoadStore => "LoadStore",
        Kind::Prefetch => "Prefetch",
        Kind::Cache => "Cache",
    };
    let align = match a.align {
        Align::Natural => "Natural",
        Align::Left => "Left",
        Align::Right => "Right",
        Align::AlignDown => "AlignDown",
    };
    let atomic = match a.atomic {
        Atomic::None => "None",
        Atomic::LoadLinked => "LoadLinked",
        Atomic::StoreConditional => "StoreConditional",
        Atomic::Add => "Add",
    };
    let element = if a.element == 0 {
        "None".to_string()
    } else {
        format!("Some({})", a.element)
    };
    format!(
        "Some(MemoryAccess {{ kind: AccessKind::{kind}, width: {}, signed: {}, \
         alignment: Alignment::{align}, atomic: Atomicity::{atomic}, user: {}, \
         element: {element}, count: {} }})",
        a.width, a.signed, a.user, a.count
    )
}

/// The Rust expression of a logical operand spec.
fn spec(s: &OpSpec) -> String {
    match s {
        OpSpec::Plain(n) => format!("OpSpec::Plain({n})"),
        OpSpec::UImm(n, bits, offset) => format!("OpSpec::UImm({n}, {bits}, {offset})"),
        OpSpec::Mem(n) => format!("OpSpec::Mem({n})"),
        OpSpec::Indexed { base, index } => format!("OpSpec::Indexed({base}, {index})"),
        OpSpec::Base(n) => format!("OpSpec::Base({n})"),
        OpSpec::Branch(n, base) => format!("OpSpec::Branch({n}, {base})"),
        OpSpec::Region(n, bits) => format!("OpSpec::Region({n}, {bits})"),
        OpSpec::RegList(n) => format!("OpSpec::RegList({n})"),
        OpSpec::PcRel(n, form) => format!("OpSpec::PcRel({n}, PcRel::{form})"),
    }
}

/// A slice of registers.
fn regs(list: &[String]) -> String {
    let items: Vec<String> = list.iter().map(|r| format!("Reg::{r}")).collect();
    format!("&[{}]", items.join(", "))
}

/// `src/generated/semantics.rs`.
pub fn semantics(isa: &Isa, index: &Index<'_>) -> Result<String, Error> {
    let mut pieces = BTreeMap::new();
    for i in &isa.instructions {
        pieces.insert(i.name.clone(), asm_pieces(i)?);
    }
    let sems = derive(isa, &pieces)?;
    let by_name: BTreeMap<&str, _> = isa
        .instructions
        .iter()
        .zip(&sems)
        .map(|(i, s)| (i.name.as_str(), s))
        .collect();
    let rows: Vec<(&str, _)> = index
        .opcodes
        .iter()
        .map(|i| {
            by_name
                .get(i.name.as_str())
                .map(|s| (i.name.as_str(), *s))
                .ok_or_else(|| Error::new(format!("{}: no semantics", i.name)))
        })
        .collect::<Result<_, _>>()?;

    let mut s = header(
        isa,
        "The curated semantics of each opcode (see `mipsgen/src/semantics.rs` for\n\
         //! the sources and the cross-checks against LLVM).",
    );
    s.push_str(
        "use crate::{\n    \
         generated::{opcode::Opcode, reg::Reg},\n    \
         semantics::{\n        AccessKind, Alignment, Atomicity, Control, DelaySlot, DspFormat, \
         Extension, FpCondition, FpFormat,\n        MemoryAccess, MsaFormat, OpSpec, PcRel,\n    },\n};\n\n",
    );
    let map = |f: &dyn Fn(&crate::semantics::Sem) -> String| -> Vec<(&str, String)> {
        rows.iter().map(|(n, s)| (*n, f(s))).collect()
    };
    table(
        &mut s,
        "How `op` moves the program counter.",
        "control",
        "Control",
        map(&|x| control(x.control)),
    );
    table(
        &mut s,
        "The delay slot of `op`.",
        "delay_slot",
        "DelaySlot",
        map(&|x| {
            format!(
                "DelaySlot::{}",
                match x.delay {
                    Delay::None => "None",
                    Delay::Always => "Always",
                    Delay::Likely => "Likely",
                    Delay::Forbidden => "Forbidden",
                }
            )
        }),
    );
    table(
        &mut s,
        "The memory access of `op`, for one register.",
        "access",
        "Option<MemoryAccess>",
        map(&|x| access(x.access)),
    );
    table(
        &mut s,
        "The extension `op` belongs to.",
        "extension",
        "Extension",
        map(&|x| format!("Extension::{}", x.extension)),
    );
    table(
        &mut s,
        "The FP format of `op` (a conversion's source format).",
        "fp_format",
        "Option<FpFormat>",
        map(&|x| {
            x.fp_format
                .map_or("None".into(), |f| format!("Some(FpFormat::{})", f.name()))
        }),
    );
    table(
        &mut s,
        "The (to, from) formats of a conversion.",
        "cvt_formats",
        "Option<(FpFormat, FpFormat)>",
        map(&|x| {
            x.cvt.map_or("None".into(), |(t, f)| {
                format!("Some((FpFormat::{}, FpFormat::{}))", t.name(), f.name())
            })
        }),
    );
    table(
        &mut s,
        "The condition of an FP compare.",
        "fp_condition",
        "Option<FpCondition>",
        map(&|x| {
            x.fp_condition
                .map_or("None".into(), |c| format!("Some(FpCondition::{c})"))
        }),
    );
    table(
        &mut s,
        "The MSA data format.",
        "msa_format",
        "Option<MsaFormat>",
        map(&|x| {
            x.msa_format
                .map_or("None".into(), |c| format!("Some(MsaFormat::{c})"))
        }),
    );
    table(
        &mut s,
        "The DSP data format.",
        "dsp_format",
        "Option<DspFormat>",
        map(&|x| {
            x.dsp_format
                .map_or("None".into(), |c| format!("Some(DspFormat::{c})"))
        }),
    );
    table(
        &mut s,
        "The logical operands of `op`, in text order.",
        "operand_specs",
        "&'static [OpSpec]",
        map(&|x| {
            let items: Vec<String> = x.operands.iter().map(spec).collect();
            format!("&[{}]", items.join(", "))
        }),
    );
    table(
        &mut s,
        "The registers `op` reads implicitly.",
        "implicit_reads",
        "&'static [Reg]",
        map(&|x| regs(&x.implicit_reads)),
    );
    table(
        &mut s,
        "The registers `op` writes implicitly.",
        "implicit_writes",
        "&'static [Reg]",
        map(&|x| regs(&x.implicit_writes)),
    );
    table(
        &mut s,
        "The number of leading MC operands `op` writes, the mask of those it\n/// also reads, and the mask of the MC operands that name a register of\n/// another context.",
        "defs",
        "(u8, u8, u8)",
        map(&|x| format!("({}, {:#04x}, {:#04x})", x.defs, x.defs_read, x.elsewhere)),
    );
    Ok(s)
}
