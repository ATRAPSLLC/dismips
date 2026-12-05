//! `dismips-sweep supplement <triple> <cpu> <mattr> [--jobs N]`
//!
//! Decodes every 32-bit word with the supplement off (the config `llvm-mc`
//! runs, which [`compare`](crate) proves equal to LLVM) and on, and counts
//! each change by the opcodes before and after. The supplement must change
//! only the words it is written for: words LLVM refuses that a supplement
//! entry decodes, `rdhwr` of a hardware register other than 29, and the
//! Release 6 paired accesses LLVM reads as `ll`, `sc`, `lld` or `scd`.

use std::{collections::BTreeMap, sync::Mutex, thread};

use dismips::{Decoder, Endian, Instruction};

/// Changes by (opcode before, opcode after): how many words, and the
/// lowest.
type Changes = BTreeMap<(&'static str, &'static str), (u64, u32)>;

/// The name of a decode result: the opcode, or `-` for none.
fn name(result: Option<&Instruction>) -> &'static str {
    result.map_or("-", |insn| insn.opcode().name())
}

/// `supplement`.
pub fn run(rest: &[String], off: &Decoder) -> Result<bool, String> {
    let jobs = match rest {
        [flag, n, ..] if flag == "--jobs" => n.parse().map_err(|_| "bad --jobs")?,
        _ => thread::available_parallelism().map_or(8, usize::from),
    };
    let on = Decoder::new(off.config().with_supplement(true)).map_err(|e| e.to_string())?;
    let big = matches!(off.config().endian, Endian::Big);
    let changes: Mutex<Changes> = Mutex::new(BTreeMap::new());
    let span = (1u64 << 32) / jobs as u64 + 1;
    thread::scope(|scope| {
        for job in 0..jobs as u64 {
            let changes = &changes;
            let on = &on;
            scope.spawn(move || {
                let mut local = Changes::new();
                let first = job * span;
                let last = ((job + 1) * span).min(1 << 32);
                for w in first..last {
                    let w = (w & 0xffff_ffff) as u32;
                    let bytes = if big {
                        w.to_be_bytes()
                    } else {
                        w.to_le_bytes()
                    };
                    let a = off.decode(&bytes, 0x40_0000).ok();
                    let b = on.decode(&bytes, 0x40_0000).ok();
                    let same = match (&a, &b) {
                        (Some(a), Some(b)) => {
                            a.opcode() == b.opcode() && a.mc_operands() == b.mc_operands()
                        }
                        (None, None) => true,
                        _ => false,
                    };
                    if !same {
                        let entry = local
                            .entry((name(a.as_ref()), name(b.as_ref())))
                            .or_insert((0, w));
                        entry.0 += 1;
                    }
                }
                let mut all = changes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for (key, (n, w)) in local {
                    let entry = all.entry(key).or_insert((0, w));
                    entry.0 += n;
                    entry.1 = entry.1.min(w);
                }
            });
        }
    });
    let changes = changes
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let total: u64 = changes.values().map(|(n, _)| n).sum();
    for ((before, after), (n, w)) in &changes {
        println!("{n:>12}  {before:<16} -> {after:<16} first {w:#010x}");
    }
    println!("{total} words change");
    Ok(true)
}
