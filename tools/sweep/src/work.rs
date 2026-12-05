//! `dismips-sweep work <triple> <cpu> <mattr> <tier> <count>`
//!
//! A fixed workload for `perf stat`: `count` words spread over the word
//! space (word `i` is `i * 0x9e37_79b1`), each decoded and, by tier, read:
//! `decode` (opcode and size), `cfg` (flow, delay slot, branch target),
//! `operands`, `registers` (reads, writes, memory access) or `display` (text
//! into a reused buffer). Run it at two counts and divide the difference in
//! instructions by the difference in counts for a per-unit figure free of
//! start-up costs.

use std::{fmt::Write as _, hint::black_box};

use dismips::{Decoder, FormatOptions};

/// `work`.
pub fn run(rest: &[String], decoder: &Decoder) -> Result<bool, String> {
    let [tier, count, ..] = rest else {
        return Err("usage: dismips-sweep work <triple> <cpu> <mattr> <tier> <count>".into());
    };
    let count: u32 = count.parse().map_err(|_| "bad count")?;
    let formatter = decoder.formatter(FormatOptions::new());
    let little = matches!(decoder.config().endian, dismips::Endian::Little);
    let mut text = String::with_capacity(256);
    let mut acc = 0u64;
    let mut ok = 0u64;
    for i in 0..count {
        let w = i.wrapping_mul(0x9e37_79b1);
        let bytes = if little {
            w.to_le_bytes()
        } else {
            w.to_be_bytes()
        };
        let Ok(insn) = decoder.decode(black_box(&bytes), 0x40_0000) else {
            continue;
        };
        ok += 1;
        match tier.as_str() {
            "decode" => acc = acc.wrapping_add(insn.size() as u64),
            "cfg" => {
                black_box(insn.flow());
                black_box(insn.delay_slot());
                acc = acc.wrapping_add(insn.branch_target().unwrap_or(0));
            }
            "operands" => acc = acc.wrapping_add(black_box(insn.operands()).len() as u64),
            "registers" => {
                acc = acc.wrapping_add((insn.reads().len() + insn.writes().len()) as u64);
                black_box(insn.memory_access());
            }
            "display" => {
                text.clear();
                let _ = write!(text, "{}", formatter.display(&insn));
                acc = acc.wrapping_add(text.len() as u64);
            }
            _ => return Err(format!("unknown tier {tier}")),
        }
    }
    println!("{count} words, {ok} decode, checksum {acc}");
    Ok(true)
}
