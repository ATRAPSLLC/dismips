//! Decode benchmarks (divan): nanoseconds per unit.
//!
//! - `decode_random` and `iter_random`: a seeded uniform word stream, mostly
//!   invalid words, under every configuration of the sweep matrix
//!   (`tests/fixtures/sweep/matrix.tsv`).
//! - The accessor tiers over every unit of the LLVM MC corpus
//!   (`tests/fixtures/llvm-mc/`), each under its own configuration: decode
//!   only, what a CFG walk needs (`flow`, `delay_slot`, `branch_target`),
//!   `operands`, `reads`/`writes`, and `Display` into a reused buffer.
//!
//! `cargo bench --bench decode`. The figures and the machine they were taken
//! on are in AGENTS.md.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    missing_docs
)]

#[path = "../tests/support/llvm_config.rs"]
mod llvm_config;

use std::{fmt::Write as _, fs, hint::black_box, path::Path, str, sync::LazyLock};

use dismips::{Decoder, FormatOptions, Formatter};
use divan::{Bencher, counter::ItemsCount};

fn main() {
    divan::main();
}

/// The bytes of the seeded random stream: 1 MiB.
const RANDOM_BYTES: usize = 1 << 20;

/// A seeded xorshift stream.
fn random_bytes() -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(RANDOM_BYTES);
    while out.len() < RANDOM_BYTES {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

static RANDOM: LazyLock<Vec<u8>> = LazyLock::new(random_bytes);

/// The matrix configurations, by name.
static MATRIX: LazyLock<Vec<(String, Decoder)>> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sweep/matrix.tsv");
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let mattr = if f[2] == "-" { "" } else { f[2] };
            let config = llvm_config::config(f[0], f[1], mattr).unwrap();
            (
                format!("{} {} {}", f[0], f[1], mattr),
                Decoder::new(config).unwrap(),
            )
        })
        .collect()
});

/// The matrix configuration names, for divan's `args`.
fn matrix_names() -> Vec<&'static str> {
    MATRIX.iter().map(|(n, _)| n.as_str()).collect()
}

/// The decoder named `name`.
fn matrix(name: &str) -> &'static Decoder {
    &MATRIX.iter().find(|(n, _)| n == name).unwrap().1
}

/// Every corpus unit with its decoder.
static CORPUS: LazyLock<Vec<(Decoder, Vec<Vec<u8>>)>> = LazyLock::new(|| {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/llvm-mc");
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort();
    paths
        .iter()
        .filter(|p| p.extension().is_some_and(|x| x == "tsv"))
        .map(|p| {
            let text = fs::read_to_string(p).unwrap();
            let f: Vec<&str> = text.lines().next().unwrap().split_whitespace().collect();
            let (triple, cpu, mattr) = (f[3], f[5], f[7]);
            let dash = |v: &str| {
                if v == "-" {
                    String::new()
                } else {
                    v.to_string()
                }
            };
            let config = llvm_config::config(triple, &dash(cpu), &dash(mattr)).unwrap();
            let units = text
                .lines()
                .filter(|l| !l.starts_with('#') && l.contains(" ok "))
                .map(|l| {
                    l.split(' ')
                        .next()
                        .unwrap()
                        .as_bytes()
                        .chunks(2)
                        .map(|h| u8::from_str_radix(str::from_utf8(h).unwrap(), 16).unwrap())
                        .collect()
                })
                .collect();
            (Decoder::new(config).unwrap(), units)
        })
        .collect()
});

/// The number of corpus units.
fn corpus_units() -> usize {
    CORPUS.iter().map(|(_, u)| u.len()).sum()
}

#[divan::bench(args = matrix_names())]
fn decode_random(bencher: Bencher<'_, '_>, name: &str) {
    let decoder = matrix(name);
    let bytes = RANDOM.as_slice();
    // One decode per 4-byte step, as a word-aligned sweep does.
    bencher
        .counter(ItemsCount::new(bytes.len() / 4))
        .bench_local(|| {
            let mut ok = 0usize;
            for (i, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
                if decoder.decode(black_box(word), i as u64 * 4).is_ok() {
                    ok += 1;
                }
            }
            ok
        });
}

#[divan::bench(args = matrix_names())]
fn iter_random(bencher: Bencher<'_, '_>, name: &str) {
    let decoder = matrix(name);
    let bytes = RANDOM.as_slice();
    // Items are units visited, valid or not.
    let units = decoder.iter(bytes, 0).count();
    bencher.counter(ItemsCount::new(units)).bench_local(|| {
        decoder
            .iter(black_box(bytes), 0)
            .filter(Result::is_ok)
            .count()
    });
}

#[divan::bench]
fn tier_decode(bencher: Bencher<'_, '_>) {
    bencher
        .counter(ItemsCount::new(corpus_units()))
        .bench_local(|| {
            let mut size = 0usize;
            for (decoder, units) in CORPUS.iter() {
                for unit in units {
                    let insn = decoder.decode(black_box(unit), 0x40_0000).unwrap();
                    size += insn.size();
                }
            }
            size
        });
}

#[divan::bench]
fn tier_cfg(bencher: Bencher<'_, '_>) {
    bencher
        .counter(ItemsCount::new(corpus_units()))
        .bench_local(|| {
            let mut acc = 0u64;
            for (decoder, units) in CORPUS.iter() {
                for unit in units {
                    let insn = decoder.decode(black_box(unit), 0x40_0000).unwrap();
                    black_box(insn.flow());
                    black_box(insn.delay_slot());
                    acc = acc.wrapping_add(insn.branch_target().unwrap_or(0));
                }
            }
            acc
        });
}

#[divan::bench]
fn tier_operands(bencher: Bencher<'_, '_>) {
    bencher
        .counter(ItemsCount::new(corpus_units()))
        .bench_local(|| {
            let mut n = 0usize;
            for (decoder, units) in CORPUS.iter() {
                for unit in units {
                    let insn = decoder.decode(black_box(unit), 0x40_0000).unwrap();
                    n += black_box(insn.operands()).len();
                }
            }
            n
        });
}

#[divan::bench]
fn tier_registers(bencher: Bencher<'_, '_>) {
    bencher
        .counter(ItemsCount::new(corpus_units()))
        .bench_local(|| {
            let mut n = 0usize;
            for (decoder, units) in CORPUS.iter() {
                for unit in units {
                    let insn = decoder.decode(black_box(unit), 0x40_0000).unwrap();
                    n += insn.reads().len() + insn.writes().len();
                    black_box(insn.memory_access());
                }
            }
            n
        });
}

#[divan::bench]
fn tier_display(bencher: Bencher<'_, '_>) {
    let formatters: Vec<Formatter> = CORPUS
        .iter()
        .map(|(d, _)| d.formatter(FormatOptions::new()))
        .collect();
    let mut buffer = String::with_capacity(256);
    bencher
        .counter(ItemsCount::new(corpus_units()))
        .bench_local(|| {
            let mut n = 0usize;
            for ((decoder, units), formatter) in CORPUS.iter().zip(&formatters) {
                for unit in units {
                    let insn = decoder.decode(black_box(unit), 0x40_0000).unwrap();
                    buffer.clear();
                    write!(buffer, "{}", formatter.display(&insn)).unwrap();
                    n += buffer.len();
                }
            }
            n
        });
}
