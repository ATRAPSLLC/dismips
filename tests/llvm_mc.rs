//! LLVM's MIPS MC tests, replayed: every encoding of
//! `llvm/test/MC/Disassembler/Mips` and `llvm/test/MC/Mips`, under every
//! `llvm-mc` configuration of its file's RUN lines, must decode to LLVM's
//! opcode and operands and print LLVM's text, with aliases and without.
//!
//! The expectations in `tests/fixtures/llvm-mc/` are `tools/oracle`
//! readings, written by `dismips-sweep corpus` (see `scripts/check.sh`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

#[path = "support/canon.rs"]
mod canon;
#[path = "support/llvm_config.rs"]
mod llvm_config;

use std::{fs, path::Path, str};

use dismips::{Decoder, FormatOptions};

/// The hex bytes of a canonical line.
fn unit(line: &str) -> Vec<u8> {
    let hex = line.split(' ').next().unwrap();
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// `-` as the empty string.
fn arg(value: &str) -> &str {
    if value == "-" { "" } else { value }
}

#[test]
fn llvm_mc_corpus_matches_llvm() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/llvm-mc");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "tsv"))
        .collect();
    paths.sort();
    assert!(paths.len() > 100, "{} fixture files", paths.len());

    let mut rows = 0;
    let mut failures = Vec::new();
    let mut ours = String::new();
    for path in &paths {
        let text = fs::read_to_string(path).unwrap();
        let header = text.lines().next().unwrap();
        let fields: Vec<&str> = header.split_whitespace().collect();
        let [
            "#",
            "llvm-mc",
            "-triple",
            triple,
            "-mcpu",
            cpu,
            "-mattr",
            mattr,
        ] = fields[..]
        else {
            panic!("{}: header {header:?}", path.display());
        };
        let config = llvm_config::config(triple, arg(cpu), arg(mattr)).unwrap();
        let decoder = Decoder::new(config).unwrap();
        let with = decoder.formatter(FormatOptions::new());
        let without = decoder.formatter(FormatOptions::new().with_aliases(false));
        for row in text.lines().filter(|l| !l.starts_with('#')) {
            rows += 1;
            let (llvm, llvm_plain) = row.rsplit_once('\t').unwrap();
            let bytes = unit(llvm);
            canon::line(&decoder, &bytes, 0, Some(&with), &mut ours);
            if ours != llvm {
                failures.push(format!(
                    "{triple} {cpu} {mattr}\n  llvm    {llvm}\n  dismips {ours}"
                ));
                continue;
            }
            let plain = match decoder.decode(&bytes, 0) {
                Ok(insn) if canon::UNPRINTABLE.contains(&insn.opcode()) => {
                    "!unprintable".to_string()
                }
                Ok(insn) => {
                    let mut s = String::new();
                    canon::escape(&without.display(&insn).to_string(), &mut s);
                    s
                }
                Err(_) => "-".to_string(),
            };
            if plain != llvm_plain {
                failures.push(format!(
                    "{triple} {cpu} {mattr} (no aliases)\n  llvm    {llvm_plain}\n  dismips {plain}"
                ));
            }
        }
    }
    assert!(rows > 20_000, "{rows} rows");
    assert!(
        failures.is_empty(),
        "{} of {rows} rows differ:\n{}",
        failures.len(),
        failures
            .iter()
            .take(30)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
