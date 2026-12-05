//! Compares dismips with LLVM's MIPS disassembler.
//!
//! ```text
//! dismips-sweep canon   <triple> <cpu> <mattr> lines [options]   < hex units
//! dismips-sweep canon   <triple> <cpu> <mattr> range <first> <count> [options]
//! dismips-sweep compare <triple> <cpu> <mattr> [--first N] [--count N]
//!                       [--block N] [--jobs N] [--oracle PATH] [--show N]
//!                       [--spread K] [options]
//! dismips-sweep corpus  <llvm/test/MC> <out dir> [--oracle PATH]
//! dismips-sweep digest  <triple> <cpu> <mattr> [--write FILE | --check FILE]
//! dismips-sweep work    <triple> <cpu> <mattr> <tier> <count>
//! dismips-sweep supplement <triple> <cpu> <mattr> [--jobs N]
//! ```
//!
//! `canon` prints the canonical line of `tools/oracle` for each unit, from
//! dismips. `compare` runs the oracle over a word range in parallel blocks
//! and compares its lines with dismips's, printing the first differences and
//! a histogram of them. With `--spread K` it compares only K blocks, spaced
//! evenly over the range, as a sample. The options are the oracle's: `text`, `hex`, `addr`,
//! `noalias` and `at=<address>`.

#[path = "../../../tests/support/canon.rs"]
mod canon;
mod corpus;
mod digest;
#[path = "../../../tests/support/llvm_config.rs"]
mod llvm_config;
mod supplement;
mod targets;
mod work;

use std::{
    collections::BTreeMap,
    env,
    io::{self, BufRead, BufReader, Write as _},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};

use dismips::{Decoder, Endian, FormatOptions, Formatter};

/// The oracle options of a command line.
#[derive(Clone)]
struct Options {
    /// The options, as the oracle takes them.
    words: Vec<String>,
    /// The formatter, when the text is compared.
    text: Option<Formatter>,
    /// The address units are decoded at.
    at: u64,
}

impl Options {
    /// The options among `args`.
    fn parse(args: &[String], decoder: &Decoder) -> Result<Self, String> {
        let mut words = Vec::new();
        let mut text = false;
        let mut format = FormatOptions::new();
        let mut at = 0;
        for a in args {
            match a.as_str() {
                "text" => text = true,
                "hex" => format = format.with_hex_immediates(true),
                "addr" => format = format.with_branch_addresses(true),
                "noalias" => format = format.with_aliases(false),
                _ => match a.strip_prefix("at=") {
                    Some(n) => {
                        at = match n.strip_prefix("0x") {
                            Some(h) => u64::from_str_radix(h, 16),
                            None => n.parse(),
                        }
                        .map_err(|_| format!("bad address {n}"))?;
                    }
                    None => continue,
                },
            }
            words.push(a.clone());
        }
        Ok(Self {
            words,
            text: text.then(|| decoder.formatter(format)),
            at,
        })
    }
}

/// The canonical line for the unit at the start of `bytes`.
fn canon_line(decoder: &Decoder, options: &Options, bytes: &[u8], out: &mut String) {
    canon::line(decoder, bytes, options.at, options.text.as_ref(), out);
}

/// The 4 bytes of `word` in the config's byte order.
fn word_bytes(word: u32, endian: Endian) -> [u8; 4] {
    match endian {
        Endian::Big => word.to_be_bytes(),
        Endian::Little => word.to_le_bytes(),
    }
}

/// Hex text as bytes; stops at the first non-hex pair.
fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map_while(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect()
}

/// The value of `--name` in `args`, parsed.
fn flag(args: &[String], name: &str, default: u64) -> Result<u64, String> {
    match args.iter().position(|a| a == name) {
        Some(i) => {
            let text = args
                .get(i + 1)
                .ok_or_else(|| format!("{name} needs a value"))?;
            let parsed = match text.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16),
                None => text.parse(),
            };
            parsed.map_err(|_| format!("{name}: bad number {text}"))
        }
        None => Ok(default),
    }
}

/// The differences of one comparison.
#[derive(Default)]
struct Report {
    /// Units compared.
    total: u64,
    /// Units whose lines differ.
    differ: u64,
    /// Units whose lines differ only in a branch target LLVM prints wrong,
    /// which are not counted in `differ`.
    llvm_targets: u64,
    /// The first differing line pairs.
    shown: Vec<(String, String)>,
    /// Differences by (oracle opcode, dismips opcode).
    kinds: BTreeMap<(String, String), u64>,
}

/// The opcode column of a canonical line.
fn opcode_of(line: &str) -> String {
    let mut parts = line.split(' ');
    let status = parts.nth(1).unwrap_or("");
    let opcode = parts.nth(1).unwrap_or("");
    if status == "ok" {
        opcode.to_string()
    } else {
        format!("<{status}>")
    }
}

/// What every block of one comparison shares.
struct Job<'a> {
    /// The oracle binary.
    oracle: &'a PathBuf,
    /// The `llvm-mc` triple, CPU and attributes.
    target: (&'a str, &'a str, &'a str),
    /// The decoder for the target.
    decoder: &'a Decoder,
    /// The oracle options.
    options: &'a Options,
    /// How many differing lines to keep.
    show: usize,
    /// The report the blocks add to.
    report: &'a Mutex<Report>,
}

/// Runs the oracle on words `first .. first + count` and compares.
fn compare_block(job: &Job<'_>, first: u64, count: u64) -> Result<(), String> {
    let Job {
        oracle,
        target,
        decoder,
        options,
        show,
        report,
    } = *job;
    let (triple, cpu, mattr) = target;
    let mut child = Command::new(oracle)
        .args([
            triple,
            cpu,
            mattr,
            "range",
            &first.to_string(),
            &count.to_string(),
        ])
        .args(&options.words)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", oracle.display()))?;
    let stdout = child.stdout.take().ok_or("oracle without stdout")?;
    let endian = decoder.config().endian;
    let mut ours = String::new();
    let mut local = Report::default();
    for (word, line) in (first..).zip(BufReader::with_capacity(1 << 20, stdout).lines()) {
        let line = line.map_err(|e| e.to_string())?;
        let w = u32::try_from(word & 0xffff_ffff).map_err(|e| e.to_string())?;
        canon_line(decoder, options, &word_bytes(w, endian), &mut ours);
        local.total += 1;
        if line != ours
            && targets::only_llvm_target_error(
                decoder,
                &word_bytes(w, endian),
                options.at,
                &line,
                &ours,
            )
        {
            local.llvm_targets += 1;
        } else if line != ours {
            local.differ += 1;
            *local
                .kinds
                .entry((opcode_of(&line), opcode_of(&ours)))
                .or_default() += 1;
            if local.shown.len() < show {
                local.shown.push((line, ours.clone()));
            }
        }
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() || local.total != count {
        return Err(format!(
            "oracle block {first:#x}: {status}, {} of {count} lines",
            local.total
        ));
    }
    let mut report = report.lock().map_err(|_| "report lock poisoned")?;
    report.total += local.total;
    report.differ += local.differ;
    report.llvm_targets += local.llvm_targets;
    for (k, v) in local.kinds {
        *report.kinds.entry(k).or_default() += v;
    }
    let room = show.saturating_sub(report.shown.len());
    report.shown.extend(local.shown.into_iter().take(room));
    Ok(())
}

/// `compare`.
fn compare(
    args: &[String],
    target: (&str, &str, &str),
    decoder: Decoder,
    options: &Options,
) -> Result<bool, String> {
    let first = flag(args, "--first", 0)?;
    let count = flag(args, "--count", 1 << 32)?;
    let block = flag(args, "--block", 1 << 20)?.max(1);
    let jobs = flag(args, "--jobs", 48)?.max(1);
    let show = usize::try_from(flag(args, "--show", 20)?).map_err(|e| e.to_string())?;
    let oracle = match args.iter().position(|a| a == "--oracle") {
        Some(i) => PathBuf::from(args.get(i + 1).ok_or("--oracle needs a path")?),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../oracle/build/oracle"),
    };
    let spread = flag(args, "--spread", 0)?;
    let next = AtomicU64::new(0);
    let (blocks, stride) = if spread == 0 {
        (count.div_ceil(block), block)
    } else {
        (spread, (count / spread).max(block))
    };
    let report = Mutex::new(Report::default());
    let errors = Mutex::new(Vec::new());
    let job = Job {
        oracle: &oracle,
        target,
        decoder: &decoder,
        options,
        show,
        report: &report,
    };
    thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                loop {
                    let b = next.fetch_add(1, Ordering::Relaxed);
                    if b >= blocks {
                        break;
                    }
                    let start = first + b * stride;
                    if start >= first + count {
                        break;
                    }
                    let n = block.min(first + count - start);
                    if let Err(e) = compare_block(&job, start, n)
                        && let Ok(mut errors) = errors.lock()
                    {
                        errors.push(e);
                    }
                }
            });
        }
    });
    let errors = errors.into_inner().map_err(|_| "errors lock poisoned")?;
    if let Some(e) = errors.first() {
        return Err(e.clone());
    }
    let report = report.into_inner().map_err(|_| "report lock poisoned")?;
    let mut out = io::stdout().lock();
    for (oracle_line, ours) in &report.shown {
        let _ = writeln!(out, "llvm    {oracle_line}\ndismips {ours}\n");
    }
    let mut kinds: Vec<_> = report.kinds.iter().collect();
    kinds.sort_by(|a, b| b.1.cmp(a.1));
    for ((llvm, ours), n) in kinds.iter().take(40) {
        let _ = writeln!(out, "{n:>12}  llvm {llvm:<24} dismips {ours}");
    }
    let _ = writeln!(
        out,
        "{} {} {} {}: {} units, {} differ ({} more differ only in LLVM's \
         wrong branch targets)",
        target.0,
        target.1,
        target.2,
        options.words.join(" "),
        report.total,
        report.differ,
        report.llvm_targets
    );
    Ok(report.differ == 0)
}

/// Runs the command line.
fn run() -> Result<bool, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some((mode, rest)) = args.split_first()
        && mode == "corpus"
    {
        return corpus::run(rest);
    }
    let [mode, triple, cpu, mattr, rest @ ..] = args.as_slice() else {
        return Err("usage: dismips-sweep canon|compare <triple> <cpu> <mattr> ...".into());
    };
    let config = llvm_config::config(triple, cpu, mattr).map_err(|e| e.0)?;
    let decoder = Decoder::new(config).map_err(|e| e.to_string())?;
    let options = Options::parse(rest, &decoder)?;
    match (mode.as_str(), rest) {
        ("canon", [kind, ..]) if kind == "lines" => {
            let mut out = io::stdout().lock();
            let mut line = String::new();
            for input in io::stdin().lock().lines() {
                let input = input.map_err(|e| e.to_string())?;
                canon_line(&decoder, &options, &hex(input.trim()), &mut line);
                let _ = writeln!(out, "{line}");
            }
            Ok(true)
        }
        ("canon", [kind, first, count, ..]) if kind == "range" => {
            let first: u64 = first.parse().map_err(|_| "bad first")?;
            let count: u64 = count.parse().map_err(|_| "bad count")?;
            let mut out = io::stdout().lock();
            let mut line = String::new();
            for w in first..first + count {
                let w = u32::try_from(w & 0xffff_ffff).map_err(|e| e.to_string())?;
                canon_line(&decoder, &options, &word_bytes(w, config.endian), &mut line);
                let _ = writeln!(out, "{line}");
            }
            Ok(true)
        }
        ("compare", _) => compare(rest, (triple, cpu, mattr), decoder, &options),
        ("digest", _) => digest::run(rest, (triple, cpu, mattr), decoder),
        ("work", _) => work::run(rest, &decoder),
        ("supplement", _) => supplement::run(rest, &decoder),
        _ => Err(format!("unknown mode {mode}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("dismips-sweep: {e}");
            ExitCode::from(2)
        }
    }
}
