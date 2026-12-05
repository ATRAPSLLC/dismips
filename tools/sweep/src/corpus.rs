//! `dismips-sweep corpus <llvm/test/MC> <out dir> [--oracle PATH]`
//!
//! Turns LLVM's MIPS MC tests into hermetic fixtures. Every encoding in
//! `Disassembler/Mips` (byte lines) and `Mips` (`encoding: [...]` comments
//! without fixups) is read under every `llvm-mc` configuration of its file's
//! RUN lines, by the oracle, with and without aliases. The readings go to one
//! TSV per configuration, which `tests/llvm_mc.rs` replays against dismips.
//!
//! The test's own CHECK lines are not used: the oracle's reading is the
//! expectation, and the tests are a source of interesting encodings.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, BufReader, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
};

use crate::llvm_config;

/// An `llvm-mc` configuration: triple, `-mcpu`, `-mattr`.
type Target = (String, String, String);

/// Every `.txt` and `.s` file under `dir`, sorted.
fn files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            files(&path, out)?;
        } else if path.extension().is_some_and(|x| x == "txt" || x == "s") {
            out.push(path);
        }
    }
    Ok(())
}

/// The commands of the RUN lines of `text`, continuations joined.
fn run_lines(text: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        let Some((_, command)) = line.split_once("RUN:") else {
            continue;
        };
        let command = command.trim();
        match command.strip_suffix('\\') {
            Some(head) => {
                current.push_str(head);
                current.push(' ');
            }
            None => {
                current.push_str(command);
                commands.push(std::mem::take(&mut current));
            }
        }
    }
    commands
}

/// The configuration of the first `llvm-mc` in a RUN command, if it names a
/// triple.
fn target(command: &str) -> Option<Target> {
    let stage = command.split('|').find(|s| s.contains("llvm-mc"))?;
    let tokens: Vec<&str> = stage.split_whitespace().collect();
    let mut triple = None;
    let mut cpu = String::new();
    let mut mattr: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(&token) = tokens.get(i) {
        i += 1;
        let flag = token.trim_start_matches('-');
        let (name, value) = match flag.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (flag, None),
        };
        if !matches!(name, "triple" | "mcpu" | "mattr") || !token.starts_with('-') {
            continue;
        }
        let value = match value {
            Some(v) => v,
            None => {
                let v = tokens.get(i)?.to_string();
                i += 1;
                v
            }
        };
        let value = value.trim_matches(['"', '\'']).to_string();
        match name {
            "triple" => triple = Some(value),
            "mcpu" => cpu = value,
            _ => mattr.push(value),
        }
    }
    // As llvm-mc reads it: each entry lowercased, `+` where it has no sign.
    let mattr: Vec<String> = mattr
        .iter()
        .flat_map(|m| m.split(','))
        .filter(|a| !a.is_empty())
        .map(|a| {
            let a = a.to_ascii_lowercase();
            if a.starts_with(['+', '-']) {
                a
            } else {
                format!("+{a}")
            }
        })
        .collect();
    Some((triple?, cpu, mattr.join(",")))
}

/// The bytes of one `0xHH` token list, if every token is one.
fn bytes<'a>(tokens: impl Iterator<Item = &'a str>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for token in tokens {
        let hex = token.trim().strip_prefix("0x")?;
        if hex.is_empty() || hex.len() > 2 {
            return None;
        }
        out.push(u8::from_str_radix(hex, 16).ok()?);
    }
    (!out.is_empty()).then_some(out)
}

/// The encodings of one test file.
fn encodings(path: &Path, text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let assembly = path.extension().is_some_and(|x| x == "s");
    for line in text.lines() {
        let found = if assembly {
            line.split_once("encoding: [")
                .and_then(|(_, rest)| rest.split_once(']'))
                .and_then(|(list, _)| bytes(list.split(',')))
        } else {
            let data = line.split('#').next().unwrap_or("");
            bytes(data.split_whitespace())
        };
        out.extend(found);
    }
    out
}

/// The oracle's lines for `inputs` under `target`, with extra options.
fn oracle(
    oracle: &Path,
    target: &Target,
    options: &[&str],
    inputs: &[Vec<u8>],
) -> Result<Vec<String>, String> {
    let (triple, cpu, mattr) = target;
    let mut child = Command::new(oracle)
        .args([triple.as_str(), cpu, mattr, "lines"])
        .args(options)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", oracle.display()))?;
    let mut stdin = child.stdin.take().ok_or("oracle without stdin")?;
    let input: String = inputs
        .iter()
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>() + "\n")
        .collect();
    let writer = thread::spawn(move || stdin.write_all(input.as_bytes()));
    let stdout = child.stdout.take().ok_or("oracle without stdout")?;
    let lines: Vec<String> = BufReader::new(stdout)
        .lines()
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    writer
        .join()
        .map_err(|_| "oracle writer panicked")?
        .map_err(|e| format!("oracle {target:?} {options:?}: {e}"))?;
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() || lines.len() != inputs.len() {
        let next = inputs
            .get(lines.len())
            .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>());
        return Err(format!(
            "oracle {target:?} {options:?}: {status}, {} of {} lines (next input {next:?})",
            lines.len(),
            inputs.len()
        ));
    }
    Ok(lines)
}

/// A file name for a configuration.
fn file_name((triple, cpu, mattr): &Target) -> String {
    let arch = triple.split('-').next().unwrap_or(triple);
    let cpu = if cpu.is_empty() {
        "default".to_string()
    } else {
        cpu.replace('+', "p")
    };
    let mut name = format!("{arch}_{cpu}");
    for attr in mattr.split(',').filter(|a| !a.is_empty()) {
        name.push('_');
        match attr.strip_prefix('-') {
            Some(off) => {
                name.push_str("no");
                name.push_str(off);
            }
            None => name.push_str(attr.trim_start_matches('+')),
        }
    }
    let mut out: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    // The full triple can differ for one arch (`mips-unknown-linux`,
    // `mips-linux-gnu`); keep the names apart.
    if triple != arch {
        out.push_str("__");
        out.extend(
            triple
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }),
        );
    }
    out + ".tsv"
}

/// `corpus`.
pub fn run(args: &[String]) -> Result<bool, String> {
    let [tests, out_dir, rest @ ..] = args else {
        return Err("usage: dismips-sweep corpus <llvm/test/MC> <out dir> [--oracle PATH]".into());
    };
    let oracle_path = match rest {
        [flag, path] if flag == "--oracle" => PathBuf::from(path),
        [] => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../oracle/build/oracle"),
        _ => return Err(format!("corpus: unexpected arguments {rest:?}")),
    };
    let tests = Path::new(tests);
    let mut paths = Vec::new();
    files(&tests.join("Disassembler/Mips"), &mut paths)?;
    files(&tests.join("Mips"), &mut paths)?;

    let mut by_target: BTreeMap<Target, BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
    for path in &paths {
        let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&raw);
        let found = encodings(path, &text);
        if found.is_empty() {
            continue;
        }
        for command in run_lines(&text) {
            let Some(target) = target(&command) else {
                continue;
            };
            if let Err(e) = llvm_config::config(&target.0, &target.1, &target.2) {
                *skipped.entry(e.0).or_default() += found.len();
                continue;
            }
            by_target
                .entry(target)
                .or_default()
                .extend(found.iter().cloned());
        }
    }

    let out_dir = Path::new(out_dir);
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(out_dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|x| x == "tsv") {
            fs::remove_file(&path).map_err(|e| e.to_string())?;
        }
    }
    let mut names = BTreeSet::new();
    let mut total = 0;
    for (target, inputs) in &by_target {
        let inputs: Vec<Vec<u8>> = inputs.iter().cloned().collect();
        let with = oracle(&oracle_path, target, &["text"], &inputs)?;
        let without = oracle(&oracle_path, target, &["text", "noalias"], &inputs)?;
        let name = file_name(target);
        if !names.insert(name.clone()) {
            return Err(format!("two configurations named {name}"));
        }
        let mut s = format!(
            "# llvm-mc -triple {} -mcpu {} -mattr {}\n\
             # tools/oracle readings: the canonical line with text, then the text\n\
             # without aliases (`-` when the unit does not decode).\n",
            target.0,
            if target.1.is_empty() { "-" } else { &target.1 },
            if target.2.is_empty() { "-" } else { &target.2 },
        );
        for (line, plain) in with.iter().zip(&without) {
            let plain = plain.split_once('\t').map_or("-", |(_, t)| t);
            s.push_str(line);
            s.push('\t');
            s.push_str(plain);
            s.push('\n');
        }
        fs::write(out_dir.join(&name), s).map_err(|e| e.to_string())?;
        total += inputs.len();
    }
    println!(
        "{} files, {} configurations, {total} rows",
        paths.len(),
        by_target.len()
    );
    for (why, n) in skipped {
        println!("skipped {n} encodings: {why}");
    }
    Ok(true)
}
