//! Command line of the generator.
//!
//! ```text
//! mipsgen extract --tblgen <dir> --out gen/isa.json [--check]
//! mipsgen emit --isa gen/isa.json --supplement gen/supplement.json [--check]
//! ```
//!
//! With `--check`, nothing is written: the run fails if any output would
//! differ from the file on disk.

use std::{env, fs, path::PathBuf, process::ExitCode};

use mipsgen::{
    Error, emit, extract,
    model::{Isa, Supplement},
    supplement,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mipsgen: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The repository root (the parent of this crate).
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// Runs the subcommand on the command line.
fn run() -> Result<(), Error> {
    let args: Vec<String> = env::args().skip(1).collect();
    let flag = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let check = args.iter().any(|a| a == "--check");
    match args.first().map(String::as_str) {
        Some("extract") => {
            let dir = flag("--tblgen").ok_or_else(|| Error::new("extract needs --tblgen"))?;
            let out = flag("--out").ok_or_else(|| Error::new("extract needs --out"))?;
            let tag = llvm_tag()?;
            let isa = extract::extract(&PathBuf::from(dir), &tag)?;
            let text = serde_json::to_string_pretty(&isa)
                .map_err(|e| Error::new(format!("serialize: {e}")))?
                + "\n";
            write_or_check(&PathBuf::from(out), &text, check)
        }
        Some("emit") => {
            let path = flag("--isa").ok_or_else(|| Error::new("emit needs --isa"))?;
            let text = fs::read_to_string(&path).map_err(|e| Error::new(format!("{path}: {e}")))?;
            let isa: Isa =
                serde_json::from_str(&text).map_err(|e| Error::new(format!("{path}: {e}")))?;
            let path = flag("--supplement").ok_or_else(|| Error::new("emit needs --supplement"))?;
            let text = fs::read_to_string(&path).map_err(|e| Error::new(format!("{path}: {e}")))?;
            let extra: Supplement =
                serde_json::from_str(&text).map_err(|e| Error::new(format!("{path}: {e}")))?;
            let isa = supplement::merged(&isa, &extra)?;
            for (file, contents) in emit::emit(&isa)? {
                write_or_check(&repo_root().join(file), &contents, check)?;
            }
            Ok(())
        }
        Some("calls") => {
            // The C++ functions the reached operand decoders call: the
            // worklist of the hand port in src/decode/custom.rs.
            let path = flag("--isa").ok_or_else(|| Error::new("calls needs --isa"))?;
            let text = fs::read_to_string(&path).map_err(|e| Error::new(format!("{path}: {e}")))?;
            let isa: Isa =
                serde_json::from_str(&text).map_err(|e| Error::new(format!("{path}: {e}")))?;
            for name in emit::decoders::called_functions(&isa)? {
                println!("{name}\t{}", emit::decoders::rust_call(&name)?);
            }
            Ok(())
        }
        _ => Err(Error::new(
            "usage: mipsgen extract --tblgen <dir> --out <file> [--check] \
             | emit --isa <file> --supplement <file> [--check]",
        )),
    }
}

/// The `LLVM_TAG` of `research/PIN`.
fn llvm_tag() -> Result<String, Error> {
    let pin = repo_root().join("research/PIN");
    let text =
        fs::read_to_string(&pin).map_err(|e| Error::new(format!("{}: {e}", pin.display())))?;
    text.lines()
        .find_map(|l| l.strip_prefix("LLVM_TAG="))
        .map(str::to_string)
        .ok_or_else(|| Error::new("research/PIN has no LLVM_TAG"))
}

/// Writes `contents` to `path`, or with `check` fails if they differ.
fn write_or_check(path: &PathBuf, contents: &str, check: bool) -> Result<(), Error> {
    if check {
        let current = fs::read_to_string(path).unwrap_or_default();
        if current != contents {
            return Err(Error::new(format!("{} is out of date", path.display())));
        }
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| Error::new(format!("{}: {e}", dir.display())))?;
    }
    fs::write(path, contents).map_err(|e| Error::new(format!("{}: {e}", path.display())))
}
