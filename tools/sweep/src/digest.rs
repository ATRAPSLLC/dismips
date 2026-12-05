//! `dismips-sweep digest <triple> <cpu> <mattr> (--write FILE | --check FILE) [--jobs N]`
//!
//! The canonical lines of all 2^32 words (with the default text), hashed per
//! 2^24-word block with 128-bit FNV-1a: 256 digests per configuration. They
//! are written once the oracle sweep of the same code shows no difference,
//! so they carry LLVM's reading; `--check` then recomputes them from the
//! crate alone, and any change anywhere in the space names its block.

use std::{
    fmt::Write as _,
    fs,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

use dismips::{Decoder, Endian, FormatOptions};

use crate::canon;

/// Words per block.
const BLOCK: u64 = 1 << 24;
/// Blocks in the 32-bit space.
const BLOCKS: usize = 256;

/// 128-bit FNV-1a.
struct Fnv(u128);

impl Fnv {
    /// The FNV-1a 128 offset basis.
    const fn new() -> Self {
        Self(0x6c62_272e_07bb_0142_62b8_2175_6295_c58d)
    }

    /// Hashes `bytes` in.
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u128::from(b);
            self.0 = self
                .0
                .wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
        }
    }
}

/// The digest of block `block`.
fn block_digest(decoder: &Decoder, block: u64) -> Result<u128, String> {
    let formatter = decoder.formatter(FormatOptions::new());
    let endian = decoder.config().endian;
    let mut hash = Fnv::new();
    let mut line = String::new();
    for word in block * BLOCK..(block + 1) * BLOCK {
        let word = u32::try_from(word).map_err(|e| e.to_string())?;
        let bytes = match endian {
            Endian::Big => word.to_be_bytes(),
            Endian::Little => word.to_le_bytes(),
        };
        canon::line(decoder, &bytes, 0, Some(&formatter), &mut line);
        line.push('\n');
        hash.write(line.as_bytes());
    }
    Ok(hash.0)
}

/// The digest file of a configuration.
fn render(target: (&str, &str, &str), digests: &[u128]) -> String {
    let mut s = format!(
        "# dismips-sweep digest {} {} {}\n\
         # FNV-1a 128 of the canonical lines with text, per 2^24-word block.\n",
        target.0,
        if target.1.is_empty() { "-" } else { target.1 },
        if target.2.is_empty() { "-" } else { target.2 },
    );
    for (i, d) in digests.iter().enumerate() {
        let _ = writeln!(s, "{i:02x} {d:032x}");
    }
    s
}

/// `digest`.
pub fn run(args: &[String], target: (&str, &str, &str), decoder: Decoder) -> Result<bool, String> {
    let jobs = crate::flag(args, "--jobs", 48)?.max(1);
    let next = AtomicUsize::new(0);
    let digests = Mutex::new(vec![0u128; BLOCKS]);
    let errors = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                loop {
                    let b = next.fetch_add(1, Ordering::Relaxed);
                    if b >= BLOCKS {
                        break;
                    }
                    let result = u64::try_from(b)
                        .map_err(|e| e.to_string())
                        .and_then(|block| block_digest(&decoder, block));
                    match result {
                        Ok(d) => {
                            if let Ok(mut digests) = digests.lock()
                                && let Some(slot) = digests.get_mut(b)
                            {
                                *slot = d;
                            }
                        }
                        Err(e) => {
                            if let Ok(mut errors) = errors.lock() {
                                errors.push(e);
                            }
                        }
                    }
                }
            });
        }
    });
    if let Some(e) = errors.into_inner().map_err(|_| "lock poisoned")?.first() {
        return Err(e.clone());
    }
    let digests = digests.into_inner().map_err(|_| "lock poisoned")?;
    let text = render(target, &digests);
    let path = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
    };
    if let Some(file) = path("--write") {
        fs::write(file, &text).map_err(|e| format!("{file}: {e}"))?;
        println!("{file}: written");
        return Ok(true);
    }
    let Some(file) = path("--check") else {
        print!("{text}");
        return Ok(true);
    };
    let committed = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let changed: Vec<&str> = committed
        .lines()
        .zip(text.lines())
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a.split(' ').next().unwrap_or(""))
        .collect();
    if changed.is_empty() && committed.lines().count() == text.lines().count() {
        println!("{file}: all {BLOCKS} blocks match");
        Ok(true)
    } else {
        println!("{file}: blocks {} changed", changed.join(" "));
        Ok(false)
    }
}
