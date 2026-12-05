//! Nothing allocates: `decode`, `iter`, every accessor, the token sink and
//! formatting into a `fmt::Write` over every unit of the LLVM MC corpus and
//! a random stream, under each corpus configuration, with every format
//! option, counted by a global allocator that counts the calling thread's
//! allocations while the check runs.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

#[path = "support/llvm_config.rs"]
mod llvm_config;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    fmt::{self, Write as _},
    fs,
    hint::black_box,
    path::Path,
    str,
};

use dismips::{Decoder, FormatOptions, Instruction, Token, TokenSink};

/// The system allocator, counting allocations on threads that ask it to.
struct Counting;

thread_local! {
    /// Whether this thread counts, and how many allocations it made.
    static COUNT: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Counts one allocation if this thread is counting.
fn count() {
    // `try_with`: the slot is gone while the thread is being torn down.
    let _ = COUNT.try_with(|c| {
        if let Some(n) = c.get() {
            c.set(Some(n + 1));
        }
    });
}

// SAFETY: every method forwards to `System` unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count();
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The allocations `f` makes on this thread.
fn allocations(f: impl FnOnce()) -> u64 {
    COUNT.with(|c| c.set(Some(0)));
    f();
    COUNT.with(|c| c.replace(None)).unwrap()
}

/// A fixed buffer: a `fmt::Write` that never allocates.
struct Buffer {
    bytes: [u8; 512],
    len: usize,
}

impl fmt::Write for Buffer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// A sink that keeps only a count.
struct Tokens(usize);

impl TokenSink for Tokens {
    fn token(&mut self, token: Token) -> fmt::Result {
        black_box(token);
        self.0 += 1;
        Ok(())
    }
}

/// Every accessor and both printing paths on one instruction.
fn touch(insn: &Instruction, decoder: &Decoder, buffer: &mut Buffer) {
    black_box((insn.opcode(), insn.mnemonic(), insn.size(), insn.raw()));
    black_box(insn.mc_operands());
    black_box((insn.flow(), insn.delay_slot(), insn.branch_target()));
    black_box((insn.switches_isa_mode(), insn.memory_access()));
    black_box((insn.implicit_reads(), insn.implicit_writes()));
    let reads = insn.reads();
    let writes = insn.writes();
    black_box(reads.iter().chain(&writes).count());
    for op in &insn.operands() {
        black_box(op);
    }
    let opcode = insn.opcode();
    black_box((
        opcode.extension(),
        opcode.fp_format(),
        opcode.fp_condition(),
    ));
    black_box((
        opcode.cvt_formats(),
        opcode.msa_format(),
        opcode.dsp_format(),
    ));
    for options in [
        FormatOptions::new(),
        FormatOptions::new()
            .with_aliases(false)
            .with_hex_immediates(true)
            .with_branch_addresses(true),
    ] {
        let formatter = decoder.formatter(options);
        buffer.len = 0;
        write!(buffer, "{}", formatter.display(insn)).unwrap();
        let mut tokens = Tokens(0);
        formatter.write_tokens(insn, &mut tokens).unwrap();
        assert!(tokens.0 > 0);
    }
    for reg in reads.iter() {
        buffer.len = 0;
        write!(buffer, "{reg}").unwrap();
    }
}

#[test]
fn nothing_allocates() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/llvm-mc");
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "tsv"))
        .collect();
    paths.sort();
    // A seeded xorshift stream, mostly invalid words.
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let random: Vec<u8> = (0..4096)
        .flat_map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()
        })
        .collect();
    let mut units = 0usize;
    for path in &paths {
        let text = fs::read_to_string(path).unwrap();
        let f: Vec<&str> = text.lines().next().unwrap().split_whitespace().collect();
        let dash = |v: &str| {
            if v == "-" {
                String::new()
            } else {
                v.to_string()
            }
        };
        let config = llvm_config::config(f[3], &dash(f[5]), &dash(f[7])).unwrap();
        let decoder = Decoder::new(config).unwrap();
        let corpus: Vec<Vec<u8>> = text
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
        let mut buffer = Buffer {
            bytes: [0; 512],
            len: 0,
        };
        let n = allocations(|| {
            for unit in &corpus {
                let insn = decoder.decode(unit, 0x40_0000).unwrap();
                touch(&insn, &decoder, &mut buffer);
                units += 1;
            }
            for insn in decoder.iter(&random, 0x1000).flatten() {
                touch(&insn, &decoder, &mut buffer);
            }
            for e in decoder.iter(&random, 0).filter_map(Result::err) {
                buffer.len = 0;
                write!(buffer, "{e}").unwrap();
            }
        });
        assert_eq!(n, 0, "{}: {n} allocations", path.display());
    }
    assert!(units > 10_000, "{units} units");
    // A control: the counter sees an allocation.
    assert_eq!(allocations(|| drop(black_box(vec![1u8]))), 1);
}
