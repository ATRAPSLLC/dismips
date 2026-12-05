//! The generator of dismips: reads LLVM's TableGen output for the MIPS
//! target, writes the intermediate model `gen/isa.json`, and emits the Rust
//! sources under `src/generated/` from that model merged with the
//! hand-written supplement `gen/supplement.json`.
//!
//! `extract` needs the pinned LLVM checkout and `llvm-tblgen`; `emit` needs
//! only the committed model, so the test that the committed sources equal
//! the emitter's output runs anywhere.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::missing_docs_in_private_items
    )
)]

pub mod bytecode;
pub mod emit;
pub mod extract;
pub mod model;
pub mod semantics;
pub mod supplement;
pub mod target;

use std::fmt;

/// Why generation stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    /// An error with a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
