//! The errors of decoding and of building a decoder.
//!
//! [`DecodeError`] says why one unit did not decode; [`ConfigError`] says why
//! a [`Config`](crate::Config) describes no real MIPS target. Both are `Copy`
//! and carry no strings.

use core::{error, fmt};

use crate::config::{Abi, Fpu, Isa, Machine};

// A size change is a reviewed change (PLAN.md 5.2): `Result<Instruction,
// DecodeError>` is 24 bytes.
const _: () = assert!(size_of::<DecodeError>() == 16);

/// Why the bytes at an address are not an instruction.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecodeError {
    /// Fewer bytes remain than the encoding unit needs: 4 for the standard
    /// encoding, 2 or 4 for microMIPS.
    Truncated {
        /// The address of the unit.
        address: u64,
        /// The bytes the unit needs.
        needed: u8,
        /// The bytes that remain.
        available: u8,
    },
    /// No table of the configuration accepts the unit. A linear sweep skips
    /// `size` bytes: 4 for the standard encoding, 2 for microMIPS (the
    /// minimum alignment, as LLVM reports it).
    Invalid {
        /// The address of the unit.
        address: u64,
        /// The unit's bits: the 32-bit word, or the halfword when `size` is 2.
        unit: u32,
        /// The bytes to skip.
        size: u8,
    },
}

impl DecodeError {
    /// The address of the unit that did not decode.
    #[must_use]
    pub const fn address(&self) -> u64 {
        match *self {
            Self::Truncated { address, .. } | Self::Invalid { address, .. } => address,
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated {
                address,
                needed,
                available,
            } => write!(
                f,
                "truncated instruction at {address:#x}: {available} of {needed} bytes"
            ),
            Self::Invalid {
                address,
                unit,
                size,
            } => {
                if size == 2 {
                    write!(f, "invalid instruction {unit:#06x} at {address:#x}")
                } else {
                    write!(f, "invalid instruction {unit:#010x} at {address:#x}")
                }
            }
        }
    }
}

impl error::Error for DecodeError {}

/// Why a [`Config`](crate::Config) describes no target LLVM can model.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfigError {
    /// The ISA has 64-bit FPRs by definition (MIPS III and later, and every
    /// Release 6), so `Fpu::Fr0` contradicts it.
    Fr0WithIsa {
        /// The ISA.
        isa: Isa,
        /// The FPU mode asked for.
        fpu: Fpu,
    },
    /// The ABI needs 64-bit GPRs, which the ISA lacks.
    AbiWithIsa {
        /// The ABI asked for.
        abi: Abi,
        /// The ISA.
        isa: Isa,
    },
    /// The machine implements one ISA only (Octeon is MIPS64r2, R5900 is
    /// MIPS III).
    MachineWithIsa {
        /// The machine asked for.
        machine: Machine,
        /// The ISA asked for.
        isa: Isa,
    },
    /// An ELF `EF_MIPS_ARCH` value that names no ISA.
    ElfArch {
        /// The `e_flags & EF_MIPS_ARCH` value.
        arch: u32,
    },
    /// A `.MIPS.abiflags` ISA level and release that name no ISA.
    AbiFlagsIsa {
        /// The level.
        level: u8,
        /// The release.
        rev: u8,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Fr0WithIsa { isa, fpu } => {
                write!(f, "{fpu:?} contradicts {isa:?}, which has 64-bit FPRs")
            }
            Self::AbiWithIsa { abi, isa } => {
                write!(f, "{abi:?} needs 64-bit registers, which {isa:?} lacks")
            }
            Self::MachineWithIsa { machine, isa } => {
                write!(f, "{machine:?} does not implement {isa:?}")
            }
            Self::ElfArch { arch } => write!(f, "EF_MIPS_ARCH {arch:#010x} names no ISA"),
            Self::AbiFlagsIsa { level, rev } => {
                write!(f, "abiflags ISA level {level} release {rev} names no ISA")
            }
        }
    }
}

impl error::Error for ConfigError {}
