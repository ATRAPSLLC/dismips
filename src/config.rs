//! The target description a [`Decoder`](crate::Decoder) decodes for.
//!
//! A [`Config`] names an ISA, the ASEs, the FPU mode, the encoding, the byte
//! order, the ABI and the machine. [`Config::features`] maps it to LLVM's
//! subtarget features, with LLVM's implications applied, which is everything
//! the decoder tables and LLVM's custom decoders consult.

use crate::{
    error::ConfigError,
    generated::features::{bit, implied},
};

/// The base instruction set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Isa {
    /// MIPS I.
    Mips1,
    /// MIPS II.
    Mips2,
    /// MIPS III (64-bit).
    Mips3,
    /// MIPS IV (64-bit).
    Mips4,
    /// MIPS V (64-bit).
    Mips5,
    /// MIPS32 Release 1.
    Mips32,
    /// MIPS32 Release 2.
    Mips32R2,
    /// MIPS32 Release 3.
    Mips32R3,
    /// MIPS32 Release 5.
    Mips32R5,
    /// MIPS32 Release 6.
    Mips32R6,
    /// MIPS64 Release 1.
    Mips64,
    /// MIPS64 Release 2.
    Mips64R2,
    /// MIPS64 Release 3.
    Mips64R3,
    /// MIPS64 Release 5.
    Mips64R5,
    /// MIPS64 Release 6.
    Mips64R6,
}

impl Isa {
    /// Every ISA, oldest first.
    pub const ALL: [Self; 15] = [
        Self::Mips1,
        Self::Mips2,
        Self::Mips3,
        Self::Mips4,
        Self::Mips5,
        Self::Mips32,
        Self::Mips32R2,
        Self::Mips32R3,
        Self::Mips32R5,
        Self::Mips32R6,
        Self::Mips64,
        Self::Mips64R2,
        Self::Mips64R3,
        Self::Mips64R5,
        Self::Mips64R6,
    ];

    /// The LLVM feature that selects the ISA.
    const fn feature(self) -> u64 {
        match self {
            Self::Mips1 => bit::MIPS1,
            Self::Mips2 => bit::MIPS2,
            Self::Mips3 => bit::MIPS3,
            Self::Mips4 => bit::MIPS4,
            Self::Mips5 => bit::MIPS5,
            Self::Mips32 => bit::MIPS32,
            Self::Mips32R2 => bit::MIPS32R2,
            Self::Mips32R3 => bit::MIPS32R3,
            Self::Mips32R5 => bit::MIPS32R5,
            Self::Mips32R6 => bit::MIPS32R6,
            Self::Mips64 => bit::MIPS64,
            Self::Mips64R2 => bit::MIPS64R2,
            Self::Mips64R3 => bit::MIPS64R3,
            Self::Mips64R5 => bit::MIPS64R5,
            Self::Mips64R6 => bit::MIPS64R6,
        }
    }

    /// Whether the ISA has 64-bit GPRs.
    #[must_use]
    pub const fn is_64bit(self) -> bool {
        implied(self.feature()) & bit::GP64BIT != 0
    }

    /// Whether the ISA is Release 6.
    #[must_use]
    pub const fn is_r6(self) -> bool {
        implied(self.feature()) & bit::MIPS32R6 != 0
    }
}

/// An application-specific extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Ase {
    /// The DSP ASE.
    Dsp,
    /// DSP Release 2 (implies [`Ase::Dsp`]).
    DspR2,
    /// DSP Release 3 (implies [`Ase::DspR2`]).
    DspR3,
    /// The MIPS SIMD Architecture.
    Msa,
    /// The MT ASE.
    Mt,
    /// The Virtualization ASE.
    Virt,
    /// Enhanced Virtual Addressing.
    Eva,
    /// The CRC ASE (Release 6).
    Crc,
    /// The Global INValidate ASE (Release 6).
    Ginv,
    /// MIPS-3D.
    Mips3d,
}

impl Ase {
    /// Every ASE.
    pub const ALL: [Self; 10] = [
        Self::Dsp,
        Self::DspR2,
        Self::DspR3,
        Self::Msa,
        Self::Mt,
        Self::Virt,
        Self::Eva,
        Self::Crc,
        Self::Ginv,
        Self::Mips3d,
    ];

    /// The LLVM feature that enables the ASE.
    const fn feature(self) -> u64 {
        match self {
            Self::Dsp => bit::DSP,
            Self::DspR2 => bit::DSPR2,
            Self::DspR3 => bit::DSPR3,
            Self::Msa => bit::MSA,
            Self::Mt => bit::MT,
            Self::Virt => bit::VIRT,
            Self::Eva => bit::EVA,
            Self::Crc => bit::CRC,
            Self::Ginv => bit::GINV,
            Self::Mips3d => bit::MIPS3D,
        }
    }

    /// The ASE's bit in [`Ases`].
    const fn mask(self) -> u16 {
        match self {
            Self::Dsp => 1 << 0,
            Self::DspR2 => 1 << 1,
            Self::DspR3 => 1 << 2,
            Self::Msa => 1 << 3,
            Self::Mt => 1 << 4,
            Self::Virt => 1 << 5,
            Self::Eva => 1 << 6,
            Self::Crc => 1 << 7,
            Self::Ginv => 1 << 8,
            Self::Mips3d => 1 << 9,
        }
    }
}

/// A set of [`Ase`]s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Ases(u16);

impl Ases {
    /// No ASE.
    pub const NONE: Self = Self(0);

    /// Every ASE.
    pub const ALL: Self = Self(0x3ff);

    /// The set with `ase` added.
    #[must_use]
    pub const fn with(self, ase: Ase) -> Self {
        Self(self.0 | ase.mask())
    }

    /// The set with `ase` removed.
    #[must_use]
    pub const fn without(self, ase: Ase) -> Self {
        Self(self.0 & !ase.mask())
    }

    /// Whether `ase` is in the set.
    #[must_use]
    pub const fn contains(self, ase: Ase) -> bool {
        self.0 & ase.mask() != 0
    }

    /// The LLVM features of the set.
    const fn features(self) -> u64 {
        let mut features = 0;
        let mut rest = Ase::ALL.as_slice();
        while let [ase, tail @ ..] = rest {
            if self.contains(*ase) {
                features |= ase.feature();
            }
            rest = tail;
        }
        features
    }
}

impl From<Ase> for Ases {
    fn from(ase: Ase) -> Self {
        Self(ase.mask())
    }
}

/// The floating-point unit mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Fpu {
    /// 32-bit FPRs, doubles in even/odd pairs (`Status.FR = 0`).
    Fr0,
    /// 64-bit FPRs (`Status.FR = 1`, LLVM `+fp64`).
    Fr1,
    /// Code valid under either mode (LLVM `+fpxx`).
    Fpxx,
    /// Single precision only (LLVM `+single-float`).
    Single,
    /// No FPU: floating-point instructions do not decode (LLVM `+soft-float`).
    Soft,
}

/// The instruction encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Encoding {
    /// The 32-bit standard encoding.
    Standard,
    /// microMIPS: 16- and 32-bit units.
    MicroMips,
}

/// The byte order of the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Endian {
    /// Most significant byte first.
    Big,
    /// Least significant byte first.
    Little,
}

/// The ABI, which fixes the pointer width.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Abi {
    /// O32: 32-bit pointers.
    O32,
    /// N32: 64-bit registers, 32-bit pointers.
    N32,
    /// N64: 64-bit pointers (LLVM `+ptr64`), which selects the 64-bit
    /// pointer forms of a few instructions and 64-bit base registers.
    N64,
}

/// The processor, where it changes which instructions exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Machine {
    /// Any processor implementing the ISA.
    Generic,
    /// Cavium Octeon (`-mcpu=octeon`, MIPS64r2).
    Octeon,
    /// Cavium Octeon+ (`-mcpu=octeon+`, MIPS64r2).
    OcteonPlus,
    /// Toshiba R5900 (`-mcpu=r5900`, MIPS III), which lacks some MIPS III
    /// instructions.
    R5900,
}

/// A target to decode for.
///
/// Build one with [`Config::new`] and the `with_*` methods; the fields are
/// public to read.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Config {
    /// The base instruction set.
    pub isa: Isa,
    /// The extensions.
    pub ases: Ases,
    /// The FPU mode.
    pub fpu: Fpu,
    /// The encoding.
    pub encoding: Encoding,
    /// The byte order.
    pub endian: Endian,
    /// The ABI.
    pub abi: Abi,
    /// The processor.
    pub machine: Machine,
    /// Whether the four-operand `madd.fmt` family exists (LLVM `-nomadd4`
    /// when false).
    pub madd4: bool,
    /// Whether NaNs follow IEEE 754-2008 (LLVM `+nan2008`; implied by
    /// Release 6). It does not change which instructions decode.
    pub nan2008: bool,
    /// Whether the supplement decodes: the architected encodings LLVM's MIPS
    /// target lacks or reads as another instruction (`bc2f` and the other
    /// COP2 condition branches, `c2`, `rdhwr` of every hardware register,
    /// and Release 6's paired `llwp`, `scwp`, `lldp`, `scdp`). On by
    /// default; off, a decoder accepts and rejects exactly what `llvm-mc
    /// --disassemble` does.
    pub supplement: bool,
}

impl Config {
    /// The ISA with no ASE, the standard encoding, the ISA's natural FPU
    /// mode (64-bit FPRs where the ISA mandates them, else `Fr0`), O32 for a
    /// 32-bit ISA and N64 for a 64-bit one, a generic machine, and the
    /// supplement.
    #[must_use]
    pub const fn new(isa: Isa, endian: Endian) -> Self {
        let fp64 = implied(isa.feature()) & bit::FP64BIT != 0;
        Self {
            isa,
            ases: Ases::NONE,
            fpu: if fp64 { Fpu::Fr1 } else { Fpu::Fr0 },
            encoding: Encoding::Standard,
            endian,
            abi: if isa.is_64bit() { Abi::N64 } else { Abi::O32 },
            machine: Machine::Generic,
            madd4: true,
            nan2008: isa.is_r6(),
            supplement: true,
        }
    }

    /// [`Config::new`] with every ASE: everything LLVM decodes for the ISA
    /// on a generic machine.
    #[must_use]
    pub const fn everything(isa: Isa, endian: Endian) -> Self {
        Self::new(isa, endian).with_ases(Ases::ALL)
    }

    /// The config with the ASEs `ases`.
    #[must_use]
    pub const fn with_ases(mut self, ases: Ases) -> Self {
        self.ases = ases;
        self
    }

    /// The config with the FPU mode `fpu`.
    #[must_use]
    pub const fn with_fpu(mut self, fpu: Fpu) -> Self {
        self.fpu = fpu;
        self
    }

    /// The config with the encoding `encoding`.
    #[must_use]
    pub const fn with_encoding(mut self, encoding: Encoding) -> Self {
        self.encoding = encoding;
        self
    }

    /// The config with the byte order `endian`.
    #[must_use]
    pub const fn with_endian(mut self, endian: Endian) -> Self {
        self.endian = endian;
        self
    }

    /// The config with the ABI `abi`.
    #[must_use]
    pub const fn with_abi(mut self, abi: Abi) -> Self {
        self.abi = abi;
        self
    }

    /// The config with the machine `machine`.
    #[must_use]
    pub const fn with_machine(mut self, machine: Machine) -> Self {
        self.machine = machine;
        self
    }

    /// The config with the `madd.fmt` family present or absent.
    #[must_use]
    pub const fn with_madd4(mut self, madd4: bool) -> Self {
        self.madd4 = madd4;
        self
    }

    /// The config with IEEE 754-2008 NaNs on or off.
    #[must_use]
    pub const fn with_nan2008(mut self, nan2008: bool) -> Self {
        self.nan2008 = nan2008;
        self
    }

    /// The config with the supplement on or off (see
    /// [`Config::supplement`]). Off, the decoder is exactly LLVM's.
    #[must_use]
    pub const fn with_supplement(mut self, supplement: bool) -> Self {
        self.supplement = supplement;
        self
    }

    /// LLVM's subtarget feature bits for the config, implications applied:
    /// bit `n` is the feature LLVM numbers `n` in `MipsGenSubtargetInfo.inc`.
    ///
    /// # Errors
    ///
    /// A combination no target has: see [`ConfigError`].
    pub const fn features(&self) -> Result<u64, ConfigError> {
        let isa = self.isa;
        let mut features = isa.feature() | self.ases.features();
        let fp64_isa = implied(isa.feature()) & bit::FP64BIT != 0;
        match self.fpu {
            Fpu::Fr0 => {
                if fp64_isa {
                    return Err(ConfigError::Fr0WithIsa { isa, fpu: self.fpu });
                }
            }
            Fpu::Fr1 => features |= bit::FP64BIT,
            Fpu::Fpxx => features |= bit::FPXX,
            Fpu::Single => features |= bit::SINGLEFLOAT,
            Fpu::Soft => features |= bit::SOFTFLOAT,
        }
        match self.encoding {
            Encoding::Standard => {}
            Encoding::MicroMips => features |= bit::MICROMIPS,
        }
        match self.abi {
            Abi::O32 => {}
            Abi::N32 | Abi::N64 => {
                if !isa.is_64bit() {
                    return Err(ConfigError::AbiWithIsa { abi: self.abi, isa });
                }
                if matches!(self.abi, Abi::N64) {
                    features |= bit::PTR64BIT;
                }
            }
        }
        match self.machine {
            Machine::Generic => {}
            Machine::Octeon | Machine::OcteonPlus => {
                if !matches!(isa, Isa::Mips64R2) {
                    return Err(ConfigError::MachineWithIsa {
                        machine: self.machine,
                        isa,
                    });
                }
                features |= if matches!(self.machine, Machine::Octeon) {
                    bit::CNMIPS
                } else {
                    bit::CNMIPSP
                };
            }
            Machine::R5900 => {
                if !matches!(isa, Isa::Mips3) {
                    return Err(ConfigError::MachineWithIsa {
                        machine: self.machine,
                        isa,
                    });
                }
                features |= bit::R5900;
            }
        }
        if !self.madd4 {
            features |= bit::NOMADD4;
        }
        if self.nan2008 {
            features |= bit::NAN2008;
        }
        Ok(implied(features))
    }
}

/// The `.MIPS.abiflags` record of an ELF image (`Elf_MIPS_ABIFlags_v0`),
/// as numbers. [`AbiFlags::parse`] reads the section's bytes;
/// [`AbiFlags::new`] and the `with_*` methods build one.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AbiFlags {
    /// The ISA level: 1 to 5, 32 or 64.
    pub isa_level: u8,
    /// The ISA release: 0 for MIPS I to V, 1 to 6 for MIPS32/MIPS64.
    pub isa_rev: u8,
    /// The GPR size (`AFL_REG_*`: 0 none, 1 32-bit, 2 64-bit, 3 128-bit).
    pub gpr_size: u8,
    /// The FPR size (`AFL_REG_*`).
    pub cpr1_size: u8,
    /// The coprocessor 2 register size (`AFL_REG_*`).
    pub cpr2_size: u8,
    /// The floating-point ABI (`Val_GNU_MIPS_ABI_FP_*`): 0 any, 1 double, 2
    /// single, 3 soft, 4 old 64, 5 FPXX, 6 FP64, 7 FP64A.
    pub fp_abi: u8,
    /// The processor-specific extension (`AFL_EXT_*`).
    pub isa_ext: u32,
    /// The ASEs (`AFL_ASE_*`).
    pub ases: u32,
    /// `AFL_FLAGS1_*` (bit 0: odd single-precision registers).
    pub flags1: u32,
    /// Reserved.
    pub flags2: u32,
}

impl AbiFlags {
    /// The size of the record.
    pub const SIZE: usize = 24;

    /// The record for ISA level `isa_level`, release `isa_rev`, with every
    /// other field zero.
    #[must_use]
    pub const fn new(isa_level: u8, isa_rev: u8) -> Self {
        Self {
            isa_level,
            isa_rev,
            gpr_size: 0,
            cpr1_size: 0,
            cpr2_size: 0,
            fp_abi: 0,
            isa_ext: 0,
            ases: 0,
            flags1: 0,
            flags2: 0,
        }
    }

    /// The record with floating-point ABI `fp_abi`.
    #[must_use]
    pub const fn with_fp_abi(mut self, fp_abi: u8) -> Self {
        self.fp_abi = fp_abi;
        self
    }

    /// The record with the `AFL_ASE_*` bits `ases`.
    #[must_use]
    pub const fn with_ases(mut self, ases: u32) -> Self {
        self.ases = ases;
        self
    }

    /// The record with extension `isa_ext`.
    #[must_use]
    pub const fn with_isa_ext(mut self, isa_ext: u32) -> Self {
        self.isa_ext = isa_ext;
        self
    }

    /// The record with GPR size `gpr_size` and FPR size `cpr1_size`.
    #[must_use]
    pub const fn with_sizes(mut self, gpr_size: u8, cpr1_size: u8) -> Self {
        self.gpr_size = gpr_size;
        self.cpr1_size = cpr1_size;
        self
    }

    /// The record with `AFL_FLAGS1_*` bits `flags1`.
    #[must_use]
    pub const fn with_flags1(mut self, flags1: u32) -> Self {
        self.flags1 = flags1;
        self
    }

    /// Reads a `.MIPS.abiflags` section in the image's byte order. `None`
    /// when it is shorter than [`AbiFlags::SIZE`] or not version 0.
    #[must_use]
    pub fn parse(bytes: &[u8], endian: Endian) -> Option<Self> {
        let &[
            v0,
            v1,
            isa_level,
            isa_rev,
            gpr_size,
            cpr1_size,
            cpr2_size,
            fp_abi,
            e0,
            e1,
            e2,
            e3,
            a0,
            a1,
            a2,
            a3,
            f0,
            f1,
            f2,
            f3,
            g0,
            g1,
            g2,
            g3,
        ] = bytes.first_chunk::<{ Self::SIZE }>()?;
        let word = |quad: [u8; 4]| match endian {
            Endian::Big => u32::from_be_bytes(quad),
            Endian::Little => u32::from_le_bytes(quad),
        };
        // The version is 0 in either byte order.
        if v0 != 0 || v1 != 0 {
            return None;
        }
        Some(Self {
            isa_level,
            isa_rev,
            gpr_size,
            cpr1_size,
            cpr2_size,
            fp_abi,
            isa_ext: word([e0, e1, e2, e3]),
            ases: word([a0, a1, a2, a3]),
            flags1: word([f0, f1, f2, f3]),
            flags2: word([g0, g1, g2, g3]),
        })
    }

    /// The ISA the record names.
    const fn isa(self) -> Option<Isa> {
        Some(match (self.isa_level, self.isa_rev) {
            (1, 0) => Isa::Mips1,
            (2, 0) => Isa::Mips2,
            (3, 0) => Isa::Mips3,
            (4, 0) => Isa::Mips4,
            (5, 0) => Isa::Mips5,
            (32, 0 | 1) => Isa::Mips32,
            (32, 2) => Isa::Mips32R2,
            (32, 3) => Isa::Mips32R3,
            (32, 5) => Isa::Mips32R5,
            (32, 6) => Isa::Mips32R6,
            (64, 0 | 1) => Isa::Mips64,
            (64, 2) => Isa::Mips64R2,
            (64, 3) => Isa::Mips64R3,
            (64, 5) => Isa::Mips64R5,
            (64, 6) => Isa::Mips64R6,
            _ => return None,
        })
    }
}

/// The ELF `e_flags` fields and values `Config::from_elf` reads (the MIPS
/// psABI, as LLVM's `ELF.h` and binutils' `elf/mips.h` define them).
mod elf {
    /// `EF_MIPS_ABI2`: the N32 ABI.
    pub const ABI2: u32 = 0x0000_0020;
    /// `EF_MIPS_FP64`: 64-bit FPRs in a 32-bit ABI.
    pub const FP64: u32 = 0x0000_0200;
    /// `EF_MIPS_NAN2008`: IEEE 754-2008 NaNs.
    pub const NAN2008: u32 = 0x0000_0400;
    /// `EF_MIPS_ABI`: the 32-bit ABIs of a 64-bit image.
    pub const ABI: u32 = 0x0000_f000;
    /// `E_MIPS_ABI_O32`.
    pub const ABI_O32: u32 = 0x0000_1000;
    /// `E_MIPS_ABI_O64`.
    pub const ABI_O64: u32 = 0x0000_2000;
    /// `E_MIPS_ABI_EABI32`.
    pub const ABI_EABI32: u32 = 0x0000_3000;
    /// `EF_MIPS_MACH`: the processor.
    pub const MACH: u32 = 0x00ff_0000;
    /// `E_MIPS_MACH_OCTEON`.
    pub const MACH_OCTEON: u32 = 0x008b_0000;
    /// `E_MIPS_MACH_OCTEON2`.
    pub const MACH_OCTEON2: u32 = 0x008d_0000;
    /// `E_MIPS_MACH_OCTEON3`.
    pub const MACH_OCTEON3: u32 = 0x008e_0000;
    /// `E_MIPS_MACH_5900`.
    pub const MACH_5900: u32 = 0x0092_0000;
    /// `EF_MIPS_MICROMIPS`.
    pub const MICROMIPS: u32 = 0x0200_0000;
    /// `EF_MIPS_ARCH`: the architecture level.
    pub const ARCH: u32 = 0xf000_0000;

    /// `Val_GNU_MIPS_ABI_FP_OLD_64` (1 is double, 2 single, 3 soft).
    pub const FP_OLD_64: u8 = 4;
    /// FPXX.
    pub const FP_XX: u8 = 5;
    /// FP64.
    pub const FP_64: u8 = 6;
    /// FP64A.
    pub const FP_64A: u8 = 7;

    /// `AFL_ASE_DSP`.
    pub const ASE_DSP: u32 = 0x0000_0001;
    /// `AFL_ASE_DSPR2`.
    pub const ASE_DSPR2: u32 = 0x0000_0002;
    /// `AFL_ASE_EVA`.
    pub const ASE_EVA: u32 = 0x0000_0004;
    /// `AFL_ASE_MIPS3D`.
    pub const ASE_MIPS3D: u32 = 0x0000_0020;
    /// `AFL_ASE_MT`.
    pub const ASE_MT: u32 = 0x0000_0040;
    /// `AFL_ASE_VIRT`.
    pub const ASE_VIRT: u32 = 0x0000_0100;
    /// `AFL_ASE_MSA`.
    pub const ASE_MSA: u32 = 0x0000_0200;
    /// `AFL_ASE_MICROMIPS`.
    pub const ASE_MICROMIPS: u32 = 0x0000_0800;
    /// `AFL_ASE_DSPR3`.
    pub const ASE_DSPR3: u32 = 0x0000_2000;
    /// `AFL_ASE_CRC`.
    pub const ASE_CRC: u32 = 0x0000_8000;
    /// `AFL_ASE_GINV`.
    pub const ASE_GINV: u32 = 0x0002_0000;

    /// `AFL_EXT_OCTEON2`.
    pub const EXT_OCTEON2: u32 = 2;
    /// `AFL_EXT_OCTEONP`.
    pub const EXT_OCTEONP: u32 = 3;
    /// `AFL_EXT_OCTEON`.
    pub const EXT_OCTEON: u32 = 5;
    /// `AFL_EXT_5900`.
    pub const EXT_5900: u32 = 6;
    /// `AFL_EXT_OCTEON3`.
    pub const EXT_OCTEON3: u32 = 19;
}

impl Config {
    /// The config an ELF image declares: its header's `e_flags`, its
    /// `.MIPS.abiflags` record if it has one, and its byte order.
    ///
    /// - **ISA**: the record's level and release, else `EF_MIPS_ARCH` (which
    ///   names Release 3 and 5 images as Release 2).
    /// - **ABI**: O32 for a 32-bit ISA. For a 64-bit one, N32 with
    ///   `EF_MIPS_ABI2`; O32 with `E_MIPS_ABI_O32` or `EABI32`; N32 (64-bit
    ///   registers, 32-bit pointers) with `E_MIPS_ABI_O64`; else N64.
    /// - **Machine**: Octeon for `E_MIPS_MACH_OCTEON` or `AFL_EXT_OCTEON`,
    ///   Octeon+ for `OCTEON2`, `OCTEON3` and `AFL_EXT_OCTEONP` (which have
    ///   Octeon+'s instructions), the R5900 for `E_MIPS_MACH_5900` or
    ///   `AFL_EXT_5900`, else generic.
    /// - **Encoding**: microMIPS with `EF_MIPS_MICROMIPS` or
    ///   `AFL_ASE_MICROMIPS`.
    /// - **FPU**: 64-bit FPRs where the ISA has them, with `EF_MIPS_FP64`,
    ///   or with `fp_abi` old-64, FP64 or FP64A; FPXX with `fp_abi` FPXX;
    ///   else 32-bit FPRs. The single-float and soft-float ABIs keep the
    ///   ISA's FPU: they say how values are passed, and an image can still
    ///   hold FP instructions (a kernel's FPU context switch, under `.set
    ///   hardfloat`).
    /// - **ASEs**: the record's DSP, DSPr2, DSPr3, MSA, MT, VIRT, EVA, CRC,
    ///   GINV and MIPS-3D bits. LLVM decodes no XPA, MCU, SmartMIPS, MDMX,
    ///   MIPS16 or Loongson instructions, so those bits change nothing.
    /// - **NaN**: 2008 with `EF_MIPS_NAN2008` or on Release 6.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ElfArch`] for an `EF_MIPS_ARCH` value no ISA has,
    /// [`ConfigError::AbiFlagsIsa`] for a level and release no ISA has, and
    /// the [`Config::features`] errors for a combination LLVM cannot model
    /// (N32 on a 32-bit ISA, an Octeon that is not MIPS64r2).
    pub const fn from_elf(
        e_flags: u32,
        abiflags: Option<AbiFlags>,
        endian: Endian,
    ) -> Result<Self, ConfigError> {
        let arch = e_flags & elf::ARCH;
        let arch_isa = match arch {
            0x0000_0000 => Isa::Mips1,
            0x1000_0000 => Isa::Mips2,
            0x2000_0000 => Isa::Mips3,
            0x3000_0000 => Isa::Mips4,
            0x4000_0000 => Isa::Mips5,
            0x5000_0000 => Isa::Mips32,
            0x6000_0000 => Isa::Mips64,
            0x7000_0000 => Isa::Mips32R2,
            0x8000_0000 => Isa::Mips64R2,
            0x9000_0000 => Isa::Mips32R6,
            0xa000_0000 => Isa::Mips64R6,
            _ => return Err(ConfigError::ElfArch { arch }),
        };
        let (isa, fp_abi, ases_bits, ext) = match abiflags {
            Some(flags) => match flags.isa() {
                Some(isa) => (isa, flags.fp_abi, flags.ases, flags.isa_ext),
                None => {
                    return Err(ConfigError::AbiFlagsIsa {
                        level: flags.isa_level,
                        rev: flags.isa_rev,
                    });
                }
            },
            None => (arch_isa, 0, 0, 0),
        };
        let mut config = Self::new(isa, endian);

        if isa.is_64bit() {
            config.abi = if e_flags & elf::ABI2 != 0 {
                Abi::N32
            } else {
                match e_flags & elf::ABI {
                    elf::ABI_O32 | elf::ABI_EABI32 => Abi::O32,
                    elf::ABI_O64 => Abi::N32,
                    // None, or `E_MIPS_ABI_EABI64`.
                    _ => Abi::N64,
                }
            };
        } else if e_flags & elf::ABI2 != 0 {
            config.abi = Abi::N32;
        }

        config.machine = match (e_flags & elf::MACH, ext) {
            (elf::MACH_OCTEON, _) | (_, elf::EXT_OCTEON) => Machine::Octeon,
            (elf::MACH_OCTEON2 | elf::MACH_OCTEON3, _)
            | (_, elf::EXT_OCTEONP | elf::EXT_OCTEON2 | elf::EXT_OCTEON3) => Machine::OcteonPlus,
            (elf::MACH_5900, _) | (_, elf::EXT_5900) => Machine::R5900,
            _ => Machine::Generic,
        };

        if e_flags & elf::MICROMIPS != 0 || ases_bits & elf::ASE_MICROMIPS != 0 {
            config.encoding = Encoding::MicroMips;
        }

        let fp64_isa = implied(isa.feature()) & bit::FP64BIT != 0;
        config.fpu = if fp64_isa
            || e_flags & elf::FP64 != 0
            || matches!(fp_abi, elf::FP_OLD_64 | elf::FP_64 | elf::FP_64A)
        {
            Fpu::Fr1
        } else if fp_abi == elf::FP_XX {
            Fpu::Fpxx
        } else {
            // Any (0), double (1), single (2), soft (3), and values past
            // FP64A.
            Fpu::Fr0
        };

        let mut ases = Ases::NONE;
        let table: [(u32, Ase); 10] = [
            (elf::ASE_DSP, Ase::Dsp),
            (elf::ASE_DSPR2, Ase::DspR2),
            (elf::ASE_DSPR3, Ase::DspR3),
            (elf::ASE_MSA, Ase::Msa),
            (elf::ASE_MT, Ase::Mt),
            (elf::ASE_VIRT, Ase::Virt),
            (elf::ASE_EVA, Ase::Eva),
            (elf::ASE_CRC, Ase::Crc),
            (elf::ASE_GINV, Ase::Ginv),
            (elf::ASE_MIPS3D, Ase::Mips3d),
        ];
        let mut rest = table.as_slice();
        while let [(mask, ase), tail @ ..] = rest {
            if ases_bits & *mask != 0 {
                ases = ases.with(*ase);
            }
            rest = tail;
        }
        config.ases = ases;

        config.nan2008 = e_flags & elf::NAN2008 != 0 || isa.is_r6();

        match config.features() {
            Ok(_) => Ok(config),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use super::*;

    #[test]
    fn isa_widths_follow_llvm_implications() {
        let wide: Vec<Isa> = Isa::ALL.into_iter().filter(|i| i.is_64bit()).collect();
        assert_eq!(
            wide,
            [
                Isa::Mips3,
                Isa::Mips4,
                Isa::Mips5,
                Isa::Mips64,
                Isa::Mips64R2,
                Isa::Mips64R3,
                Isa::Mips64R5,
                Isa::Mips64R6
            ]
        );
        let r6: Vec<Isa> = Isa::ALL.into_iter().filter(|i| i.is_r6()).collect();
        assert_eq!(r6, [Isa::Mips32R6, Isa::Mips64R6]);
    }

    #[test]
    fn contradictions_are_errors() {
        let fr0 = Config::new(Isa::Mips64, Endian::Big).with_fpu(Fpu::Fr0);
        assert_eq!(
            fr0.features(),
            Err(ConfigError::Fr0WithIsa {
                isa: Isa::Mips64,
                fpu: Fpu::Fr0
            })
        );
        let n64 = Config::new(Isa::Mips32R2, Endian::Big).with_abi(Abi::N64);
        assert!(matches!(
            n64.features(),
            Err(ConfigError::AbiWithIsa { .. })
        ));
        let octeon = Config::new(Isa::Mips64R6, Endian::Big).with_machine(Machine::Octeon);
        assert!(matches!(
            octeon.features(),
            Err(ConfigError::MachineWithIsa { .. })
        ));
    }

    #[test]
    fn every_default_config_is_valid() {
        for isa in Isa::ALL {
            for endian in [Endian::Big, Endian::Little] {
                assert!(Config::new(isa, endian).features().is_ok(), "{isa:?}");
                assert!(
                    Config::everything(isa, endian).features().is_ok(),
                    "{isa:?}"
                );
            }
        }
    }

    #[test]
    fn ases_round_trip() {
        for ase in Ase::ALL {
            let set = Ases::NONE.with(ase);
            assert!(set.contains(ase));
            assert_eq!(set, Ases::from(ase));
            assert_eq!(set.without(ase), Ases::NONE);
            assert!(Ases::ALL.contains(ase));
        }
    }
}
