//! `Config::from_elf` over every `e_flags` architecture, ABI and machine
//! value, every `fp_abi`, every abiflags ISA and ASE bit, each checked
//! against the `llvm_config` reading of the equivalent `llvm-mc` options;
//! and analysir's three `of_elf` readings reproduced on a grid of headers
//! and on the headers of its MIPS fixtures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

#[path = "support/llvm_config.rs"]
mod llvm_config;

use dismips::{AbiFlags, Config, ConfigError, Endian, Fpu, Isa, Machine};

/// The LLVM features of `llvm-mc -triple T -mcpu C -mattr M`.
fn llvm(triple: &str, cpu: &str, mattr: &str) -> u64 {
    llvm_config::config(triple, cpu, mattr)
        .unwrap()
        .features()
        .unwrap()
}

/// The LLVM features `from_elf` gives.
fn ours(e_flags: u32, abiflags: Option<AbiFlags>) -> u64 {
    Config::from_elf(e_flags, abiflags, Endian::Big)
        .unwrap_or_else(|e| panic!("{e_flags:#x} {abiflags:?}: {e}"))
        .features()
        .unwrap()
}

/// `EF_MIPS_ARCH` values and the `-mcpu` each names.
const ARCHES: [(u32, &str, bool); 11] = [
    (0x0000_0000, "mips1", false),
    (0x1000_0000, "mips2", false),
    (0x2000_0000, "mips3", true),
    (0x3000_0000, "mips4", true),
    (0x4000_0000, "mips5", true),
    (0x5000_0000, "mips32", false),
    (0x6000_0000, "mips64", true),
    (0x7000_0000, "mips32r2", false),
    (0x8000_0000, "mips64r2", true),
    (0x9000_0000, "mips32r6", false),
    (0xa000_0000, "mips64r6", true),
];

#[test]
fn every_arch_matches_its_cpu() {
    for (arch, cpu, wide) in ARCHES {
        // A 64-bit image with no ABI bits is N64, which LLVM reads as
        // `+ptr64`.
        let (triple, mattr) = if wide {
            ("mips64", "+ptr64")
        } else {
            ("mips", "")
        };
        assert_eq!(ours(arch, None), llvm(triple, cpu, mattr), "{cpu}");
        // Both byte orders give the same features.
        let little = Config::from_elf(arch, None, Endian::Little).unwrap();
        assert_eq!(little.endian, Endian::Little);
        assert_eq!(little.features().unwrap(), llvm(triple, cpu, mattr));
    }
    for arch in 0xb..=0xf_u32 {
        assert_eq!(
            Config::from_elf(arch << 28, None, Endian::Big),
            Err(ConfigError::ElfArch { arch: arch << 28 })
        );
    }
}

#[test]
fn every_abi_matches_its_triple() {
    let mips64 = 0x6000_0000;
    // N32 (`EF_MIPS_ABI2`), O32, O64 and EABI32 have 32-bit pointers; N64
    // (no bits) and EABI64 have 64-bit ones.
    for (flags, mattr) in [
        (0x20, ""),
        (0x1000, ""),
        (0x2000, ""),
        (0x3000, ""),
        (0x4000, "+ptr64"),
        (0, "+ptr64"),
    ] {
        assert_eq!(
            ours(mips64 | flags, None),
            llvm("mips64", "mips64", mattr),
            "{flags:#x}"
        );
    }
    // N32 needs 64-bit registers.
    assert!(matches!(
        Config::from_elf(0x7000_0020, None, Endian::Big),
        Err(ConfigError::AbiWithIsa { .. })
    ));
    // O32 on a 32-bit ISA is the only choice.
    assert_eq!(ours(0x7000_1000, None), llvm("mips", "mips32r2", ""));
}

#[test]
fn every_machine_matches_its_cpu() {
    let r2 = 0x8000_0000;
    for (mach, cpu) in [
        (0x008b_0000, "octeon"),
        (0x008d_0000, "octeon+"),
        (0x008e_0000, "octeon+"),
    ] {
        assert_eq!(
            ours(r2 | mach, None),
            llvm("mips64", cpu, "+ptr64"),
            "{mach:#x}"
        );
    }
    assert_eq!(
        ours(0x2000_0000 | 0x0092_0000, None),
        llvm("mips64", "r5900", "+ptr64")
    );
    // Every other processor value decodes as the architecture.
    for mach in (0x81..=0xa2_u32).filter(|m| ![0x8b, 0x8d, 0x8e, 0x92].contains(m)) {
        assert_eq!(
            ours(r2 | mach << 16, None),
            llvm("mips64", "mips64r2", "+ptr64")
        );
    }
    // Octeon is MIPS64r2 and nothing else.
    assert!(matches!(
        Config::from_elf(0x7000_0000 | 0x008b_0000, None, Endian::Big),
        Err(ConfigError::MachineWithIsa { .. })
    ));
    // The abiflags extension names the machine too.
    let ext = |e| Some(AbiFlags::new(64, 2).with_isa_ext(e));
    assert_eq!(ours(r2, ext(5)), llvm("mips64", "octeon", "+ptr64"));
    assert_eq!(ours(r2, ext(3)), llvm("mips64", "octeon+", "+ptr64"));
    assert_eq!(ours(r2, ext(19)), llvm("mips64", "octeon+", "+ptr64"));
}

#[test]
fn header_bits_match_their_attributes() {
    let r2 = 0x7000_0000;
    assert_eq!(
        ours(r2 | 0x0200_0000, None),
        llvm("mips", "mips32r2", "+micromips")
    );
    assert_eq!(ours(r2 | 0x200, None), llvm("mips", "mips32r2", "+fp64"));
    assert_eq!(ours(r2 | 0x400, None), llvm("mips", "mips32r2", "+nan2008"));
    // Code-generation bits change nothing: noreorder, PIC, CPIC, 32BITMODE,
    // the MIPS16 and MDMX ASE bits.
    for bits in [0x1, 0x2, 0x4, 0x100, 0x0400_0000, 0x0800_0000] {
        assert_eq!(
            ours(r2 | bits, None),
            llvm("mips", "mips32r2", ""),
            "{bits:#x}"
        );
    }
}

#[test]
fn every_fp_abi_matches_its_attribute() {
    let flags = |fp| Some(AbiFlags::new(32, 2).with_fp_abi(fp));
    for (fp, mattr) in [
        (0, ""),
        (1, ""),
        (2, ""),
        (3, ""),
        (4, "+fp64"),
        (5, "+fpxx"),
        (6, "+fp64"),
        (7, "+fp64"),
        (8, ""),
        (255, ""),
    ] {
        assert_eq!(
            ours(0x7000_0000, flags(fp)),
            llvm("mips", "mips32r2", mattr),
            "{fp}"
        );
    }
    // A 64-bit ISA has 64-bit FPRs whatever the ABI.
    for fp in 0..=7 {
        let config = Config::from_elf(
            0x8000_0000,
            Some(AbiFlags::new(64, 2).with_fp_abi(fp)),
            Endian::Big,
        )
        .unwrap();
        assert_eq!(config.fpu, Fpu::Fr1, "{fp}");
    }
}

#[test]
fn every_abiflags_isa_and_ase_matches() {
    for (level, rev, cpu) in [
        (1, 0, "mips1"),
        (2, 0, "mips2"),
        (3, 0, "mips3"),
        (4, 0, "mips4"),
        (5, 0, "mips5"),
        (32, 1, "mips32"),
        (32, 2, "mips32r2"),
        (32, 3, "mips32r3"),
        (32, 5, "mips32r5"),
        (32, 6, "mips32r6"),
        (64, 1, "mips64"),
        (64, 2, "mips64r2"),
        (64, 3, "mips64r3"),
        (64, 5, "mips64r5"),
        (64, 6, "mips64r6"),
    ] {
        let wide = level == 64 || (3..=5).contains(&level);
        let (triple, mattr) = if wide {
            ("mips64", "+ptr64")
        } else {
            ("mips", "")
        };
        // The record wins over the header's architecture.
        let arch = if wide { 0x6000_0000 } else { 0x5000_0000 };
        assert_eq!(
            ours(arch, Some(AbiFlags::new(level, rev))),
            llvm(triple, cpu, mattr),
            "{cpu}"
        );
    }
    for (level, rev) in [(0, 0), (6, 0), (32, 4), (32, 7), (64, 4), (16, 0)] {
        assert_eq!(
            Config::from_elf(0, Some(AbiFlags::new(level, rev)), Endian::Big),
            Err(ConfigError::AbiFlagsIsa { level, rev })
        );
    }
    for (bit, cpu, mattr) in [
        (0x1, "mips32r5", "+dsp"),
        (0x2, "mips32r5", "+dspr2"),
        (0x2000, "mips32r5", "+dspr3"),
        (0x4, "mips32r5", "+eva"),
        (0x20, "mips32r5", "+mips3d"),
        (0x40, "mips32r5", "+mt"),
        (0x100, "mips32r5", "+virt"),
        (0x200, "mips32r5", "+msa"),
        (0x800, "mips32r5", "+micromips"),
        (0x8000, "mips32r6", "+crc"),
        (0x2_0000, "mips32r6", "+ginv"),
        // MCU, MDMX, SmartMIPS, MIPS16, XPA, MIPS16e2 and the Loongson
        // ASEs: nothing LLVM decodes.
        (
            0x8 | 0x10 | 0x80 | 0x400 | 0x1000 | 0x4000 | 0x3c_0000,
            "mips32r5",
            "",
        ),
    ] {
        let rev = if cpu == "mips32r6" { 6 } else { 5 };
        let flags = AbiFlags::new(32, rev).with_ases(bit);
        assert_eq!(
            ours(0x7000_0000, Some(flags)),
            llvm("mips", cpu, mattr),
            "{bit:#x}"
        );
    }
}

#[test]
fn abiflags_parse_both_byte_orders() {
    // The record of analysir's `extensions/elf_mipsel_O2`: MIPS32r5, FP64,
    // DSP, DSPr2 and MSA, odd single registers.
    let le = [
        0, 0, 32, 5, 1, 3, 0, 6, 0, 0, 0, 0, 0x03, 0x02, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
    ];
    let want = AbiFlags::new(32, 5)
        .with_sizes(1, 3)
        .with_fp_abi(6)
        .with_ases(0x203)
        .with_flags1(1);
    assert_eq!(AbiFlags::parse(&le, Endian::Little), Some(want));
    let mut be = le;
    for word in be[8..].chunks_mut(4) {
        word.reverse();
    }
    assert_eq!(AbiFlags::parse(&be, Endian::Big), Some(want));
    // Longer input is fine; shorter, or another version, is not a record.
    let mut long = le.to_vec();
    long.extend([0xff; 8]);
    assert_eq!(AbiFlags::parse(&long, Endian::Little), Some(want));
    assert_eq!(AbiFlags::parse(&le[..23], Endian::Little), None);
    let mut v1 = le;
    v1[0] = 1;
    assert_eq!(AbiFlags::parse(&v1, Endian::Little), None);
}

/// analysir's `MipsFloatMode::of_elf`: whether the image's FPRs are 64-bit.
fn analysir_fr1(is_64bit: bool, e_flags: u32, fp_abi: Option<u8>) -> bool {
    is_64bit || e_flags & 0x200 != 0 || matches!(fp_abi, Some(4 | 6 | 7))
}

/// analysir's `MipsMachine::of_elf`: whether the image is for an Octeon.
fn analysir_octeon(e_flags: u32) -> bool {
    matches!(
        e_flags & 0x00ff_0000,
        0x008b_0000 | 0x008d_0000 | 0x008e_0000
    )
}

/// analysir's `MipsFloatStandard::of_elf`: whether NaNs are IEEE 754-2008.
fn analysir_nan2008(e_flags: u32) -> bool {
    let level = e_flags & 0xf000_0000;
    e_flags & 0x400 != 0 || level == 0x9000_0000 || level == 0xa000_0000
}

/// Checks one header against analysir's readings. The one difference is
/// deliberate: a Release 6 image always has 64-bit FPRs (Release 6 removes
/// `Status.FR = 0`, and LLVM's `mips32r6` implies `fp64`), where analysir
/// reads a 32-bit one as FR=0 unless it says otherwise.
fn agree(e_flags: u32, abiflags: Option<AbiFlags>) -> Result<(), String> {
    let Ok(config) = Config::from_elf(e_flags, abiflags, Endian::Big) else {
        return Ok(());
    };
    let wide = config.isa.is_64bit();
    let fp_abi = abiflags.map(|f| f.fp_abi);
    let r6 = matches!(config.isa, Isa::Mips32R6 | Isa::Mips64R6);
    let fr1 = config.fpu == Fpu::Fr1;
    if fr1 != (analysir_fr1(wide, e_flags, fp_abi) || r6) {
        return Err(format!("{e_flags:#x} {fp_abi:?}: {:?}", config.fpu));
    }
    let octeon = matches!(config.machine, Machine::Octeon | Machine::OcteonPlus);
    if abiflags.is_none() && octeon != analysir_octeon(e_flags) {
        return Err(format!("{e_flags:#x}: {:?}", config.machine));
    }
    if config.nan2008 != analysir_nan2008(e_flags) {
        return Err(format!("{e_flags:#x}: nan2008 {}", config.nan2008));
    }
    Ok(())
}

#[test]
fn analysir_readings_are_reproduced() {
    // The headers of analysir's MIPS fixtures (`e_flags`, abiflags level,
    // release and `fp_abi`): every one it has.
    let fixtures = [
        (0x7000_1007, 32, 2, 5),
        (0x7000_1005, 32, 5, 6),
        (0x7000_1007, 32, 2, 1),
    ];
    for (e_flags, level, rev, fp) in fixtures {
        agree(e_flags, Some(AbiFlags::new(level, rev).with_fp_abi(fp))).unwrap();
    }
    let fixture = Config::from_elf(
        0x7000_1005,
        Some(AbiFlags::new(32, 5).with_fp_abi(6).with_ases(0x203)),
        Endian::Little,
    )
    .unwrap();
    assert_eq!(
        fixture.features().unwrap(),
        llvm("mipsel", "mips32r5", "+fp64,+dsp,+dspr2,+msa")
    );
    // A grid: every architecture, with and without FP64 and NaN2008, under
    // every processor value analysir reads and a generic one.
    let mut checked = 0;
    let mut failures = Vec::new();
    for (arch, _, _) in ARCHES {
        for fp64 in [0, 0x200] {
            for nan in [0, 0x400] {
                for mach in [0, 0x008b_0000, 0x008d_0000, 0x008e_0000, 0x0091_0000] {
                    for fp_abi in [None, Some(0), Some(1), Some(5), Some(6)] {
                        let e_flags = arch | fp64 | nan | mach;
                        let abiflags = fp_abi.map(|fp| {
                            let (level, rev) = ISA_RECORD[(arch >> 28) as usize];
                            AbiFlags::new(level, rev).with_fp_abi(fp)
                        });
                        checked += 1;
                        if let Err(e) = agree(e_flags, abiflags) {
                            failures.push(e);
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(checked, 11 * 2 * 2 * 5 * 5);
}

/// The abiflags level and release of each `EF_MIPS_ARCH` value.
const ISA_RECORD: [(u8, u8); 11] = [
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (32, 1),
    (64, 1),
    (32, 2),
    (64, 2),
    (32, 6),
    (64, 6),
];
