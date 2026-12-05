//! The [`Config`] that matches an `llvm-mc` command line: a triple, a
//! `-mcpu` and a `-mattr` list, as LLVM's MIPS MC tests and the oracle pass
//! them.
//!
//! This is the test-side bridge between LLVM's spelling of a target and the
//! crate's builders. It knows LLVM's defaults: the `mips64` triples do not
//! imply `+ptr64`, so a 64-bit ISA without `+ptr64` is [`Abi::N32`] here.
//! The supplement is off: the config decodes exactly what `llvm-mc` does.

use dismips::{Abi, Ase, Config, Encoding, Endian, Fpu, Isa, Machine};

/// Why a command line has no [`Config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported(pub String);

/// The ISA and machine of a `-mcpu`.
fn cpu(name: &str) -> Result<(Isa, Machine, &'static [Ase]), Unsupported> {
    Ok(match name {
        "" | "generic" | "mips32" => (Isa::Mips32, Machine::Generic, &[]),
        "mips1" => (Isa::Mips1, Machine::Generic, &[]),
        "mips2" => (Isa::Mips2, Machine::Generic, &[]),
        "mips3" => (Isa::Mips3, Machine::Generic, &[]),
        "mips4" => (Isa::Mips4, Machine::Generic, &[]),
        "mips5" => (Isa::Mips5, Machine::Generic, &[]),
        "mips32r2" => (Isa::Mips32R2, Machine::Generic, &[]),
        "mips32r3" => (Isa::Mips32R3, Machine::Generic, &[]),
        "mips32r5" | "p5600" => (Isa::Mips32R5, Machine::Generic, &[]),
        "mips32r6" => (Isa::Mips32R6, Machine::Generic, &[]),
        "mips64" => (Isa::Mips64, Machine::Generic, &[]),
        "mips64r2" => (Isa::Mips64R2, Machine::Generic, &[]),
        "mips64r3" => (Isa::Mips64R3, Machine::Generic, &[]),
        "mips64r5" => (Isa::Mips64R5, Machine::Generic, &[]),
        "mips64r6" => (Isa::Mips64R6, Machine::Generic, &[]),
        "i6400" | "i6500" => (Isa::Mips64R6, Machine::Generic, &[Ase::Msa]),
        "octeon" => (Isa::Mips64R2, Machine::Octeon, &[]),
        "octeon+" => (Isa::Mips64R2, Machine::OcteonPlus, &[]),
        "r5900" => (Isa::Mips3, Machine::R5900, &[]),
        _ => return Err(Unsupported(format!("cpu {name}"))),
    })
}

/// The ISA a `+mipsN` attribute names.
fn isa_attr(name: &str) -> Option<Isa> {
    Some(match name {
        "mips1" => Isa::Mips1,
        "mips2" => Isa::Mips2,
        "mips3" => Isa::Mips3,
        "mips4" => Isa::Mips4,
        "mips5" => Isa::Mips5,
        "mips32" => Isa::Mips32,
        "mips32r2" => Isa::Mips32R2,
        "mips32r3" => Isa::Mips32R3,
        "mips32r5" => Isa::Mips32R5,
        "mips32r6" => Isa::Mips32R6,
        "mips64" => Isa::Mips64,
        "mips64r2" => Isa::Mips64R2,
        "mips64r3" => Isa::Mips64R3,
        "mips64r5" => Isa::Mips64R5,
        "mips64r6" => Isa::Mips64R6,
        _ => return None,
    })
}

/// The config for `llvm-mc -triple <triple> -mcpu <cpu> -mattr <mattr>`.
///
/// # Errors
///
/// A triple other than the four MIPS ones, an unknown CPU, or an attribute
/// that changes decoding but has no config equivalent.
pub fn config(triple: &str, cpu_name: &str, mattr: &str) -> Result<Config, Unsupported> {
    let arch = triple.split('-').next().unwrap_or("");
    let endian = match arch {
        "mips" | "mips64" | "mipsn32" | "mipsisa32r6" | "mipsisa64r6" => Endian::Big,
        "mipsel" | "mips64el" | "mipsn32el" | "mipsisa32r6el" | "mipsisa64r6el" => Endian::Little,
        _ => return Err(Unsupported(format!("triple {triple}"))),
    };
    let default_cpu = match (cpu_name, arch) {
        // `mipsn32` is `mips64` with the N32 ABI (`Triple::parseArch`).
        ("", "mips64" | "mips64el" | "mipsn32" | "mipsn32el") => "mips64",
        ("", "mipsisa32r6" | "mipsisa32r6el") => "mips32r6",
        ("", "mipsisa64r6" | "mipsisa64r6el") => "mips64r6",
        _ => cpu_name,
    };
    let (mut isa, machine, cpu_ases) = cpu(default_cpu)?;
    let mut ases = dismips::Ases::NONE;
    for ase in cpu_ases {
        ases = ases.with(*ase);
    }
    let mut fpu = None;
    let mut encoding = Encoding::Standard;
    let mut ptr64 = false;
    let mut madd4 = true;
    let mut nan2008 = None;
    // llvm-mc lowercases each entry (`SubtargetFeatures::AddFeature`).
    let mattr = mattr.to_ascii_lowercase();
    for attr in mattr.split(',').map(str::trim).filter(|a| !a.is_empty()) {
        let (on, name) = match attr.split_at(1) {
            ("+", name) => (true, name),
            ("-", name) => (false, name),
            _ => (true, attr),
        };
        let ase = match name {
            "dsp" => Some(Ase::Dsp),
            "dspr2" => Some(Ase::DspR2),
            "dspr3" => Some(Ase::DspR3),
            "msa" => Some(Ase::Msa),
            "mt" => Some(Ase::Mt),
            "virt" => Some(Ase::Virt),
            "eva" => Some(Ase::Eva),
            "crc" => Some(Ase::Crc),
            "ginv" => Some(Ase::Ginv),
            "mips3d" => Some(Ase::Mips3d),
            _ => None,
        };
        if let Some(ase) = ase {
            ases = if on {
                ases.with(ase)
            } else {
                ases.without(ase)
            };
            continue;
        }
        if let Some(named) = isa_attr(name) {
            if on {
                isa = named;
            }
            continue;
        }
        match (name, on) {
            ("fp64", true) => fpu = Some(Fpu::Fr1),
            ("fp64", false) => fpu = Some(Fpu::Fr0),
            ("fpxx", true) => fpu = Some(Fpu::Fpxx),
            ("single-float", true) => fpu = Some(Fpu::Single),
            ("soft-float", true) => fpu = Some(Fpu::Soft),
            ("micromips", on) => {
                encoding = if on {
                    Encoding::MicroMips
                } else {
                    Encoding::Standard
                };
            }
            ("ptr64", on) => ptr64 = on,
            ("nomadd4", on) => madd4 = !on,
            ("nan2008", on) => nan2008 = Some(on),
            // Code-generation choices that do not change decoding.
            (
                "noabicalls"
                | "long-calls"
                | "xgot"
                | "sym32"
                | "nooddspreg"
                | "use-indirect-jump-hazard"
                | "use-tcc-in-div"
                | "strict-align"
                | "fpxx"
                | "single-float"
                | "soft-float"
                | "abs2008"
                | "use-compact-branches",
                _,
            ) => {}
            _ => return Err(Unsupported(format!("attribute {attr}"))),
        }
    }
    let mut config = Config::new(isa, endian)
        .with_supplement(false)
        .with_ases(ases)
        .with_encoding(encoding)
        .with_machine(machine)
        .with_madd4(madd4)
        .with_abi(if ptr64 {
            Abi::N64
        } else if isa.is_64bit() {
            Abi::N32
        } else {
            Abi::O32
        });
    if let Some(fpu) = fpu {
        config = config.with_fpu(fpu);
    }
    if let Some(nan2008) = nan2008 {
        config = config.with_nan2008(nan2008);
    }
    Ok(config)
}
