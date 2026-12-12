//! The semantics layer, family by family, over every instruction of the
//! LLVM MC corpus (`tests/fixtures/llvm-mc/`) and over hand-built encodings
//! at the edges.
//!
//! The oracles are independent of the crate's tables: branch and jump
//! targets are recomputed from the raw bits with the manuals' formulas,
//! LLVM's descriptor flags come from `Opcode::flags`, and the printed text
//! comes from the formatter, which the oracle sweeps hold to LLVM (but for
//! the branch targets LLVM prints wrong, which are checked here against the
//! manuals' formulas).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items,
    clippy::wildcard_enum_match_arm,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

#[path = "support/llvm_config.rs"]
mod llvm_config;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::Path,
    ptr, str,
};

use dismips::{
    AccessKind, Decoder, DelaySlot, Extension, Flags, Flow, FormatOptions, Formatter, Instruction,
    Mnemonic, Opcode, Operand, Reg, RegSet, Token, TokenSink,
};

/// One corpus configuration: its decoder and the units it decodes.
struct Config {
    name: String,
    decoder: Decoder,
    gp64: bool,
    units: Vec<Vec<u8>>,
}

/// `-` as the empty string.
fn arg(value: &str) -> &str {
    if value == "-" { "" } else { value }
}

/// Every configuration of the corpus with the units that decode under it.
fn corpus() -> Vec<Config> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/llvm-mc");
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "tsv"))
        .collect();
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        let text = fs::read_to_string(&path).unwrap();
        let fields: Vec<&str> = text.lines().next().unwrap().split_whitespace().collect();
        let [
            "#",
            "llvm-mc",
            "-triple",
            triple,
            "-mcpu",
            cpu,
            "-mattr",
            mattr,
        ] = fields[..]
        else {
            panic!("{}: bad header", path.display());
        };
        let config = llvm_config::config(triple, arg(cpu), arg(mattr)).unwrap();
        let gp64 = config.isa.is_64bit();
        let decoder = Decoder::new(config).unwrap();
        let units = text
            .lines()
            .filter(|l| !l.starts_with('#') && l.contains(" ok "))
            .map(|l| {
                l.split(' ')
                    .next()
                    .unwrap()
                    .as_bytes()
                    .chunks(2)
                    .map(|p| u8::from_str_radix(str::from_utf8(p).unwrap(), 16).unwrap())
                    .collect()
            })
            .collect();
        out.push(Config {
            name: path.file_stem().unwrap().to_string_lossy().into_owned(),
            decoder,
            gp64,
            units,
        });
    }
    assert!(out.len() > 100, "{} configurations", out.len());
    out
}

/// Sign-extends the low `bits` of `v`.
fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(v) << shift) >> shift
}

/// Cuts `t` to the address width.
fn wrap(t: u64, gp64: bool) -> u64 {
    if gp64 { t } else { t & 0xffff_ffff }
}

/// The branch target from the raw bits, by the manuals' formulas (and, for
/// the Release 6 microMIPS compact branches whose manual pages disagree
/// with themselves on the scale, LLVM's reading), or `None` for an opcode
/// outside every family (which fails the test).
fn branch_oracle(insn: &Instruction) -> Option<u64> {
    use Opcode as O;
    let pc = insn.address();
    let raw = insn.raw();
    let rel = |base: u64, field: u32, bits: u32, shift: u32| {
        pc.wrapping_add(base)
            .wrapping_add_signed(sext(field, bits) << shift)
    };
    let low16 = raw & 0xffff;
    let op = insn.opcode();
    Some(match op {
        // Vol. II-A: `offset << 2` after the delay slot.
        O::BAL
        | O::BBIT0
        | O::BBIT032
        | O::BBIT1
        | O::BBIT132
        | O::BC1EQZ
        | O::BC1F
        | O::BC1FL
        | O::BC1NEZ
        | O::BC1T
        | O::BC1TL
        | O::BC2EQZ
        | O::BC2NEZ
        | O::BEQ
        | O::BEQC
        | O::BEQL
        | O::BEQZALC
        | O::BGEC
        | O::BGEUC
        | O::BGEZ
        | O::BGEZAL
        | O::BGEZALC
        | O::BGEZALL
        | O::BGEZC
        | O::BGEZL
        | O::BGTZ
        | O::BGTZALC
        | O::BGTZC
        | O::BGTZL
        | O::BLEZ
        | O::BLEZALC
        | O::BLEZC
        | O::BLEZL
        | O::BLTC
        | O::BLTUC
        | O::BLTZ
        | O::BLTZAL
        | O::BLTZALC
        | O::BLTZALL
        | O::BLTZC
        | O::BLTZL
        | O::BNE
        | O::BNEC
        | O::BNEL
        | O::BNEZALC
        | O::BNVC
        | O::BNZ_B
        | O::BNZ_D
        | O::BNZ_H
        | O::BNZ_V
        | O::BNZ_W
        | O::BOVC
        | O::BPOSGE32
        | O::BZ_B
        | O::BZ_D
        | O::BZ_H
        | O::BZ_V
        | O::BZ_W => rel(4, low16, 16, 2),
        O::BEQZC | O::BEQZC64 | O::BNEZC | O::BNEZC64 => rel(4, raw & 0x1f_ffff, 21, 2),
        O::BALC | O::BC => rel(4, raw & 0x3ff_ffff, 26, 2),
        // microMIPS: halfword-scaled, after the 32-bit branch.
        O::BC1EQZC_MMR6
        | O::BC1F_MM
        | O::BC1NEZC_MMR6
        | O::BC1T_MM
        | O::BC2EQZC_MMR6
        | O::BC2NEZC_MMR6
        | O::BEQZALC_MMR6
        | O::BEQZC_MM
        | O::BEQ_MM
        | O::BGEZALC_MMR6
        | O::BGEZALS_MM
        | O::BGEZAL_MM
        | O::BGEZ_MM
        | O::BGTZALC_MMR6
        | O::BGTZ_MM
        | O::BLEZALC_MMR6
        | O::BLEZ_MM
        | O::BLTZALC_MMR6
        | O::BLTZALS_MM
        | O::BLTZAL_MM
        | O::BLTZ_MM
        | O::BNEZALC_MMR6
        | O::BNEZC_MM
        | O::BNE_MM
        | O::BPOSGE32_MM
        | O::BPOSGE32C_MMR3
        | O::BOVC_MMR6
        | O::BNVC_MMR6 => rel(4, low16, 16, 1),
        O::BALC_MMR6 | O::BC_MMR6 => rel(4, raw & 0x3ff_ffff, 26, 1),
        // microMIPS 16-bit: after the 16-bit branch.
        O::B16_MM | O::BC16_MMR6 => rel(2, raw & 0x3ff, 10, 1),
        O::BEQZ16_MM | O::BNEZ16_MM | O::BEQZC16_MMR6 | O::BNEZC16_MMR6 => rel(2, raw & 0x7f, 7, 1),
        // Release 6 microMIPS compact compare branches: LLVM's word scale.
        O::BEQC_MMR6
        | O::BGEC_MMR6
        | O::BGEUC_MMR6
        | O::BGEZC_MMR6
        | O::BGTZC_MMR6
        | O::BLEZC_MMR6
        | O::BLTC_MMR6
        | O::BLTUC_MMR6
        | O::BLTZC_MMR6
        | O::BNEC_MMR6 => rel(4, low16, 16, 2),
        O::BEQZC_MMR6 | O::BNEZC_MMR6 => rel(4, raw & 0x1f_ffff, 21, 2),
        // Region jumps: the delay-slot address keeps its bits above the
        // region (256 MiB, 128 MiB for the halfword-scaled microMIPS forms).
        O::J | O::JAL | O::JALX | O::JALX_MM => {
            (pc.wrapping_add(4) & !0x0fff_ffff) | (u64::from(raw & 0x3ff_ffff) << 2)
        }
        O::J_MM | O::JAL_MM | O::JALS_MM => {
            (pc.wrapping_add(4) & !0x07ff_ffff) | (u64::from(raw & 0x3ff_ffff) << 1)
        }
        _ => return None,
    })
}

/// Collects the tokens of a formatted instruction.
#[derive(Default)]
struct Tokens(Vec<Token>);

impl TokenSink for Tokens {
    fn token(&mut self, token: Token) -> fmt::Result {
        self.0.push(token);
        Ok(())
    }
}

/// The tokens of `insn` under `formatter`.
fn tokens(formatter: &Formatter, insn: &Instruction) -> Vec<Token> {
    let mut sink = Tokens::default();
    formatter.write_tokens(insn, &mut sink).unwrap();
    sink.0
}

/// The registers named by logical operands.
fn operand_regs(insn: &Instruction) -> BTreeSet<Reg> {
    let mut out = BTreeSet::new();
    for op in insn.operands().iter() {
        match op {
            Operand::Reg(r) => {
                out.insert(r);
            }
            Operand::Mem { base, index, .. } => {
                out.insert(base);
                out.extend(index);
            }
            Operand::RegList(list) => out.extend(list.as_slice().iter().copied()),
            Operand::Imm(_) | Operand::Target(_) => {}
        }
    }
    out
}

/// What the corpus run saw, for the coverage floors.
#[derive(Default)]
struct Seen {
    opcodes: BTreeSet<Opcode>,
    branches: BTreeSet<Opcode>,
    accesses: BTreeSet<Opcode>,
    failures: Vec<String>,
}

impl Seen {
    fn fail(&mut self, config: &str, insn: &Instruction, what: impl fmt::Display) {
        if self.failures.len() < 40 {
            self.failures.push(format!(
                "{config} {:08x} {} at {:#x}: {what}",
                insn.raw(),
                insn.opcode().name(),
                insn.address()
            ));
        }
    }
}

/// The address the corpus instructions are placed at: far from every edge
/// any branch can reach.
const AT: u64 = 0x4000_0000;

#[test]
fn corpus_semantics_hold_family_by_family() {
    let mut seen = Seen::default();
    for config in corpus() {
        let plain = config
            .decoder
            .formatter(FormatOptions::new().with_aliases(false));
        let addresses = config.decoder.formatter(
            FormatOptions::new()
                .with_aliases(false)
                .with_branch_addresses(true),
        );
        for unit in &config.units {
            let insn = config.decoder.decode(unit, AT).unwrap();
            check(&config, &insn, &plain, &addresses, &mut seen);
        }
    }
    assert!(
        seen.failures.is_empty(),
        "{} failures:\n{}",
        seen.failures.len(),
        seen.failures.join("\n")
    );
    // Coverage floors: the corpus reaches most of the opcode space and
    // every branch family.
    assert!(seen.opcodes.len() > 1700, "{} opcodes", seen.opcodes.len());
    assert!(
        seen.branches.len() > 110,
        "{} branch opcodes",
        seen.branches.len()
    );
    assert!(
        seen.accesses.len() > 170,
        "{} access opcodes",
        seen.accesses.len()
    );
}

fn check(
    config: &Config,
    insn: &Instruction,
    plain: &Formatter,
    addresses: &Formatter,
    seen: &mut Seen,
) {
    let name = config.name.as_str();
    let op = insn.opcode();
    seen.opcodes.insert(op);
    let flags = op.flags();
    let flow = insn.flow();
    let delay = insn.delay_slot();
    let writes = insn.writes();
    let reads = insn.reads();

    // Flow against LLVM's flags. `nal` is LLVM's only `Branch` that falls
    // through.
    let marked = flags.contains(Flags::BRANCH)
        || flags.contains(Flags::CALL)
        || flags.contains(Flags::INDIRECT_BRANCH);
    if marked && flow == Flow::Sequential && op != Opcode::NAL {
        seen.fail(name, insn, "LLVM marks a CTI, flow is sequential");
    }
    if flags.contains(Flags::DELAY_SLOT) != matches!(delay, DelaySlot::Always | DelaySlot::Likely) {
        seen.fail(
            name,
            insn,
            format_args!("delay slot {delay:?} against LLVM's flag"),
        );
    }
    if delay == DelaySlot::Forbidden
        && !matches!(flow, Flow::Branch { .. } | Flow::Jump { .. } | Flow::Return)
    {
        seen.fail(name, insn, format_args!("forbidden slot on {flow:?}"));
    }

    // Targets, against the raw bits. The text with branch addresses names
    // the target and no other address. (Where LLVM prints it wrong, the
    // oracle sweeps accept exactly LLVM's known errors.)
    let target = insn.branch_target();
    let printed = tokens(addresses, insn)
        .into_iter()
        .filter_map(|t| match t {
            Token::Address(a) => Some(a),
            _ => None,
        })
        .collect::<Vec<_>>();
    if printed != target.into_iter().collect::<Vec<_>>() {
        seen.fail(
            name,
            insn,
            format_args!("target {target:x?}, printed {printed:x?}"),
        );
    }
    match flow {
        Flow::Branch { .. }
        | Flow::Jump {
            indirect: false, ..
        } => {
            seen.branches.insert(op);
            match branch_oracle(insn) {
                Some(want) if target == Some(wrap(want, config.gp64)) => {}
                Some(want) => seen.fail(
                    name,
                    insn,
                    format_args!("target {target:x?}, manual {want:#x}"),
                ),
                None => seen.fail(name, insn, "no target family in the test"),
            }
        }
        Flow::Jump { indirect: true, .. } | Flow::Return => {
            if target.is_some() {
                seen.fail(name, insn, "register jump with a target");
            }
            if flow == Flow::Return && !reads.overlaps(Reg::RA) {
                seen.fail(name, insn, "return without reading $ra");
            }
        }
        Flow::Sequential
        | Flow::Trap { .. }
        | Flow::Syscall
        | Flow::Break
        | Flow::ExceptionReturn => {
            if target.is_some() {
                seen.fail(name, insn, format_args!("{flow:?} with a target"));
            }
        }
    }
    if insn.switches_isa_mode() != matches!(op, Opcode::JALX | Opcode::JALX_MM) {
        seen.fail(name, insn, "ISA mode switch");
    }

    // Linking writes `$ra` or the explicit link register; nothing else
    // writes `$ra` implicitly.
    let links = matches!(
        flow,
        Flow::Branch { link: true, .. } | Flow::Jump { link: true, .. }
    ) || op == Opcode::NAL;
    let explicit = op.implicit_writes().iter().all(|r| !r.overlaps(Reg::RA));
    if links && explicit && writes.iter().all(|r| r == Reg::ZERO || r == Reg::ZERO_64) {
        seen.fail(name, insn, "links without writing a register");
    }
    if !links && op.implicit_writes().iter().any(|r| r.overlaps(Reg::RA)) {
        seen.fail(name, insn, "writes $ra implicitly without linking");
    }

    // Memory: an access exactly when there is a memory operand (or a
    // PC-relative load), and its registers.
    let ops = insn.operands();
    let has_mem = ops.iter().any(|o| matches!(o, Operand::Mem { .. }));
    let pc_load = matches!(
        insn.mnemonic(),
        Mnemonic::Lwpc | Mnemonic::Lwupc | Mnemonic::Ldpc
    );
    match insn.memory_access() {
        Some(access) => {
            seen.accesses.insert(op);
            if !has_mem && !pc_load {
                seen.fail(name, insn, "access without a memory operand");
            }
            let list = ops.iter().find_map(|o| match o {
                Operand::RegList(l) => Some(l.len()),
                _ => None,
            });
            let want = match (list, insn.mnemonic()) {
                (Some(n), _) => n,
                (None, Mnemonic::Lwp | Mnemonic::Swp) => 2,
                (None, _) => 1,
            };
            if usize::from(access.count) != want {
                seen.fail(
                    name,
                    insn,
                    format_args!("count {} for {want} registers", access.count),
                );
            }
            // The transferred register: written by a load, read by a store.
            if let Some(Operand::Reg(r)) = ops.get(0) {
                let ok = match access.kind {
                    AccessKind::Load => writes.contains(r),
                    AccessKind::Store => reads.contains(r),
                    AccessKind::LoadStore => reads.contains(r),
                    AccessKind::Prefetch | AccessKind::Cache => true,
                };
                if !ok {
                    seen.fail(
                        name,
                        insn,
                        format_args!("{:?} does not move {r:?}", access.kind),
                    );
                }
            }
            if access.element.is_some() != (op.extension() == Extension::Msa) {
                seen.fail(name, insn, "MSA element on a non-MSA access");
            }
        }
        None => {
            if has_mem {
                seen.fail(name, insn, "memory operand without an access");
            }
        }
    }
    for o in ops.iter() {
        if let Operand::Mem { base, index, .. } = o
            && (!reads.contains(base) || index.is_some_and(|i| !reads.contains(i)))
        {
            seen.fail(name, insn, "address registers not read");
        }
    }

    // Logical operands name exactly the registers the text names.
    let printed: BTreeSet<Reg> = tokens(plain, insn)
        .into_iter()
        .filter_map(|t| match t {
            Token::Reg(r) => Some(r),
            _ => None,
        })
        .collect();
    let logical = operand_regs(insn);
    if printed != logical {
        seen.fail(
            name,
            insn,
            format_args!("text names {printed:?}, operands {logical:?}"),
        );
    }
    // Every operand register is read or written, but one that names a
    // register of another context, which the running one neither reads nor
    // writes: the manuals' syntax places it (`FORK rd, rs, rt`, `MFTR rd, rt`,
    // `MTTR rt, rd`, `RDPGPR rd, rt`, `WRPGPR rd, rt`).
    let at = elsewhere_index(op);
    let elsewhere = at.and_then(|n| match ops.get(n) {
        Some(Operand::Reg(r)) => Some(r),
        _ => None,
    });
    // The register is the running context's as well where another operand
    // names it (`mftr $5, $5`).
    let named_elsewhere_too: BTreeSet<Reg> = ops
        .iter()
        .enumerate()
        .filter(|&(i, _)| Some(i) != at)
        .filter_map(|(_, o)| match o {
            Operand::Reg(r) => Some(r),
            _ => None,
        })
        .collect();
    for r in &logical {
        let read_or_written = reads.contains(*r) || writes.contains(*r);
        if Some(*r) == elsewhere && !named_elsewhere_too.contains(r) {
            if read_or_written {
                seen.fail(
                    name,
                    insn,
                    format_args!("{r:?} of another context read or written"),
                );
            }
        } else if !read_or_written {
            seen.fail(name, insn, format_args!("{r:?} neither read nor written"));
        }
    }
    // The implicit registers are in the sets.
    for r in insn.implicit_reads() {
        if !reads.contains(*r) {
            seen.fail(name, insn, format_args!("implicit read {r:?} missing"));
        }
    }
    for r in insn.implicit_writes() {
        if !writes.contains(*r) {
            seen.fail(name, insn, format_args!("implicit write {r:?} missing"));
        }
    }
}

/// The logical operand of `op` that names a register of another context.
fn elsewhere_index(op: Opcode) -> Option<usize> {
    match op {
        Opcode::FORK | Opcode::WRPGPR | Opcode::WRPGPR_MM | Opcode::WRPGPR_MMR6 => Some(0),
        Opcode::MFTR | Opcode::MTTR | Opcode::RDPGPR | Opcode::RDPGPR_MM | Opcode::RDPGPR_MMR6 => {
            Some(1)
        }
        _ => None,
    }
}

/// A decoder for `triple`, `cpu`, `mattr`.
fn decoder(triple: &str, cpu: &str, mattr: &str) -> Decoder {
    Decoder::new(llvm_config::config(triple, cpu, mattr).unwrap()).unwrap()
}

/// Decodes the big-endian `word` (or halfword, when `half`) at `pc`.
fn at(d: &Decoder, word: u32, half: bool, pc: u64) -> Instruction {
    let bytes = word.to_be_bytes();
    let unit = if half { &bytes[2..] } else { &bytes[..] };
    d.decode(unit, pc).unwrap()
}

/// A decoder, a word, its opcode, and the registers it reads and writes.
type ContextCase<'a> = (&'a Decoder, u32, Opcode, &'a [&'a str], &'a [&'a str]);

/// **A register of another context is neither read nor written.** MD00378:
/// `fork rd, rs, rt` reads `rs` and `rt` and sets `rd` of the thread context
/// it starts; `mftr rd, rt, ...` reads `rt` of the target thread context into
/// `rd`; `mttr rt, rd, ...` writes `rt` to `rd` of it. MD00087: `rdpgpr rd,
/// rt` reads `rt` of the previous shadow register set, `wrpgpr rd, rt` writes
/// `rd` of it. LLVM lists `fork`'s `rs` and `rd` as written, and each other
/// one's register of the other context as the running one's.
#[test]
fn registers_of_another_context_are_neither_read_nor_written() {
    let mt = decoder("mips", "mips32r2", "+mt");
    let mm6 = decoder("mips", "mips32r6", "+micromips");
    // The supplement decodes the standard encodings and the microMIPS ones
    // before Release 6, which LLVM lacks.
    let supplemented = |mattr: &str| {
        Decoder::new(
            llvm_config::config("mips", "mips32r2", mattr)
                .unwrap()
                .with_supplement(true),
        )
        .unwrap()
    };
    let r2 = supplemented("");
    let mm2 = supplemented("+micromips");
    let names = |set: RegSet| set.iter().map(Reg::name).collect::<Vec<_>>();
    // (decoder, word, opcode, reads, writes)
    let cases: &[ContextCase<'_>] = &[
        // fork $2, $4, $5
        (&mt, 0x7c85_1008, Opcode::FORK, &["A0", "A1"], &[]),
        // mftr $3, $5, 1, 3, 0
        (&mt, 0x4105_1823, Opcode::MFTR, &[], &["V1"]),
        // mttr $5, $3, 1, 3, 0
        (&mt, 0x4185_1823, Opcode::MTTR, &["A1"], &[]),
        // rdpgpr $3, $5
        (&mm6, 0x0065_e17c, Opcode::RDPGPR_MMR6, &[], &["V1"]),
        // wrpgpr $3, $5
        (&mm6, 0x0065_f17c, Opcode::WRPGPR_MMR6, &["A1"], &[]),
        // rdpgpr $3, $5, the standard encoding the supplement decodes
        (&r2, 0x4145_1800, Opcode::RDPGPR, &[], &["V1"]),
        // wrpgpr $3, $5
        (&r2, 0x41c5_1800, Opcode::WRPGPR, &["A1"], &[]),
        // rdpgpr $3, $5, the microMIPS encoding before Release 6
        (&mm2, 0x0065_e17c, Opcode::RDPGPR_MM, &[], &["V1"]),
        // wrpgpr $3, $5
        (&mm2, 0x0065_f17c, Opcode::WRPGPR_MM, &["A1"], &[]),
    ];
    for &(d, word, opcode, reads, writes) in cases {
        let insn = at(d, word, false, 0x1000);
        assert_eq!(insn.opcode(), opcode, "{word:#010x}");
        assert_eq!(names(insn.reads()), reads, "{opcode:?} reads");
        assert_eq!(names(insn.writes()), writes, "{opcode:?} writes");
    }
}

#[test]
fn branch_targets_at_the_edges() {
    let m32 = decoder("mips", "mips32r2", "");
    let m64 = decoder("mips64", "mips64r2", "");
    let r6 = decoder("mips", "mips32r6", "");
    let mm = decoder("mips", "mips32r2", "+micromips");
    let mm6 = decoder("mips", "mips32r6", "+micromips");
    // (decoder, unit, half, opcode, pc, target)
    let cases: &[(&Decoder, u32, bool, Opcode, u64, u64)] = &[
        // beq $1, $2: the largest offsets each way.
        (
            &m32,
            0x1022_7fff,
            false,
            Opcode::BEQ,
            0x1000,
            0x1000 + 4 + 0x1fffc,
        ),
        (
            &m32,
            0x1022_8000,
            false,
            Opcode::BEQ,
            0x40000,
            0x40000 + 4 - 0x20000,
        ),
        // Wraps at 2^32 without 64-bit GPRs, at 2^64 with them.
        (&m32, 0x1022_7fff, false, Opcode::BEQ, 0xffff_fff0, 0x1fff0),
        (&m32, 0x1022_8000, false, Opcode::BEQ, 0x10, 0xfffe_0014),
        (
            &m64,
            0x1022_7fff,
            false,
            Opcode::BEQ,
            0xffff_ffff_ffff_fff0,
            0x1fff0,
        ),
        (
            &m64,
            0x1022_8000,
            false,
            Opcode::BEQ,
            0x10,
            0xffff_ffff_fffe_0014,
        ),
        (
            &m64,
            0x1022_7fff,
            false,
            Opcode::BEQ,
            0xffff_fff0,
            0x1_0001_fff0,
        ),
        // bc: 26-bit word offsets.
        (
            &r6,
            0xc9ff_ffff,
            false,
            Opcode::BC,
            0x1000_0000,
            0x1000_0004 + 0x7ff_fffc,
        ),
        (
            &r6,
            0xca00_0000,
            false,
            Opcode::BC,
            0x1000_0000,
            0x1000_0004 - 0x800_0000,
        ),
        // microMIPS 16-bit: after the 16-bit branch.
        (&mm, 0xcdff, true, Opcode::B16_MM, 0x1000, 0x1002 + 0x3fe),
        (&mm, 0xce00, true, Opcode::B16_MM, 0x1000, 0x1002 - 0x400),
        (&mm, 0x8d3f, true, Opcode::BEQZ16_MM, 0x1000, 0x1002 + 0x7e),
        (&mm, 0x8d40, true, Opcode::BEQZ16_MM, 0x1000, 0x1002 - 0x80),
        // microMIPS beq: halfword offsets after the 32-bit branch.
        (
            &mm,
            0x9443_7fff,
            false,
            Opcode::BEQ_MM,
            0x1000,
            0x1004 + 0xfffe,
        ),
        // microMIPS Release 6 bc: halfword offsets, 26 bits.
        (
            &mm6,
            0x95ff_ffff,
            false,
            Opcode::BC_MMR6,
            0x1000_0000,
            0x1000_0004 + 0x3ff_fffe,
        ),
        (
            &mm6,
            0x9600_0000,
            false,
            Opcode::BC_MMR6,
            0x1000_0000,
            0x1000_0004 - 0x400_0000,
        ),
        (
            &mm6,
            0xcdff,
            true,
            Opcode::BC16_MMR6,
            0x1000,
            0x1002 + 0x3fe,
        ),
        // Region jumps: the delay slot decides the region.
        (
            &m32,
            0x0bff_ffff,
            false,
            Opcode::J,
            0x0fff_fff8,
            0x0fff_fffc,
        ),
        (
            &m32,
            0x0800_0000,
            false,
            Opcode::J,
            0x0fff_fffc,
            0x1000_0000,
        ),
        (
            &m32,
            0x0c00_0001,
            false,
            Opcode::JAL,
            0xffff_fff0,
            0xf000_0004,
        ),
        (
            &m64,
            0x0800_0001,
            false,
            Opcode::J,
            0xffff_ffff_8000_0000,
            0xffff_ffff_8000_0004,
        ),
        (&m32, 0x7400_0004, false, Opcode::JALX, 0x0040_0000, 0x10),
        (
            &mm,
            0xd400_0001,
            false,
            Opcode::J_MM,
            0x07ff_fffc,
            0x0800_0002,
        ),
        (&mm, 0xf7ff_ffff, false, Opcode::JAL_MM, 0x0, 0x07ff_fffe),
        (
            &mm,
            0xf000_0001,
            false,
            Opcode::JALX_MM,
            0x0fff_fffc,
            0x1000_0004,
        ),
    ];
    for &(d, unit, half, opcode, pc, target) in cases {
        let insn = at(d, unit, half, pc);
        assert_eq!(insn.opcode(), opcode, "{unit:#x}");
        assert_eq!(insn.branch_target(), Some(target), "{opcode:?} at {pc:#x}");
        assert_eq!(
            insn.operands().iter().find_map(|o| match o {
                Operand::Target(t) => Some(t),
                _ => None,
            }),
            Some(target)
        );
        let gp64 = ptr::eq(d, &m64);
        assert_eq!(oracle_or_panic(&insn, gp64), target, "{opcode:?} oracle");
    }
}

/// The test oracle, cut to the address width.
fn oracle_or_panic(insn: &Instruction, gp64: bool) -> u64 {
    wrap(branch_oracle(insn).unwrap(), gp64)
}

#[test]
fn flow_follows_the_operands() {
    let m32 = decoder("mips", "mips32r2", "");
    let r6 = decoder("mips", "mips32r6", "");
    let mm = decoder("mips", "mips32r2", "+micromips");
    let mm6 = decoder("mips", "mips32r6", "+micromips");
    let cases: &[(&Decoder, u32, bool, Opcode, Flow)] = &[
        // beq $1, $2 / beq $3, $3 / beq $0, $0.
        (
            &m32,
            0x1022_0004,
            false,
            Opcode::BEQ,
            Flow::Branch {
                conditional: true,
                link: false,
            },
        ),
        (
            &m32,
            0x1063_0004,
            false,
            Opcode::BEQ,
            Flow::Branch {
                conditional: false,
                link: false,
            },
        ),
        (
            &m32,
            0x1000_0004,
            false,
            Opcode::BEQ,
            Flow::Branch {
                conditional: false,
                link: false,
            },
        ),
        // bne $3, $3 never branches, but its encoding has a condition.
        (
            &m32,
            0x1463_0004,
            false,
            Opcode::BNE,
            Flow::Branch {
                conditional: true,
                link: false,
            },
        ),
        // bgez $0 (b), bgez $3, bgezal $0 (bal), blez $0.
        (
            &m32,
            0x0401_0004,
            false,
            Opcode::BGEZ,
            Flow::Branch {
                conditional: false,
                link: false,
            },
        ),
        (
            &m32,
            0x0461_0004,
            false,
            Opcode::BGEZ,
            Flow::Branch {
                conditional: true,
                link: false,
            },
        ),
        (
            &m32,
            0x0411_0004,
            false,
            Opcode::BGEZAL,
            Flow::Branch {
                conditional: false,
                link: true,
            },
        ),
        (
            &m32,
            0x0471_0004,
            false,
            Opcode::BGEZAL,
            Flow::Branch {
                conditional: true,
                link: true,
            },
        ),
        (
            &m32,
            0x1800_0004,
            false,
            Opcode::BLEZ,
            Flow::Branch {
                conditional: false,
                link: false,
            },
        ),
        (
            &m32,
            0x0410_0004,
            false,
            Opcode::BLTZAL,
            Flow::Branch {
                conditional: true,
                link: true,
            },
        ),
        // j, jal, jr $ra, jr $3, jalr $ra, $3, jalr $zero, $ra.
        (
            &m32,
            0x0800_0004,
            false,
            Opcode::J,
            Flow::Jump {
                indirect: false,
                link: false,
            },
        ),
        (
            &m32,
            0x0c00_0004,
            false,
            Opcode::JAL,
            Flow::Jump {
                indirect: false,
                link: true,
            },
        ),
        (&m32, 0x03e0_0008, false, Opcode::JR, Flow::Return),
        (
            &m32,
            0x0060_0008,
            false,
            Opcode::JR,
            Flow::Jump {
                indirect: true,
                link: false,
            },
        ),
        (
            &m32,
            0x0060_f809,
            false,
            Opcode::JALR,
            Flow::Jump {
                indirect: true,
                link: true,
            },
        ),
        (&m32, 0x03e0_0009, false, Opcode::JALR, Flow::Return),
        // Release 6: jr is `jalr $zero`; jic $ra, 0 returns, jic $ra, 8
        // does not; jialc links.
        (&r6, 0x03e0_0009, false, Opcode::JALR, Flow::Return),
        (&r6, 0xd81f_0000, false, Opcode::JIC, Flow::Return),
        (
            &r6,
            0xd81f_0008,
            false,
            Opcode::JIC,
            Flow::Jump {
                indirect: true,
                link: false,
            },
        ),
        (
            &r6,
            0xf803_0000,
            false,
            Opcode::JIALC,
            Flow::Jump {
                indirect: true,
                link: true,
            },
        ),
        (
            &r6,
            0xe800_0004,
            false,
            Opcode::BALC,
            Flow::Branch {
                conditional: false,
                link: true,
            },
        ),
        // Traps and calls.
        (
            &m32,
            0x0063_0034,
            false,
            Opcode::TEQ,
            Flow::Trap { conditional: false },
        ),
        (
            &m32,
            0x0064_0034,
            false,
            Opcode::TEQ,
            Flow::Trap { conditional: true },
        ),
        (
            &m32,
            0x0063_0036,
            false,
            Opcode::TNE,
            Flow::Trap { conditional: true },
        ),
        (&m32, 0x0000_000c, false, Opcode::SYSCALL, Flow::Syscall),
        (&m32, 0x0000_000d, false, Opcode::BREAK, Flow::Break),
        (
            &m32,
            0x4200_0018,
            false,
            Opcode::ERET,
            Flow::ExceptionReturn,
        ),
        (&m32, 0x4200_0020, false, Opcode::WAIT, Flow::Sequential),
        // microMIPS: jrc $ra, jraddiusp, jalr16 $3.
        (&mm, 0x45bf, true, Opcode::JRC16_MM, Flow::Return),
        (&mm, 0x4703, true, Opcode::JRADDIUSP, Flow::Return),
        (
            &mm,
            0x45c3,
            true,
            Opcode::JALR16_MM,
            Flow::Jump {
                indirect: true,
                link: true,
            },
        ),
        // microMIPS R6: jrc16 $ra.
        (&mm6, 0x47e3, true, Opcode::JRC16_MMR6, Flow::Return),
    ];
    for &(d, unit, half, opcode, flow) in cases {
        let insn = at(d, unit, half, 0x1000);
        assert_eq!(insn.opcode(), opcode, "{unit:#x}");
        assert_eq!(insn.flow(), flow, "{opcode:?} {unit:#x}");
    }
}

#[test]
fn delay_slots_by_family() {
    let m32 = decoder("mips", "mips32r2", "");
    let r6 = decoder("mips", "mips32r6", "");
    assert_eq!(
        at(&m32, 0x1022_0004, false, 0).delay_slot(),
        DelaySlot::Always
    );
    assert_eq!(
        at(&m32, 0x5022_0004, false, 0).delay_slot(),
        DelaySlot::Likely
    );
    // beqzc $3 has a forbidden slot; bc, unconditional, has none.
    assert_eq!(
        at(&r6, 0xd860_0004, false, 0).delay_slot(),
        DelaySlot::Forbidden
    );
    assert_eq!(at(&r6, 0xc800_0004, false, 0).delay_slot(), DelaySlot::None);
    assert_eq!(
        at(&m32, 0x0000_0000, false, 0).delay_slot(),
        DelaySlot::None
    );
    // Every branch-likely opcode is `Likely`, and nothing else: LLVM's, and
    // the supplement's BC2FL and BC2TL (Vol. II-A, nd = 1).
    let likely: BTreeSet<Opcode> = Opcode::ALL
        .into_iter()
        .filter(|o| o.delay_slot() == DelaySlot::Likely)
        .collect();
    let names: BTreeSet<&str> = likely.iter().map(|o| o.name()).collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "BC1FL", "BC1TL", "BC2FL", "BC2TL", "BEQL", "BGEZALL", "BGEZL", "BGTZL", "BLEZL",
            "BLTZALL", "BLTZL", "BNEL"
        ])
    );
}

#[test]
fn memory_accesses_by_family() {
    let m32 = decoder("mips", "mips32r2", "");
    let m64 = decoder("mips64", "mips64r2", "");
    let mm = decoder("mips", "mips32r2", "+micromips");
    let r6 = decoder("mips", "mips32r6", "");
    let msa = decoder("mips", "mips32r5", "+msa,+fp64");
    let eva = decoder("mips", "mips32r2", "+eva");
    let oct = decoder("mips64", "octeon+", "");
    use AccessKind::{Load, LoadStore, Store};
    // (decoder, word, half, kind, width, signed, count, element, user)
    type Case<'a> = (
        &'a Decoder,
        u32,
        bool,
        AccessKind,
        u8,
        bool,
        u8,
        Option<u8>,
        bool,
    );
    let cases: &[Case<'_>] = &[
        (&m32, 0x8c62_0008, false, Load, 4, true, 1, None, false), // lw
        (&m32, 0x9062_0008, false, Load, 1, false, 1, None, false), // lbu
        (&m32, 0x8462_0008, false, Load, 2, true, 1, None, false), // lh
        (&m32, 0xac62_0008, false, Store, 4, false, 1, None, false), // sw
        (&m32, 0x8862_0008, false, Load, 4, true, 1, None, false), // lwl
        (&m32, 0xc062_0000, false, Load, 4, true, 1, None, false), // ll
        (&m32, 0xe062_0000, false, Store, 4, false, 1, None, false), // sc
        (&m64, 0xdc62_0008, false, Load, 8, false, 1, None, false), // ld
        (&m64, 0x9c62_0008, false, Load, 4, false, 1, None, false), // lwu
        (&m32, 0xc462_0008, false, Load, 4, false, 1, None, false), // lwc1
        (&r6, 0xec48_0001, false, Load, 4, true, 1, None, false),  // lwpc
        (&eva, 0x7c62_002f, false, Load, 4, true, 1, None, true),  // lwe
        (&msa, 0x7801_1022, false, Load, 16, false, 1, Some(4), false), // ld.w
        (
            &oct,
            0x7062_0018,
            false,
            LoadStore,
            4,
            false,
            1,
            None,
            false,
        ), // saa
        (&mm, 0x2061_5000, false, Load, 4, true, 3, None, false),  // lwm32 $16-$18
        (&mm, 0x2040_1000, false, Load, 4, true, 2, None, false),  // lwp
    ];
    for &(d, unit, half, kind, width, signed, count, element, user) in cases {
        let insn = at(d, unit, half, 0);
        let a = insn
            .memory_access()
            .unwrap_or_else(|| panic!("{:?}", insn.opcode()));
        assert_eq!(
            (a.kind, a.width, a.signed, a.count, a.element, a.user),
            (kind, width, signed, count, element, user),
            "{:?}",
            insn.opcode()
        );
    }
    let lwl = at(&m32, 0x8862_0008, false, 0).memory_access().unwrap();
    assert_eq!(lwl.alignment, dismips::Alignment::Left);
    let sc = at(&m32, 0xe062_0000, false, 0).memory_access().unwrap();
    assert_eq!(sc.atomic, dismips::Atomicity::StoreConditional);
    assert!(at(&m32, 0x0062_0821, false, 0).memory_access().is_none()); // addu
}

/// A register set from a list.
fn set(regs: &[Reg]) -> RegSet {
    regs.iter().copied().collect()
}

#[test]
fn reads_and_writes_by_family() {
    let m32 = decoder("mips", "mips32r2", "");
    let mm = decoder("mips", "mips32r2", "+micromips");
    let dsp = decoder("mips", "mips32r2", "+dsp");
    /// (decoder, unit, half, opcode, reads, writes)
    type Case<'a> = (&'a Decoder, u32, bool, Opcode, &'a [Reg], &'a [Reg]);
    let cases: &[Case<'_>] = &[
        // addu $1, $3, $2
        (
            &m32,
            0x0062_0821,
            false,
            Opcode::ADDu,
            &[Reg::V1, Reg::V0],
            &[Reg::AT],
        ),
        // lw $2, 8($3)
        (&m32, 0x8c62_0008, false, Opcode::LW, &[Reg::V1], &[Reg::V0]),
        // lwl $2, 8($3): merges into $2.
        (
            &m32,
            0x8862_0008,
            false,
            Opcode::LWL,
            &[Reg::V1, Reg::V0],
            &[Reg::V0],
        ),
        // sw $2, 8($3)
        (
            &m32,
            0xac62_0008,
            false,
            Opcode::SW,
            &[Reg::V1, Reg::V0],
            &[],
        ),
        // sc $2, 0($3): reads the value, writes the flag.
        (
            &m32,
            0xe062_0000,
            false,
            Opcode::SC,
            &[Reg::V1, Reg::V0],
            &[Reg::V0],
        ),
        // mult $3, $2 / mfhi $1 / madd $3, $2
        (
            &m32,
            0x0062_0018,
            false,
            Opcode::MULT,
            &[Reg::V1, Reg::V0],
            &[Reg::HI0, Reg::LO0],
        ),
        (
            &m32,
            0x0000_0810,
            false,
            Opcode::MFHI,
            &[Reg::AC0],
            &[Reg::AT],
        ),
        (
            &m32,
            0x7062_0000,
            false,
            Opcode::MADD,
            &[Reg::V1, Reg::V0, Reg::HI0, Reg::LO0],
            &[Reg::HI0, Reg::LO0],
        ),
        // jal / jalr $3 / jr $ra
        (&m32, 0x0c00_0004, false, Opcode::JAL, &[], &[Reg::RA]),
        (
            &m32,
            0x0060_f809,
            false,
            Opcode::JALR,
            &[Reg::V1],
            &[Reg::RA],
        ),
        (&m32, 0x03e0_0008, false, Opcode::JR, &[Reg::RA], &[]),
        // microMIPS: addiusp, jraddiusp, lwm32 $16-$18, 0($1).
        (
            &mm,
            0x4c05,
            true,
            Opcode::ADDIUSP_MM,
            &[Reg::SP],
            &[Reg::SP],
        ),
        (
            &mm,
            0x4703,
            true,
            Opcode::JRADDIUSP,
            &[Reg::RA, Reg::SP],
            &[Reg::SP],
        ),
        (
            &mm,
            0x2061_5000,
            false,
            Opcode::LWM32_MM,
            &[Reg::AT],
            &[Reg::S0, Reg::S1, Reg::S2],
        ),
        (
            &mm,
            0x2061_d000,
            false,
            Opcode::SWM32_MM,
            &[Reg::AT, Reg::S0, Reg::S1, Reg::S2],
            &[],
        ),
        // DSP: wrdsp $3 writes DSPControl; rddsp $3 reads it.
        (
            &dsp,
            0x7c7f_fcf8,
            false,
            Opcode::WRDSP,
            &[Reg::V1],
            &[
                Reg::DSPPos,
                Reg::DSPSCount,
                Reg::DSPCarry,
                Reg::DSPOutFlag,
                Reg::DSPCCond,
                Reg::DSPEFI,
            ],
        ),
    ];
    for &(d, unit, half, opcode, reads, writes) in cases {
        let insn = at(d, unit, half, 0x1000);
        assert_eq!(insn.opcode(), opcode, "{unit:#x}");
        assert_eq!(insn.reads(), set(reads), "{opcode:?} reads");
        assert_eq!(insn.writes(), set(writes), "{opcode:?} writes");
    }
}

#[test]
fn operands_group_memory_and_resolve_values() {
    let m32 = decoder("mips", "mips32r2", "");
    let r6 = decoder("mips", "mips32r6", "");
    let mm = decoder("mips", "mips32r2", "+micromips");
    let mem = |base, offset| Operand::Mem {
        base,
        index: None,
        offset,
    };
    let cases: &[(&Decoder, u32, bool, u64, &[Operand])] = &[
        (
            &m32,
            0x8fa2_fff8,
            false,
            0,
            &[Operand::Reg(Reg::V0), mem(Reg::SP, -8)],
        ),
        // lwxc1 $f0, $2($3)
        (
            &m32,
            0x4c62_0000,
            false,
            0,
            &[
                Operand::Reg(Reg::F0),
                Operand::Mem {
                    base: Reg::V1,
                    index: Some(Reg::V0),
                    offset: 0,
                },
            ],
        ),
        // beq $1, $2 at 0x1000
        (
            &m32,
            0x1022_0004,
            false,
            0x1000,
            &[
                Operand::Reg(Reg::AT),
                Operand::Reg(Reg::V0),
                Operand::Target(0x1014),
            ],
        ),
        // addiupc $4, 100 / auipc $3, -1 / aluipc $3, 56 / lwpc $2, 268 at
        // 0x1004
        (
            &r6,
            0xec80_0019,
            false,
            0x1004,
            &[Operand::Reg(Reg::A0), Operand::Target(0x1068)],
        ),
        (
            &r6,
            0xec7e_ffff,
            false,
            0x1004,
            &[Operand::Reg(Reg::V1), Operand::Target(0xffff_1004)],
        ),
        (
            &r6,
            0xec7f_0038,
            false,
            0x1_0004,
            &[Operand::Reg(Reg::V1), Operand::Target(0x39_0000)],
        ),
        (
            &r6,
            0xec48_0043,
            false,
            0x1004,
            &[Operand::Reg(Reg::V0), Operand::Target(0x1110)],
        ),
        // microMIPS lw $2, 8($sp) (lwsp)
        (
            &mm,
            0x4842,
            true,
            0,
            &[Operand::Reg(Reg::V0), mem(Reg::SP, 8)],
        ),
    ];
    for &(d, unit, half, pc, want) in cases {
        let insn = at(d, unit, half, pc);
        assert_eq!(insn.operands().as_slice(), want, "{:?}", insn.opcode());
    }
    // lwm32 $16-$18, 0($1)
    let lwm = at(&mm, 0x2061_5000, false, 0);
    match lwm.operands().as_slice() {
        [Operand::RegList(list), m] => {
            assert_eq!(list.as_slice(), &[Reg::S0, Reg::S1, Reg::S2]);
            assert_eq!(*m, mem(Reg::AT, 0));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn facets_agree_with_the_mnemonic_text() {
    let mut failures = Vec::new();
    for op in Opcode::ALL {
        let text = op.mnemonic().to_string();
        let parts: Vec<&str> = text.split('.').collect();
        let suffix = |f: dismips::FpFormat| format!("{f:?}").to_ascii_lowercase();
        if let Some(f) = op.fp_format()
            && parts.last() != Some(&suffix(f).as_str())
        {
            failures.push(format!("{op:?} {text}: fp_format {f:?}"));
        }
        if let Some((to, from)) = op.cvt_formats()
            && (parts.len() != 3 || parts[1] != suffix(to) || op.fp_format() != Some(from))
        {
            failures.push(format!("{op:?} {text}: cvt {to:?} {from:?}"));
        }
        let fp_compare =
            (text.starts_with("c.") || text.starts_with("cmp.")) && op.fp_format().is_some();
        if fp_compare != op.fp_condition().is_some() {
            failures.push(format!(
                "{op:?} {text}: fp_condition {:?}",
                op.fp_condition()
            ));
        }
        if let Some(c) = op.fp_condition()
            && parts.get(1).map(|p| p.to_ascii_lowercase())
                != Some(format!("{c:?}").to_ascii_lowercase())
        {
            failures.push(format!("{op:?} {text}: condition {c:?}"));
        }
        if op.msa_format().is_some() != (op.extension() == Extension::Msa && parts.len() > 1) {
            failures.push(format!("{op:?} {text}: msa_format {:?}", op.msa_format()));
        }
        let dsp = matches!(
            op.extension(),
            Extension::Dsp | Extension::DspR2 | Extension::DspR3
        );
        if op.dsp_format().is_some() && !dsp {
            failures.push(format!("{op:?} {text}: dsp_format outside DSP"));
        }
        if let Some(f) = op.dsp_format()
            && !parts
                .iter()
                .skip(1)
                .any(|p| *p == format!("{f:?}").to_ascii_lowercase())
        {
            failures.push(format!("{op:?} {text}: dsp_format {f:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        Opcode::C_EQ_S.fp_condition(),
        Some(dismips::FpCondition::Eq)
    );
    assert_eq!(
        Opcode::CMP_SULT_D.fp_condition(),
        Some(dismips::FpCondition::Sult)
    );
    assert_eq!(
        Opcode::CVT_D32_S.cvt_formats(),
        Some((dismips::FpFormat::D, dismips::FpFormat::S))
    );
    assert_eq!(Opcode::ADDV_B.msa_format(), Some(dismips::MsaFormat::B));
    assert_eq!(
        Opcode::PRECRQ_QB_PH.dsp_format(),
        Some(dismips::DspFormat::Qb)
    );
    assert_eq!(Opcode::ADDU_QB.extension(), Extension::Dsp);
    assert_eq!(Opcode::SAA.extension(), Extension::CnMipsP);
}

#[test]
fn register_overlaps_are_symmetric_and_follow_sub_registers() {
    for a in Reg::ALL {
        assert!(a.overlaps(a));
        for s in a.sub_regs() {
            assert!(
                a.contains(*s) && a.overlaps(*s) && s.overlaps(a),
                "{a:?} {s:?}"
            );
        }
    }
    let mut pairs = BTreeMap::new();
    for a in Reg::ALL {
        for b in Reg::ALL {
            let ab = a.overlaps(b);
            assert_eq!(ab, b.overlaps(a), "{a:?} {b:?}");
            if ab && a != b {
                *pairs.entry(a).or_insert(0) += 1;
            }
        }
    }
    assert!(Reg::A0_64.overlaps(Reg::A0));
    assert!(Reg::D0.overlaps(Reg::F1));
    assert!(Reg::W0.overlaps(Reg::F0));
    assert!(Reg::AC0.overlaps(Reg::HI0));
    assert!(Reg::DSPOutFlag.overlaps(Reg::DSPOutFlag20));
    assert!(!Reg::A0.overlaps(Reg::A1));
    assert!(!Reg::F0.overlaps(Reg::F2));
    assert!(!Reg::D0.overlaps(Reg::F2));
    assert!(!pairs.is_empty());
    assert_eq!(Reg::A0.to_string(), "$4");
    assert_eq!(Reg::F0.to_string(), "$f0");
}

#[test]
fn reg_set_round_trips_every_register() {
    let all: RegSet = Reg::ALL.into_iter().collect();
    assert_eq!(all.len(), Reg::COUNT);
    assert_eq!(all.iter().collect::<Vec<_>>().len(), Reg::COUNT);
    for r in Reg::ALL {
        assert!(all.contains(r));
        let mut one = RegSet::new();
        assert!(one.is_empty());
        one.insert(r);
        assert_eq!(one.iter().collect::<Vec<_>>(), [r]);
        one.remove(r);
        assert!(one.is_empty());
    }
}

#[test]
fn collections_iterate_by_reference() {
    let decoder = Decoder::new(dismips::Config::new(
        dismips::Isa::Mips32R2,
        dismips::Endian::Big,
    ))
    .unwrap();
    // addu $3, $4, $5
    let insn = decoder.decode(&0x0085_1821_u32.to_be_bytes(), 0).unwrap();
    let ops = insn.operands();
    let by_ref: Vec<Operand> = (&ops).into_iter().collect();
    assert_eq!(by_ref, ops.iter().collect::<Vec<_>>());
    let reads = insn.reads();
    let by_ref: Vec<Reg> = (&reads).into_iter().collect();
    assert_eq!(by_ref, vec![Reg::A0, Reg::A1]);
    assert_eq!(by_ref, reads.into_iter().collect::<Vec<_>>());
    // lwm32 $16, $17, $18, 0($1) (microMIPS)
    let mm = Decoder::new(
        dismips::Config::new(dismips::Isa::Mips32R2, dismips::Endian::Big)
            .with_encoding(dismips::Encoding::MicroMips),
    )
    .unwrap();
    let insn = mm.decode(&0x2061_5000_u32.to_be_bytes(), 0).unwrap();
    let Some(Operand::RegList(list)) = insn.operands().get(0) else {
        panic!("{:?}", insn.operands());
    };
    assert_eq!((&list).into_iter().collect::<Vec<_>>(), list.as_slice());
    assert_eq!(list.iter().collect::<Vec<_>>(), [Reg::S0, Reg::S1, Reg::S2]);
}
