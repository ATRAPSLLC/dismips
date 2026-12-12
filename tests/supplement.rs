//! The supplement: the architected encodings LLVM's MIPS target lacks or
//! reads as another instruction, each built here from the fields of its
//! manual page (MIPS64 Vol. II-A rev. 5.04 and 6.06, microMIPS32 Vol. II-B
//! rev. 5.04 and 6.05) rather than from `gen/supplement.json`.
//!
//! For every instruction: it decodes where its page says it exists and not
//! elsewhere, its operands, text and semantics are the page's, and with the
//! supplement off the decoder is LLVM's again (the word is refused, or read
//! as LLVM reads it). `dismips-sweep supplement` holds the whole word space
//! to the claim that nothing else changes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_docs_in_private_items
)]

use dismips::{
    AccessKind, Ase, Ases, Atomicity, Config, Decoder, DelaySlot, Encoding, Endian, Flow,
    FormatOptions, Instruction, Isa, McOperand, Opcode, Reg, RegClass,
};

const ADDRESS: u64 = 0x40_0000;

/// A decoder for `isa` with EVA, in `encoding`, with the supplement on or
/// off.
fn decoder(isa: Isa, encoding: Encoding, supplement: bool) -> Decoder {
    Decoder::new(
        Config::new(isa, Endian::Big)
            .with_ases(Ases::NONE.with(Ase::Eva))
            .with_encoding(encoding)
            .with_supplement(supplement),
    )
    .unwrap()
}

/// `word` decoded big-endian at [`ADDRESS`].
fn decode(decoder: &Decoder, word: u32) -> Option<Instruction> {
    decoder.decode(&word.to_be_bytes(), ADDRESS).ok()
}

/// `insn` as text, without aliases' choices hidden: LLVM's text.
fn text(decoder: &Decoder, insn: &Instruction) -> String {
    decoder
        .formatter(FormatOptions::new())
        .display(insn)
        .to_string()
        .replace('\t', " ")
}

const PRE_R6: [Isa; 6] = [
    Isa::Mips2,
    Isa::Mips4,
    Isa::Mips32,
    Isa::Mips32R2,
    Isa::Mips64R2,
    Isa::Mips64R5,
];
const R6: [Isa; 2] = [Isa::Mips32R6, Isa::Mips64R6];

// --- COP2 condition branches ------------------------------------------------

/// `COP2 BC cc nd tf offset` (MIPS64 Vol. II-A rev. 5.04, BC2F ... BC2TL).
fn bc2(cc: u32, nd: u32, tf: u32, offset: u16) -> u32 {
    0x12 << 26 | 0x08 << 21 | cc << 18 | nd << 17 | tf << 16 | u32::from(offset)
}

#[test]
fn bc2_branches_decode_before_release_6() {
    let forms = [
        (0, 0, Opcode::BC2F, "bc2f", DelaySlot::Always),
        (1, 0, Opcode::BC2FL, "bc2fl", DelaySlot::Likely),
        (0, 1, Opcode::BC2T, "bc2t", DelaySlot::Always),
        (1, 1, Opcode::BC2TL, "bc2tl", DelaySlot::Likely),
    ];
    for isa in PRE_R6 {
        let d = decoder(isa, Encoding::Standard, true);
        for (nd, tf, opcode, mnemonic, delay) in forms {
            for (cc, offset) in [(0u32, 4u16), (5, 0xfffe)] {
                let word = bc2(cc, nd, tf, offset);
                let insn = decode(&d, word).unwrap_or_else(|| panic!("{isa:?} {word:#x}"));
                assert_eq!(insn.opcode(), opcode, "{isa:?} {word:#x}");
                assert_eq!(
                    insn.flow(),
                    Flow::Branch {
                        conditional: true,
                        link: false
                    }
                );
                assert_eq!(insn.delay_slot(), delay);
                // The address after the branch plus the offset in words.
                let target = ADDRESS
                    .wrapping_add(4)
                    .wrapping_add_signed(i64::from(offset.cast_signed()) * 4);
                assert_eq!(insn.branch_target(), Some(target), "{isa:?} {word:#x}");
                assert_eq!(
                    insn.mc_operands().as_slice()[0],
                    McOperand::Imm(i64::from(cc))
                );
                // Condition code 0 is implied; GNU spells the others `$ccN`.
                let rel = i64::from(offset.cast_signed()) * 4 + 4;
                let expected = if cc == 0 {
                    format!("{mnemonic} {rel}")
                } else {
                    format!("{mnemonic} $cc{cc}, {rel}")
                };
                assert_eq!(text(&d, &insn), expected);
            }
        }
    }
}

#[test]
fn bc2_likely_needs_mips_ii_and_no_bc2_exists_in_release_6() {
    let d = decoder(Isa::Mips1, Encoding::Standard, true);
    assert_eq!(decode(&d, bc2(0, 0, 0, 4)).unwrap().opcode(), Opcode::BC2F);
    assert_eq!(decode(&d, bc2(0, 0, 1, 4)).unwrap().opcode(), Opcode::BC2T);
    assert!(decode(&d, bc2(0, 1, 0, 4)).is_none(), "bc2fl is MIPS II");
    assert!(decode(&d, bc2(0, 1, 1, 4)).is_none(), "bc2tl is MIPS II");
    for isa in R6 {
        let d = decoder(isa, Encoding::Standard, true);
        for (nd, tf) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
            assert!(decode(&d, bc2(0, nd, tf, 4)).is_none(), "{isa:?}");
        }
    }
}

// --- COP2 -------------------------------------------------------------------

#[test]
fn cop2_operations_decode_in_every_release() {
    for isa in PRE_R6.into_iter().chain(R6).chain([Isa::Mips1]) {
        let d = decoder(isa, Encoding::Standard, true);
        for cofun in [0, 0x123, 0x1ff_ffff] {
            // COP2 CO cofun (Vol. II-A, COP2).
            let word = 0x12 << 26 | 1 << 25 | cofun;
            let insn = decode(&d, word).unwrap_or_else(|| panic!("{isa:?} {word:#x}"));
            assert_eq!(insn.opcode(), Opcode::COP2);
            assert_eq!(insn.flow(), Flow::Sequential);
            assert_eq!(
                insn.mc_operands().as_slice(),
                [McOperand::Imm(i64::from(cofun))]
            );
            assert_eq!(text(&d, &insn), format!("c2 {cofun}"));
        }
    }
}

// --- RDPGPR, WRPGPR ---------------------------------------------------------

/// `COP0 rs rt rd 0` (MIPS64 Vol. II-A rev. 6.06, RDPGPR, WRPGPR): `rs` 01010
/// reads `rt` of the previous shadow register set into `rd`, 01110 writes
/// `rt` to `rd` of it.
fn shadow(rs: u32, rt: u32, rd: u32) -> u32 {
    0x10 << 26 | rs << 21 | rt << 16 | rd << 11
}

#[test]
fn shadow_register_moves_decode_from_release_2() {
    let moves = [
        (0x0a, Opcode::RDPGPR, "rdpgpr"),
        (0x0e, Opcode::WRPGPR, "wrpgpr"),
    ];
    for isa in [
        Isa::Mips32R2,
        Isa::Mips32R5,
        Isa::Mips64R2,
        Isa::Mips32R6,
        Isa::Mips64R6,
    ] {
        let on = decoder(isa, Encoding::Standard, true);
        let off = decoder(isa, Encoding::Standard, false);
        for (rs, opcode, mnemonic) in moves {
            let word = shadow(rs, 5, 3);
            let insn = decode(&on, word).unwrap_or_else(|| panic!("{isa:?} {mnemonic}"));
            assert_eq!(insn.opcode(), opcode, "{isa:?}");
            assert_eq!(text(&on, &insn), format!("{mnemonic} $3, $5"), "{isa:?}");
            assert!(decode(&off, word).is_none(), "LLVM: {isa:?} {mnemonic}");
            // The low eleven bits are zero on the page.
            assert!(
                decode(&on, word | 1).is_none_or(|i| i.opcode() != opcode),
                "{isa:?} {mnemonic} with bit 0 set"
            );
        }
    }
    for isa in [Isa::Mips2, Isa::Mips4, Isa::Mips32, Isa::Mips64] {
        let on = decoder(isa, Encoding::Standard, true);
        for (rs, opcode, mnemonic) in moves {
            assert!(
                decode(&on, shadow(rs, 5, 3)).is_none_or(|i| i.opcode() != opcode),
                "{isa:?} has no {mnemonic}"
            );
        }
    }
}

/// `POOL32A rt rs minor POOL32AXf` (microMIPS32 Vol. II-B rev. 5.04, RDPGPR,
/// WRPGPR): minor 1110000101 reads `rs` of the previous shadow register set
/// into `rt`, 1111000101 writes `rs` to `rt` of it. Release 6 keeps the
/// encoding, which LLVM decodes there and only there.
fn mm_shadow(minor: u32, rt: u32, rs: u32) -> u32 {
    rt << 21 | rs << 16 | minor << 6 | 0b11_1100
}

#[test]
fn micromips_shadow_register_moves_decode_from_release_2() {
    let moves = [
        (0b11_1000_0101, Opcode::RDPGPR_MM, Opcode::RDPGPR_MMR6),
        (0b11_1100_0101, Opcode::WRPGPR_MM, Opcode::WRPGPR_MMR6),
    ];
    // LLVM's Release 6 records are the oracle for the operands and the text.
    let r6 = decoder(Isa::Mips32R6, Encoding::MicroMips, false);
    for isa in [Isa::Mips32R2, Isa::Mips32R3, Isa::Mips32R5, Isa::Mips64R5] {
        let on = decoder(isa, Encoding::MicroMips, true);
        let off = decoder(isa, Encoding::MicroMips, false);
        for (minor, ours, llvm) in moves {
            let word = mm_shadow(minor, 3, 5);
            let insn = decode(&on, word).unwrap_or_else(|| panic!("{isa:?} {ours:?}"));
            let theirs = decode(&r6, word).unwrap();
            assert_eq!(insn.opcode(), ours, "{isa:?}");
            assert_eq!(theirs.opcode(), llvm);
            assert_eq!(insn.mc_operands(), theirs.mc_operands(), "{isa:?} {ours:?}");
            assert_eq!(text(&on, &insn), text(&r6, &theirs), "{isa:?} {ours:?}");
            assert!(decode(&off, word).is_none(), "LLVM: {isa:?} {ours:?}");
            // Every bit outside rt and rs is fixed on the page.
            for bit in (0..16).chain(26..32) {
                assert!(
                    decode(&on, word ^ 1 << bit).is_none_or(|i| i.opcode() != ours),
                    "{isa:?} {ours:?} with bit {bit} flipped"
                );
            }
            // The standard encoding is not the microMIPS one.
            let std = decoder(isa, Encoding::Standard, true);
            assert!(decode(&std, word).is_none_or(|i| i.opcode() != ours));
        }
    }
    // Release 6 is LLVM's own, with the supplement on or off.
    let r6_on = decoder(Isa::Mips32R6, Encoding::MicroMips, true);
    for (minor, _, llvm) in moves {
        let word = mm_shadow(minor, 3, 5);
        assert_eq!(decode(&r6_on, word).map(|i| i.opcode()), Some(llvm));
    }
    // Before Release 2 the instructions are reserved.
    for isa in [Isa::Mips2, Isa::Mips4, Isa::Mips32, Isa::Mips64] {
        let on = decoder(isa, Encoding::MicroMips, true);
        for (minor, ours, _) in moves {
            assert!(
                decode(&on, mm_shadow(minor, 3, 5)).is_none_or(|i| i.opcode() != ours),
                "{isa:?} has no {ours:?}"
            );
        }
    }
}

// --- RDHWR ------------------------------------------------------------------

#[test]
fn rdhwr_reads_every_hardware_register() {
    let hwr = |n: u32| RegClass::HWRegs.members()[n as usize];
    for isa in [Isa::Mips32R2, Isa::Mips64R2, Isa::Mips32R6, Isa::Mips64R6] {
        let on = decoder(isa, Encoding::Standard, true);
        let off = decoder(isa, Encoding::Standard, false);
        for rd in 0..32 {
            // SPECIAL3 0 rt rd 0 RDHWR (Vol. II-A, RDHWR).
            let word = 0x1f << 26 | 2 << 16 | rd << 11 | 0x3b;
            let insn = decode(&on, word).unwrap_or_else(|| panic!("{isa:?} rd {rd}"));
            assert_eq!(insn.opcode(), Opcode::RDHWR);
            assert_eq!(
                insn.mc_operands().as_slice()[1],
                McOperand::Reg(hwr(rd)),
                "{isa:?} rd {rd}"
            );
            assert!(insn.writes().contains(Reg::V0));
            assert_eq!(
                decode(&off, word).is_some(),
                rd == 29,
                "LLVM: {isa:?} rd {rd}"
            );
        }
    }
}

#[test]
fn micromips_rdhwr_reads_every_hardware_register() {
    // POOL32A rt rs RDHWR POOL32AXf (microMIPS32 rev. 5.04, RDHWR) and
    // POOL32A rt rs 0 sel 0 RDHWR (rev. 6.05, RDHWR).
    let forms = [
        (Isa::Mips32R3, Opcode::RDHWR_MM, 0x0040_6b3c_u32),
        (Isa::Mips32R6, Opcode::RDHWR_MMR6, 0x0040_01c0),
    ];
    for (isa, opcode, base) in forms {
        let on = decoder(isa, Encoding::MicroMips, true);
        let off = decoder(isa, Encoding::MicroMips, false);
        for rs in 0..32 {
            let word = base | rs << 16;
            assert_eq!(
                decode(&on, word).map(|i| i.opcode()),
                Some(opcode),
                "{isa:?} {rs}"
            );
            assert_eq!(decode(&off, word).is_some(), rs == 29, "LLVM: {isa:?} {rs}");
        }
    }
}

// --- Release 6 paired load linked / store conditional -----------------------

/// SPECIAL3 base rt rd 0000 1 function (Release 6 Vol. II-A, LLWP ... SCDP).
fn pair(function: u32, base: u32, rt: u32, rd: u32) -> u32 {
    0x1f << 26 | base << 21 | rt << 16 | rd << 11 | 1 << 6 | function
}

#[test]
fn paired_accesses_decode_in_release_6() {
    // (function, opcode, kind, width, atomic, EVA, 64-bit only)
    let forms = [
        (
            0x36,
            Opcode::LLWP,
            AccessKind::Load,
            4,
            Atomicity::LoadLinked,
            false,
            false,
        ),
        (
            0x2e,
            Opcode::LLWPE,
            AccessKind::Load,
            4,
            Atomicity::LoadLinked,
            true,
            false,
        ),
        (
            0x26,
            Opcode::SCWP,
            AccessKind::Store,
            4,
            Atomicity::StoreConditional,
            false,
            false,
        ),
        (
            0x1e,
            Opcode::SCWPE,
            AccessKind::Store,
            4,
            Atomicity::StoreConditional,
            true,
            false,
        ),
        (
            0x37,
            Opcode::LLDP,
            AccessKind::Load,
            8,
            Atomicity::LoadLinked,
            false,
            true,
        ),
        (
            0x27,
            Opcode::SCDP,
            AccessKind::Store,
            8,
            Atomicity::StoreConditional,
            false,
            true,
        ),
    ];
    for isa in R6 {
        let d = decoder(isa, Encoding::Standard, true);
        for (function, opcode, kind, width, atomic, eva, gp64) in forms {
            let word = pair(function, 4, 2, 3);
            let Some(insn) = decode(&d, word).filter(|i| i.opcode() == opcode) else {
                assert!(gp64 && isa == Isa::Mips32R6, "{isa:?} {opcode:?}");
                continue;
            };
            let access = insn.memory_access().unwrap();
            assert_eq!(access.kind, kind, "{opcode:?}");
            assert_eq!(access.width, width, "{opcode:?}");
            assert_eq!(access.count, 2, "{opcode:?}");
            assert_eq!(access.atomic, atomic, "{opcode:?}");
            assert_eq!(access.user, eva, "{opcode:?}");
            let mnemonic = insn.mnemonic().as_str();
            assert_eq!(text(&d, &insn), format!("{mnemonic} $2, $3, ($4)"));
            let (reads, writes) = (insn.reads(), insn.writes());
            let (rt, rd) = if width == 8 {
                (Reg::V0_64, Reg::V1_64)
            } else {
                (Reg::V0, Reg::V1)
            };
            assert!(
                reads.contains(Reg::A0) || reads.contains(Reg::A0_64),
                "{opcode:?} base"
            );
            if kind == AccessKind::Load {
                assert!(writes.contains(rt) && writes.contains(rd), "{opcode:?}");
                assert!(!reads.contains(rt) && !reads.contains(rd), "{opcode:?}");
            } else {
                // The pair is stored; `rt` receives the success flag.
                assert!(reads.contains(rt) && reads.contains(rd), "{opcode:?}");
                assert!(writes.contains(rt) && !writes.contains(rd), "{opcode:?}");
            }
        }
    }
}

#[test]
fn llvm_reads_a_paired_access_as_ll_or_sc() {
    // LLVM's `ll` and `sc` (Release 6) do not check bit 6, which the manual
    // fixes at 0, so it reads LLWP and SCWP as `ll` and `sc` with the `rd`
    // field as an offset. The supplement takes them first.
    for (function, ours, llvm) in [
        (0x36, Opcode::LLWP, Opcode::LL_R6),
        (0x26, Opcode::SCWP, Opcode::SC_R6),
    ] {
        let word = pair(function, 4, 2, 3);
        let on = decoder(Isa::Mips32R6, Encoding::Standard, true);
        let off = decoder(Isa::Mips32R6, Encoding::Standard, false);
        assert_eq!(decode(&on, word).unwrap().opcode(), ours);
        assert_eq!(decode(&off, word).unwrap().opcode(), llvm);
    }
}

#[test]
fn paired_accesses_do_not_exist_before_release_6() {
    for isa in PRE_R6 {
        let d = decoder(isa, Encoding::Standard, true);
        for function in [0x36, 0x2e, 0x26, 0x1e, 0x37, 0x27] {
            let word = pair(function, 4, 2, 3);
            let opcode = decode(&d, word).map(|i| i.opcode());
            assert!(
                !matches!(
                    opcode,
                    Some(
                        Opcode::LLWP
                            | Opcode::LLWPE
                            | Opcode::SCWP
                            | Opcode::SCWPE
                            | Opcode::LLDP
                            | Opcode::SCDP
                    )
                ),
                "{isa:?} {word:#x}: {opcode:?}"
            );
        }
    }
}

#[test]
fn eva_pairs_need_eva() {
    let d = Decoder::new(Config::new(Isa::Mips32R6, Endian::Big)).unwrap();
    assert!(decode(&d, pair(0x2e, 4, 2, 3)).is_none_or(|i| i.opcode() != Opcode::LLWPE));
    assert!(decode(&d, pair(0x1e, 4, 2, 3)).is_none_or(|i| i.opcode() != Opcode::SCWPE));
}

// --- microMIPS ----------------------------------------------------------------

#[test]
fn micromips_supplement_decodes_where_its_pages_say() {
    // POOL32I BC2F/BC2T cc 00 offset (microMIPS32 rev. 5.04, BC2F, BC2T).
    let bc2f = 0x10 << 26 | 0x14 << 21 | 1 << 18 | 4;
    let bc2t = 0x10 << 26 | 0x15 << 21 | 4;
    // POOL32A cofun 010 (COP2).
    let c2 = 0x123 << 3 | 0b010;
    // POOL32C rt base sub minor rd 0000 (microMIPS32 rev. 6.05, LLWP ...).
    let mm_pair =
        |sub: u32, minor: u32| 0x18 << 26 | 2 << 21 | 4 << 16 | sub << 12 | minor << 9 | 3 << 4;
    let r5 = decoder(Isa::Mips32R3, Encoding::MicroMips, true);
    let r6 = decoder(Isa::Mips32R6, Encoding::MicroMips, true);
    let opcode = |d: &Decoder, w| decode(d, w).map(|i| i.opcode());
    assert_eq!(opcode(&r5, bc2f), Some(Opcode::BC2F_MM));
    assert_eq!(opcode(&r5, bc2t), Some(Opcode::BC2T_MM));
    assert_eq!(opcode(&r6, bc2f), None);
    assert_eq!(opcode(&r6, bc2t), None);
    assert_eq!(text(&r5, &decode(&r5, bc2f).unwrap()), "bc2f $cc1, 12");
    for d in [&r5, &r6] {
        assert_eq!(opcode(d, c2), Some(Opcode::COP2_MM));
        assert_eq!(text(d, &decode(d, c2).unwrap()), "c2 291");
    }
    for (sub, minor, ours) in [
        (0b0001, 0b000, Opcode::LLWP_MMR6),
        (0b0110, 0b010, Opcode::LLWPE_MMR6),
        (0b1001, 0b000, Opcode::SCWP_MMR6),
        (0b1010, 0b000, Opcode::SCWPE_MMR6),
    ] {
        let word = mm_pair(sub, minor);
        assert_eq!(opcode(&r6, word), Some(ours));
        let mnemonic = ours.mnemonic().as_str();
        assert_eq!(
            text(&r6, &decode(&r6, word).unwrap()),
            format!("{mnemonic} $2, $3, ($4)")
        );
        // Before Release 6 the words are other instructions, as LLVM reads them.
        let off = decoder(Isa::Mips32R3, Encoding::MicroMips, false);
        assert_eq!(opcode(&r5, word), opcode(&off, word));
    }
}

// --- the switch ---------------------------------------------------------------

#[test]
fn the_supplement_is_on_by_default_and_off_is_llvm() {
    assert!(Config::new(Isa::Mips32R2, Endian::Big).supplement);
    let off = decoder(Isa::Mips32R2, Encoding::Standard, false);
    for word in [bc2(0, 0, 0, 4), 0x4a00_0123, 0x7c02_003b] {
        assert!(decode(&off, word).is_none(), "{word:#x}");
    }
}

#[test]
fn little_endian_words_decode_alike() {
    let d = Decoder::new(Config::new(Isa::Mips32R2, Endian::Little)).unwrap();
    let insn = d.decode(&bc2(0, 0, 1, 4).to_le_bytes(), ADDRESS).unwrap();
    assert_eq!(insn.opcode(), Opcode::BC2T);
}
