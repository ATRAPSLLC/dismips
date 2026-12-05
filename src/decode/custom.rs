//! The custom operand decoders of LLVM's `MipsDisassembler.cpp` (LLVM
//! 23.1.6), ported one method per C++ function.
//!
//! Each method is named after its C++ function in snake case and cites the
//! line it was ported from (`research/upstream/llvm-project/llvm/lib/Target/
//! Mips/Disassembler/MipsDisassembler.cpp`). Each returns whether the decode
//! succeeded (LLVM's `MCDisassembler::Success`). The arithmetic follows the
//! C++ types: `unsigned` values wrap and are zero-extended into an
//! immediate, `int` values are sign-extended. Where the C++ reaches
//! `llvm_unreachable` or a failed `assert`, the port fails the decode.

use crate::{
    bits::{field, sext32},
    decode::{Ctx, McInst},
    generated::{
        opcode::llvm,
        reg::{Reg, RegClass, from_number},
    },
    operand::McOperand,
};

/// `SignExtend32<16>` of the low half of `insn`.
const fn simm16(insn: u32) -> i32 {
    sext32(insn & 0xffff, 16)
}

/// Member `n` of `class` (`getReg`, line 106).
fn class_reg(class: RegClass, n: u32) -> Option<Reg> {
    usize::try_from(n)
        .ok()
        .and_then(|i| class.members().get(i).copied())
}

impl McInst {
    /// Appends a register operand (`MCOperand::createReg`).
    fn add_reg(&mut self, reg: Reg) {
        self.add(McOperand::Reg(reg));
    }

    /// Appends member `n` of `class`. LLVM does not bound-check `getReg`;
    /// every caller passes a field that fits the class, and the port fails
    /// rather than read out of range.
    fn add_class_reg(&mut self, class: RegClass, n: u32) -> bool {
        match class_reg(class, n) {
            Some(reg) => {
                self.add_reg(reg);
                true
            }
            None => false,
        }
    }

    /// Appends member `n` of `class` when `n <= max`.
    fn add_bounded(&mut self, class: RegClass, n: u32, max: u32) -> bool {
        n <= max && self.add_class_reg(class, n)
    }

    /// Appends an `unsigned` C++ value as an immediate.
    fn add_unsigned(&mut self, value: u32) {
        self.add_imm(i64::from(value));
    }

    /// Appends an `int` C++ value as an immediate.
    fn add_signed(&mut self, value: i32) {
        self.add_imm(i64::from(value));
    }

    /// Whether the opcode is one of `opcodes`.
    fn opcode_is(&self, opcodes: &[u16]) -> bool {
        opcodes.contains(&self.opcode)
    }

    // --- register classes ---------------------------------------------------

    /// `DecodeHWRegsRegisterClass` (line 110): only `$29` exists. With the
    /// supplement every hardware register does: `rdhwr` reads registers 0
    /// to 3 from Release 2 on (CPUNum, SYNCI_Step, CC, CCRes; MIPS64 Vol.
    /// II-A rev. 5.04 and 6.06, RDHWR), 29 (ULR) and 4 to 31 where the
    /// implementation defines them.
    pub fn decode_hw_regs_register_class(&mut self, n: u32) -> bool {
        if self.ctx.supplement() {
            return self.add_class_reg(RegClass::HWRegs, n);
        }
        if n != 29 {
            return false;
        }
        self.add_reg(Reg::HWR29);
        true
    }

    /// `DecodeAFGR64RegisterClass` (line 120): even FPR pairs.
    pub fn decode_afgr64_register_class(&mut self, n: u32) -> bool {
        if n > 30 || n & 1 != 0 {
            return false;
        }
        self.add_class_reg(RegClass::AFGR64, n.wrapping_shr(1))
    }

    /// `DecodeACC64DSPRegisterClass` (line 131).
    pub fn decode_acc64_dsp_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::ACC64DSP, n, 3)
    }

    /// `DecodeHI32DSPRegisterClass` (line 142).
    pub fn decode_hi32_dsp_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::HI32DSP, n, 3)
    }

    /// `DecodeLO32DSPRegisterClass` (line 153).
    pub fn decode_lo32_dsp_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::LO32DSP, n, 3)
    }

    /// `DecodeMSA128BRegisterClass` (line 164).
    pub fn decode_msa128_b_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::MSA128B, n, 31)
    }

    /// `DecodeMSA128HRegisterClass` (line 175).
    pub fn decode_msa128_h_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::MSA128H, n, 31)
    }

    /// `DecodeMSA128WRegisterClass` (line 186).
    pub fn decode_msa128_w_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::MSA128W, n, 31)
    }

    /// `DecodeMSA128DRegisterClass` (line 197).
    pub fn decode_msa128_d_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::MSA128D, n, 31)
    }

    /// `DecodeMSACtrlRegisterClass` (line 208).
    pub fn decode_msa_ctrl_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::MSACtrl, n, 7)
    }

    /// `DecodeCOP0RegisterClass` (line 219).
    pub fn decode_cop0_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::COP0, n, 31)
    }

    /// `DecodeCOP2RegisterClass` (line 230).
    pub fn decode_cop2_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::COP2, n, 31)
    }

    /// `DecodeGPR64RegisterClass` (line 863).
    pub fn decode_gpr64_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::GPR64, n, 31)
    }

    /// `DecodeGPRMM16RegisterClass` (line 874).
    pub fn decode_gprmm16_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::GPRMM16, n, 7)
    }

    /// `DecodeGPRMM16ZeroRegisterClass` (line 884).
    fn decode_gprmm16_zero_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::GPRMM16Zero, n, 7)
    }

    /// `DecodeGPRMM16MovePRegisterClass` (line 894).
    fn decode_gprmm16_move_p_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::GPRMM16MoveP, n, 7)
    }

    /// `DecodeGPR32RegisterClass` (line 931).
    pub fn decode_gpr32_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::GPR32, n, 31)
    }

    /// `DecodePtrRegisterClass` (line 941): GPR64 when GPRs are 64-bit.
    pub fn decode_ptr_register_class(&mut self, n: u32) -> bool {
        if self.ctx.0 & Ctx::GP64 != 0 {
            self.decode_gpr64_register_class(n)
        } else {
            self.decode_gpr32_register_class(n)
        }
    }

    /// `DecodeDSPRRegisterClass` (line 950).
    pub fn decode_dspr_register_class(&mut self, n: u32) -> bool {
        self.decode_gpr32_register_class(n)
    }

    /// `DecodeFGR64RegisterClass` (line 956).
    pub fn decode_fgr64_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::FGR64, n, 31)
    }

    /// `DecodeFGR32RegisterClass` (line 967).
    pub fn decode_fgr32_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::FGR32, n, 31)
    }

    /// `DecodeCCRRegisterClass` (line 978).
    pub fn decode_ccr_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::CCR, n, 31)
    }

    /// `DecodeFCCRegisterClass` (line 988).
    pub fn decode_fcc_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::FCC, n, 7)
    }

    /// `DecodeFGR32CCRegisterClass` (line 998).
    pub fn decode_fgr32_cc_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::FGR32CC, n, 31)
    }

    /// `DecodeFGR64CCRegisterClass` (line 1009).
    pub fn decode_fgr64_cc_register_class(&mut self, n: u32) -> bool {
        self.add_bounded(RegClass::FGR64CC, n, 31)
    }

    // --- register lists -----------------------------------------------------

    /// `DecodeRegListOperand` (line 241): `s0`-`s7`, `fp`, then `ra`.
    fn decode_reg_list_operand(&mut self, insn: u32) -> bool {
        const REGS: [Reg; 9] = [
            Reg::S0,
            Reg::S1,
            Reg::S2,
            Reg::S3,
            Reg::S4,
            Reg::S5,
            Reg::S6,
            Reg::S7,
            Reg::FP,
        ];
        let list = field::<21, 5>(insn);
        if list == 0 {
            return false;
        }
        let count = list & 0xf;
        if count > 9 {
            return false;
        }
        for reg in REGS.iter().take(count as usize) {
            self.add_reg(*reg);
        }
        if list & 0x10 != 0 {
            self.add_reg(Reg::RA);
        }
        true
    }

    /// `DecodeRegListOperand16` (line 269): `s0`-`s3` then `ra`.
    fn decode_reg_list_operand16(&mut self, insn: u32) -> bool {
        const REGS: [Reg; 4] = [Reg::S0, Reg::S1, Reg::S2, Reg::S3];
        let list = if self.opcode_is(&[llvm::LWM16_MMR6, llvm::SWM16_MMR6]) {
            field::<8, 2>(insn)
        } else {
            field::<4, 2>(insn)
        };
        for reg in REGS.iter().take(((list & 0x3) as usize).wrapping_add(1)) {
            self.add_reg(*reg);
        }
        self.add_reg(Reg::RA);
        true
    }

    // --- whole-instruction decoders -----------------------------------------

    /// `DecodeINSVE_DF` (line 293): the element size picks the class and
    /// the width of `$n`.
    pub fn decode_insve_df(&mut self, insn: u32) -> bool {
        let df = field::<17, 5>(insn);
        let (n_size, class) = if df & 0x18 == 0x00 {
            (4, RegClass::MSA128B)
        } else if df & 0x1c == 0x10 {
            (3, RegClass::MSA128H)
        } else if df & 0x1e == 0x18 {
            (2, RegClass::MSA128W)
        } else if df & 0x1f == 0x1c {
            (1, RegClass::MSA128D)
        } else {
            // llvm_unreachable("Invalid encoding").
            return false;
        };
        let wd = field::<6, 5>(insn);
        if !self.add_bounded(class, wd, 31) || !self.add_bounded(class, wd, 31) {
            return false;
        }
        let n = insn.wrapping_shr(16) & 1u32.wrapping_shl(n_size).wrapping_sub(1);
        self.add_unsigned(n);
        if !self.add_bounded(class, field::<11, 5>(insn), 31) {
            return false;
        }
        self.add_imm(0);
        true
    }

    /// `DecodeDAHIDATI` (line 341).
    pub fn decode_dahidati(&mut self, insn: u32) -> bool {
        let rs = field::<21, 5>(insn);
        self.add_class_reg(RegClass::GPR64, rs) && self.add_class_reg(RegClass::GPR64, rs) && {
            self.add_unsigned(field::<0, 16>(insn));
            true
        }
    }

    /// The Release 6 compact-branch offset, `SignExtend64(imm16) * scale + 4`.
    fn r6_offset(insn: u32, scale: i64) -> i64 {
        i64::from(simm16(insn)).wrapping_mul(scale).wrapping_add(4)
    }

    /// Appends GPR32 `rs` if `has_rs`, GPR32 `rt` if `has_rt`, then `imm`.
    fn branch_operands(&mut self, rs: Option<u32>, rt: Option<u32>, imm: i64) -> bool {
        if let Some(rs) = rs
            && !self.add_class_reg(RegClass::GPR32, rs)
        {
            return false;
        }
        if let Some(rt) = rt
            && !self.add_class_reg(RegClass::GPR32, rt)
        {
            return false;
        }
        self.add_imm(imm);
        true
    }

    /// `DecodeAddiGroupBranch` (line 355): `BOVC`, `BEQC`, `BEQZALC`.
    pub fn decode_addi_group_branch(&mut self, insn: u32) -> bool {
        let rs = field::<21, 5>(insn);
        let rt = field::<16, 5>(insn);
        let imm = Self::r6_offset(insn, 4);
        let has_rs = if rs >= rt {
            self.opcode = llvm::BOVC;
            true
        } else if rs != 0 {
            self.opcode = llvm::BEQC;
            true
        } else {
            self.opcode = llvm::BEQZALC;
            false
        };
        self.branch_operands(has_rs.then_some(rs), Some(rt), imm)
    }

    /// `DecodePOP35GroupBranchMMR6` (line 394).
    pub fn decode_pop35_group_branch_mmr6(&mut self, insn: u32) -> bool {
        let rt = field::<21, 5>(insn);
        let rs = field::<16, 5>(insn);
        if rs >= rt {
            self.opcode = llvm::BOVC_MMR6;
            self.branch_operands(Some(rt), Some(rs), Self::r6_offset(insn, 2))
        } else if rs != 0 {
            self.opcode = llvm::BEQC_MMR6;
            self.branch_operands(Some(rs), Some(rt), Self::r6_offset(insn, 4))
        } else {
            self.opcode = llvm::BEQZALC_MMR6;
            self.branch_operands(None, Some(rt), Self::r6_offset(insn, 2))
        }
    }

    /// `DecodeDaddiGroupBranch` (line 428): `BNVC`, `BNEC`, `BNEZALC`.
    pub fn decode_daddi_group_branch(&mut self, insn: u32) -> bool {
        let rs = field::<21, 5>(insn);
        let rt = field::<16, 5>(insn);
        let imm = Self::r6_offset(insn, 4);
        let has_rs = if rs >= rt {
            self.opcode = llvm::BNVC;
            true
        } else if rs != 0 {
            self.opcode = llvm::BNEC;
            true
        } else {
            self.opcode = llvm::BNEZALC;
            false
        };
        self.branch_operands(has_rs.then_some(rs), Some(rt), imm)
    }

    /// `DecodePOP37GroupBranchMMR6` (line 467).
    pub fn decode_pop37_group_branch_mmr6(&mut self, insn: u32) -> bool {
        let rt = field::<21, 5>(insn);
        let rs = field::<16, 5>(insn);
        if rs >= rt {
            self.opcode = llvm::BNVC_MMR6;
            self.branch_operands(Some(rt), Some(rs), Self::r6_offset(insn, 2))
        } else if rs != 0 {
            self.opcode = llvm::BNEC_MMR6;
            self.branch_operands(Some(rs), Some(rt), Self::r6_offset(insn, 4))
        } else {
            self.opcode = llvm::BNEZALC_MMR6;
            self.branch_operands(None, Some(rt), Self::r6_offset(insn, 2))
        }
    }

    /// The split shared by the BLEZL, BGTZL, BLEZ, POP65 and POP75 groups:
    /// invalid when `rt == 0`, then `opcodes[0]` when `rs == 0`,
    /// `opcodes[1]` when `rs == rt`, else `opcodes[2]`, which alone has an
    /// `rs` operand.
    fn three_way(&mut self, insn: u32, rs: u32, rt: u32, opcodes: [u16; 3]) -> bool {
        let imm = Self::r6_offset(insn, 4);
        if rt == 0 {
            return false;
        }
        let [zero, same, other] = opcodes;
        let has_rs = if rs == 0 {
            self.opcode = zero;
            false
        } else if rs == rt {
            self.opcode = same;
            false
        } else {
            self.opcode = other;
            true
        };
        self.branch_operands(has_rs.then_some(rs), Some(rt), imm)
    }

    /// `DecodePOP65GroupBranchMMR6` (line 501).
    pub fn decode_pop65_group_branch_mmr6(&mut self, insn: u32) -> bool {
        let rt = field::<21, 5>(insn);
        let rs = field::<16, 5>(insn);
        self.three_way(
            insn,
            rs,
            rt,
            [llvm::BGTZC_MMR6, llvm::BLTZC_MMR6, llvm::BLTC_MMR6],
        )
    }

    /// `DecodePOP75GroupBranchMMR6` (line 540).
    pub fn decode_pop75_group_branch_mmr6(&mut self, insn: u32) -> bool {
        let rt = field::<21, 5>(insn);
        let rs = field::<16, 5>(insn);
        self.three_way(
            insn,
            rs,
            rt,
            [llvm::BLEZC_MMR6, llvm::BGEZC_MMR6, llvm::BGEC_MMR6],
        )
    }

    /// `DecodeBlezlGroupBranch` (line 579): `BLEZC`, `BGEZC`, `BGEC`.
    pub fn decode_blezl_group_branch(&mut self, insn: u32) -> bool {
        let rs = field::<21, 5>(insn);
        let rt = field::<16, 5>(insn);
        self.three_way(insn, rs, rt, [llvm::BLEZC, llvm::BGEZC, llvm::BGEC])
    }

    /// `DecodeBgtzlGroupBranch` (line 622): `BGTZC`, `BLTZC`, `BLTC`.
    pub fn decode_bgtzl_group_branch(&mut self, insn: u32) -> bool {
        let rs = field::<21, 5>(insn);
        let rt = field::<16, 5>(insn);
        self.three_way(insn, rs, rt, [llvm::BGTZC, llvm::BLTZC, llvm::BLTC])
    }

    /// `DecodeBgtzGroupBranch` (line 666): `BGTZ`, `BGTZALC`, `BLTZALC`,
    /// `BLTUC`.
    pub fn decode_bgtz_group_branch(&mut self, insn: u32) -> bool {
        let rs = field::<21, 5>(insn);
        let rt = field::<16, 5>(insn);
        let imm = Self::r6_offset(insn, 4);
        let (opcode, has_rs, has_rt) = if rt == 0 {
            (llvm::BGTZ, true, false)
        } else if rs == 0 {
            (llvm::BGTZALC, false, true)
        } else if rs == rt {
            (llvm::BLTZALC, true, false)
        } else {
            (llvm::BLTUC, true, true)
        };
        self.opcode = opcode;
        self.branch_operands(has_rs.then_some(rs), has_rt.then_some(rt), imm)
    }

    /// `DecodeBlezGroupBranch` (line 715): `BLEZALC`, `BGEZALC`, `BGEUC`.
    pub fn decode_blez_group_branch(&mut self, insn: u32) -> bool {
        let rs = field::<21, 5>(insn);
        let rt = field::<16, 5>(insn);
        self.three_way(insn, rs, rt, [llvm::BLEZALC, llvm::BGEZALC, llvm::BGEUC])
    }

    /// `DecodeBgtzGroupBranchMMR6` (line 1812). The offset is held in an
    /// unsigned `InsnType`, so it reaches the operand zero-extended from 32
    /// bits, as in LLVM.
    pub fn decode_bgtz_group_branch_mmr6(&mut self, insn: u32) -> bool {
        let rt = field::<21, 5>(insn);
        let rs = field::<16, 5>(insn);
        let (opcode, has_rs, has_rt, scale) = if rt == 0 {
            return false;
        } else if rs == 0 {
            (llvm::BGTZALC_MMR6, false, true, 2)
        } else if rs == rt {
            (llvm::BLTZALC_MMR6, true, false, 2)
        } else {
            (llvm::BLTUC_MMR6, true, true, 4)
        };
        self.opcode = opcode;
        let imm = simm16(insn)
            .wrapping_mul(scale)
            .wrapping_add(4)
            .cast_unsigned();
        self.branch_operands(has_rs.then_some(rs), has_rt.then_some(rt), i64::from(imm))
    }

    /// `DecodeBlezGroupBranchMMR6` (line 1861). As in
    /// [`McInst::decode_bgtz_group_branch_mmr6`], the offset is zero-extended.
    pub fn decode_blez_group_branch_mmr6(&mut self, insn: u32) -> bool {
        let rt = field::<21, 5>(insn);
        let rs = field::<16, 5>(insn);
        let (opcode, has_rs, scale) = if rt == 0 {
            return false;
        } else if rs == 0 {
            (llvm::BLEZALC_MMR6, false, 2)
        } else if rs == rt {
            (llvm::BGEZALC_MMR6, false, 2)
        } else {
            (llvm::BGEUC_MMR6, true, 4)
        };
        self.opcode = opcode;
        let imm = simm16(insn)
            .wrapping_mul(scale)
            .wrapping_add(4)
            .cast_unsigned();
        self.branch_operands(has_rs.then_some(rs), Some(rt), i64::from(imm))
    }

    /// `DecodeDEXT` (line 759): `DEXTM` and `DEXTU` become `DEXT`.
    pub fn decode_dext(&mut self, insn: u32) -> bool {
        let msbd = field::<11, 5>(insn);
        let lsb = field::<6, 5>(insn);
        let (pos, size) = match self.opcode {
            llvm::DEXT => (lsb, msbd.wrapping_add(1)),
            llvm::DEXTM => (lsb, msbd.wrapping_add(33)),
            llvm::DEXTU => (lsb.wrapping_add(32), msbd.wrapping_add(1)),
            // llvm_unreachable("Unknown DEXT instruction!").
            _ => return false,
        };
        self.opcode = llvm::DEXT;
        self.extract_insert(insn, pos, size)
    }

    /// `DecodeDINS` (line 801): `DINSM` and `DINSU` become `DINS`. The size
    /// is `unsigned` and wraps when the fields are inconsistent, as in LLVM.
    pub fn decode_dins(&mut self, insn: u32) -> bool {
        let msbd = field::<11, 5>(insn);
        let lsb = field::<6, 5>(insn);
        let (pos, size) = match self.opcode {
            llvm::DINS => (lsb, msbd.wrapping_add(1).wrapping_sub(lsb)),
            llvm::DINSM => (lsb, msbd.wrapping_add(33).wrapping_sub(lsb)),
            llvm::DINSU => {
                let pos = lsb.wrapping_add(32);
                (pos, msbd.wrapping_add(33).wrapping_sub(pos))
            }
            // llvm_unreachable("Unknown DINS instruction!").
            _ => return false,
        };
        self.opcode = llvm::DINS;
        self.extract_insert(insn, pos, size)
    }

    /// The operands of `DEXT`/`DINS`: `rt`, `rs` (GPR64), `pos`, `size`.
    fn extract_insert(&mut self, insn: u32, pos: u32, size: u32) -> bool {
        if !self.add_class_reg(RegClass::GPR64, field::<16, 5>(insn))
            || !self.add_class_reg(RegClass::GPR64, field::<21, 5>(insn))
        {
            return false;
        }
        self.add_unsigned(pos);
        self.add_unsigned(size);
        true
    }

    /// `DecodeCRC` (line 843): `rt`, `rs`, `rt`.
    pub fn decode_crc(&mut self, insn: u32) -> bool {
        let rs = field::<21, 5>(insn);
        let rt = field::<16, 5>(insn);
        self.add_class_reg(RegClass::GPR32, rt)
            && self.add_class_reg(RegClass::GPR32, rs)
            && self.add_class_reg(RegClass::GPR32, rt)
    }

    // --- memory operands ----------------------------------------------------

    /// Appends `reg` (twice when `twice`, the store-conditional result),
    /// `base` and `offset`.
    fn mem_operands(&mut self, reg: Reg, twice: bool, base: Reg, offset: i64) {
        if twice {
            self.add_reg(reg);
        }
        self.add_reg(reg);
        self.add_reg(base);
        self.add_imm(offset);
    }

    /// GPR32 `n`, or `None`.
    fn gpr32(n: u32) -> Option<Reg> {
        class_reg(RegClass::GPR32, n)
    }

    /// `rt`/`base` from GPR32-class fields, with `offset`, for the loads and
    /// stores whose register is in `class`.
    fn reg_base_offset(&mut self, class: RegClass, reg: u32, base: u32, offset: i32) -> bool {
        match (class_reg(class, reg), Self::gpr32(base)) {
            (Some(reg), Some(base)) => {
                self.mem_operands(reg, false, base, i64::from(offset));
                true
            }
            _ => false,
        }
    }

    /// `DecodeMem` (line 1020).
    pub fn decode_mem(&mut self, insn: u32) -> bool {
        let twice = self.opcode_is(&[llvm::SC, llvm::SC64, llvm::SCD]);
        match (
            Self::gpr32(field::<16, 5>(insn)),
            Self::gpr32(field::<21, 5>(insn)),
        ) {
            (Some(reg), Some(base)) => {
                self.mem_operands(reg, twice, base, i64::from(simm16(insn)));
                true
            }
            _ => false,
        }
    }

    /// `DecodeMemEVA` (line 1040).
    pub fn decode_mem_eva(&mut self, insn: u32) -> bool {
        let twice = self.opcode == llvm::SCE;
        let offset = sext32(insn.wrapping_shr(7), 9);
        match (
            Self::gpr32(field::<16, 5>(insn)),
            Self::gpr32(field::<21, 5>(insn)),
        ) {
            (Some(reg), Some(base)) => {
                self.mem_operands(reg, twice, base, i64::from(offset));
                true
            }
            _ => false,
        }
    }

    /// `DecodeLoadByte15` (line 1059).
    pub fn decode_load_byte15(&mut self, insn: u32) -> bool {
        self.reg_base_offset(
            RegClass::GPR32,
            field::<21, 5>(insn),
            field::<16, 5>(insn),
            simm16(insn),
        )
    }

    /// `base`, `offset`, `hint`: the operands of `cache` and `pref`.
    fn base_offset_hint(&mut self, base: u32, offset: i32, hint: u32) -> bool {
        if !self.add_class_reg(RegClass::GPR32, base) {
            return false;
        }
        self.add_signed(offset);
        self.add_unsigned(hint);
        true
    }

    /// `DecodeCacheOp` (line 1076).
    pub fn decode_cache_op(&mut self, insn: u32) -> bool {
        self.base_offset_hint(field::<21, 5>(insn), simm16(insn), field::<16, 5>(insn))
    }

    /// `DecodeCacheOpMM` (line 1091).
    pub fn decode_cache_op_mm(&mut self, insn: u32) -> bool {
        self.base_offset_hint(
            field::<16, 5>(insn),
            sext32(insn & 0xfff, 12),
            field::<21, 5>(insn),
        )
    }

    /// `DecodePrefeOpMM` (line 1107).
    pub fn decode_prefe_op_mm(&mut self, insn: u32) -> bool {
        self.base_offset_hint(
            field::<16, 5>(insn),
            sext32(insn & 0x1ff, 9),
            field::<21, 5>(insn),
        )
    }

    /// `DecodeCacheeOp_CacheOpR6` (line 1123).
    pub fn decode_cachee_op_cache_op_r6(&mut self, insn: u32) -> bool {
        self.base_offset_hint(
            field::<21, 5>(insn),
            sext32(insn.wrapping_shr(7), 9),
            field::<16, 5>(insn),
        )
    }

    /// `base`, `offset`: the operands of `synci`.
    fn base_offset(&mut self, base: u32, offset: i32) -> bool {
        if !self.add_class_reg(RegClass::GPR32, base) {
            return false;
        }
        self.add_signed(offset);
        true
    }

    /// `DecodeSyncI` (line 1139).
    pub fn decode_sync_i(&mut self, insn: u32) -> bool {
        self.base_offset(field::<21, 5>(insn), simm16(insn))
    }

    /// `DecodeSyncI_MM` (line 1152).
    pub fn decode_sync_i_mm(&mut self, insn: u32) -> bool {
        self.base_offset(field::<16, 5>(insn), simm16(insn))
    }

    /// `DecodeSynciR6` (line 1166).
    pub fn decode_synci_r6(&mut self, insn: u32) -> bool {
        self.base_offset(field::<16, 5>(insn), simm16(insn))
    }

    /// `DecodeMSA128Mem` (line 1179): the offset is scaled by the element
    /// size of the opcode.
    pub fn decode_msa128_mem(&mut self, insn: u32) -> bool {
        let offset = sext32(field::<16, 10>(insn), 10);
        let scale = match self.opcode {
            llvm::LD_B | llvm::ST_B => 1,
            llvm::LD_H | llvm::ST_H => 2,
            llvm::LD_W | llvm::ST_W => 4,
            llvm::LD_D | llvm::ST_D => 8,
            // assert(false && "Unexpected instruction"); return Fail.
            _ => return false,
        };
        match (
            class_reg(RegClass::MSA128B, field::<6, 5>(insn)),
            Self::gpr32(field::<11, 5>(insn)),
        ) {
            (Some(reg), Some(base)) => {
                self.add_reg(reg);
                self.add_reg(base);
                self.add_signed(offset.wrapping_mul(scale));
                true
            }
            _ => false,
        }
    }

    /// `DecodeMemMMImm4` (line 1226): microMIPS 16-bit loads and stores.
    pub fn decode_mem_mm_imm4(&mut self, insn: u32) -> bool {
        let offset = insn & 0xf;
        let reg = field::<7, 3>(insn);
        let base = field::<4, 3>(insn);
        let op = self.opcode;
        if matches!(op, llvm::LBU16_MM | llvm::LHU16_MM | llvm::LW16_MM) {
            if !self.decode_gprmm16_register_class(reg) {
                return false;
            }
        } else if matches!(
            op,
            llvm::SB16_MM
                | llvm::SB16_MMR6
                | llvm::SH16_MM
                | llvm::SH16_MMR6
                | llvm::SW16_MM
                | llvm::SW16_MMR6
        ) && !self.decode_gprmm16_zero_register_class(reg)
        {
            return false;
        }
        if !self.decode_gprmm16_register_class(base) {
            return false;
        }
        match op {
            llvm::LBU16_MM => {
                if offset == 0xf {
                    self.add_imm(-1);
                } else {
                    self.add_unsigned(offset);
                }
            }
            llvm::SB16_MM | llvm::SB16_MMR6 => self.add_unsigned(offset),
            llvm::LHU16_MM | llvm::SH16_MM | llvm::SH16_MMR6 => {
                self.add_unsigned(offset.wrapping_shl(1));
            }
            llvm::LW16_MM | llvm::SW16_MM | llvm::SW16_MMR6 => {
                self.add_unsigned(offset.wrapping_shl(2));
            }
            _ => {}
        }
        true
    }

    /// `DecodeMemMMSPImm5Lsl2` (line 1283): `sp`-relative.
    pub fn decode_mem_mmsp_imm5_lsl2(&mut self, insn: u32) -> bool {
        match Self::gpr32(field::<5, 5>(insn)) {
            Some(reg) => {
                self.mem_operands(
                    reg,
                    false,
                    Reg::SP,
                    i64::from((insn & 0x1f).wrapping_shl(2)),
                );
                true
            }
            None => false,
        }
    }

    /// `DecodeMemMMGPImm7Lsl2` (line 1298): `gp`-relative. The register
    /// field is 3 bits but indexes GPR32 directly, as in LLVM.
    pub fn decode_mem_mmgp_imm7_lsl2(&mut self, insn: u32) -> bool {
        match Self::gpr32(field::<7, 3>(insn)) {
            Some(reg) => {
                self.mem_operands(
                    reg,
                    false,
                    Reg::GP,
                    i64::from((insn & 0x7f).wrapping_shl(2)),
                );
                true
            }
            None => false,
        }
    }

    /// `DecodeMemMMReglistImm4Lsl2` (line 1313): `lwm16`/`swm16`.
    pub fn decode_mem_mm_reglist_imm4_lsl2(&mut self, insn: u32) -> bool {
        let offset = if self.opcode_is(&[llvm::LWM16_MMR6, llvm::SWM16_MMR6]) {
            field::<4, 4>(insn).cast_signed()
        } else {
            sext32(insn & 0xf, 4)
        };
        if !self.decode_reg_list_operand16(insn) {
            return false;
        }
        self.add_reg(Reg::SP);
        self.add_signed(offset.wrapping_shl(2));
        true
    }

    /// `DecodeMemMMImm9` (line 1337).
    pub fn decode_mem_mm_imm9(&mut self, insn: u32) -> bool {
        let twice = self.opcode_is(&[llvm::SCE_MM, llvm::SC_MMR6]);
        match (
            Self::gpr32(field::<21, 5>(insn)),
            Self::gpr32(field::<16, 5>(insn)),
        ) {
            (Some(reg), Some(base)) => {
                self.mem_operands(reg, twice, base, i64::from(sext32(insn & 0x1ff, 9)));
                true
            }
            _ => false,
        }
    }

    /// `DecodeMemMMImm12` (line 1357). `lwp`/`swp` name the pair's second
    /// register as `Reg + 1` in LLVM's register enum.
    pub fn decode_mem_mm_imm12(&mut self, insn: u32) -> bool {
        let offset = i64::from(sext32(insn & 0x0fff, 12));
        let (Some(reg), Some(base)) = (
            Self::gpr32(field::<21, 5>(insn)),
            Self::gpr32(field::<16, 5>(insn)),
        ) else {
            return false;
        };
        let op = self.opcode;
        if matches!(op, llvm::SWM32_MM | llvm::LWM32_MM) {
            if !self.decode_reg_list_operand(insn) {
                return false;
            }
            self.add_reg(base);
            self.add_imm(offset);
            return true;
        }
        if op == llvm::SC_MM {
            self.add_reg(reg);
        }
        self.add_reg(reg);
        if matches!(op, llvm::LWP_MM | llvm::SWP_MM) {
            match from_number((reg as u16).wrapping_add(1)) {
                Some(next) => self.add_reg(next),
                None => return false,
            }
        }
        self.add_reg(base);
        self.add_imm(offset);
        true
    }

    /// `DecodeMemMMImm16` (line 1391).
    pub fn decode_mem_mm_imm16(&mut self, insn: u32) -> bool {
        self.reg_base_offset(
            RegClass::GPR32,
            field::<21, 5>(insn),
            field::<16, 5>(insn),
            simm16(insn),
        )
    }

    /// `DecodeFMem` (line 1408).
    pub fn decode_f_mem(&mut self, insn: u32) -> bool {
        self.reg_base_offset(
            RegClass::FGR64,
            field::<16, 5>(insn),
            field::<21, 5>(insn),
            simm16(insn),
        )
    }

    /// `DecodeFMemMMR2` (line 1424): `DecodeFMem` with the fields swapped.
    pub fn decode_f_mem_mmr2(&mut self, insn: u32) -> bool {
        self.reg_base_offset(
            RegClass::FGR64,
            field::<21, 5>(insn),
            field::<16, 5>(insn),
            simm16(insn),
        )
    }

    /// `DecodeFMem2` (line 1443): a COP2 register.
    pub fn decode_f_mem2(&mut self, insn: u32) -> bool {
        self.reg_base_offset(
            RegClass::COP2,
            field::<16, 5>(insn),
            field::<21, 5>(insn),
            simm16(insn),
        )
    }

    /// `DecodeFMem3` (line 1459): a COP3 register.
    pub fn decode_f_mem3(&mut self, insn: u32) -> bool {
        self.reg_base_offset(
            RegClass::COP3,
            field::<16, 5>(insn),
            field::<21, 5>(insn),
            simm16(insn),
        )
    }

    /// `DecodeFMemCop2R6` (line 1475).
    pub fn decode_f_mem_cop2_r6(&mut self, insn: u32) -> bool {
        self.reg_base_offset(
            RegClass::COP2,
            field::<16, 5>(insn),
            field::<11, 5>(insn),
            sext32(insn & 0x07ff, 11),
        )
    }

    /// `DecodeFMemCop2MMR6` (line 1492).
    pub fn decode_f_mem_cop2_mmr6(&mut self, insn: u32) -> bool {
        self.reg_base_offset(
            RegClass::COP2,
            field::<21, 5>(insn),
            field::<16, 5>(insn),
            sext32(insn & 0x07ff, 11),
        )
    }

    /// `DecodeSpecial3LlSc` (line 1509): Release 6 `ll`/`sc`.
    pub fn decode_special3_ll_sc(&mut self, insn: u32) -> bool {
        let twice = self.opcode_is(&[llvm::SC_R6, llvm::SCD_R6]);
        let offset = sext32(insn.wrapping_shr(7) & 0x1ff, 9);
        match (
            Self::gpr32(field::<16, 5>(insn)),
            Self::gpr32(field::<21, 5>(insn)),
        ) {
            (Some(rt), Some(base)) => {
                self.mem_operands(rt, twice, base, i64::from(offset));
                true
            }
            _ => false,
        }
    }

    // --- branch and jump targets --------------------------------------------

    /// `DecodeBranchTarget` (line 1530): `SignExtend32<16> * 4 + 4`.
    pub fn decode_branch_target(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset, 16).wrapping_mul(4).wrapping_add(4));
        true
    }

    /// `DecodeBranchTarget1SImm16` (line 1538): `SignExtend32<16> * 2`.
    pub fn decode_branch_target1_s_imm16(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset, 16).wrapping_mul(2));
        true
    }

    /// `DecodeJumpTarget` (line 1546): the 26-bit index `<< 2`, unsigned.
    pub fn decode_jump_target(&mut self, insn: u32) -> bool {
        self.add_unsigned(field::<0, 26>(insn).wrapping_shl(2));
        true
    }

    /// `DecodeBranchTarget21` (line 1554): `SignExtend32<21> * 4 + 4`.
    pub fn decode_branch_target21(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset, 21).wrapping_mul(4).wrapping_add(4));
        true
    }

    /// `DecodeBranchTarget21MM` (line 1563): as `DecodeBranchTarget21`.
    pub fn decode_branch_target21_mm(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset, 21).wrapping_mul(4).wrapping_add(4));
        true
    }

    /// `DecodeBranchTarget26` (line 1572): `SignExtend32<26> * 4 + 4`.
    pub fn decode_branch_target26(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset, 26).wrapping_mul(4).wrapping_add(4));
        true
    }

    /// `DecodeBranchTarget7MM` (line 1581): `SignExtend32<8>(offset << 1)`.
    pub fn decode_branch_target7_mm(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset.wrapping_shl(1), 8));
        true
    }

    /// `DecodeBranchTarget10MM` (line 1589): `SignExtend32<11>(offset << 1)`.
    pub fn decode_branch_target10_mm(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset.wrapping_shl(1), 11));
        true
    }

    /// `DecodeBranchTargetMM` (line 1597): `SignExtend32<16> * 2 + 4`.
    pub fn decode_branch_target_mm(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset, 16).wrapping_mul(2).wrapping_add(4));
        true
    }

    /// `DecodeBranchTarget26MM` (line 1605): `SignExtend32<27>(offset << 1)`.
    pub fn decode_branch_target26_mm(&mut self, offset: u32) -> bool {
        self.add_signed(sext32(offset.wrapping_shl(1), 27));
        true
    }

    /// `DecodeJumpTargetMM` (line 1614): the 26-bit index `<< 1`, unsigned.
    pub fn decode_jump_target_mm(&mut self, insn: u32) -> bool {
        self.add_unsigned(field::<0, 26>(insn).wrapping_shl(1));
        true
    }

    /// `DecodeJumpTargetXMM` (line 1622): the 26-bit index `<< 2`, unsigned.
    pub fn decode_jump_target_xmm(&mut self, insn: u32) -> bool {
        self.add_unsigned(field::<0, 26>(insn).wrapping_shl(2));
        true
    }

    // --- immediates ---------------------------------------------------------

    /// `DecodeAddiur2Simm7` (line 1630).
    pub fn decode_addiur2_simm7(&mut self, value: u32) -> bool {
        match value {
            0 => self.add_imm(1),
            7 => self.add_imm(-1),
            _ => self.add_unsigned(value.wrapping_shl(2)),
        }
        true
    }

    /// `DecodeLi16Imm` (line 1642).
    pub fn decode_li16_imm(&mut self, value: u32) -> bool {
        if value == 0x7f {
            self.add_imm(-1);
        } else {
            self.add_unsigned(value);
        }
        true
    }

    /// `DecodePOOL16BEncodedField` (line 1652).
    pub fn decode_pool16_b_encoded_field(&mut self, value: u32) -> bool {
        self.add_unsigned(if value == 0 { 8 } else { value });
        true
    }

    /// `DecodeUImmWithOffsetAndScale<BITS, OFFSET, SCALE>` (line 1659):
    /// `unsigned` arithmetic throughout.
    pub fn decode_u_imm_with_offset_and_scale<
        const BITS: u32,
        const OFFSET: i32,
        const SCALE: i32,
    >(
        &mut self,
        value: u32,
    ) -> bool {
        let masked = value & 1u32.wrapping_shl(BITS).wrapping_sub(1);
        let scaled = masked.wrapping_mul(SCALE.cast_unsigned());
        self.add_unsigned(scaled.wrapping_add(OFFSET.cast_unsigned()));
        true
    }

    /// `DecodeSImmWithOffsetAndScale<BITS, OFFSET, SCALE>` (line 1669):
    /// `int32_t` arithmetic.
    pub fn decode_s_imm_with_offset_and_scale<
        const BITS: u32,
        const OFFSET: i32,
        const SCALE: i32,
    >(
        &mut self,
        value: u32,
    ) -> bool {
        let imm = sext32(value, BITS).wrapping_mul(SCALE);
        self.add_signed(imm.wrapping_add(OFFSET));
        true
    }

    /// `DecodeUImmWithOffset<BITS, OFFSET>` (line 1678).
    pub fn decode_u_imm_with_offset<const BITS: u32, const OFFSET: i32>(
        &mut self,
        value: u32,
    ) -> bool {
        self.decode_u_imm_with_offset_and_scale::<BITS, OFFSET, 1>(value)
    }

    /// `DecodeInsSize` (line 1686): the size from the `pos` operand already
    /// decoded (operand 2).
    pub fn decode_ins_size(&mut self, insn: u32) -> bool {
        let Some(McOperand::Imm(pos)) = self.operands.get(2) else {
            // getOperand(2).getImm() asserts on anything else.
            return false;
        };
        // `int Pos = getImm()` truncates; `(int)Insn - Pos + 1` is int.
        let size = insn.cast_signed().wrapping_sub(pos as i32).wrapping_add(1);
        self.add_signed(sext32(size.cast_unsigned(), 16));
        true
    }

    /// `DecodeSimm19Lsl2` (line 1697).
    pub fn decode_simm19_lsl2(&mut self, insn: u32) -> bool {
        self.add_signed(sext32(insn, 19).wrapping_mul(4));
        true
    }

    /// `DecodeSimm18Lsl3` (line 1704).
    pub fn decode_simm18_lsl3(&mut self, insn: u32) -> bool {
        self.add_signed(sext32(insn, 18).wrapping_mul(8));
        true
    }

    /// `DecodeSimm9SP` (line 1711): four encodings stand for values outside
    /// the 9-bit range.
    pub fn decode_simm9_sp(&mut self, insn: u32) -> bool {
        let value = match insn {
            0 => 256,
            1 => 257,
            510 => -258,
            511 => -257,
            _ => sext32(insn, 9),
        };
        self.add_signed(value.wrapping_mul(4));
        true
    }

    /// `DecodeANDI16Imm` (line 1725): a 4-bit index into the mask table.
    pub fn decode_andi16_imm(&mut self, insn: u32) -> bool {
        let value = match insn {
            0 => 128,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => 4,
            5 => 7,
            6 => 8,
            7 => 15,
            8 => 16,
            9 => 31,
            10 => 32,
            11 => 63,
            12 => 64,
            13 => 255,
            14 => 32768,
            15 => 65535,
            // assert(Insn < 16).
            _ => return false,
        };
        self.add_signed(value);
        true
    }

    /// `DecodeMovePRegPair` (line 1736).
    fn decode_move_p_reg_pair(&mut self, pair: u32) -> bool {
        let (first, second) = match pair {
            0 => (Reg::A1, Reg::A2),
            1 => (Reg::A1, Reg::A3),
            2 => (Reg::A2, Reg::A3),
            3 => (Reg::A0, Reg::S5),
            4 => (Reg::A0, Reg::S6),
            5 => (Reg::A0, Reg::A1),
            6 => (Reg::A0, Reg::A2),
            7 => (Reg::A0, Reg::A3),
            _ => return false,
        };
        self.add_reg(first);
        self.add_reg(second);
        true
    }

    /// `DecodeMovePOperands` (line 1779): the `rs` field moved in Release 6.
    pub fn decode_move_p_operands(&mut self, insn: u32) -> bool {
        if !self.decode_move_p_reg_pair(field::<7, 3>(insn)) {
            return false;
        }
        let rs = if self.ctx.0 & Ctx::R6 != 0 {
            field::<0, 2>(insn) | field::<3, 1>(insn).wrapping_shl(2)
        } else {
            field::<1, 3>(insn)
        };
        self.decode_gprmm16_move_p_register_class(rs)
            && self.decode_gprmm16_move_p_register_class(field::<4, 3>(insn))
    }

    /// `DecodeSimm23Lsl2` (line 1805): `SignExtend32<25>(insn << 2)`.
    pub fn decode_simm23_lsl2(&mut self, insn: u32) -> bool {
        self.add_signed(sext32(insn.wrapping_shl(2), 25));
        true
    }
}
