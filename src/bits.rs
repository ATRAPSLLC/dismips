//! Bit-field extraction and sign extension: LLVM's `fieldFromInstruction`,
//! `SignExtend32` and `SignExtend64`.
//!
//! Every operation wraps by definition, so the arithmetic lints hold without
//! exceptions and no input can panic.

/// Bits `START .. START + LEN` of `w`, shifted down (`fieldFromInstruction`).
#[must_use]
#[inline(always)]
pub const fn field<const START: u32, const LEN: u32>(w: u32) -> u32 {
    let shifted = w.wrapping_shr(START);
    if LEN >= 32 {
        shifted
    } else {
        shifted & 1u32.wrapping_shl(LEN).wrapping_sub(1)
    }
}

/// The low `bits` bits of `value` as a signed number (`SignExtend32<bits>`).
#[must_use]
#[inline(always)]
pub const fn sext32(value: u32, bits: u32) -> i32 {
    let shift = 32u32.wrapping_sub(bits);
    value.wrapping_shl(shift).cast_signed().wrapping_shr(shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_extracts_every_width() {
        assert_eq!(field::<26, 6>(0xfc00_0000), 0x3f);
        assert_eq!(field::<0, 16>(0x1234_5678), 0x5678);
        assert_eq!(field::<0, 32>(0xdead_beef), 0xdead_beef);
        assert_eq!(field::<31, 1>(0x8000_0000), 1);
        assert_eq!(field::<4, 0>(0xffff_ffff), 0);
    }

    #[test]
    fn sext32_matches_llvm_sign_extend() {
        assert_eq!(sext32(0xffff, 16), -1);
        assert_eq!(sext32(0x7fff, 16), 0x7fff);
        assert_eq!(sext32(0x8000, 16), -0x8000);
        assert_eq!(sext32(0x1ff, 9), -1);
        assert_eq!(sext32(0x100, 9), -256);
        assert_eq!(sext32(0x1234_5678, 32), 0x1234_5678);
        // Bits above the width are ignored, as in LLVM.
        assert_eq!(sext32(0xffff_0001, 16), 1);
    }
}
