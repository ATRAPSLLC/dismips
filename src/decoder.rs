//! [`Decoder`]: a [`Config`] resolved once into the decoder predicates and
//! the table chain, and the decode entry points.

use crate::{
    config::{Config, Endian},
    decode::{Chain, Ctx, Decoded},
    error::{ConfigError, DecodeError},
    generated::features::{Preds, predicates},
    instruction::{Instruction, decoded},
};

/// Decodes MIPS code for one [`Config`].
///
/// Building one resolves the configuration into LLVM's feature bits, the
/// decoder predicates and the tables `getInstruction` consults, so a decode
/// does no configuration work. It is `Copy`; pass it by value or reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Decoder {
    /// The predicates of the decoder tables, evaluated for the config.
    preds: Preds,
    /// The config.
    config: Config,
    /// The tables of the chain.
    chain: Chain,
    /// The facts the custom decoders read.
    ctx: Ctx,
}

const _: () = assert!(size_of::<Decoder>() <= 32);

impl Decoder {
    /// A decoder for `config`.
    ///
    /// # Errors
    ///
    /// A config no target has (see [`ConfigError`]).
    pub const fn new(config: Config) -> Result<Self, ConfigError> {
        let features = match config.features() {
            Ok(features) => features,
            Err(e) => return Err(e),
        };
        Ok(Self {
            preds: predicates(features),
            config,
            chain: Chain::new(features, config.supplement),
            ctx: Ctx::new(features, config.supplement),
        })
    }

    /// The config the decoder decodes for.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// The instruction `found` decoded at `address` from `raw`.
    const fn instruction(&self, found: Decoded, address: u64, raw: u32) -> Instruction {
        decoded(address, raw, found.opcode, found.entry, self.ctx)
    }

    /// Decodes the instruction at the start of `bytes`, located at
    /// `address`.
    ///
    /// A standard-encoding instruction takes 4 bytes. A microMIPS one takes
    /// 2 or 4: the 16-bit tables are tried on the first halfword, then the
    /// 32-bit tables on the first two halfwords, as LLVM does.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Truncated`] when `bytes` is shorter than the unit,
    /// [`DecodeError::Invalid`] when no table accepts it.
    pub fn decode(&self, bytes: &[u8], address: u64) -> Result<Instruction, DecodeError> {
        let big = matches!(self.config.endian, Endian::Big);
        if self.chain.is_micromips() {
            let Some(&[b0, b1]) = bytes.first_chunk::<2>() else {
                return Err(truncated(address, 2, bytes.len()));
            };
            let half = if big {
                u32::from(u16::from_be_bytes([b0, b1]))
            } else {
                u32::from(u16::from_le_bytes([b0, b1]))
            };
            if let Some(found) = self.chain.micromips16(half, &self.preds, self.ctx) {
                return Ok(self.instruction(found, address, half));
            }
            let Some(&[b0, b1, b2, b3]) = bytes.first_chunk::<4>() else {
                return Err(truncated(address, 4, bytes.len()));
            };
            // The first halfword holds the major opcode in both byte orders.
            let word = if big {
                u32::from_be_bytes([b0, b1, b2, b3])
            } else {
                u32::from_be_bytes([b1, b0, b3, b2])
            };
            return match self.chain.micromips32(word, &self.preds, self.ctx) {
                Some(found) => Ok(self.instruction(found, address, word)),
                None => Err(DecodeError::Invalid {
                    address,
                    unit: half,
                    size: 2,
                }),
            };
        }
        let Some(&[b0, b1, b2, b3]) = bytes.first_chunk::<4>() else {
            return Err(truncated(address, 4, bytes.len()));
        };
        let word = if big {
            u32::from_be_bytes([b0, b1, b2, b3])
        } else {
            u32::from_le_bytes([b0, b1, b2, b3])
        };
        self.decode_word(word, address)
    }

    /// Decodes `word` as one 32-bit unit located at `address`: a
    /// standard-encoding word, or for microMIPS a 32-bit instruction with
    /// its first halfword in the high bits (the 16-bit tables are not
    /// consulted).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when no table accepts the word.
    pub fn decode_word(&self, word: u32, address: u64) -> Result<Instruction, DecodeError> {
        let found = if self.chain.is_micromips() {
            self.chain.micromips32(word, &self.preds, self.ctx)
        } else {
            self.chain.standard(word, &self.preds, self.ctx)
        };
        match found {
            Some(found) => Ok(self.instruction(found, address, word)),
            None => Err(DecodeError::Invalid {
                address,
                unit: word,
                size: 4,
            }),
        }
    }

    /// A linear sweep over `bytes`, which start at `address`.
    ///
    /// Each step yields the instruction or the error at the cursor. After an
    /// invalid unit the sweep moves on by the unit's minimum size (4, or 2
    /// for microMIPS); after a truncated one it ends.
    #[must_use]
    pub const fn iter<'a>(&self, bytes: &'a [u8], address: u64) -> Iter<'a> {
        Iter {
            decoder: *self,
            bytes,
            address,
        }
    }
}

/// A [`DecodeError::Truncated`] for a unit of `needed` bytes.
fn truncated(address: u64, needed: u8, available: usize) -> DecodeError {
    DecodeError::Truncated {
        address,
        needed,
        available: u8::try_from(available).unwrap_or(u8::MAX).min(needed),
    }
}

/// The linear sweep of [`Decoder::iter`].
#[derive(Clone, Debug)]
pub struct Iter<'a> {
    /// The decoder.
    decoder: Decoder,
    /// The bytes not yet decoded.
    bytes: &'a [u8],
    /// The address of `bytes[0]`.
    address: u64,
}

impl Iterator for Iter<'_> {
    type Item = Result<Instruction, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            return None;
        }
        let result = self.decoder.decode(self.bytes, self.address);
        let step = match &result {
            Ok(insn) => insn.size(),
            Err(DecodeError::Invalid { size, .. }) => usize::from(*size),
            Err(DecodeError::Truncated { .. }) => self.bytes.len(),
        };
        self.bytes = self.bytes.get(step..).unwrap_or(&[]);
        self.address = self.address.wrapping_add(step as u64);
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use super::*;
    use crate::{
        config::{Encoding, Isa},
        generated::{opcode::Opcode, reg::Reg},
        operand::{CAPACITY, McOperand},
    };

    /// A microMIPS32r3 decoder.
    fn micromips(endian: Endian) -> Decoder {
        Decoder::new(Config::new(Isa::Mips32R3, endian).with_encoding(Encoding::MicroMips)).unwrap()
    }

    /// The longest register lists of both 32-bit forms fill `McOperands`
    /// exactly (readings from the oracle).
    #[test]
    fn longest_register_lists_fit() {
        use McOperand::{Imm, Reg as R};
        let list = [
            Reg::S0,
            Reg::S1,
            Reg::S2,
            Reg::S3,
            Reg::S4,
            Reg::S5,
            Reg::S6,
            Reg::S7,
            Reg::FP,
            Reg::RA,
        ];
        for (be, opcode, offset) in [
            ([0x23, 0x20, 0x50, 0x00], Opcode::LWM32_MM, 0),
            ([0x23, 0x20, 0xd0, 0x04], Opcode::SWM32_MM, 4),
        ] {
            let le = [be[1], be[0], be[3], be[2]];
            for (endian, bytes) in [(Endian::Big, be), (Endian::Little, le)] {
                let insn = micromips(endian).decode(&bytes, 0).unwrap();
                assert_eq!(insn.opcode(), opcode);
                let ops = insn.mc_operands();
                assert_eq!(ops.len(), CAPACITY);
                let mut want: Vec<McOperand> = list.iter().map(|r| R(*r)).collect();
                want.extend([R(Reg::ZERO), Imm(offset)]);
                assert_eq!(ops.as_slice(), want.as_slice());
            }
        }
        // The 16-bit form: `$s0`-`$s3`, `$ra`, then `12($sp)`.
        let insn = micromips(Endian::Big).decode(&[0x45, 0x33], 0).unwrap();
        assert_eq!(insn.opcode(), Opcode::LWM16_MM);
        assert_eq!(insn.mc_operands().len(), 7);
    }

    #[test]
    fn truncated_units_report_what_they_need() {
        let standard = Decoder::new(Config::new(Isa::Mips32R2, Endian::Big)).unwrap();
        assert_eq!(
            standard.decode(&[0x27, 0xbd, 0xff], 8),
            Err(DecodeError::Truncated {
                address: 8,
                needed: 4,
                available: 3
            })
        );
        let mm = micromips(Endian::Big);
        assert_eq!(
            mm.decode(&[0x45], 0),
            Err(DecodeError::Truncated {
                address: 0,
                needed: 2,
                available: 1
            })
        );
        // A 32-bit major opcode in the first halfword needs the second.
        assert_eq!(
            mm.decode(&[0x23, 0x20], 0),
            Err(DecodeError::Truncated {
                address: 0,
                needed: 4,
                available: 2
            })
        );
    }

    #[test]
    fn sweep_steps_over_invalid_units_and_stops_at_truncation() {
        let decoder = Decoder::new(Config::new(Isa::Mips32R2, Endian::Big)).unwrap();
        let bytes = [0xff, 0xff, 0xff, 0xff, 0x27, 0xbd, 0xff, 0xe0, 0x00];
        let items: Vec<_> = decoder.iter(&bytes, 0x100).collect();
        assert_eq!(items.len(), 3);
        assert!(matches!(
            items[0],
            Err(DecodeError::Invalid {
                address: 0x100,
                size: 4,
                ..
            })
        ));
        let insn = items[1].unwrap();
        assert_eq!(
            (insn.opcode(), insn.address(), insn.size()),
            (Opcode::ADDiu, 0x104, 4)
        );
        assert!(matches!(
            items[2],
            Err(DecodeError::Truncated { address: 0x108, .. })
        ));
    }
}
