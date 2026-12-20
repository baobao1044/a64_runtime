//! Checked decoder for the A64/X0-only integer kernel subset.
use crate::Op;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    Unsupported { index: usize, word: u32 },
    BadTarget { index: usize, delta_words: i32 },
    MissingFinalRet,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Unsupported { index, word } => {
                write!(f, "unsupported A64 word {word:#010x} at word {index}")
            }
            Self::BadTarget { index, delta_words } => {
                write!(
                    f,
                    "branch at word {index} goes {delta_words:+} words outside the program"
                )
            }
            Self::MissingFinalRet => f.write_str("program must end with RET X30"),
        }
    }
}
impl std::error::Error for DecodeError {}

const RET_X30: u32 = 0xd65f_03c0;

/// Decode host-endian instruction values (read binary files as little-endian).
/// Branch destinations are absolute *word indices*, relative to the branch's own PC.
/// Even unreachable trailing words are validated; a final RET prevents fallthrough.
pub fn decode(words: &[u32]) -> Result<Vec<Op>, DecodeError> {
    let mut ops = Vec::with_capacity(words.len());
    for (index, &w) in words.iter().enumerate() {
        let op = if w == RET_X30 {
            Op::Ret
        } else if w & 0xff80_001f == 0xd280_0000 {
            let imm16 = u64::from((w >> 5) & 0xffff);
            let shift = 16 * ((w >> 21) & 3);
            Op::Mov(imm16 << shift)
        } else if matches!(w & 0xff80_03ff, 0x9100_0000 | 0xd100_0000) {
            let imm12 = u64::from((w >> 10) & 0xfff);
            let imm = imm12 << (12 * ((w >> 22) & 1));
            if w & (1 << 30) == 0 {
                Op::Add(imm)
            } else {
                Op::Sub(imm)
            }
        } else if w & 0xff00_001f == 0xb500_0000 {
            let field = ((w >> 5) & 0x7ffff) as i32;
            let delta_words = (field ^ 0x40000) - 0x40000;
            let target = index
                .checked_add_signed(delta_words as isize)
                .filter(|&t| t < words.len())
                .ok_or(DecodeError::BadTarget { index, delta_words })?;
            Op::Cbnz(target)
        } else {
            return Err(DecodeError::Unsupported { index, word: w });
        };
        ops.push(op);
    }
    if words.last() != Some(&RET_X30) {
        return Err(DecodeError::MissingFinalRet);
    }
    Ok(ops)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_accepts_all_four_halfwords() {
        for hw in 0..4 {
            let w = 0xd280_0000 | (hw << 21) | (0xabcd << 5);
            let ops = decode(&[w, RET_X30]).unwrap();
            assert!(matches!(ops[..], [Op::Mov(x), Op::Ret] if x == 0xabcdu64 << (hw * 16)));
        }
    }

    #[test]
    fn add_sub_immediates_and_shifts() {
        for sh in 0..2 {
            for imm in [0, 1, 0x7ff, 0xfff] {
                let bits = (sh << 22) | (imm << 10);
                let ops = decode(&[0x9100_0000 | bits, 0xd100_0000 | bits, RET_X30]).unwrap();
                let expected = u64::from(imm) << (sh * 12);
                assert!(
                    matches!(ops[..], [Op::Add(a), Op::Sub(b), Op::Ret] if a == expected && b == expected)
                );
            }
        }
    }

    #[test]
    fn branches_use_pc_of_branch_not_next_pc() {
        let ops = decode(&[0xb500_0040, 0xb5ff_ffe0, 0xb500_0000, RET_X30]).unwrap();
        assert!(matches!(
            ops[..],
            [Op::Cbnz(2), Op::Cbnz(0), Op::Cbnz(2), Op::Ret]
        ));
        for (w, delta_words) in [
            (0xb5ff_ffe0, -1),
            (0xb500_0040, 2),
            (0xb580_0000, -262144),
            (0xb57f_ffe0, 262143),
        ] {
            assert!(
                matches!(decode(&[w, RET_X30]), Err(DecodeError::BadTarget { index: 0, delta_words: d }) if d == delta_words)
            );
        }
    }

    #[test]
    fn rejects_other_registers_widths_and_flag_updates() {
        for w in [
            0xd280_0001,
            0xd280_001f,
            0x5280_0000,
            0xf280_0000,
            0x9100_0001,
            0x9100_0020,
            0x9100_03e0,
            0x1100_0000,
            0x9180_0000,
            0xb100_0000,
            0xf100_0000,
            0xb500_0001,
            0x3500_0000,
            0xb400_0000,
            0xd65f_0000,
            0xd503_201f,
        ] {
            assert!(
                matches!(decode(&[RET_X30, w, RET_X30]), Err(DecodeError::Unsupported { index: 1, word }) if word == w)
            );
        }
    }

    #[test]
    fn requires_final_ret() {
        assert!(matches!(decode(&[]), Err(DecodeError::MissingFinalRet)));
        assert!(matches!(
            decode(&[RET_X30, 0xd280_0000]),
            Err(DecodeError::MissingFinalRet)
        ));
        assert!(matches!(decode(&[RET_X30]).unwrap()[..], [Op::Ret]));
    }
}
