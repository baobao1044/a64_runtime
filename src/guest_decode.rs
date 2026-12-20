//! Decoder for the A64 integer subset used by the expanded guest interpreter.
//!
//! Operands use their encoded register numbers, including 31. The instruction
//! consumer determines whether 31 denotes SP or ZR in the particular position.
//! Memory offsets and branch displacements are in bytes. MOVZ and arithmetic
//! immediates already include their encoded shift.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    W32,
    X64,
}

impl Width {
    fn from_bit(bit: bool) -> Self {
        if bit { Self::X64 } else { Self::W32 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction {
    MovZ {
        width: Width,
        rd: u8,
        value: u64,
    },
    AddSubImm {
        width: Width,
        rd: u8,
        rn: u8,
        imm: u64,
        sub: bool,
        set_flags: bool,
    },
    LoadStoreUimm {
        width: Width,
        rt: u8,
        rn: u8,
        offset: u64,
        load: bool,
    },
    /// Add this signed byte offset to the current PC's 4 KiB page base.
    /// Register 31 denotes XZR, not SP. The immediate is already scaled.
    Adrp {
        rd: u8,
        offset: i64,
    },
    /// Read the guest-thread-local TPIDR_EL0 value (never a host system register).
    ReadThreadPointer {
        rt: u8,
    },
    /// Covers both CBZ and CBNZ. Offset is relative to the current PC.
    Cbnz {
        width: Width,
        rt: u8,
        offset: i64,
        nonzero: bool,
    },
    Ret {
        rn: u8,
    },
    /// Direct branch with link. Offset is signed bytes from the current PC.
    Bl {
        offset: i64,
    },
    /// Branch through Xn without setting link (31 means XZR, never SP).
    Br {
        rn: u8,
    },
    /// Branch with link through Xn (31 means XZR, never SP).
    Blr {
        rn: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    Unsupported(u32),
    ReservedEncoding(u32),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(word) => write!(f, "unsupported A64 instruction {word:#010x}"),
            Self::ReservedEncoding(word) => write!(f, "reserved A64 encoding {word:#010x}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Decode one architectural instruction word (use little endian to read A64
/// instructions from bytes). Does not change guest registers or memory.
pub fn decode(word: u32) -> Result<Instruction, DecodeError> {
    let width = Width::from_bit(word & (1 << 31) != 0);
    let rd = (word & 31) as u8;
    let rn = ((word >> 5) & 31) as u8;
    let imm12 = u64::from((word >> 10) & 0xfff);

    // Only MRS Xt, TPIDR_EL0. All other register reads and all writes stay unsupported.
    if word & 0xffff_ffe0 == 0xd53b_d040 {
        return Ok(Instruction::ReadThreadPointer { rt: rd });
    }

    // ADRP has op=1 in bit 31; ADR uses op=0 and remains unsupported.
    // immhi[23:5] and immlo[30:29] form a signed count of 4 KiB pages.
    if word & 0x9f00_0000 == 0x9000_0000 {
        let immediate = i64::from((((word >> 5) & 0x7ffff) << 2) | ((word >> 29) & 3));
        let pages = if immediate & 0x10_0000 != 0 {
            immediate - 0x20_0000
        } else {
            immediate
        };
        return Ok(Instruction::Adrp {
            rd,
            offset: pages * 4096,
        });
    }

    if word & 0x7f80_0000 == 0x5280_0000 {
        let hw = (word >> 21) & 3;
        if width == Width::W32 && hw >= 2 {
            return Err(DecodeError::ReservedEncoding(word));
        }
        let value = u64::from((word >> 5) & 0xffff) << (16 * hw);
        return Ok(Instruction::MovZ { width, rd, value });
    }

    // Bits 28:23 are fixed, including bit 23; sh is bit 22.
    if word & 0x1f80_0000 == 0x1100_0000 {
        let imm = if word & (1 << 22) != 0 {
            imm12 << 12
        } else {
            imm12
        };
        return Ok(Instruction::AddSubImm {
            width,
            rd,
            rn,
            imm,
            sub: word & (1 << 30) != 0,
            set_flags: word & (1 << 29) != 0,
        });
    }

    // Match size=1x, V=0, unsigned scaled immediate, opc=0x.
    // This excludes sign-extending, SIMD, byte and halfword operations.
    if word & 0xbf80_0000 == 0xb900_0000 {
        let doubleword = word & (1 << 30) != 0;
        return Ok(Instruction::LoadStoreUimm {
            width: Width::from_bit(doubleword),
            rt: rd,
            rn,
            offset: imm12 << (if doubleword { 3 } else { 2 }),
            load: word & (1 << 22) != 0,
        });
    }

    if word & 0x7e00_0000 == 0x3400_0000 {
        let imm19 = i64::from((word >> 5) & 0x7ffff);
        let displacement = if imm19 & 0x40000 != 0 {
            imm19 - 0x80000
        } else {
            imm19
        };
        return Ok(Instruction::Cbnz {
            width,
            rt: rd,
            offset: displacement * 4,
            nonzero: word & (1 << 24) != 0,
        });
    }

    // Bits 31:26 fixed at 100101 (the B encoding is distinct).
    if word & 0xfc00_0000 == 0x9400_0000 {
        let imm26 = i64::from(word & 0x03ff_ffff);
        let displacement = if imm26 & 0x0200_0000 != 0 {
            imm26 - 0x0400_0000
        } else {
            imm26
        };
        return Ok(Instruction::Bl {
            offset: displacement * 4,
        });
    }

    // Only Rn (bits 9:5) varies. Authenticated branches are not accepted.
    if word & 0xffff_fc1f == 0xd61f_0000 {
        return Ok(Instruction::Br { rn });
    }

    if word & 0xffff_fc1f == 0xd65f_0000 {
        return Ok(Instruction::Ret { rn });
    }

    // Only Rn (bits 9:5) varies in the non-authenticated BLR encoding.
    if word & 0xffff_fc1f == 0xd63f_0000 {
        return Ok(Instruction::Blr { rn });
    }

    Err(DecodeError::Unsupported(word))
}

#[cfg(test)]
mod tests {
    use super::{DecodeError, Instruction::*, Width::*, decode};

    #[test]
    fn llvm_mc_bl_immediate_and_unauthenticated_br() {
        // Independent AArch64 LLVM encodings. BL endpoints are signed imm26
        // times four, not two's-complement of the unscaled instruction word.
        for (word, offset) in [
            (0x9400_0000, 0),
            (0x95ff_ffff, 134_217_724),
            (0x9600_0000, -134_217_728),
            (0x97ff_ffff, -4),
        ] {
            assert_eq!(decode(word), Ok(Bl { offset }));
        }
        for (word, rn) in [
            (0xd61f_0000, 0),
            (0xd61f_0200, 16),
            (0xd61f_0260, 19),
            (0xd61f_03c0, 30),
            (0xd61f_03e0, 31),
        ] {
            assert_eq!(decode(word), Ok(Br { rn }));
        }
        assert_eq!(decode(0xd63f_0200), Ok(Blr { rn: 16 }));
        assert_eq!(decode(0xd65f_0200), Ok(Ret { rn: 16 }));
        for word in [
            0x1400_0001, // B without link
            0xd71f_0a11, // BRAA X16, X17
            0xd71f_0e11, // BRAB X16, X17
            0xd61f_0a1f, // BRAAZ X16
            0xd63f_0a1f, // BLRAAZ X16
        ] {
            assert_eq!(decode(word), Err(DecodeError::Unsupported(word)));
        }
    }

    #[test]
    fn llvm_mc_adrp_signed_page_extremes_and_zr() {
        // Independent little-endian words emitted by llvm-mc -triple=aarch64
        // -show-encoding for 0, +4096, +8192, +4294963200, -4294967296, -4096.
        for (word, rd, offset) in [
            (0x9000_0003, 3, 0),
            (0xb000_000a, 10, 4096),
            (0xd000_000c, 12, 8192),
            (0xf07f_ffe4, 4, 4_294_963_200),
            (0x9080_0005, 5, -4_294_967_296),
            (0xf0ff_ffff, 31, -4096),
        ] {
            assert_eq!(decode(word), Ok(Adrp { rd, offset }));
        }
        // Bit 31 distinguishes ADR from ADRP; bit 24 is fixed for this class.
        assert_eq!(
            decode(0x1000_0000),
            Err(DecodeError::Unsupported(0x1000_0000))
        );
        assert!(matches!(decode(0x9100_0000), Ok(AddSubImm { .. })));
    }

    // Independently assembled on Windows with llvm-mc -triple=aarch64
    // -show-encoding. Constants are the emitted bytes in little-endian order,
    // not values produced by an encoder sharing the decoder's masks.
    #[test]
    fn llvm_mc_integer_fixture() {
        let cases = [
            (
                0x52a2_4685,
                MovZ {
                    width: W32,
                    rd: 5,
                    value: 0x1234_0000,
                },
            ),
            (
                0xd2fe_01b5,
                MovZ {
                    width: X64,
                    rd: 21,
                    value: 0xf00d_0000_0000_0000,
                },
            ),
            (
                0xd2c0_003f,
                MovZ {
                    width: X64,
                    rd: 31,
                    value: 1 << 32,
                },
            ),
            (
                0x9140_0fe7,
                AddSubImm {
                    width: X64,
                    rd: 7,
                    rn: 31,
                    imm: 3 << 12,
                    sub: false,
                    set_flags: false,
                },
            ),
            (
                0x713f_fc5f,
                AddSubImm {
                    width: W32,
                    rd: 31,
                    rn: 2,
                    imm: 4095,
                    sub: true,
                    set_flags: true,
                },
            ),
            (
                0x3100_4548,
                AddSubImm {
                    width: W32,
                    rd: 8,
                    rn: 10,
                    imm: 17,
                    sub: false,
                    set_flags: true,
                },
            ),
            (
                0xd100_43ff,
                AddSubImm {
                    width: X64,
                    rd: 31,
                    rn: 31,
                    imm: 16,
                    sub: true,
                    set_flags: false,
                },
            ),
            (
                0xb97f_fce4,
                LoadStoreUimm {
                    width: W32,
                    rt: 4,
                    rn: 7,
                    offset: 16380,
                    load: true,
                },
            ),
            (
                0xf93f_ffe9,
                LoadStoreUimm {
                    width: X64,
                    rt: 9,
                    rn: 31,
                    offset: 32760,
                    load: false,
                },
            ),
            (
                0xb900_003f,
                LoadStoreUimm {
                    width: W32,
                    rt: 31,
                    rn: 1,
                    offset: 0,
                    load: false,
                },
            ),
            (
                0xf940_03ff,
                LoadStoreUimm {
                    width: X64,
                    rt: 31,
                    rn: 31,
                    offset: 0,
                    load: true,
                },
            ),
            (
                0x34ff_ffe7,
                Cbnz {
                    width: W32,
                    rt: 7,
                    offset: -4,
                    nonzero: false,
                },
            ),
            (
                0xb57f_fff1,
                Cbnz {
                    width: X64,
                    rt: 17,
                    offset: 1048572,
                    nonzero: true,
                },
            ),
            (
                0xb480_001f,
                Cbnz {
                    width: X64,
                    rt: 31,
                    offset: -1048576,
                    nonzero: false,
                },
            ),
            (
                0x3500_0000,
                Cbnz {
                    width: W32,
                    rt: 0,
                    offset: 0,
                    nonzero: true,
                },
            ),
            (0xd65f_0260, Ret { rn: 19 }),
            (0xd65f_03c0, Ret { rn: 30 }),
            (0xd65f_03e0, Ret { rn: 31 }),
            (0xd63f_0000, Blr { rn: 0 }),
            (0xd63f_0100, Blr { rn: 8 }),
            (0xd63f_0200, Blr { rn: 16 }),
            (0xd63f_0260, Blr { rn: 19 }),
            (0xd63f_03c0, Blr { rn: 30 }),
            (0xd63f_03e0, Blr { rn: 31 }),
        ];
        for (word, want) in cases {
            assert_eq!(decode(word), Ok(want), "{word:08x}");
        }
    }

    #[test]
    fn llvm_mc_neighboring_classes_do_not_match() {
        for (word, asm) in [
            (0x7280_0065, "movk w5,#3"),
            (0x9280_0000, "movn x0,#0"),
            (0xf840_0020, "ldur x0,[x1]"),
            (0x3dc0_0000, "ldr q0,[x0]"),
            (0xb980_0000, "ldrsw x0,[x0]"),
            (0x3940_0000, "ldrb w0,[x0]"),
            (0xb862_6820, "ldr w0,[x1,x2]"),
            (0x8b03_0042, "add x2,x2,x3"),
            (0x3618_0082, "tbz w2,#3,#16"),
            (0xd73f_0a74, "blraa x19,x20"),
            (0xd73f_0e74, "blrab x19,x20"),
            (0xd63f_0a7f, "blraaz x19"),
            (0xd63f_0e7f, "blrabz x19"),
        ] {
            assert_eq!(decode(word), Err(DecodeError::Unsupported(word)), "{asm}");
        }
    }

    #[test]
    fn rejects_bad_halfword_and_fixed_fields() {
        for bad in [0x52c0_0000, 0x52e0_0000] {
            assert_eq!(decode(bad), Err(DecodeError::ReservedEncoding(bad)));
        }
        for bad in [
            0x1180_0000,
            0xd65f_03c1,
            0xd65f_07c0,
            0xd63f_0261,
            0xd63f_0660,
        ] {
            assert_eq!(decode(bad), Err(DecodeError::Unsupported(bad)));
        }
    }
}
