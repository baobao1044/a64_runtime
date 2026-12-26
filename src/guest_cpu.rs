//! Architectural integer state for an AArch64 guest. This module never runs host code.
//! An instruction decoder must choose the meaning of register encoding 31 at each
//! operand site; it is not a thirty-second general-purpose register.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    W32,
    X64,
}

impl Width {
    const fn mask(self) -> u64 {
        match self {
            Self::W32 => u32::MAX as u64,
            Self::X64 => u64::MAX,
        }
    }
    const fn sign(self) -> u64 {
        match self {
            Self::W32 => 1 << 31,
            Self::X64 => 1 << 63,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reg31Role {
    Zero,
    StackPointer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidReg(pub u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Location {
    X(u8),
    Zero,
    Sp,
}

/// Validated location. The private representation prevents out-of-range indexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reg(Location);

impl Reg {
    pub const fn new(encoding: u8, role: Reg31Role) -> Result<Self, InvalidReg> {
        match encoding {
            0..=30 => Ok(Self(Location::X(encoding))),
            31 => Ok(Self(match role {
                Reg31Role::Zero => Location::Zero,
                Reg31Role::StackPointer => Location::Sp,
            })),
            other => Err(InvalidReg(other)),
        }
    }
}

/// PSTATE.NZCV bits; `c` means *no borrow* for subtraction.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Nzcv {
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub v: bool,
}

fn finish(width: Width, value: u64, carry: bool, overflow: bool) -> (u64, Nzcv) {
    (
        value,
        Nzcv {
            n: value & width.sign() != 0,
            z: value == 0,
            c: carry,
            v: overflow,
        },
    )
}

/// ADDS semantics. Inputs are truncated to operand width before the operation.
pub fn add_flags(width: Width, lhs: u64, rhs: u64) -> (u64, Nzcv) {
    let (a, b) = (lhs & width.mask(), rhs & width.mask());
    let value = a.wrapping_add(b) & width.mask();
    finish(
        width,
        value,
        value < a,
        (!(a ^ b) & (a ^ value) & width.sign()) != 0,
    )
}

/// SUBS semantics. Compare unsigned operands for C, not the sign of the result.
pub fn sub_flags(width: Width, lhs: u64, rhs: u64) -> (u64, Nzcv) {
    let (a, b) = (lhs & width.mask(), rhs & width.mask());
    let value = a.wrapping_sub(b) & width.mask();
    finish(
        width,
        value,
        a >= b,
        ((a ^ b) & (a ^ value) & width.sign()) != 0,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcError {
    Unaligned(u64),
    AddressOverflow,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuState {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    thread_pointer: u64,
    cntvct: u64,
    pub nzcv: Nzcv,
}

impl CpuState {
    pub fn read(&self, reg: Reg, width: Width) -> u64 {
        let value = match reg.0 {
            Location::X(i) => self.x[i as usize],
            Location::Sp => self.sp,
            Location::Zero => 0,
        };
        value & width.mask()
    }

    /// Writing Wn (including WSP) zero-extends into the 64-bit location.
    pub fn write(&mut self, reg: Reg, width: Width, value: u64) {
        let value = value & width.mask();
        match reg.0 {
            Location::X(i) => self.x[i as usize] = value,
            Location::Sp => self.sp = value,
            Location::Zero => {}
        }
    }

    /// Current TPIDR_EL0 bits for this guest CPU, initially zero.
    pub const fn thread_pointer(&self) -> u64 {
        self.thread_pointer
    }

    /// Set TPIDR_EL0 from trusted setup for this guest CPU. This stores guest
    /// address/data bits only; it neither maps memory nor accesses a host pointer.
    pub fn set_thread_pointer(&mut self, value: u64) {
        self.thread_pointer = value;
    }

    pub const fn pc(&self) -> u64 {
        self.pc
    }

    /// This execution model rejects misaligned instruction addresses. No mutation on error.
    pub fn set_pc(&mut self, address: u64) -> Result<(), PcError> {
        if address & 3 != 0 {
            return Err(PcError::Unaligned(address));
        }
        self.pc = address;
        Ok(())
    }

    /// Relative to the current instruction in *bytes*, not instructions. Use 4 to step.
    /// Refuses wraparound instead of silently mapping an invalid fetch into guest memory.
    pub fn advance_pc(&mut self, bytes: i64) -> Result<(), PcError> {
        self.set_pc(
            self.pc
                .checked_add_signed(bytes)
                .ok_or(PcError::AddressOverflow)?,
        )
    }

    pub(crate) fn raw_regs_mut(&mut self) -> &mut [u64; 31] {
        &mut self.x
    }

    pub(crate) fn raw_sp(&self) -> u64 {
        self.sp
    }

    pub(crate) fn set_raw_sp(&mut self, sp: u64) {
        self.sp = sp;
    }

    pub(crate) fn raw_cntvct(&self) -> u64 {
        self.cntvct
    }

    pub(crate) fn set_raw_cntvct(&mut self, v: u64) {
        self.cntvct = v;
    }

    pub fn advance_cntvct(&mut self, ticks: u64) -> u64 {
        self.cntvct = self.cntvct.wrapping_add(ticks);
        self.cntvct
    }

    pub(crate) fn set_raw_regs(&mut self, regs: [u64; 31]) {
        self.x = regs;
    }

    pub(crate) fn raw_regs(&self) -> &[u64; 31] {
        &self.x
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_pointer_is_full_width_and_private_to_the_guest_cpu() {
        let (mut a, mut b) = (CpuState::default(), CpuState::default());
        assert_eq!((a.thread_pointer(), b.thread_pointer()), (0, 0));

        let sp = Reg::new(31, Reg31Role::StackPointer).unwrap();
        let x0 = Reg::new(0, Reg31Role::Zero).unwrap();
        a.set_pc(0x2000).unwrap();
        a.write(sp, Width::X64, 0x3000);
        a.write(x0, Width::X64, 42);
        a.nzcv.z = true;
        a.set_thread_pointer(0x1_2345_6789);

        assert_eq!((a.thread_pointer(), b.thread_pointer()), (0x1_2345_6789, 0));
        assert_eq!(a.pc(), 0x2000);
        assert_eq!(a.read(sp, Width::X64), 0x3000);
        assert_eq!(a.read(x0, Width::X64), 42);
        assert!(a.nzcv.z);

        let snapshot = a.clone();
        assert_eq!(snapshot, a);
        b.set_thread_pointer(u64::MAX);
        a.set_thread_pointer(0);
        assert_eq!(snapshot.thread_pointer(), 0x1_2345_6789);
        assert_eq!(a.thread_pointer(), 0);
        assert_eq!(b.thread_pointer(), u64::MAX);
        assert_ne!(snapshot, a);
    }

    #[test]
    fn every_encoding_has_only_its_legal_meaning() {
        let mut s = CpuState::default();
        for i in 0..31 {
            s.write(
                Reg::new(i, Reg31Role::Zero).unwrap(),
                Width::X64,
                u64::from(i) + 1,
            );
        }
        for i in 0..31 {
            for role in [Reg31Role::Zero, Reg31Role::StackPointer] {
                let r = Reg::new(i, role).unwrap();
                assert_eq!(s.read(r, Width::X64), u64::from(i) + 1);
            }
        }
        for i in 32..=u8::MAX {
            for role in [Reg31Role::Zero, Reg31Role::StackPointer] {
                assert_eq!(Reg::new(i, role), Err(InvalidReg(i)));
            }
        }
    }

    #[test]
    fn stack_zero_and_writes_are_independent() {
        let mut s = CpuState::default();
        let x = Reg::new(30, Reg31Role::Zero).unwrap();
        let sp = Reg::new(31, Reg31Role::StackPointer).unwrap();
        let zr = Reg::new(31, Reg31Role::Zero).unwrap();
        s.write(sp, Width::X64, 0x1234_5678_9876_4321);
        s.write(x, Width::X64, u64::MAX);
        s.write(zr, Width::X64, u64::MAX);
        assert_eq!(s.read(sp, Width::W32), 0x9876_4321);
        assert_eq!(s.read(sp, Width::X64), 0x1234_5678_9876_4321);
        assert_eq!(s.read(zr, Width::X64), 0);
        s.write(x, Width::W32, 0xaaaa_bbbb_ffff_ffff);
        s.write(sp, Width::W32, 0xffff_ffff_8000_0000);
        assert_eq!(s.read(x, Width::X64), 0xffff_ffff);
        assert_eq!(s.read(sp, Width::X64), 0x8000_0000);
        assert_eq!(s.read(zr, Width::W32), 0);
        assert_eq!(s.pc(), 0);
        assert_eq!(s.nzcv, Nzcv::default());
    }

    #[test]
    fn guest_pc_checks_alignment_wrap_and_negative_offsets_without_mutating_on_error() {
        let mut s = CpuState::default();
        assert_eq!(s.advance_pc(-4), Err(PcError::AddressOverflow));
        assert_eq!(s.pc(), 0);
        s.set_pc(8).unwrap();
        s.advance_pc(-4).unwrap();
        assert_eq!(s.pc(), 4);
        assert_eq!(s.advance_pc(2), Err(PcError::Unaligned(6)));
        assert_eq!(s.set_pc(5), Err(PcError::Unaligned(5)));
        assert_eq!(s.pc(), 4);
        s.set_pc(u64::MAX - 3).unwrap();
        assert_eq!(s.advance_pc(4), Err(PcError::AddressOverflow));
        assert_eq!(s.pc(), u64::MAX - 3);
        s.set_pc(1 << 63).unwrap();
        s.advance_pc(i64::MIN).unwrap();
        assert_eq!(s.pc(), 0);
    }

    #[test]
    fn signed_overflow_and_unsigned_carry_are_distinct() {
        for (w, sign, max) in [
            (Width::X64, 1 << 63, u64::MAX),
            (Width::W32, 1 << 31, u32::MAX as u64),
        ] {
            assert_eq!(
                add_flags(w, sign - 1, 1),
                (
                    sign,
                    Nzcv {
                        n: true,
                        z: false,
                        c: false,
                        v: true
                    }
                )
            );
            assert_eq!(
                add_flags(w, max, 1),
                (
                    0,
                    Nzcv {
                        n: false,
                        z: true,
                        c: true,
                        v: false
                    }
                )
            );
            assert_eq!(
                sub_flags(w, 0, 1),
                (
                    max,
                    Nzcv {
                        n: true,
                        z: false,
                        c: false,
                        v: false
                    }
                )
            );
            assert_eq!(
                sub_flags(w, sign, 1),
                (
                    sign - 1,
                    Nzcv {
                        n: false,
                        z: false,
                        c: true,
                        v: true
                    }
                )
            );
            assert_eq!(
                sub_flags(w, sign, sign),
                (
                    0,
                    Nzcv {
                        n: false,
                        z: true,
                        c: true,
                        v: false
                    }
                )
            );
        }
    }

    /// Independent arithmetic oracle using wide signed math and modular reduction.
    fn oracle(w: Width, a: u64, b: u64, sub: bool) -> (u64, Nzcv) {
        let modulus: i128 = match w {
            Width::W32 => 1i128 << 32,
            Width::X64 => 1i128 << 64,
        };
        let (a, b) = (i128::from(a) % modulus, i128::from(b) % modulus);
        let signed = |x: i128| if x >= modulus / 2 { x - modulus } else { x };
        let raw = if sub { a - b } else { a + b };
        let exact = if sub {
            signed(a) - signed(b)
        } else {
            signed(a) + signed(b)
        };
        let val = raw.rem_euclid(modulus);
        (
            val as u64,
            Nzcv {
                n: val >= modulus / 2,
                z: val == 0,
                c: if sub { raw >= 0 } else { raw >= modulus },
                v: !(-modulus / 2..modulus / 2).contains(&exact),
            },
        )
    }

    #[test]
    fn arithmetic_matches_wide_reference_on_boundary_pairs_and_deterministic_inputs() {
        let mut seed = 0x5d58_2e62_4276_e715u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let edge = [
            0,
            1,
            2,
            0x7fff_fffe,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x1_0000_0000,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            u64::MAX - 1,
            u64::MAX,
        ];
        let validate = |a, b| {
            for w in [Width::W32, Width::X64] {
                assert_eq!(
                    add_flags(w, a, b),
                    oracle(w, a, b, false),
                    "add {w:?} {a:#x} {b:#x}"
                );
                assert_eq!(
                    sub_flags(w, a, b),
                    oracle(w, a, b, true),
                    "sub {w:?} {a:#x} {b:#x}"
                );
            }
        };
        for a in edge {
            for b in edge {
                validate(a, b);
            }
        }
        for _ in 0..4096 {
            validate(next(), next());
        }
    }
}
