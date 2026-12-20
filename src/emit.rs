//! Straight-line native code generator for the ARM64/X0 subset.
//! Win64: RCX = guest X0, RDX = remaining fuel, R8 = output, R9 = scratch.
//! No stack use, host calls, guest-supplied code, or nonvolatile register writes.
use crate::{Op, RunError};

#[derive(Clone, Copy)]
enum Label {
    Guest(usize),
    Exhausted,
}

fn jump(code: &mut Vec<u8>, relocs: &mut Vec<(usize, Label)>, cond: u8, target: Label) {
    code.extend_from_slice(&[0x0f, cond]); // Jcc rel32
    relocs.push((code.len(), target));
    code.extend_from_slice(&[0; 4]);
}

/// Produces code for extern "system" fn(u64, u64, *mut u64) -> u32 on x86-64 Windows.
/// The caller supplies a valid writable output pointer. No write occurs on exhaustion.
pub(crate) fn emit(ops: &[Op]) -> Result<Vec<u8>, RunError> {
    if !matches!(ops.last(), Some(Op::Ret)) {
        return Err(RunError::InvalidProgram);
    }
    let mut size = 6usize; // shared out-of-budget return
    let mut jumps = ops.len(); // one branch to Exhausted in each prologue
    for op in ops {
        let body = match op {
            Op::Mov(_) => 10,
            Op::Add(_) | Op::Sub(_) => 13,
            Op::Cbnz(i) => {
                if *i >= ops.len() {
                    return Err(RunError::InvalidProgram);
                }
                jumps = jumps.checked_add(1).ok_or(RunError::InvalidProgram)?;
                9
            }
            Op::Ret => 6,
        };
        size = size
            .checked_add(12 + body)
            .ok_or(RunError::InvalidProgram)?;
    }
    if size > i32::MAX as usize {
        return Err(RunError::InvalidProgram);
    }
    let mut code = Vec::new();
    let mut starts = Vec::new();
    let mut relocs = Vec::new();
    code.try_reserve_exact(size)
        .map_err(|_| RunError::InvalidProgram)?;
    starts
        .try_reserve_exact(ops.len())
        .map_err(|_| RunError::InvalidProgram)?;
    relocs
        .try_reserve_exact(jumps)
        .map_err(|_| RunError::InvalidProgram)?;

    for op in ops {
        starts.push(code.len());
        code.extend_from_slice(&[0x48, 0x85, 0xd2]); // test rdx,rdx
        jump(&mut code, &mut relocs, 0x84, Label::Exhausted);
        code.extend_from_slice(&[0x48, 0xff, 0xca]); // dec rdx
        match op {
            Op::Mov(v) => {
                code.extend_from_slice(&[0x48, 0xb9]); // mov rcx,imm64
                code.extend_from_slice(&v.to_le_bytes());
            }
            Op::Add(v) | Op::Sub(v) => {
                code.extend_from_slice(&[0x49, 0xb9]); // mov r9,imm64
                code.extend_from_slice(&v.to_le_bytes());
                let operation = if matches!(op, Op::Add(_)) { 0x01 } else { 0x29 };
                code.extend_from_slice(&[0x4c, operation, 0xc9]); // add/sub rcx,r9
            }
            Op::Cbnz(i) => {
                code.extend_from_slice(&[0x48, 0x85, 0xc9]); // test rcx,rcx
                jump(&mut code, &mut relocs, 0x85, Label::Guest(*i));
            }
            Op::Ret => {
                code.extend_from_slice(&[0x49, 0x89, 0x08, 0x31, 0xc0, 0xc3]); // *r8=rcx; return 0
            }
        }
    }
    let exhausted = code.len();
    code.extend_from_slice(&[0xb8, 1, 0, 0, 0, 0xc3]); // return 1; output untouched
    debug_assert_eq!(code.len(), size);
    for (site, label) in relocs {
        let target = match label {
            Label::Guest(i) => starts[i],
            Label::Exhausted => exhausted,
        };
        // All positions are <= size <= i32::MAX. Check the signed displacement as well.
        let next = site + 4;
        let disp =
            i32::try_from(target as i64 - next as i64).map_err(|_| RunError::InvalidProgram)?;
        code[site..next].copy_from_slice(&disp.to_le_bytes());
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn destination(bytes: &[u8], site: usize) -> usize {
        let rel = i32::from_le_bytes(bytes[site..site + 4].try_into().unwrap());
        (site as i64 + 4 + i64::from(rel)) as usize
    }

    #[test]
    fn rejects_missing_terminators_and_invalid_even_if_unreachable() {
        assert!(emit(&[]).is_err());
        assert!(emit(&[Op::Ret, Op::Add(0)]).is_err());
        assert!(emit(&[Op::Ret, Op::Cbnz(usize::MAX), Op::Ret]).is_err());
        assert!(emit(&[Op::Cbnz(2), Op::Ret]).is_err());
    }

    #[test]
    fn branches_target_fuel_checks_and_share_exhaustion_exit() {
        let b = emit(&[Op::Cbnz(2), Op::Cbnz(0), Op::Cbnz(2), Op::Ret]).unwrap();
        let labels = [0usize, 21, 42, 63];
        for offset in labels {
            assert_eq!(&b[offset..offset + 5], &[0x48, 0x85, 0xd2, 0x0f, 0x84]);
            assert_eq!(destination(&b, offset + 5), 81);
            assert_eq!(&b[offset + 9..offset + 12], &[0x48, 0xff, 0xca]);
        }
        for (source, target) in [(0, 42), (21, 0), (42, 42)] {
            assert_eq!(destination(&b, source + 17), target);
        }
        assert_eq!(&b[81..], &[0xb8, 1, 0, 0, 0, 0xc3]);
    }

    #[test]
    fn keeps_full_width_immediates() {
        let val = 0xfedc_ba98_0123_4567u64;
        let b = emit(&[Op::Mov(val), Op::Add(val), Op::Sub(val), Op::Ret]).unwrap();
        for op in [0, 22, 47] {
            assert_eq!(&b[op + 14..op + 22], &val.to_le_bytes());
        }
        assert_eq!(&b[44..47], &[0x4c, 0x01, 0xc9]);
        assert_eq!(&b[69..72], &[0x4c, 0x29, 0xc9]);
    }
}
