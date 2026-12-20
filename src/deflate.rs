//! Bounded, in-memory RFC 1951 decoding for the payload of a ZIP method-8 entry.
//! No zlib header, preset dictionary, file I/O, or ZIP metadata handling.
//! Compressed bits are consumed monotonically. Back-references never read
//! before already-produced output; block headers and alphabet sizes are bounded.
use std::{fmt, sync::OnceLock};

/// Caps sized to accommodate real-world large AArch64 shared objects (e.g. ~47 MiB
/// compressed / ~107 MiB uncompressed) while rejecting oversized or zip-bomb streams.
pub const MAX_COMPRESSED: usize = 128 * 1024 * 1024;
pub const MAX_INFLATED: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InflateError {
    InputLimit,
    OutputLimit,
    Allocation,
    Truncated,
    TrailingData,
    OutputLength,
    ReservedBlock,
    StoredLength,
    BadTree,
    BadCode,
    BadDistance,
}
impl fmt::Display for InflateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "raw DEFLATE: {:?}", self)
    }
}
impl std::error::Error for InflateError {}
type R<T> = Result<T, InflateError>;

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}
impl Bits<'_> {
    #[inline]
    fn one(&mut self) -> R<u16> {
        let b = *self
            .data
            .get(self.pos >> 3)
            .ok_or(InflateError::Truncated)?;
        let v = (b >> (self.pos & 7)) & 1;
        self.pos += 1;
        Ok(u16::from(v))
    }
    // Non-Huffman fields are transmitted least-significant bit first.
    #[inline]
    fn take(&mut self, n: u8) -> R<usize> {
        let mut v = 0;
        for i in 0..n {
            v |= usize::from(self.one()?) << i;
        }
        Ok(v)
    }
    fn aligned(&mut self, n: usize) -> R<&[u8]> {
        let start = self.pos.div_ceil(8);
        let end = start.checked_add(n).ok_or(InflateError::Truncated)?;
        let s = self.data.get(start..end).ok_or(InflateError::Truncated)?;
        self.pos = end * 8;
        Ok(s)
    }
}

// Canonical code: symbols of equal length are in increasing symbol order.
struct Tree {
    counts: [u16; 16],
    symbols: [u16; 288],
    max: usize,
}
#[derive(Clone, Copy)]
enum Kind {
    CodeLength,
    Literal,
    Distance,
}
impl Tree {
    fn build(lengths: &[u8], kind: Kind) -> R<Self> {
        let mut tree = Self {
            counts: [0; 16],
            symbols: [0; 288],
            max: 0,
        };
        if lengths.len() > tree.symbols.len() {
            return Err(InflateError::BadTree);
        }
        for &len in lengths {
            let n = usize::from(len);
            if n != 0 {
                *tree.counts.get_mut(n).ok_or(InflateError::BadTree)? += 1;
                tree.max = tree.max.max(n);
            }
        }
        if tree.max == 0 {
            return if matches!(kind, Kind::Distance) {
                Ok(tree)
            } else {
                Err(InflateError::BadTree)
            };
        }
        let mut left = 1_i32;
        let mut offset = [0_usize; 16];
        for n in 1..=tree.max {
            left = left * 2 - i32::from(tree.counts[n]);
            if left < 0 {
                return Err(InflateError::BadTree);
            }
            offset[n] = offset[n - 1] + usize::from(tree.counts[n - 1]);
        }
        // Data trees can contain just one used symbol, represented by a one-bit code.
        if left != 0 && (matches!(kind, Kind::CodeLength) || tree.max != 1) {
            return Err(InflateError::BadTree);
        }
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let slot = &mut offset[usize::from(len)];
                tree.symbols[*slot] = symbol as u16;
                *slot += 1;
            }
        }
        Ok(tree)
    }
    fn symbol(&self, bits: &mut Bits<'_>) -> R<usize> {
        // Unlike packed integer fields, each canonical code arrives MSB first.
        let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
        for len in 1..=self.max {
            code = (code << 1) | usize::from(bits.one()?);
            let count = usize::from(self.counts[len]);
            if code < first + count {
                return Ok(usize::from(self.symbols[index + code - first]));
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(InflateError::BadCode)
    }
}

fn fixed() -> &'static (Tree, Tree) {
    static TREES: OnceLock<(Tree, Tree)> = OnceLock::new();
    TREES.get_or_init(|| {
        let mut lens = [8u8; 288];
        lens[144..256].fill(9);
        lens[256..280].fill(7);
        (
            Tree::build(&lens, Kind::Literal).expect("constant fixed literal tree"),
            Tree::build(&[5; 32], Kind::Distance).expect("constant fixed distance tree"),
        )
    })
}

fn dynamic(bits: &mut Bits<'_>) -> R<(Tree, Tree)> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let nl = bits.take(5)? + 257;
    let nd = bits.take(5)? + 1;
    let nc = bits.take(4)? + 4;
    if nl > 286 {
        return Err(InflateError::BadTree);
    }
    let mut cl = [0u8; 19];
    for &k in &ORDER[..nc] {
        cl[k] = bits.take(3)? as u8;
    }
    let codes = Tree::build(&cl, Kind::CodeLength)?;
    let mut lengths = [0u8; 286 + 32];
    let total = nl + nd;
    let mut used = 0;
    while used < total {
        let s = codes.symbol(bits)?;
        let (value, count) = match s {
            0..=15 => (s as u8, 1),
            16 if used != 0 => (lengths[used - 1], 3 + bits.take(2)?),
            17 => (0, 3 + bits.take(3)?),
            18 => (0, 11 + bits.take(7)?),
            _ => return Err(InflateError::BadTree),
        };
        if count > total - used {
            return Err(InflateError::BadTree);
        }
        lengths[used..used + count].fill(value);
        used += count;
    }
    if lengths[256] == 0 {
        return Err(InflateError::BadTree);
    }
    Ok((
        Tree::build(&lengths[..nl], Kind::Literal)?,
        Tree::build(&lengths[nl..total], Kind::Distance)?,
    ))
}

const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn data_block(
    bits: &mut Bits<'_>,
    trees: &(Tree, Tree),
    out: &mut Vec<u8>,
    expected: usize,
) -> R<()> {
    loop {
        match trees.0.symbol(bits)? {
            s @ 0..=255 => {
                if out.len() == expected {
                    return Err(InflateError::OutputLength);
                }
                out.push(s as u8);
            }
            256 => return Ok(()),
            s @ 257..=285 => {
                let ix = s - 257;
                let n = LEN_BASE[ix] + bits.take(LEN_EXTRA[ix])?;
                if n > expected - out.len() {
                    return Err(InflateError::OutputLength);
                }
                let d = trees.1.symbol(bits)?;
                if d >= DIST_BASE.len() {
                    return Err(InflateError::BadDistance);
                }
                let dist = DIST_BASE[d] + bits.take(DIST_EXTRA[d])?;
                if dist > out.len() {
                    return Err(InflateError::BadDistance);
                }
                // The next chunk can read bytes added by the previous chunk.
                let start = out.len() - dist;
                let mut done = 0;
                while done < n {
                    let take = (n - done).min(out.len() - start);
                    out.extend_from_within(start..start + take);
                    done += take;
                }
            }
            _ => return Err(InflateError::BadCode),
        }
    }
}

/// Inflate exactly one raw stream. The caller supplies the exact output length
/// (e.g. ZIP's declared uncompressed size); CRC is verified by the ZIP layer.
/// Final-octet padding is ignored; concatenated streams/trailing bytes are rejected.
pub fn inflate_raw(input: &[u8], expected_len: usize) -> Result<Vec<u8>, InflateError> {
    if input.len() > MAX_COMPRESSED {
        return Err(InflateError::InputLimit);
    }
    if expected_len > MAX_INFLATED {
        return Err(InflateError::OutputLimit);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(expected_len)
        .map_err(|_| InflateError::Allocation)?;
    let mut bits = Bits {
        data: input,
        pos: 0,
    };
    loop {
        let last = bits.one()? != 0;
        match bits.take(2)? {
            0 => {
                let meta = bits.aligned(4)?;
                let n = u16::from_le_bytes([meta[0], meta[1]]);
                if !n != u16::from_le_bytes([meta[2], meta[3]]) {
                    return Err(InflateError::StoredLength);
                }
                let n = usize::from(n);
                if n > expected_len - out.len() {
                    return Err(InflateError::OutputLength);
                }
                out.extend_from_slice(bits.aligned(n)?);
            }
            1 => data_block(&mut bits, fixed(), &mut out, expected_len)?,
            2 => {
                let t = dynamic(&mut bits)?;
                data_block(&mut bits, &t, &mut out, expected_len)?;
            }
            _ => return Err(InflateError::ReservedBlock),
        }
        if last {
            break;
        }
    }
    if bits.pos.div_ceil(8) != input.len() {
        return Err(InflateError::TrailingData);
    }
    if out.len() != expected_len {
        return Err(InflateError::OutputLength);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    // Python zlib.compressobj(wbits=-15), including Z_FIXED and Z_SYNC_FLUSH.
    #[test]
    fn zlib_streams() {
        for (wire, plain) in [
            ("0300", vec![]),
            ("010300fcff41504b", b"APK".to_vec()),
            ("f32eca2c4954f0a6980400", b"Krita ".repeat(12)),
            (
                "edc4470d0000080430adc7f06f011d24eda3a99e8d2449922449922449922449922449bf3b",
                b"abcde".repeat(2000),
            ),
            ("8b8a1a05a360140c770000", vec![b'Z'; 1000]),
            (
                "ca48cdc9c907000000ffff2bcf2fca490100",
                b"helloworld".to_vec(),
            ),
        ] {
            let raw = hex(wire);
            assert_eq!(inflate_raw(&raw, plain.len()).unwrap(), plain);
            for prefix in 0..raw.len() {
                assert!(inflate_raw(&raw[..prefix], plain.len()).is_err());
            }
            let mut extra = raw.clone();
            extra.push(0);
            assert_eq!(
                inflate_raw(&extra, plain.len()),
                Err(InflateError::TrailingData)
            );
        }
    }
    #[test]
    fn lengths_headers_and_bounds() {
        let raw = hex("010300fcff41504b");
        for n in [0, 1, 2, 4, 5] {
            assert_eq!(inflate_raw(&raw, n), Err(InflateError::OutputLength));
        }
        assert_eq!(inflate_raw(&[7], 0), Err(InflateError::ReservedBlock));
        assert_eq!(
            inflate_raw(&hex("010300fbff41504b"), 3),
            Err(InflateError::StoredLength)
        );
        assert_eq!(
            inflate_raw(&[], MAX_INFLATED + 1),
            Err(InflateError::OutputLimit)
        );
        assert_eq!(
            inflate_raw(&vec![0; MAX_COMPRESSED + 1], 0),
            Err(InflateError::InputLimit)
        );
        // Any bits after the fixed EOB in its final octet are padding.
        assert_eq!(inflate_raw(&[3, 252], 0), Ok(Vec::new()));
    }
    #[test]
    fn alphabet_and_reserved_symbols() {
        assert!(Tree::build(&[1, 1, 1], Kind::Literal).is_err());
        assert!(Tree::build(&[2, 2], Kind::Literal).is_err());
        assert!(Tree::build(&[1], Kind::CodeLength).is_err());
        assert!(Tree::build(&[1], Kind::Literal).is_ok());
        assert!(Tree::build(&[0], Kind::Distance).is_ok());
        assert!(Tree::build(&[0], Kind::Literal).is_err());
    }
}

#[cfg(test)]
mod wire_edges {
    use super::*;
    // Integer fields vs canonical codewords use opposite bit transmission order.
    #[derive(Default)]
    struct Writer {
        bytes: Vec<u8>,
        bits: usize,
    }
    impl Writer {
        fn le(&mut self, v: u16, n: u8) {
            for k in 0..n {
                if self.bits.is_multiple_of(8) {
                    self.bytes.push(0);
                }
                let bit = ((v >> k) & 1) as u8;
                self.bytes[self.bits / 8] |= bit << (self.bits % 8);
                self.bits += 1;
            }
        }
        fn code(&mut self, v: u16, n: u8) {
            for k in (0..n).rev() {
                self.le((v >> k) & 1, 1);
            }
        }
    }

    #[test]
    fn longest_distance_across_block_boundary() {
        let history: Vec<u8> = (0..32768).map(|i| (i % 251) as u8).collect();
        let mut raw = vec![0, 0, 128, 255, 127]; // non-final stored block.
        raw.extend_from_slice(&history);
        let mut w = Writer::default();
        w.le(3, 3); // final, fixed Huffman.
        w.code(1, 7); // 257, length 3.
        w.code(29, 5);
        w.le(8191, 13); // distance 24577 + 8191.
        w.code(0, 7);
        raw.extend(w.bytes);
        let mut expected = history.clone();
        expected.extend_from_slice(&history[..3]);
        assert_eq!(inflate_raw(&raw, expected.len()).unwrap(), expected);
    }

    #[test]
    fn valid_dynamic_eob_only_no_distance_codes() {
        let mut w = Writer::default();
        w.le(5, 3); // final dynamic.
        w.le(0, 5);
        w.le(0, 5);
        w.le(14, 4); // HLIT=257, HDIST=1, HCLEN=18.
        let mut order = [0; 18];
        order[2] = 1;
        order[3] = 2;
        order[17] = 2;
        for len in order {
            w.le(len, 3);
        } // 18 has code 0; 0 and 1 have codes 10 and 11.
        w.code(0, 1);
        w.le(127, 7); // first 138 zero lengths.
        w.code(0, 1);
        w.le(107, 7); // next 118 zeros.
        w.code(3, 2);
        w.code(2, 2); // EOB has length 1, only distance length is zero.
        w.code(0, 1); // EOB.
        assert!(inflate_raw(&w.bytes, 0).unwrap().is_empty());
    }

    #[test]
    fn inflates_past_64mib_and_enforces_256mib_limit() {
        assert_eq!(MAX_COMPRESSED, 128 * 1024 * 1024);
        assert_eq!(MAX_INFLATED, 256 * 1024 * 1024);
        // 1 literal byte (0x5a) + 276,350 fixed-Huffman (len=258, dist=1) matches = 71,298,301 B (> 64 MiB).
        const REPEATS: usize = 276_350;
        let target = 1 + REPEATS * 258;
        assert!(target > 64 * 1024 * 1024);
        let mut w = Writer::default();
        w.le(3, 3); // final, fixed Huffman.
        w.code(0x5a + 48, 8); // literal 0x5a.
        for _ in 0..REPEATS {
            w.code(197, 8); // symbol 285 -> length 258.
            w.code(0, 5); // symbol 0 -> distance 1.
        }
        w.code(0, 7); // EOB (symbol 256).
        assert_eq!(
            inflate_raw(&w.bytes, target - 1),
            Err(InflateError::OutputLength)
        );
        let out = inflate_raw(&w.bytes, target).unwrap();
        assert_eq!(out.len(), target);
        assert_eq!(out[0], 0x5a);
        assert_eq!(out[target / 2], 0x5a);
        assert_eq!(out[target - 1], 0x5a);
        assert_eq!(
            inflate_raw(&[], MAX_INFLATED + 1),
            Err(InflateError::OutputLimit)
        );
    }
}
