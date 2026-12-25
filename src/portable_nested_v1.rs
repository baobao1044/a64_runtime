//! Explicit in-memory nested host codec. This is not a socket, stdio worker,
//! authentication channel, or a way to route actions from rendered SVG.

use crate::{
    portable_dex_vm::{
        NestedLeafKind, PortableError, PortableInputError, PortableNestedEvent,
        PortableNestedFrame, PortableNestedInputSession, PortableViewHandle,
    },
    text_frame::StaticRect,
};
use std::sync::atomic::{AtomicU64, Ordering};

const FRAME_MAGIC: [u8; 4] = *b"NFV1";
const EVENT_MAGIC: [u8; 4] = *b"NEV1";
const MAX_LEAVES: usize = 17;
const MAX_FRAME_BYTES: usize = 8192;
const MAX_TEXT_BYTES: usize = 4096;
const MAX_EVENT_FUEL: u16 = 4096;
const EVENT_BYTES: usize = 24;
static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, PartialEq, Eq)]
pub enum NestedHostError {
    InvalidFrame,
    InvalidEvent,
    Unroutable,
    ForeignOrStale,
    Closed,
    SessionLimit,
    Vm(PortableError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLeafV1 {
    pub kind: NestedLeafKind,
    pub rect: StaticRect,
    pub caption: String,
    /// Only current-generation Button actions receive a nonzero local slot.
    pub action: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFrameV1 {
    owner: u64,
    pub generation: u64,
    pub leaves: Vec<HostLeafV1>,
}

impl HostFrameV1 {
    /// Select only an eligible leaf in this decoded frame. The adapter checks
    /// owner and generation again at dispatch; the slot is not a capability.
    pub fn click_packet(
        &self,
        leaf: usize,
        fuel: u16,
    ) -> Result<[u8; EVENT_BYTES], NestedHostError> {
        let action = self
            .leaves
            .get(leaf)
            .and_then(|child| child.action)
            .ok_or(NestedHostError::Unroutable)?;
        ClickV1 {
            owner: self.owner,
            generation: self.generation,
            action,
            fuel,
        }
        .encode()
    }
}

struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (front, rest) = self.0.split_at_checked(N)?;
        self.0 = rest;
        front.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.bytes::<1>().map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.bytes().map(u16::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.bytes().map(u64::from_be_bytes)
    }

    fn caption(&mut self) -> Option<String> {
        let length = usize::from(self.u16()?);
        let (text, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(std::str::from_utf8(text).ok()?.to_owned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClickV1 {
    owner: u64,
    generation: u64,
    action: u16,
    fuel: u16,
}

impl ClickV1 {
    fn valid(&self) -> bool {
        self.owner != 0
            && self.generation != 0
            && (1..=MAX_LEAVES as u16).contains(&self.action)
            && (1..=MAX_EVENT_FUEL).contains(&self.fuel)
    }

    fn encode(self) -> Result<[u8; EVENT_BYTES], NestedHostError> {
        if !self.valid() {
            return Err(NestedHostError::InvalidEvent);
        }
        let mut packet = [0; EVENT_BYTES];
        packet[..4].copy_from_slice(&EVENT_MAGIC);
        packet[4..12].copy_from_slice(&self.owner.to_be_bytes());
        packet[12..20].copy_from_slice(&self.generation.to_be_bytes());
        packet[20..22].copy_from_slice(&self.action.to_be_bytes());
        packet[22..].copy_from_slice(&self.fuel.to_be_bytes());
        Ok(packet)
    }

    fn decode(packet: &[u8]) -> Result<Self, NestedHostError> {
        if packet.len() != EVENT_BYTES || !packet.starts_with(&EVENT_MAGIC) {
            return Err(NestedHostError::InvalidEvent);
        }
        let mut c = Cursor(&packet[4..]);
        let click = Self {
            owner: c.u64().ok_or(NestedHostError::InvalidEvent)?,
            generation: c.u64().ok_or(NestedHostError::InvalidEvent)?,
            action: c.u16().ok_or(NestedHostError::InvalidEvent)?,
            fuel: c.u16().ok_or(NestedHostError::InvalidEvent)?,
        };
        if !click.valid() || !c.0.is_empty() {
            return Err(NestedHostError::InvalidEvent);
        }
        Ok(click)
    }
}

fn overlaps(a: StaticRect, b: StaticRect) -> bool {
    // Only called after both rectangles were validated against the viewport.
    a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height
}

fn valid_frame(frame: &HostFrameV1) -> bool {
    if frame.owner == 0 || frame.generation == 0 || !(1..=MAX_LEAVES).contains(&frame.leaves.len())
    {
        return false;
    }
    let mut used = 0;
    let mut next = 1;
    for (i, leaf) in frame.leaves.iter().enumerate() {
        let StaticRect {
            x,
            y,
            width,
            height,
        } = leaf.rect;
        if width == 0
            || height == 0
            || x.checked_add(width).is_none_or(|right| right > 360)
            || y.checked_add(height).is_none_or(|bottom| bottom > 640)
            || frame.leaves[..i]
                .iter()
                .any(|prior| overlaps(leaf.rect, prior.rect))
            || leaf.caption.is_empty()
            || leaf.caption.len() > MAX_TEXT_BYTES - used
            || leaf.caption.encode_utf16().count() > 36
            || !leaf.caption.chars().all(|ch| {
                matches!(
                    ch, '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}'
                )
            })
        {
            return false;
        }
        used += leaf.caption.len();
        if let Some(action) = leaf.action {
            if leaf.kind != NestedLeafKind::Button || action != next {
                return false;
            }
            next += 1;
        }
    }
    true
}

fn encode_frame(frame: &HostFrameV1) -> Result<Vec<u8>, NestedHostError> {
    if !valid_frame(frame) {
        return Err(NestedHostError::InvalidFrame);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&FRAME_MAGIC);
    out.extend_from_slice(&frame.owner.to_be_bytes());
    out.extend_from_slice(&frame.generation.to_be_bytes());
    out.extend_from_slice(&(frame.leaves.len() as u16).to_be_bytes());
    for leaf in &frame.leaves {
        out.push(match leaf.kind {
            NestedLeafKind::Label => 1,
            NestedLeafKind::Button => 2,
        });
        for n in [
            leaf.action.unwrap_or_default(),
            leaf.rect.x as u16,
            leaf.rect.y as u16,
            leaf.rect.width as u16,
            leaf.rect.height as u16,
            leaf.caption.len() as u16,
        ] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(leaf.caption.as_bytes());
    }
    if out.len() > MAX_FRAME_BYTES {
        return Err(NestedHostError::InvalidFrame);
    }
    Ok(out)
}

/// Strictly decode one entire typed frame. No metadata becomes SVG, markup,
/// a method name or a VM handle. All integers are unsigned big-endian.
pub fn decode_frame_v1(packet: &[u8]) -> Result<HostFrameV1, NestedHostError> {
    if packet.len() > MAX_FRAME_BYTES || !packet.starts_with(&FRAME_MAGIC) {
        return Err(NestedHostError::InvalidFrame);
    }
    let error = || NestedHostError::InvalidFrame;
    let mut c = Cursor(&packet[4..]);
    let owner = c.u64().ok_or_else(error)?;
    let generation = c.u64().ok_or_else(error)?;
    let count = usize::from(c.u16().ok_or_else(error)?);
    if !(1..=MAX_LEAVES).contains(&count) {
        return Err(error());
    }
    let mut leaves = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = match c.byte() {
            Some(1) => NestedLeafKind::Label,
            Some(2) => NestedLeafKind::Button,
            _ => return Err(error()),
        };
        let route = c.u16().ok_or_else(error)?;
        let rect = StaticRect {
            x: u32::from(c.u16().ok_or_else(error)?),
            y: u32::from(c.u16().ok_or_else(error)?),
            width: u32::from(c.u16().ok_or_else(error)?),
            height: u32::from(c.u16().ok_or_else(error)?),
        };
        let caption = c.caption().ok_or_else(error)?;
        leaves.push(HostLeafV1 {
            kind,
            rect,
            caption,
            action: (route != 0).then_some(route),
        });
    }
    let frame = HostFrameV1 {
        owner,
        generation,
        leaves,
    };
    if !c.0.is_empty() || !valid_frame(&frame) {
        return Err(error());
    }
    Ok(frame)
}

struct Publication {
    generation: u64,
    bytes: Vec<u8>,
    actions: Vec<PortableViewHandle>,
}

fn stage_frame(owner: u64, frame: &PortableNestedFrame) -> Result<Publication, NestedHostError> {
    let mut actions = Vec::new();
    let mut leaves = Vec::with_capacity(frame.leaves.len());
    for leaf in &frame.leaves {
        let action = if let Some(handle) = leaf.action {
            if actions.len() >= MAX_LEAVES || actions.contains(&handle) {
                return Err(NestedHostError::InvalidFrame);
            }
            actions.push(handle);
            Some(actions.len() as u16)
        } else {
            None
        };
        leaves.push(HostLeafV1 {
            kind: leaf.kind,
            rect: leaf.rect,
            caption: leaf.text.clone(),
            action,
        });
    }
    let generation = frame.generation;
    let bytes = encode_frame(&HostFrameV1 {
        owner,
        generation,
        leaves,
    })?;
    Ok(Publication {
        generation,
        bytes,
        actions,
    })
}

/// An explicitly selected endpoint over one already verified in-memory
/// session. Owner numbers prevent accidental cross-session routing inside
/// the process. They are not secrets, credentials or cross-process identity.
pub struct NestedHostV1<'a> {
    owner: u64,
    vm: PortableNestedInputSession<'a>,
    published: Option<Publication>,
}

impl<'a> NestedHostV1<'a> {
    pub fn new(vm: PortableNestedInputSession<'a>) -> Result<Self, NestedHostError> {
        let owner = NEXT_OWNER
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| NestedHostError::SessionLimit)?;
        let initial = stage_frame(owner, vm.frame().ok_or(NestedHostError::Closed)?)?;
        Ok(Self {
            owner,
            vm,
            published: Some(initial),
        })
    }

    pub fn frame_bytes(&self) -> Option<&[u8]> {
        self.published.as_ref().map(|p| p.bytes.as_slice())
    }

    pub fn click_packet(&mut self, event: &[u8]) -> Result<PortableNestedEvent, NestedHostError> {
        let live = self.published.as_ref().ok_or(NestedHostError::Closed)?;
        let click = ClickV1::decode(event)?;
        if click.owner != self.owner || click.generation != live.generation {
            return Err(NestedHostError::ForeignOrStale);
        }
        let handle = *live
            .actions
            .get(usize::from(click.action) - 1)
            .ok_or(NestedHostError::Unroutable)?;
        let owner = self.owner;
        let (guest, staged) = self
            .vm
            .click_with_publication(handle, u64::from(click.fuel), |frame| {
                stage_frame(owner, frame)
                    .map_err(|_| PortableError::Input(PortableInputError::FrameRejected))
            })
            .map_err(NestedHostError::Vm)?;
        // Both encoded frame and replacement table now exist. No I/O or
        // fallible transformation remains after the model's commit.
        self.published = Some(staged);
        Ok(guest)
    }

    pub fn close(&mut self) {
        self.published = None;
        self.vm.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN: &[u8] = b"NFV1\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\x02\0\x02\
        \x01\0\0\0\x14\0\x18\0\x15\0\x1a\0\x01A\
        \x02\0\x01\0\x14\0\x3c\0\x1e\0\x1a\0\x03B<&";
    const EVENT: &[u8] = b"NEV1\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\x02\0\x01\0\x80";

    #[test]
    fn nested_v1_exact_golden_binary_frame_and_event_roundtrip() {
        let frame = decode_frame_v1(GOLDEN).unwrap();
        assert_eq!(frame.generation, 2);
        assert_eq!(frame.leaves[0].kind, NestedLeafKind::Label);
        assert_eq!(frame.leaves[1].caption, "B<&");
        assert_eq!(
            frame.leaves[1].rect,
            StaticRect {
                x: 20,
                y: 60,
                width: 30,
                height: 26
            }
        );
        assert_eq!(frame.click_packet(0, 128), Err(NestedHostError::Unroutable));
        assert_eq!(frame.click_packet(1, 128).unwrap().as_slice(), EVENT);
        assert_eq!(
            ClickV1::decode(EVENT).unwrap().encode().unwrap().as_slice(),
            EVENT
        );
        assert_eq!(encode_frame(&frame).unwrap().as_slice(), GOLDEN);
    }

    #[test]
    fn nested_v1_rejects_ambiguous_packets_and_bounds() {
        for end in 0..GOLDEN.len() {
            assert_eq!(
                decode_frame_v1(&GOLDEN[..end]),
                Err(NestedHostError::InvalidFrame)
            );
        }
        for end in 0..EVENT.len() {
            assert_eq!(
                ClickV1::decode(&EVENT[..end]),
                Err(NestedHostError::InvalidEvent)
            );
        }
        for (offset, value) in [
            (3, b'2'),
            (11, 0),
            (19, 0),
            (21, 18),
            (22, 9),
            (24, 1),
            (32, 0),
            (38, 2),
            (42, 24),
            (51, 0xff),
        ] {
            let mut invalid = GOLDEN.to_vec();
            invalid[offset] = value;
            assert_eq!(
                decode_frame_v1(&invalid),
                Err(NestedHostError::InvalidFrame),
                "offset {offset}"
            );
        }
        for (offset, value) in [(3, b'2'), (11, 0), (19, 0), (21, 0), (22, 0x11)] {
            let mut invalid = EVENT.to_vec();
            invalid[offset] = value;
            assert_eq!(
                ClickV1::decode(&invalid),
                Err(NestedHostError::InvalidEvent),
                "offset {offset}"
            );
        }
        assert_eq!(
            decode_frame_v1(&[GOLDEN, b"\0"].concat()),
            Err(NestedHostError::InvalidFrame)
        );
        assert_eq!(
            ClickV1::decode(&[EVENT, b"\0"].concat()),
            Err(NestedHostError::InvalidEvent)
        );
    }
}
