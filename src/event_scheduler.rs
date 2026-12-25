//! Deterministic virtual time for bounded, headless tests. No wall clock, threads,
//! I/O, or guest execution: the caller receives one opaque event at a time.
//! Event IDs are scoped to their originating timeline.
//! Distinct timelines can issue equal ID values; cloning copies the pending
//! events and ID counter. Cancellation compares only the ID value within the
//! selected timeline, so keep IDs associated with the timeline you intend to use.
use std::{collections::BTreeMap, fmt};

pub const MAX_PENDING: usize = 1024;
/// Maximum virtual time change requested in a single call, in milliseconds.
pub const MAX_ADVANCE_MS: u64 = 86_400_000;
pub const MAX_DELAY_MS: u64 = 86_400_000;
/// Allows even a full queue at one instant to be drained without refilling.
pub const MAX_SAME_TIME_DISPATCHES: u32 = 4096;
/// Lifetime fuel for a single bounded headless test run.
pub const MAX_DISPATCHES: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// Opaque guest handle. Dispatch never invokes it.
    Runnable(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimerEvent {
    pub id: EventId,
    pub due_ms: u64,
    pub kind: EventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineError {
    QueueFull,
    DelayLimit,
    ClockOverflow,
    IdExhausted,
    TimeReversal,
    AdvanceLimit,
    SameTimeFuelExhausted,
    TotalFuelExhausted,
}

impl fmt::Display for TimelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::QueueFull => "virtual timer queue full",
            Self::DelayLimit => "requested delay exceeds timer limit",
            Self::ClockOverflow => "virtual deadline overflow",
            Self::IdExhausted => "virtual timer IDs exhausted",
            Self::TimeReversal => "virtual time cannot run backwards",
            Self::AdvanceLimit => "requested time advance exceeds limit",
            Self::SameTimeFuelExhausted => "virtual callback limit at one instant reached",
            Self::TotalFuelExhausted => "virtual callback limit for this test run reached",
        };
        f.write_str(message)
    }
}
impl std::error::Error for TimelineError {}

#[derive(Debug, Default, Clone)]
pub struct Timeline {
    now_ms: u64,
    last_id: u64,
    pending: BTreeMap<(u64, EventId), EventKind>,
    dispatched: u64,
    at_now: u32,
}

impl Timeline {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn now(&self) -> u64 {
        self.now_ms
    }
    pub fn len(&self) -> usize {
        self.pending.len()
    }
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Schedules relative to *current virtual time*. A zero delay is valid;
    /// ties are broken by insertion order (not the guest handle).
    pub fn schedule(&mut self, delay_ms: u64, kind: EventKind) -> Result<EventId, TimelineError> {
        if self.pending.len() >= MAX_PENDING {
            return Err(TimelineError::QueueFull);
        }
        if delay_ms > MAX_DELAY_MS {
            return Err(TimelineError::DelayLimit);
        }
        let due = self
            .now_ms
            .checked_add(delay_ms)
            .ok_or(TimelineError::ClockOverflow)?;
        let next_id = self
            .last_id
            .checked_add(1)
            .ok_or(TimelineError::IdExhausted)?;
        let id = EventId(next_id);
        self.pending.insert((due, id), kind);
        self.last_id = next_id;
        Ok(id)
    }

    /// Only use IDs issued by this timeline. False when canceled/already fired.
    /// The scan is bounded by MAX_PENDING, with no secondary index or tombstones.
    pub fn cancel(&mut self, id: EventId) -> bool {
        let key = self.pending.keys().find(|key| key.1 == id).copied();
        key.is_some_and(|k| self.pending.remove(&k).is_some())
    }

    /// Pops exactly one event with deadline <= until_ms, advancing only to its
    /// deadline. If none is due, advances to until_ms. Errors are non-mutating.
    /// A caller that reposts with zero delay cannot monopolize an instant.
    pub fn next_due(&mut self, until_ms: u64) -> Result<Option<TimerEvent>, TimelineError> {
        let advance = until_ms
            .checked_sub(self.now_ms)
            .ok_or(TimelineError::TimeReversal)?;
        if advance > MAX_ADVANCE_MS {
            return Err(TimelineError::AdvanceLimit);
        }
        let Some((&(due, id), &kind)) = self
            .pending
            .first_key_value()
            .filter(|(k, _)| k.0 <= until_ms)
        else {
            if advance > 0 {
                self.at_now = 0;
                self.now_ms = until_ms;
            }
            return Ok(None);
        };
        if self.dispatched >= MAX_DISPATCHES {
            return Err(TimelineError::TotalFuelExhausted);
        }
        let already = if due == self.now_ms { self.at_now } else { 0 };
        if already >= MAX_SAME_TIME_DISPATCHES {
            return Err(TimelineError::SameTimeFuelExhausted);
        }
        self.pending.pop_first();
        self.now_ms = due;
        self.at_now = already + 1;
        self.dispatched += 1;
        Ok(Some(TimerEvent {
            id,
            due_ms: due,
            kind,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use EventKind::Runnable;

    #[test]
    fn chronological_then_fifo_including_repost_at_current_time() {
        let mut t = Timeline::new();
        let tail = t.schedule(60, Runnable(1)).unwrap();
        let first = t.schedule(12, Runnable(8)).unwrap();
        let second = t.schedule(12, Runnable(2)).unwrap();
        assert_eq!(t.next_due(11).unwrap(), None);
        assert_eq!(t.now(), 11);
        assert_eq!(
            t.next_due(60).unwrap().unwrap(),
            TimerEvent {
                id: first,
                due_ms: 12,
                kind: Runnable(8)
            }
        );
        let third = t.schedule(0, Runnable(0)).unwrap();
        for (id, due_ms) in [(second, 12), (third, 12), (tail, 60)] {
            assert_eq!(t.next_due(60).unwrap().unwrap().id, id);
            assert_eq!(t.now(), due_ms);
        }
        assert_eq!(t.next_due(100).unwrap(), None);
        assert_eq!(t.now(), 100);
        assert!(t.is_empty());
    }

    #[test]
    fn cancellation_is_specific_idempotent_and_does_not_shift_time() {
        let mut t = Timeline::new();
        let keep = t.schedule(11, Runnable(7)).unwrap();
        let cancel = t.schedule(4, Runnable(7)).unwrap();
        assert!(t.cancel(cancel));
        assert!(!t.cancel(cancel));
        assert_eq!((t.now(), t.len()), (0, 1));
        assert!(t.next_due(4).unwrap().is_none());
        assert_eq!(t.next_due(11).unwrap().unwrap().id, keep);
        assert!(!t.cancel(keep));
    }

    #[test]
    fn heartbeat_reposts_relative_to_deadline_not_poll_horizon() {
        let mut t = Timeline::new();
        t.schedule(1000, Runnable(42)).unwrap();
        let mut beats = Vec::new();
        for _ in 0..3 {
            let event = t.next_due(3500).unwrap().unwrap();
            assert_eq!(event.kind, Runnable(42));
            beats.push(t.now());
            t.schedule(1000, event.kind).unwrap();
        }
        assert_eq!(beats, [1000, 2000, 3000]);
        assert_eq!(t.next_due(3500).unwrap(), None);
        assert_eq!(t.now(), 3500);
        assert_eq!(t.next_due(3999).unwrap(), None);
        assert_eq!(t.next_due(4000).unwrap().unwrap().due_ms, 4000);
    }

    #[test]
    fn queue_limit_and_slot_reclamation() {
        let mut t = Timeline::new();
        let ids: Vec<_> = (0..MAX_PENDING)
            .map(|i| t.schedule(0, Runnable(i as u32)).unwrap())
            .collect();
        assert_eq!(t.schedule(0, Runnable(0)), Err(TimelineError::QueueFull));
        assert!(t.cancel(ids[0]));
        let replacement = t.schedule(0, Runnable(0)).unwrap();
        assert!(replacement > *ids.last().unwrap());
        assert!(!t.cancel(ids[0]));
        for &id in ids[1..].iter().chain([replacement].iter()) {
            assert_eq!(t.next_due(0).unwrap().unwrap().id, id);
        }
        assert!(t.is_empty());
    }

    #[test]
    fn time_errors_preserve_state_and_exact_bounds_are_inclusive() {
        let mut t = Timeline::new();
        assert_eq!(
            t.schedule(MAX_DELAY_MS + 1, Runnable(3)),
            Err(TimelineError::DelayLimit)
        );
        let id = t.schedule(MAX_DELAY_MS, Runnable(3)).unwrap();
        assert_eq!(id, EventId(1));
        assert_eq!(
            t.next_due(MAX_ADVANCE_MS + 1),
            Err(TimelineError::AdvanceLimit)
        );
        assert_eq!((t.now(), t.len()), (0, 1));
        assert_eq!(t.next_due(MAX_ADVANCE_MS).unwrap().unwrap().id, id);
        assert_eq!(
            t.next_due(MAX_ADVANCE_MS - 1),
            Err(TimelineError::TimeReversal)
        );
        assert_eq!(t.now(), MAX_ADVANCE_MS);
        assert!(t.next_due(MAX_ADVANCE_MS).unwrap().is_none());
    }

    #[test]
    fn deadline_and_id_extremes_never_wrap() {
        let mut t = Timeline {
            now_ms: u64::MAX - 1,
            last_id: u64::MAX - 1,
            ..Default::default()
        };
        assert_eq!(
            t.schedule(2, Runnable(0)),
            Err(TimelineError::ClockOverflow)
        );
        let id = t.schedule(1, Runnable(0)).unwrap();
        assert_eq!(id, EventId(u64::MAX));
        assert_eq!(t.schedule(0, Runnable(1)), Err(TimelineError::IdExhausted));
        assert_eq!(t.next_due(u64::MAX).unwrap().unwrap().due_ms, u64::MAX);
        assert_eq!(
            t.schedule(1, Runnable(1)),
            Err(TimelineError::ClockOverflow)
        );
        assert_eq!(t.next_due(u64::MAX).unwrap(), None);
    }

    #[test]
    fn zero_delay_loop_is_bounded_cancellable_and_resumable_at_next_time() {
        let mut t = Timeline::new();
        for _ in 0..MAX_SAME_TIME_DISPATCHES {
            t.schedule(0, Runnable(0)).unwrap();
            assert!(t.next_due(1).unwrap().is_some());
        }
        // Polling an empty queue at the same instant must not refill fuel.
        assert_eq!(t.next_due(0).unwrap(), None);
        let stalled = t.schedule(0, Runnable(0)).unwrap();
        let later = t.schedule(1, Runnable(1)).unwrap();
        assert_eq!(t.next_due(1), Err(TimelineError::SameTimeFuelExhausted));
        assert_eq!((t.now(), t.len()), (0, 2));
        assert!(t.cancel(stalled));
        assert_eq!(t.next_due(1).unwrap().unwrap().id, later);
        assert_eq!(t.now(), 1);
    }

    #[test]
    fn total_dispatch_fuel_error_is_atomic() {
        let mut t = Timeline {
            dispatched: MAX_DISPATCHES - 1,
            ..Default::default()
        };
        let a = t.schedule(1, Runnable(7)).unwrap();
        let b = t.schedule(2, Runnable(8)).unwrap();
        assert_eq!(t.next_due(2).unwrap().unwrap().id, a);
        assert_eq!(t.next_due(2), Err(TimelineError::TotalFuelExhausted));
        assert_eq!((t.now(), t.len()), (1, 1));
        assert!(t.cancel(b));
    }
    #[test]
    fn mixed_operations_match_simple_sorted_reference() {
        let mut t = Timeline::new();
        let mut pending: Vec<(u64, EventId, EventKind)> = Vec::new();
        let mut history = Vec::new();
        let mut clock = 0u64;
        let mut rng = 0x179a27d7u32;
        for _ in 0..8192 {
            rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
            match rng >> 30 {
                0 | 1 if pending.len() < MAX_PENDING => {
                    let delay = u64::from((rng >> 8) % 19);
                    let kind = Runnable(rng & 31);
                    let id = t.schedule(delay, kind).unwrap();
                    history.push(id);
                    pending.push((clock + delay, id, kind));
                }
                2 if !history.is_empty() => {
                    let id = history[(rng as usize) % history.len()];
                    let before = pending.len();
                    pending.retain(|x| x.1 != id);
                    assert_eq!(t.cancel(id), pending.len() != before);
                }
                _ => {
                    let horizon = clock + u64::from((rng >> 11) % 13);
                    pending.sort_by_key(|&(due, id, _)| (due, id));
                    let expected = if pending.first().is_some_and(|e| e.0 <= horizon) {
                        let (due_ms, id, kind) = pending.remove(0);
                        clock = due_ms;
                        Some(TimerEvent { due_ms, id, kind })
                    } else {
                        clock = horizon;
                        None
                    };
                    assert_eq!(t.next_due(horizon).unwrap(), expected);
                }
            }
            assert_eq!(t.now(), clock);
            assert_eq!(t.len(), pending.len());
        }
    }
}
