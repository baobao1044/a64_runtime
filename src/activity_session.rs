//! Host lifecycle/event boundary for a bounded Activity fixture. Pause/resume
//! gate dispatch; they do not emulate Android onPause/onResume callbacks.
use std::{error::Error, fmt};

pub const MAX_LABEL_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Life {
    Active,
    Paused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClickOutcome {
    Published { guest_steps: u64 },
    DroppedPaused,
    WrongView,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SessionError<E> {
    InvalidView,
    InvalidLabel,
    InvalidFuel,
    Guest(E),
}
impl<E: fmt::Display> fmt::Display for SessionError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidView => f.write_str("a registered guest view must have a nonzero ID"),
            Self::InvalidLabel => f.write_str("invalid or oversized guest label"),
            Self::InvalidFuel => {
                f.write_str("guest callback did not retire a bounded number of instructions")
            }
            Self::Guest(e) => write!(f, "guest click callback: {e}"),
        }
    }
}
impl<E: Error + 'static> Error for SessionError<E> {}

fn valid_label(text: &str) -> bool {
    text.len() <= MAX_LABEL_BYTES && !text.chars().any(|c| c.is_control())
}

/// Private state and the last published label. Modeled callbacks must confine
/// effects to the supplied scratch state; external effects cannot be rolled back.
#[derive(Debug)]
pub struct ActivitySession<S> {
    life: Life,
    registered_view: u32,
    scratch_state: S,
    label: String,
}
impl<S: Clone> ActivitySession<S> {
    pub fn start(
        state: S,
        registered_view: u32,
        first_label: String,
    ) -> Result<Self, SessionError<std::convert::Infallible>> {
        if registered_view == 0 {
            return Err(SessionError::InvalidView);
        }
        if !valid_label(&first_label) {
            return Err(SessionError::InvalidLabel);
        }
        Ok(Self {
            life: Life::Active,
            registered_view,
            scratch_state: state,
            label: first_label,
        })
    }

    pub fn pause(&mut self) {
        self.life = Life::Paused;
    }
    pub fn resume(&mut self) {
        self.life = Life::Active;
    }
    pub fn life(&self) -> Life {
        self.life
    }
    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn click<E>(
        &mut self,
        view: u32,
        budget: u64,
        on_click: impl FnOnce(&mut S, u32, u64) -> Result<(String, u64), E>,
    ) -> Result<ClickOutcome, SessionError<E>> {
        if self.life != Life::Active {
            return Ok(ClickOutcome::DroppedPaused);
        }
        if view != self.registered_view {
            return Ok(ClickOutcome::WrongView);
        }
        if budget == 0 {
            return Err(SessionError::InvalidFuel);
        }
        let mut staged = self.scratch_state.clone();
        let (label, used) = on_click(&mut staged, view, budget).map_err(SessionError::Guest)?;
        if used == 0 || used > budget {
            return Err(SessionError::InvalidFuel);
        }
        if !valid_label(&label) {
            return Err(SessionError::InvalidLabel);
        }
        self.scratch_state = staged;
        self.label = label;
        Ok(ClickOutcome::Published { guest_steps: used })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn increment(state: &mut u32, view: u32, fuel: u64) -> Result<(String, u64), &'static str> {
        assert_eq!(view, 7);
        *state += 1;
        if fuel < 3 {
            return Err("budget");
        }
        Ok((state.to_string(), 3))
    }

    #[test]
    fn matching_view_dispatches_and_pause_does_not_reset_state() {
        let mut session = ActivitySession::start(0, 7, "0".into()).unwrap();
        assert_eq!(session.click(9, 3, increment), Ok(ClickOutcome::WrongView));
        assert_eq!(
            session.click(7, 3, increment),
            Ok(ClickOutcome::Published { guest_steps: 3 })
        );
        assert_eq!(session.label(), "1");
        session.pause();
        assert_eq!(
            session.click(7, 3, increment),
            Ok(ClickOutcome::DroppedPaused)
        );
        assert_eq!(session.label(), "1");
        session.resume();
        assert_eq!(
            session.click(7, 3, increment),
            Ok(ClickOutcome::Published { guest_steps: 3 })
        );
        assert_eq!(session.label(), "2");
    }

    #[test]
    fn failure_does_not_commit_label_or_guest_state() {
        let mut session = ActivitySession::start(0, 7, "0".into()).unwrap();
        assert_eq!(
            session.click(7, 2, increment),
            Err(SessionError::Guest("budget"))
        );
        assert_eq!(
            session.click(7, 3, |state, _, _| {
                *state = 9;
                Ok::<_, &str>(("9".into(), 4))
            }),
            Err(SessionError::InvalidFuel)
        );
        assert_eq!(
            session.click(7, 3, |state, _, _| {
                *state = 9;
                Ok::<_, &str>(("\u{001b}".into(), 1))
            }),
            Err(SessionError::InvalidLabel)
        );
        assert_eq!(session.label(), "0");
        assert_eq!(
            session.click(7, 3, increment),
            Ok(ClickOutcome::Published { guest_steps: 3 })
        );
        assert_eq!(session.label(), "1");
    }
}
