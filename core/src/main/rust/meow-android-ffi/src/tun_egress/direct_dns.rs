//! Per-attachment publication fence for protected system DNS replies.
use parking_lot::{Mutex, MutexGuard};
use std::sync::{Arc, Weak};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(crate) struct Epoch(Mutex<Option<CancellationToken>>);

#[derive(Clone)]
pub(crate) struct Ticket {
    owner: Arc<Epoch>,
    token: CancellationToken,
}

impl Epoch {
    /// Change only DIRECT DNS admission, including invalidation while available.
    /// Cancelling the old token also wakes an old packet waiting for TUN readiness.
    pub(crate) fn advance(&self, available: bool) {
        let mut active = self.0.lock();
        if let Some(previous) = active.take() {
            previous.cancel();
        }
        *active = available.then(CancellationToken::new);
    }

    pub(crate) fn capture(self: &Arc<Self>) -> Option<Ticket> {
        self.0.lock().clone().map(|token| Ticket {
            owner: Arc::clone(self),
            token,
        })
    }
}

impl Ticket {
    pub(crate) fn is_current(&self) -> bool {
        !self.token.is_cancelled()
    }

    pub(super) async fn cancelled(&self) {
        self.token.cancelled().await;
    }

    /// Hold only across the actual single nonblocking write, never while awaiting it.
    pub(super) fn lock_current(&self) -> Option<MutexGuard<'_, Option<CancellationToken>>> {
        let guard = self.owner.0.lock();
        self.is_current().then_some(guard)
    }
}

/// Latest accepted physical-network verdict for one engine run, even before
/// its first TUN attachment. The attachment remains separately revocable.
#[derive(Default)]
pub(crate) struct RunPath(Mutex<RunState>);

#[derive(Default)]
struct RunState {
    revision: u64,
    available: bool,
    retired: bool,
    attachment: Weak<Epoch>,
}

impl RunPath {
    pub(crate) fn advance(&self, revision: u64, available: bool) -> bool {
        let mut state = self.0.lock();
        if state.retired || revision <= state.revision {
            return false;
        }
        state.revision = revision;
        state.available = available;
        if let Some(attachment) = state.attachment.upgrade() {
            attachment.advance(available);
        }
        true
    }

    pub(crate) fn attach(&self, attachment: &Arc<Epoch>) -> bool {
        let mut state = self.0.lock();
        if state.retired {
            return false;
        }
        if let Some(previous) = state.attachment.upgrade() {
            previous.advance(false);
        }
        attachment.advance(state.available);
        state.attachment = Arc::downgrade(attachment);
        true
    }

    pub(crate) fn capture(&self, attachment: &Arc<Epoch>) -> Option<(u64, Ticket)> {
        let state = self.0.lock();
        if !state.available || !state.attachment.ptr_eq(&Arc::downgrade(attachment)) {
            return None;
        }
        Some((state.revision, attachment.capture()?))
    }

    pub(crate) fn detach(&self, attachment: &Arc<Epoch>) {
        let mut state = self.0.lock();
        attachment.advance(false);
        if state.attachment.ptr_eq(&Arc::downgrade(attachment)) {
            state.attachment = Weak::new();
        }
    }

    pub(crate) fn retire(&self) {
        let mut state = self.0.lock();
        state.retired = true;
        state.available = false;
        if let Some(attachment) = state.attachment.upgrade() {
            attachment.advance(false);
        }
        state.attachment = Weak::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_notice_precedes_attachment_and_rejects_old_or_retired_updates() {
        let old = RunPath::default();
        assert!(old.advance(4, true));
        assert!(!old.advance(3, false));
        let first = Arc::new(Epoch::default());
        assert!(old.attach(&first));
        let (revision, queued) = old.capture(&first).unwrap();
        assert_eq!(revision, 4);
        assert!(!old.advance(4, false));
        assert!(queued.is_current());

        assert!(old.advance(5, false));
        assert!(!queued.is_current());
        assert!(first.capture().is_none());
        assert!(old.advance(6, true));
        assert!(first.capture().is_some());

        let replacement = Arc::new(Epoch::default());
        assert!(old.attach(&replacement));
        old.detach(&first);
        assert!(replacement.capture().is_some());
        old.detach(&replacement);
        assert!(old.advance(7, true));
        assert!(
            replacement.capture().is_none(),
            "late notices cannot reopen a detached TUN"
        );
        assert!(old.attach(&replacement));
        let current = replacement.capture().unwrap();
        old.retire();
        assert!(!current.is_current());
        assert!(!old.advance(8, true));
        assert!(!old.attach(&first));

        let next = RunPath::default();
        assert!(next.advance(1, true));
        assert!(next.attach(&first));
        assert!(first.capture().is_some());
        assert!(!old.advance(9, false));
        assert!(first.capture().is_some());
    }

    #[test]
    fn only_an_available_current_epoch_can_publish() {
        let owner = Arc::new(Epoch::default());
        assert!(owner.capture().is_none());
        owner.advance(true);
        let first = owner.capture().unwrap();
        assert!(first.lock_current().is_some());
        owner.advance(true);
        let second = owner.capture().unwrap();
        assert!(first.lock_current().is_none());
        assert!(second.lock_current().is_some());
        owner.advance(false);
        assert!(owner.capture().is_none());
        assert!(second.lock_current().is_none());

        let replacement = Arc::new(Epoch::default());
        replacement.advance(true);
        assert!(replacement.capture().unwrap().lock_current().is_some());
        assert!(first.lock_current().is_none());
    }
}
