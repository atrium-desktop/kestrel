// SPDX-License-Identifier: LGPL-2.1-or-later

//! One bounded discovery per device. WPA replies, stop signals and deadlines
//! arrive independently. A renewal does not replace the previous deadline
//! until the backend accepts it.

use std::time::Duration;

use kestrel_ports::p2p::DiscoveryId;
use tokio::time::Instant;

use super::{ControllerError, Reply};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    Find(DiscoveryId, Duration),
    Stop(DiscoveryId),
}

struct Active {
    id: DiscoveryId,
    timeout: Duration,
    deadline: Instant,
}

struct Pending {
    id: DiscoveryId,
    timeout: Duration,
    replies: Vec<Reply<()>>,
}

#[derive(Default)]
pub(super) struct Discovery {
    active: Option<Active>,
    pending: Option<Pending>,
    stops: Vec<Reply<()>>,
}

type Outcome = Result<(), ControllerError>;

fn finish(waiters: &mut Vec<Reply<()>>, result: &Outcome) {
    for waiter in waiters.drain(..) {
        let _ = waiter.send(result.clone());
    }
}

impl Discovery {
    pub(super) fn deadline(&self) -> Option<Instant> {
        self.active.as_ref().map(|a| a.deadline)
    }

    pub(super) fn in_progress(&self) -> bool {
        self.active.is_some() || self.pending.is_some()
    }

    pub(super) fn finding(&self) -> bool {
        self.active.is_some()
    }

    pub(super) fn find(
        &mut self,
        now: Instant,
        id: DiscoveryId,
        timeout: Duration,
        reply: Reply<()>,
    ) -> Option<Command> {
        if timeout.subsec_nanos() != 0 || !(1..=600).contains(&timeout.as_secs()) {
            let _ = reply.send(Err(ControllerError::InvalidArgument(
                "discovery timeout must be 1..=600 whole seconds".into(),
            )));
            return None;
        }
        if !self.stops.is_empty() || self.pending.as_ref().is_some_and(|p| p.timeout != timeout) {
            let _ = reply.send(Err(ControllerError::Busy(
                "discovery change in progress".into(),
            )));
            return None;
        }
        if let Some(pending) = &mut self.pending {
            pending.replies.push(reply);
            return None;
        }
        // WPA's Timeout is an integer number of seconds. Ignore sub-second
        // duplicate starts, but allow periodic Find calls to renew discovery.
        if let Some(active) = &self.active
            && active.timeout == timeout
            && now + timeout < active.deadline + Duration::from_secs(1)
        {
            let _ = reply.send(Ok(()));
            return None;
        }
        self.pending = Some(Pending {
            id,
            timeout,
            replies: vec![reply],
        });
        Some(Command::Find(id, timeout))
    }

    pub(super) fn stop(&mut self, reply: Reply<()>) -> Option<Command> {
        self.stops.push(reply);
        if self.stops.len() == 1 {
            self.request_stop()
        } else {
            None
        }
    }

    fn request_stop(&mut self) -> Option<Command> {
        if self.pending.is_some() || self.stops.is_empty() {
            return None;
        }
        if let Some(active) = &self.active {
            return Some(Command::Stop(active.id));
        }
        finish(&mut self.stops, &Ok(()));
        None
    }

    pub(super) fn completed(
        &mut self,
        now: Instant,
        command: Command,
        result: &Outcome,
    ) -> Option<Command> {
        match command {
            Command::Find(id, timeout) if self.pending.as_ref().is_some_and(|p| p.id == id) => {
                let mut pending = self.pending.take()?;
                finish(&mut pending.replies, result);
                // A timed-out RPC may already have taken effect. Retire the
                // uncertain search before accepting another one in the FIFO.
                if matches!(
                    result,
                    Err(ControllerError::Backend(kestrel_ports::PortError::Timeout(
                        _
                    )))
                ) {
                    self.active = None;
                    finish(&mut self.stops, result);
                    return Some(Command::Stop(id));
                }
                if result.is_ok() {
                    self.active = Some(Active {
                        id,
                        timeout,
                        deadline: now + timeout,
                    });
                }
                return self.request_stop();
            }
            Command::Stop(id)
                if self.active.as_ref().is_some_and(|a| a.id == id) && !self.stops.is_empty() =>
            {
                finish(&mut self.stops, result);
                if result.is_ok() {
                    self.active = None;
                }
            }
            _ => {}
        }
        None
    }

    pub(super) fn stopped(&mut self, id: DiscoveryId) {
        if self.pending.as_ref().is_some_and(|p| p.id == id) {
            // A correlated stop proves the new search was accepted even if
            // its method reply has yet to reach the coordinator.
            let _ = self.clear(&Ok(()));
        } else if self.active.as_ref().is_some_and(|a| a.id == id) {
            self.active = None;
            if self.pending.is_none() {
                finish(&mut self.stops, &Ok(()));
            }
        }
    }

    pub(super) fn expire(&mut self) -> Option<Command> {
        if self.pending.is_some() {
            // Never enqueue an old stop behind an in-flight renewal.
            self.active = None;
            return None;
        }
        self.clear(&Ok(()))
    }

    pub(super) fn clear(&mut self, start_result: &Outcome) -> Option<Command> {
        let active = self.active.take();
        let stop = if let Some(mut pending) = self.pending.take() {
            finish(&mut pending.replies, start_result);
            Some(Command::Stop(pending.id))
        } else if self.stops.is_empty() {
            active.map(|a| Command::Stop(a.id))
        } else {
            None
        };
        finish(&mut self.stops, &Ok(()));
        stop
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot::{channel, error::TryRecvError};

    const ID: DiscoveryId = DiscoveryId(1);
    const NEXT: DiscoveryId = DiscoveryId(2);
    const TTL: Duration = Duration::from_secs(30);
    const FIND: Command = Command::Find(ID, TTL);
    const STOP: Command = Command::Stop(ID);

    #[test]
    fn stop_during_renewal_targets_only_the_surviving_search() {
        let now = Instant::now();
        for accepted in [true, false] {
            let mut state = Discovery::default();
            state.find(now, ID, TTL, channel().0);
            state.completed(now, FIND, &Ok(()));
            let renewal = state.find(now + TTL / 2, NEXT, TTL, channel().0).unwrap();
            let (conflict, mut rx) = channel();
            assert_eq!(state.find(now, DiscoveryId(3), TTL / 2, conflict), None);
            assert!(matches!(rx.try_recv(), Ok(Err(ControllerError::Busy(_)))));
            let (stop, mut response) = channel();
            assert_eq!(state.stop(stop), None);
            let result = if accepted {
                Ok(())
            } else {
                Err(ControllerError::Stopped)
            };
            let expected = Command::Stop(if accepted { NEXT } else { ID });
            assert_eq!(
                state.completed(now + TTL / 2, renewal, &result),
                Some(expected)
            );
            state.completed(now + TTL / 2, expected, &Ok(()));
            assert_eq!(response.try_recv(), Ok(Ok(())));
            assert!(!state.finding());
        }
    }

    #[test]
    fn expiry_during_renewal_does_not_queue_an_old_stop() {
        let now = Instant::now();
        let mut state = Discovery::default();
        state.find(now, ID, TTL, channel().0);
        state.completed(now, FIND, &Ok(()));
        let renewal = state.find(now + TTL / 2, NEXT, TTL, channel().0).unwrap();
        assert_eq!(state.expire(), None);
        assert!(!state.finding());
        state.completed(now + TTL, renewal, &Ok(()));
        state.stopped(ID);
        assert_eq!(state.deadline(), Some(now + TTL + TTL));
    }

    #[test]
    fn duplicates_share_the_result_without_extending_the_deadline() {
        let now = Instant::now();
        let mut state = Discovery::default();
        let (first, mut a) = channel();
        let (second, mut b) = channel();
        assert_eq!(state.find(Instant::now(), ID, TTL, first), Some(FIND));
        assert_eq!(state.find(Instant::now(), NEXT, TTL, second), None);
        assert!(!state.finding());
        assert_eq!(b.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(state.completed(now, FIND, &Ok(())), None);
        assert_eq!(a.try_recv(), Ok(Ok(())));
        assert_eq!(b.try_recv(), Ok(Ok(())));
        let (again, mut c) = channel();
        assert_eq!(state.find(Instant::now(), NEXT, TTL, again), None);
        assert_eq!(c.try_recv(), Ok(Ok(())));
        state.completed(now + TTL, FIND, &Err(ControllerError::Stopped));
        assert_eq!(state.deadline(), Some(now + TTL));

        let (first, mut a) = channel();
        let (second, mut b) = channel();
        assert_eq!(state.stop(first), Some(STOP));
        assert_eq!(state.stop(second), None);
        assert_eq!(state.completed(now, STOP, &Ok(())), None);
        assert_eq!(a.try_recv(), Ok(Ok(())));
        assert_eq!(b.try_recv(), Ok(Ok(())));
        assert!(!state.finding());
    }

    #[test]
    fn stop_during_start_is_issued_only_after_acceptance() {
        for outcome in [Ok(()), Err(ControllerError::Stopped)] {
            let mut state = Discovery::default();
            let (first, mut a) = channel();
            let (second, mut b) = channel();
            let (stop, mut c) = channel();
            state.find(Instant::now(), ID, TTL, first);
            state.find(Instant::now(), NEXT, TTL, second);
            assert_eq!(state.stop(stop), None);
            let next = state.completed(Instant::now(), FIND, &outcome);
            assert_eq!(next, outcome.is_ok().then_some(STOP));
            assert_eq!(a.try_recv(), Ok(outcome.clone()));
            assert_eq!(b.try_recv(), Ok(outcome));
            if next.is_some() {
                assert_eq!(c.try_recv(), Err(TryRecvError::Empty));
                state.stopped(ID);
            }
            assert_eq!(c.try_recv(), Ok(Ok(())));
            assert!(!state.finding());
        }
    }

    #[test]
    fn invalidation_and_stale_callbacks_cannot_end_a_new_search() {
        let now = Instant::now();
        let mut state = Discovery::default();
        let (first, mut a) = channel();
        state.find(Instant::now(), ID, TTL, first);
        assert_eq!(
            state.clear(&Err(ControllerError::WirelessDisabled)),
            Some(STOP)
        );
        assert_eq!(a.try_recv(), Ok(Err(ControllerError::WirelessDisabled)));
        assert_eq!(state.clear(&Ok(())), None);
        let next = state.find(Instant::now(), NEXT, TTL, channel().0).unwrap();
        state.completed(now, next, &Ok(()));
        for command in [FIND, STOP] {
            state.completed(now, command, &Err(ControllerError::Stopped));
            state.completed(now, command, &Ok(()));
            state.stopped(ID);
            assert!(state.finding());
        }
        state.stopped(NEXT);
        state.stopped(NEXT);
        assert!(!state.finding());
    }

    #[test]
    fn early_stop_and_invalidation_do_not_schedule_duplicate_stops() {
        let mut state = Discovery::default();
        let (first, mut rx) = channel();
        state.find(Instant::now(), ID, TTL, first);
        state.stopped(ID);
        assert_eq!(rx.try_recv(), Ok(Ok(())));
        state.completed(Instant::now(), FIND, &Ok(()));
        assert!(!state.finding());

        let next = state.find(Instant::now(), NEXT, TTL, channel().0).unwrap();
        state.completed(Instant::now(), next, &Ok(()));
        let (stop, mut rx) = channel();
        assert_eq!(state.stop(stop), Some(Command::Stop(NEXT)));
        assert_eq!(state.clear(&Err(ControllerError::WirelessDisabled)), None);
        assert_eq!(rx.try_recv(), Ok(Ok(())));
    }
}
