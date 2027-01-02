//! A positive, one-snapshot QoS vote, not an instruction to change a route.
//! Uncertainty, recovery and absence always delegate to the native sampler.
use crate::{
    device::{Decision, Step},
    Frame, Point,
};

#[derive(Default)]
pub struct Experiment {
    last: Option<u64>,
    retry: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct Vote {
    pub ms: u64,
    pub point: Point,
    pub kind: VoteKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteKind {
    Wait,
    Slow,
    Startup,
    Retry,
}

#[derive(Debug, Clone, Copy)]
pub enum Choice {
    Idle,
    Delegate(u32, &'static str),
    Offer(Vote),
}

impl Vote {
    pub fn wire(&self, generation: &str, client: std::net::IpAddr) -> String {
        let p = self.point;
        let c = p.totals;
        format!(
            "KF1 {generation} {} {client} {} {} {} {} {} {}\n",
            self.ms,
            p.id,
            if p.tcp { "tcp" } else { "udp" },
            c.tx,
            c.up.unwrap_or_default(),
            c.rx,
            match self.kind {
                VoteKind::Wait => "wait",
                VoteKind::Slow => "slow",
                VoteKind::Startup => "startup",
                VoteKind::Retry => "retry",
            }
        )
    }
}

impl Experiment {
    pub fn with_retry() -> Self {
        Self { last: None, retry: true }
    }

    pub fn reset(&mut self) -> bool {
        self.last = None;
        self.retry
    }

    pub fn decide(&mut self, frame: &Frame, decisions: &[Decision]) -> Option<Vote> {
        match self.choose(frame, decisions) {
            Choice::Offer(v) => Some(v),
            _ => None,
        }
    }

    pub fn choose(&mut self, frame: &Frame, decisions: &[Decision]) -> Choice {
        let ms = frame.ms;
        let prev = self.last;
        if prev.is_none_or(|last| ms > last) {
            self.last = Some(ms);
        }
        let mut alerts = decisions.iter().filter(|d| {
            (self.retry && matches!(d.step, Step::PlaybackRisk | Step::RetryDemand)) || matches!(
                d.step,
                Step::SlowTransfer | Step::Delayed | Step::StartupRisk
            )
        });
        let Some(d) = alerts.next() else {
            return Choice::Idle;
        };
        let p = d.flow;
        let skip = |reason| Choice::Delegate(p.id, reason);
        if matches!(d.step, Step::PlaybackRisk | Step::RetryDemand)
            && (p.tcp || p.variant.unwrap_or_default() == 0 || p.totals.rx < 128 * 1024
                || d.elapsed < 3500 || d.bytes >= 4096 || d.other.is_some()
                || decisions.iter().any(|q| matches!(q.step, Step::OtherBusy | Step::Multiple |
                    Step::PossiblePrefetch | Step::StartupBurst | Step::SameFlow | Step::FirstMedia)))
        {
            return skip("retry_unconfirmed");
        }
        if prev.is_none_or(|t| ms <= t || ms - t > 1500) {
            return skip("gap");
        }
        if alerts.next().is_some() || d.suspects != 1 {
            return skip("ambiguous");
        }
        if d.elapsed < 500 {
            return skip("unconfirmed");
        }
        if p.server == 0 || p.id == 0 || p.port.unwrap_or(0) == 0 {
            return skip("unidentified");
        }
        if p.totals.up.is_none() {
            return skip("no_upload_counter");
        }
        if frame.rows.iter().filter(|q| q.id == p.id).count() != 1
            || !frame.rows.contains(&p)
            || frame.rows.iter().any(|q| q.client != p.client)
        {
            return skip("mismatch");
        }
        Choice::Offer(Vote {
            ms,
            point: p,
            kind: match d.step {
                Step::SlowTransfer => VoteKind::Slow,
                Step::StartupRisk => VoteKind::Startup,
                Step::PlaybackRisk | Step::RetryDemand => VoteKind::Retry,
                _ => VoteKind::Wait,
            },
        })
    }
}
