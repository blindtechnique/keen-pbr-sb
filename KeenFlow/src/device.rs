//! One instance per device and observation point. These are shadow decisions:
//! the caller never controls sockets, queues, packets or the actual rotator.
use crate::{
    adaptive::{Classifier, Notice, Signal},
    Frame, Point, CAP, KIB, STALE_MS,
};
use std::collections::BTreeMap;

const USEFUL: u64 = 32 * KIB;
const MEDIA: u64 = 128 * KIB;
const WINDOW: u64 = 1000;
// A roughly 1 s source can alternate the order of two independent downloads
// across snapshots. Retain the overlap for one interval, not indefinitely.
const OVERLAP_MS: u64 = 1500;
const CONFIRM: u64 = 500;
const ATTEMPT_TTL: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Delayed,
    SlowTransfer,
    /// A fresh, distinct request is still filling. Not a player event.
    StartupRisk,
    /// A later burst, potentially on a sibling. Never authorizes a vote.
    StartupBurst,
    /// Small isolated request immediately after a large device refill.
    PossiblePrefetch,
    /// Delivery stopped across the device while a confirmed demand was open.
    PlaybackRisk,
    /// Another measured request on a stalled socket, not a second stall.
    RetryDemand,
    Multiple,
    OtherBusy,
    HelpCurrent,
    KeepVariant,
    TryAnother,
    SameFlow,
    NewFlow,
    FirstMedia,
    Inconclusive,
}

#[derive(Debug, Clone, Copy)]
pub struct Decision {
    pub step: Step,
    pub flow: Point,
    pub elapsed: u64,
    pub bytes: u64,
    pub suspects: usize,
    pub other: Option<u32>,
}

impl std::fmt::Display for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let p = self.flow;
        write!(
            f,
            "{} {:?} {} {} {} {} {} {} {}",
            p.id,
            self.step,
            p.server,
            if p.tcp { "tcp" } else { "udp" },
            p.variant.unwrap_or_default(),
            self.elapsed,
            self.bytes,
            self.suspects,
            self.other.unwrap_or_default()
        )
    }
}

#[derive(Clone, Copy)]
struct Alert {
    since: u64,
    last_request: u64,
    base: u64,
    slow: bool,
    parallel: bool,
    helped: bool,
    risk_reported: bool,
}

// Separate from the per-transport alert: receiving some bytes can clear
// that alert without answering the question "did the next clip start?".
#[derive(Clone, Copy)]
struct Start {
    at: u64,
    base: u64,
    repeated: bool,
    overlap: bool,
    reported: bool,
}

const START_BURST: u64 = 1024 * KIB;
const START_HORIZON: u64 = 6_000;

// Only an observed transition from receiving media to a persistent wait
// qualifies. A paused player with no pending request is not a stall.
struct PlaybackWatch {
    id: u32,
    since: u64,
    quiet_rx: u64,
    stale_since: Option<u64>,
}

#[derive(Clone, Copy)]
struct Recovery {
    original: Point,
    base: u64,
    since: u64,
    expiry: u64,
    retry: Option<Point>,
    sent_again: bool,
    escalated: bool,
}

#[derive(Default)]
pub struct Device {
    pub retry_demand: bool,
    client: Option<u32>,
    pub mixed: bool,
    pub detector: Classifier,
    live: BTreeMap<u32, Live>,
    playback: Option<PlaybackWatch>,
    plan: Option<Recovery>,
    clock: Option<u64>,
    summary: Option<(Step, u32, usize, Option<u32>)>,
    last_refill: Option<u64>,
}

fn event(
    step: Step,
    flow: Point,
    elapsed: u64,
    bytes: u64,
    suspects: usize,
    other: Option<u32>,
) -> Decision {
    Decision {
        step,
        flow,
        elapsed,
        bytes,
        suspects,
        other,
    }
}

struct Live {
    point: Point,
    last: u64,
    start: u64,
    starting_rx: Option<u64>,
    // Incoming bytes from changes only. A nonzero first counter is not evidence
    // that a competing download is currently active.
    window: u64,
    received: u64,
    // Only adjacent, complete snapshots can retire the overlap guard.
    interval: Option<(u64, u64)>,
    resumed: Option<u64>,
    bulk: Option<u64>,
    had_media: bool,
    alert: Option<Alert>,
    last_demand: Option<u64>,
    companion: Option<u64>,
    compact_after_refill: Option<u64>,
    retry_at: Option<u64>,
    startup: Option<Start>,
}

impl Live {
    fn new(p: Point, now: u64) -> Self {
        Self {
            point: p,
            last: now,
            start: now,
            window: now,
            received: 0,
            interval: None,
            resumed: None,
            bulk: None,
            starting_rx: (p.totals.rx < USEFUL).then_some(p.totals.rx),
            had_media: p.totals.rx >= MEDIA,
            alert: None,
            last_demand: None,
            companion: None,
            compact_after_refill: None,
            retry_at: None,
            startup: None,
        }
    }
    fn busy(&self, t: u64) -> bool {
        self.bulk.is_some_and(|last| t - last < WINDOW)
    }
    fn request(&mut self, p: Point, t: u64, adjacent: bool) {
        let a = self.point.totals;
        let b = p.totals;
        let Some((before, after)) = a.up.zip(b.up).filter(|_| adjacent) else {
            self.startup = None;
            // The old request is context only. A brief hole on the
            // same validated tuple invalidates every actionable window,
            // not its history. Tuple changes rebuild Live from scratch.
            return;
        };
        let packets = b.tx - a.tx;
        let upload = after - before;
        // Only a measured idle -> demand transition on a warmed socket.
        // Never infer a new request from ACKs, a cumulative initial counter
        // or an upload in the middle of continuous prefetch.
        if t - self.last < CONFIRM
            || a.rx < 8 * KIB
            || !self
                .interval
                .is_some_and(|(dt, rx)| dt >= CONFIRM && rx < USEFUL)
            || packets < 3
            || upload < 8 * KIB
            || upload / packets < 160
            || upload.saturating_sub(packets.saturating_mul(64)) < 6 * KIB
        {
            return;
        }
        let repeated = self
            .last_demand
            .is_some_and(|last| (2500..=ATTEMPT_TTL).contains(&(t - last)));
        self.last_demand = Some(t);
        self.startup = (b.rx - a.rx < START_BURST / 2).then_some(Start {
            at: t,
            base: a.rx,
            repeated,
            overlap: false,
            reported: false,
        });
    }
    fn overlaps(&self, t: u64, since: u64) -> bool {
        self.bulk
            .is_some_and(|last| last >= since && t - last <= OVERLAP_MS)
    }
    // Keep an episode for recovery accounting. Only recent observations can
    // compete with a different connection for attention on this device.
    fn relevant(&self, t: u64) -> bool {
        self.observed_at(t, t)
    }
    fn observed_at(&self, snapshot: u64, now: u64) -> bool {
        self.last == snapshot && self.alert.is_some_and(|a| now - a.last_request <= STALE_MS)
    }
    fn follows(&self, p: Point, t: u64) -> bool {
        let old = self.point;
        let (a, b) = (old.totals, p.totals);
        t - self.last <= STALE_MS
            && old.server == p.server
            && old.tcp == p.tcp
            && old.variant == p.variant
            && old.port == p.port
            && b.rx >= a.rx
            && b.tx >= a.tx
            && !matches!((a.up,b.up),(Some(x),Some(y)) if y<x)
    }
}

impl Device {
    /// Simulate a choice for a *future* port using only slots offered by the
    /// profile. None leaves the ordinary selector in charge. Never affects
    /// an open socket or manufactures a slot from an IP address.
    pub fn next_variant(&self, now: u64, new: Point, allowed: &[u16]) -> Option<u16> {
        let r = self.plan?;
        let p = r.original;
        let slot = p.variant?;
        let port = new.port?;
        let last = self.clock?;
        if self.mixed
            || now < last
            || now - last > STALE_MS
            || now >= r.expiry
            || p.server != new.server
            || p.client != new.client
            || p.tcp != new.tcp
            || !allowed.contains(&slot)
            || Some(port) == p.port
            || self.live.values().any(|s| {
                s.busy(now)
                    || (s.observed_at(last, now)
                        && s.point.id != p.id
                        && !r.retry.is_some_and(|q| q.id == s.point.id))
                    || (s.point.server == p.server
                        && s.point.tcp == p.tcp
                        && s.point.port == Some(port))
            })
        {
            return None;
        }
        if let Some(retry) = r.retry {
            if !r.escalated
                || retry.port == Some(port)
                || !self.live.get(&retry.id)?.observed_at(last, now)
            {
                return None;
            }
            return allowed.iter().copied().find(|&v| v > 0 && v != slot);
        }
        Some(slot)
    }

    pub fn sample(
        &mut self,
        frame: &Frame,
        mut report: impl FnMut(Notice),
        mut decide: impl FnMut(Decision),
    ) {
        for p in &frame.rows {
            if *self.client.get_or_insert(p.client) != p.client {
                self.mixed = true;
            }
        }
        if self.mixed {
            return;
        }
        let t = frame.ms;
        if self.clock.is_some_and(|prev| t <= prev) {
            return;
        }
        if self.clock.is_some_and(|prev| t - prev > STALE_MS) {
            self.live.clear();
            self.plan = None;
            self.summary = None;
        }
        let previous = self.clock;
        let mut continuous = previous.is_some_and(|prev| t - prev <= OVERLAP_MS);
        if !continuous {
            self.last_refill = None;
        }
        let prior_refill = self.last_refill;
        let mut incoming = 0u64;
        self.clock = Some(t);
        self.live.retain(|_, s| t - s.last <= STALE_MS);
        let mut notices = Vec::new();
        self.detector.sample(frame, |n| {
            notices.push(n);
            report(n)
        });
        let mut ended = Vec::new();
        let mut emit_first = Vec::new();
        for &p in &frame.rows {
            if p.server == 0 {
                continue;
            }
            let Some(s) = self.live.get_mut(&p.id) else {
                // A new flow's nonzero first counter is not a delta. It may
                // already be downloading, so don't assert device-wide silence.
                continuous &= self.live.len() < CAP && p.totals.rx < USEFUL;
                if self.live.len() < CAP {
                    self.live.insert(p.id, Live::new(p, t));
                }
                continue;
            };
            if !s.follows(p, t) {
                continuous = false;
                if self
                    .plan
                    .is_some_and(|r| r.original.id == p.id || r.retry.is_some_and(|a| a.id == p.id))
                {
                    self.plan = None;
                }
                *s = Live::new(p, t);
                continue;
            }
            let delta = p.totals.rx - s.point.totals.rx;
            s.request(p, t, previous == Some(s.last) && t - s.last <= OVERLAP_MS);
            s.interval = (previous == Some(s.last) && t - s.last <= OVERLAP_MS)
                .then_some((t - s.last, delta));
            if let Some((dt, rx)) = s.interval {
                if rx >= 2 * START_BURST {
                    self.last_refill = Some(t);
                }
                if let Some((a, b)) = s.point.totals.up.zip(p.totals.up) {
                    let sent = p.totals.tx - s.point.totals.tx;
                    if b - a >= 2 * KIB
                        && sent >= 2
                        && (b - a) / sent >= 256
                        && !s
                            .alert
                            .is_some_and(|a| s.compact_after_refill == Some(a.since))
                    {
                        s.compact_after_refill = (b - a < 4 * KIB
                            && dt >= CONFIRM
                            && rx < USEFUL
                            && prior_refill.is_some_and(|last| t - last <= STALE_MS)
                            && s.compact_after_refill
                                .is_none_or(|last| t - last > STALE_MS))
                        .then_some(t);
                    }
                }
            }
            incoming = incoming.saturating_add(delta);
            if let Some(base) = s.starting_rx {
                if t - s.start > 10_000 {
                    s.starting_rx = None
                } else if p.totals.rx - base >= MEDIA {
                    emit_first.push((p, t - s.start, p.totals.rx - base));
                    s.starting_rx = None;
                }
            }
            if t - s.window > WINDOW {
                s.window = t;
                s.received = 0;
            }
            s.received += delta;
            if s.received >= MEDIA {
                s.bulk = Some(t);
                s.received = 0;
                s.window = t;
            }
            s.had_media |= p.totals.rx >= MEDIA;
            s.point = p;
            s.last = t;
            if let Some(a) = s.alert {
                let bytes = p.totals.rx - a.base;
                if !a.slow && bytes >= USEFUL {
                    s.resumed = Some(t);
                    ended.push((p, a, bytes));
                    s.alert = None;
                } else if a.slow && (s.busy(t) || t - a.since > 2000) {
                    s.alert = None;
                }
            }
        }
        for n in notices {
            let Some(s) = self.live.get_mut(&n.id).filter(|s| s.last == t) else {
                continue;
            };
            match n.signal {
                Signal::Waiting
                | Signal::NoReply
                | Signal::SmallReplies
                | Signal::RetryWait
                | Signal::Parallel
                | Signal::Slow => {
                    if n.age <= t - s.start {
                        if n.signal == Signal::RetryWait {
                            s.compact_after_refill = None;
                        }
                        let same = s.alert.filter(|a| a.since == t - n.age);
                        if n.signal == Signal::RetryWait
                            && same.is_some_and(|a| a.risk_reported)
                        {
                            s.retry_at = Some(t);
                        }
                        s.alert = Some(Alert {
                            since: t - n.age,
                            last_request: t,
                            helped: same.is_some_and(|a| a.helped),
                            risk_reported: same.is_some_and(|a| a.risk_reported),
                            parallel: n.signal == Signal::Parallel,
                            base: s.point.totals.rx.saturating_sub(n.bytes),
                            slow: n.signal == Signal::Slow,
                        });
                    }
                }
                Signal::Clear
                | Signal::Resumed
                | Signal::Unknown
                | Signal::Prefetch
                | Signal::FastReply => s.alert = None,
                _ => {}
            }
        }
        let pending = self.live.values().filter(|s| s.relevant(t)).count();
        for (p, age, bytes) in emit_first {
            if !self
                .plan
                .is_some_and(|r| r.retry.is_some_and(|q| q.id == p.id))
            {
                decide(event(Step::FirstMedia, p, age, bytes, pending, None));
            }
        }
        for (p, a, bytes) in ended {
            let is_retry = self
                .plan
                .is_some_and(|r| r.retry.is_some_and(|q| q.id == p.id));
            if !is_retry {
                decide(event(Step::SameFlow, p, t - a.since, bytes, pending, None));
            }
        }
        // A missing row is not a zero delta. If only the watched row is
        // absent, hold the decision until its cumulative counters return.
        // Live::follows validates the tuple, monotonicity and the gap.
        if !continuous
            || self
                .live
                .values()
                .any(|s| s.last != t && self.playback.as_ref().is_none_or(|w| w.id != s.point.id))
        {
            self.playback = None;
        } else {
            self.check_playback(t, incoming, pending, &mut decide);
        }
        let mut decisions = Vec::new();
        self.assess(t, pending, &mut |d| decisions.push(d));
        self.check_starts(t, pending, &mut decisions);
        for d in decisions {
            decide(d);
        }
    }

    fn check_starts(&mut self, t: u64, pending: usize, decisions: &mut Vec<Decision>) {
        let mut total = 0u64;
        let mut burst = None;
        let mut strongest = 0;
        let mut complete = true;
        let mut demands = 0;
        for q in self.live.values() {
            if q.last != t {
                complete = false;
                continue;
            }
            if q.last_demand == Some(t) {
                demands += 1;
            }
            if let Some((_, gain)) = q.interval {
                total = total.saturating_add(gain);
                if gain >= START_BURST && gain > strongest {
                    strongest = gain;
                    burst = Some(q.point.id);
                }
            } else if q.point.totals.rx >= USEFUL {
                complete = false;
            }
        }
        let mut extra = None;
        let mut candidates = 0;
        for s in self.live.values_mut() {
            let Some(mut w) = s.startup.take() else {
                continue;
            };
            let elapsed = t - w.at;
            if s.last != t || elapsed > START_HORIZON {
                continue;
            }
            let Some((_, gain)) = s.interval else {
                continue;
            };
            let other = total.saturating_sub(gain);
            if elapsed == 0 {
                w.overlap = other >= MEDIA || !complete;
                if demands == 1 {
                    s.startup = Some(w);
                }
                continue;
            }
            let p = s.point;
            let bytes = p.totals.rx - w.base;
            if let Some(id) = burst {
                // Remember only the ordering (request, then another
                // socket's burst). This is context, not a flow mapping.
                if id != p.id && elapsed >= OVERLAP_MS && gain < MEDIA {
                    s.companion = Some(t);
                }
                if w.reported {
                    decisions.push(event(
                        Step::StartupBurst,
                        p,
                        elapsed,
                        strongest,
                        0,
                        (id != p.id).then_some(id),
                    ));
                }
                continue;
            }
            // A response on another socket in the request tick can be the
            // tail of a previous clip. Require a second quiet tick then.
            let paired = w.repeated && s.companion.is_some_and(|last| t - last <= ATTEMPT_TTL);
            let paced = complete
                && demands == 0
                && other < USEFUL
                && elapsed >= CONFIRM
                && (!w.overlap || (elapsed >= OVERLAP_MS && (bytes < START_BURST || paired)))
                && (bytes >= USEFUL || (paired && bytes < 4 * KIB && s.relevant(t)))
                && (bytes < 2 * START_BURST || paired)
                && gain < START_BURST;
            let existing = decisions.iter_mut().find(|d| {
                d.flow.id == p.id && matches!(d.step, Step::SlowTransfer | Step::Delayed)
            });
            if let Some(d) = existing {
                if !w.reported && paced && d.step == Step::SlowTransfer && d.suspects == 1 {
                    d.step = Step::StartupRisk;
                }
                w.reported = true;
            } else if !w.reported
                && w.repeated
                && paced
                && (OVERLAP_MS..=if paired { 3250 } else { 2500 }).contains(&elapsed)
                && (pending == 0 || (pending == 1 && s.relevant(t)))
            {
                candidates += 1;
                extra = Some(event(Step::StartupRisk, p, elapsed, bytes, 1, None));
            }
            s.startup = Some(w);
        }
        if let Some(d) = extra.filter(|_| {
            candidates == 1
                && !decisions.iter().any(|d| {
                    matches!(
                        d.step,
                        Step::Delayed | Step::SlowTransfer | Step::StartupRisk | Step::PlaybackRisk
                    )
                })
        }) {
            if let Some(w) = self
                .live
                .get_mut(&d.flow.id)
                .and_then(|s| s.startup.as_mut())
            {
                w.reported = true;
            }
            decisions.push(d);
        }
    }

    fn check_playback(
        &mut self,
        t: u64,
        incoming: u64,
        pending: usize,
        emit: &mut impl FnMut(Decision),
    ) {
        // A new decision supersedes the old one. Don't re-arm a quiet
        // connection every tick, or after a retry of the same request.
        if pending > 0 {
            if pending != 1 {
                self.playback = None;
                return;
            }
            let s = self.live.values().find(|s| s.relevant(t)).unwrap();
            let a = s.alert.unwrap();
            if a.last_request == t {
                let moving = self.live.values().any(|q| {
                    q.bulk
                        .is_some_and(|last| last.abs_diff(a.since) <= OVERLAP_MS)
                });
                self.playback = (moving
                    && !a.parallel
                    && !a.slow
                    && !a.risk_reported
                    && t - a.since <= STALE_MS
                    && s.point.totals.rx - a.base < 4 * KIB)
                    .then_some(PlaybackWatch {
                        id: s.point.id,
                        since: a.since,
                        quiet_rx: 0,
                        stale_since: None,
                    });
                return;
            }
        }
        let Some(mut watch) = self.playback.take() else {
            return;
        };
        let Some(s) = self.live.get_mut(&watch.id) else {
            return;
        };
        let Some(a) = s.alert.as_mut() else { return };
        watch.quiet_rx = watch.quiet_rx.saturating_add(incoming);
        if a.since != watch.since || watch.quiet_rx >= USEFUL || a.risk_reported {
            return;
        }
        // Once the original warning ages out, require one more fresh,
        // quiet observation. Never extend the actionable alert's lifetime.
        if s.last != t {
            watch.stale_since = None;
        } else if t - a.last_request > STALE_MS {
            if t - *watch.stale_since.get_or_insert(t) >= CONFIRM {
                a.risk_reported = true;
                emit(event(
                    Step::PlaybackRisk,
                    s.point,
                    t - a.since,
                    s.point.totals.rx - a.base,
                    1,
                    None,
                ));
                return;
            }
        }
        self.playback = Some(watch);
    }

    fn assess(&mut self, t: u64, count: usize, emit: &mut impl FnMut(Decision)) {
        let mut suspects = self.live.values().filter(|s| s.relevant(t));
        let first = suspects.next();
        let mut established = self
            .live
            .values()
            .filter(|s| s.relevant(t) && s.had_media && !s.alert.unwrap().parallel);
        let one = established.next();
        let unique = if count == 1 {
            first
        } else if established.next().is_none() {
            one
        } else {
            None
        };
        let candidate = unique.or(first);
        // A brief overlap makes a paced download ambiguous. It must not
        // postpone an independent no-reply alarm on a different connection.
        let paced = candidate.and_then(|s| {
            let a = s.alert?;
            (s.point.totals.rx - a.base >= 4 * KIB).then_some(a.since)
        });
        let busy = self
            .live
            .values()
            .filter(|s| {
                s.last == t
                    && !s.relevant(t)
                    && (s.busy(t) || paced.is_some_and(|since| s.overlaps(t, since)))
            })
            .max_by_key(|s| s.bulk)
            .map(|s| s.point.id);
        let mut next = None;
        if let Some(s) = candidate {
            let a = s.alert.unwrap();
            // A slow response measured across two intervals survives a
            // short overlap: the other stream's last chunk is not proof of
            // progress on this one. Keep the competing ID and all recovery
            // guards. Do not promote short/fast refills or a parallel wait.
            let age = t - a.since;
            let bytes = s.point.totals.rx - a.base;
            let sustained = a.slow
                && unique.is_some()
                && age >= OVERLAP_MS
                && bytes >= MEDIA
                && bytes.saturating_mul(WINDOW) < age.saturating_mul(2 * MEDIA);
            // A sibling's last chunk may predate this entire interval. Only
            // promote an already confirmed slow, partial response when all
            // competing streams are still present and actually quiet now.
            // Retain busy for recovery; this is evidence, not a free retry.
            let ended_overlap = busy.is_some()
                && count == 1
                && a.slow
                && age >= CONFIRM
                && (MEDIA..4 * MEDIA).contains(&bytes)
                && s.interval.is_some_and(|(dt, rx)| {
                    dt >= CONFIRM && rx >= USEFUL && rx.saturating_mul(WINDOW) < dt * 2 * MEDIA
                })
                && self
                    .live
                    .values()
                    .filter(|q| q.point.id != s.point.id)
                    .all(|q| {
                        q.last == t && q.interval.is_some_and(|(_,rx)| rx < 4 * KIB)
                    // A previously stuck transfer just recovered. A second
                    // request alongside its first chunk may be prefetch.
                    && q.resumed.is_none_or(|last| t-last > OVERLAP_MS)
                    });
            let step = if a.parallel || (busy.is_some() && !sustained && !ended_overlap) {
                Step::OtherBusy
            } else if unique.is_none() {
                Step::Multiple
            } else if !a.slow && s.compact_after_refill == Some(a.since) {
                Step::PossiblePrefetch
            } else if a.slow {
                Step::SlowTransfer
            } else {
                Step::Delayed
            };
            let key = (step, s.point.id, count, busy);
            if self.retry_demand && step == Step::Delayed && s.retry_at == Some(t) && a.risk_reported && count == 1 {
                emit(event(Step::RetryDemand, s.point, age, bytes, count, busy));
            }
            // A retry can still be inspected in the per-flow notices. Don't
            // count that same unanswered demand as a second device stall.
            if self.summary != Some(key) && !(a.risk_reported && step == Step::Delayed) {
                emit(event(step, s.point, age, bytes, count, busy));
            }
            next = Some(key);
        }
        self.summary = next;
        if let Some(r) = self.plan.take() {
            self.plan = self.advance(r, t, count, busy, emit);
            return;
        }
        let Some(s) = unique else { return };
        let a = s.alert.unwrap();
        let p = s.point;
        if t - a.since < CONFIRM
            || s.compact_after_refill == Some(a.since)
            || busy.is_some()
            || a.slow
            || a.helped
            || a.parallel
            || !s.had_media
            || p.totals.rx - a.base >= 4 * KIB
            || p.totals.up.is_none()
        {
            return;
        }
        emit(event(
            Step::HelpCurrent,
            p,
            t - a.since,
            p.totals.rx - a.base,
            count,
            None,
        ));
        self.live
            .get_mut(&p.id)
            .unwrap()
            .alert
            .as_mut()
            .unwrap()
            .helped = true;
        if p.port.is_none() || p.variant.is_none() {
            return;
        }
        self.plan = Some(Recovery {
            original: p,
            base: a.base,
            since: t,
            expiry: t.saturating_add(ATTEMPT_TTL),
            retry: None,
            sent_again: false,
            escalated: false,
        });
    }

    fn advance(
        &self,
        mut r: Recovery,
        t: u64,
        count: usize,
        busy: Option<u32>,
        emit: &mut impl FnMut(Decision),
    ) -> Option<Recovery> {
        let old = r.original;
        if t >= r.expiry {
            return None;
        }
        let same_server = |p: Point| p.server == old.server && p.tcp == old.tcp;
        if let Some(s) = self.live.get(&old.id).filter(|s| s.last == t) {
            if !same_server(s.point)
                || s.point.totals.rx.saturating_sub(r.base) >= USEFUL
                || s.alert.is_none()
            {
                return None;
            }
        }
        // A missing token, a new ID with the same tuple, or a switch on a
        // different transport cannot confirm a failed same-variant retry.
        let (Some(port), Some(slot)) = (old.port, old.variant) else {
            return Some(r);
        };
        if let Some(retry) = r.retry {
            let s = self.live.get(&retry.id)?;
            if s.last != t {
                return Some(r);
            }
            let p = s.point;
            if p.port != retry.port || p.variant != Some(slot) || !same_server(p) {
                return None;
            }
            let delta = p.totals.rx.saturating_sub(retry.totals.rx);
            if delta >= USEFUL {
                emit(event(
                    Step::NewFlow,
                    p,
                    t - s.start,
                    delta,
                    count,
                    Some(old.id),
                ));
                return None;
            }
            if busy.is_some()
                || self
                    .live
                    .values()
                    .any(|q| q.start == t && same_server(q.point) && q.point.id != p.id)
            {
                return None;
            }
            r.sent_again |= p.totals.tx > retry.totals.tx
                && p.totals
                    .up
                    .zip(retry.totals.up)
                    .is_some_and(|(b, a)| b.saturating_sub(a) >= 768);
            let other = self.live.values().any(|q| {
                q.last == t
                    && q.point.id != old.id
                    && q.point.id != p.id
                    && (q.relevant(t) || (same_server(q.point) && q.start >= r.since))
            });
            if !r.escalated
                && r.sent_again
                && !other
                && busy.is_none()
                && delta < 4 * KIB
                && s.relevant(t)
                && s.alert.is_some_and(|a| {
                    !a.slow && !a.parallel && a.since >= s.start && t - a.since >= 1000
                })
            {
                emit(event(
                    Step::TryAnother,
                    p,
                    t - s.start,
                    delta,
                    count,
                    Some(old.id),
                ));
                r.escalated = true;
            }
        } else {
            if busy.is_some() {
                return None;
            }
            let mut fresh = self.live.values().filter(|s| {
                s.start == t
                    && same_server(s.point)
                    && s.point.id != old.id
                    && s.point.totals.tx > 0
                    && s.point.port != Some(port)
            });
            let Some(s) = fresh.next() else {
                return Some(r);
            };
            let p = s.point;
            if fresh.next().is_some()
                || p.port.is_none()
                || p.variant != Some(slot)
                || p.totals.rx >= USEFUL
                || busy.is_some()
                || p.totals.up.is_none()
            {
                emit(event(Step::Inconclusive, old, t - r.since, 0, count, busy));
                return None;
            }
            emit(event(
                Step::KeepVariant,
                p,
                t - r.since,
                0,
                count,
                Some(old.id),
            ));
            r.retry = Some(p);
            r.expiry = t.saturating_add(ATTEMPT_TTL);
        }
        Some(r)
    }
}
