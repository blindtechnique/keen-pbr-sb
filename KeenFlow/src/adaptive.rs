//! Causal traffic hints. One classifier per client, not one per LAN.
//! No knowledge of player events, capture names, hostnames or wall-clock labels.
use crate::{Counters, Frame, Point, CAP, IDLE_MS, KIB, STALE_MS};
use std::collections::BTreeMap;

const CLUSTER: u64 = 120;
const REFRACTORY: u64 = 800;
const WAIT: u64 = 200;
const EVALUATE: u64 = 300;
const HISTORY: u64 = 120_000;
const MIN_MEDIA: u64 = 128 * KIB;
const FAST: u64 = 512 * KIB;
const RESPONSE: u64 = 16 * KIB;
const TINY: u64 = 4 * KIB;
const PROGRESS: u64 = 32 * KIB;
const MAX_WAIT: u64 = 30_000;
const COARSE: u64 = 500;
const MAX_INTERVAL: u64 = 1500;
const QUIET_PORT: u64 = 15_000; // context only, NOT a response timeout

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Signal {
    Opening,      // first substantial request after a quiet warm-up; not a stall
    Forecast,     // history only; not a measured stall
    Waiting,      // partial data, not enough to establish delivery
    NoReply,      // zero new inbound bytes, not proof of a lost connection
    SmallReplies, // only tiny responses since this request
    FirstReply,   // silence ended, no evidence of bulk delivery yet
    Partial,      // crossed 4 KiB during a wait, not yet a recovery
    PortChanged,  // new UDP source port after quiet; not necessarily a migration
    PortReused,   // same token after quiet; does not say whether NAT survived
    RetryWait,    // a new attempt on the same socket, still no useful reply
    Parallel,     // unconfirmed wait alongside a different bulk transfer
    TcpAttempt,   // new outbound TCP exchange at same IP; not proof of delivery
    ToTcp,        // possible handoff, not proof the player resumed
    ToQuic,
    Resumed,   // useful bytes again on the original socket
    Slow,      // continuing response below the linked delivery target
    FastReply, // responsive to an upload; a high rate alone cannot imply prefetch
    Prefetch,  // steady continuation or receive-only burst; not proof of playback
    Clear,     // early guess contradicted or delivery became fast
    Unknown,   // insufficient data, new transaction, or counters disappeared
}
#[derive(Clone, Copy, Debug)]
pub struct Notice {
    pub id: u32,
    pub signal: Signal,
    pub age: u64,
    pub bytes: u64,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Peer(bool, u32, bool); // protocol, per-recording endpoint token, large request
#[derive(Default)]
struct Profile {
    updated: u64,
    slow: bool,
    fast_rate: u64,
}
impl Profile {
    fn target(&self) -> u64 {
        // Conservative floor, never demand the instantaneous link peak.
        (self.fast_rate / 4).clamp(1024 * KIB, 2 * 1024 * KIB)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Measuring,
    Parallel,
    Waiting,
    Retrying,
    RetryWait,
    Slow,
}
impl Phase {
    fn reported(self) -> bool {
        !matches!(self, Self::Measuring | Self::Retrying)
    }
    fn waiting(self) -> bool {
        matches!(self, Self::Waiting | Self::RetryWait)
    }
    fn unresolved(self) -> bool {
        self.waiting() || matches!(self, Self::Parallel | Self::Retrying)
    }
}

struct Pending {
    start: u64,
    // The upload is noticed at start, but the first RX delta includes
    // everything since the preceding sample. Keep the two clocks separate.
    measured_from: u64,
    sparse: bool,
    last_ask: u64,
    phase: Phase,
    handoff: bool,
    tcp_attempt: bool,
    base: u64,
    peer: Peer,
    forecast: bool,
    credible: bool,
    background: bool,
    last_data: u64,
    increments: u8,
    target: u64,
    previous_rate: Option<u64>,
}
impl Pending {
    fn new(t: u64, base: u64, peer: Peer, profile: Option<&Profile>) -> Self {
        Self {
            start: t,
            measured_from: t,
            sparse: false,
            last_ask: t,
            phase: Phase::Measuring,
            handoff: false,
            tcp_attempt: false,
            base,
            peer,
            forecast: false,
            credible: false,
            background: false,
            last_data: t,
            increments: 0,
            target: profile.map_or(1024 * KIB, Profile::target),
            previous_rate: None,
        }
    }

    fn emit(&self, id: u32, at: u64, rx: u64, signal: Signal, notify: &mut impl FnMut(Notice)) {
        notify(Notice {
            id,
            signal,
            age: at - self.start,
            bytes: rx.saturating_sub(self.base),
        });
    }
}
#[derive(Default)]
struct Memory {
    profiles: BTreeMap<Peer, Profile>,
    updates: Vec<(Peer, u64, u64, bool, u64)>,
}
impl Memory {
    fn learn(&mut self, peer: Peer, at: u64, start: u64, slow: bool, rate: u64) {
        self.updates.push((peer, at, start, slow, rate));
    }

    fn finish(&mut self) {
        // Keep decisions within one frame independent of the order of its rows.
        self.updates
            .sort_unstable_by_key(|&(key, _, start, slow, rate)| {
                (key, std::cmp::Reverse(start), slow, std::cmp::Reverse(rate))
            });
        for i in 0..self.updates.len() {
            let (peer, at, start, slow, rate) = self.updates[i];
            if i == 0 || peer != self.updates[i - 1].0 {
                self.store(peer, at, start, slow, rate);
            }
        }
        self.updates.clear();
    }
    fn store(&mut self, peer: Peer, at: u64, start: u64, slow: bool, rate: u64) {
        if peer.1 == 0 {
            return;
        }
        if self.profiles.len() >= CAP && !self.profiles.contains_key(&peer) {
            if let Some(key) = self
                .profiles
                .iter()
                .min_by_key(|(_, p)| p.updated)
                .map(|(key, _)| *key)
            {
                self.profiles.remove(&key);
            }
        }
        let profile = self.profiles.entry(peer).or_default();
        // An older transfer must not overwrite newer evidence on a sibling flow.
        if profile.updated > start {
            return;
        }
        profile.updated = at;
        profile.slow = slow;
        if !slow {
            profile.fast_rate = rate;
        }
    }
}

#[derive(Default)]
struct Burst {
    started: Option<u64>,
    measured_from: u64,
    packets: u64,
    up: u64,
    base: u64,
    quiet: u64,
}
// A train of increments has its own clock. Short gaps don't reset a
// download, but a long idle period cannot be used as evidence of buffer.
#[derive(Default)]
struct Delivery {
    start: u64,
    last: Option<u64>,
    base: u64,
    slices: u16,
    announced: bool,
    coarse: bool,
    passive: bool,
}
impl Delivery {
    fn stable_rate(&self, t: u64, rx: u64) -> Option<u64> {
        let last = self.last?;
        let span = last - self.start;
        let established = if self.coarse {
            t - last <= MAX_INTERVAL && self.slices >= 2
        } else {
            t - last <= 400 && self.slices >= 6
        };
        if !established || span < 1000 || rx - self.base < MIN_MEDIA {
            return None;
        }
        Some((rx - self.base).saturating_mul(1000) / span)
    }
    fn observe(&mut self, prev: u64, t: u64, before: u64, rx: u64, passive: bool) {
        if rx - before < 2 * KIB {
            return;
        }
        let coarse = (COARSE..=MAX_INTERVAL).contains(&(t - prev));
        let continues = if coarse {
            self.coarse && self.last == Some(prev)
        } else {
            !self.coarse && t - prev <= 250 && self.last.is_some_and(|last| t - last <= 200)
        };
        if !continues {
            *self = Self {
                start: prev,
                base: before,
                coarse,
                passive,
                ..Self::default()
            };
        }
        self.passive &= passive;
        self.slices = self.slices.saturating_add(1);
        self.last = Some(t);
    }
}
struct RetrySeed {
    at: u64,
    first_tx: u64,
    base: Counters,
}

struct Track {
    delivery: Delivery,
    prev: Point,
    sample: u64,
    active: u64,
    last_req: Option<u64>,
    burst: Burst,
    pending: Option<Pending>,
    bulk: bool,
    // Outbound counter when this flow first looked like a warmed socket.
    // Repeated uploads with only tiny replies do not make a media stream.
    primed_up: Option<u64>,
    rapid: Option<u64>,
    // Detect payload spread over many fine samples, not only one big delta.
    received_at: u64,
    received_base: u64,
    // A first counter snapshot is not a request. Wait for a measured retry.
    retry_seed: Option<RetrySeed>,
}

// Build context before changing any tracks. A new socket with a large
// initial counter is competition, never proof of a new download or handoff.
#[derive(Default)]
struct Traffic {
    previous_frame: Option<u64>,
    bulk: usize,
    first: Option<(bool, u32)>,
    paths: BTreeMap<(u32, bool), Path>,
    udp: BTreeMap<u32, (u64, u32)>,
}
#[derive(Default)]
struct Path {
    opened: bool,
    starts: bool,
    continuing: bool,
    candidate: Option<u32>,
    ambiguous: bool,
}
impl Traffic {
    fn remember(&mut self, s: &Track, t: u64) {
        let p = s.prev;
        if p.tcp || p.server == 0 || t - s.sample > STALE_MS || p.totals.rx < 8 * KIB {
            return;
        }
        if let Some(port) = p.port {
            let prev = self.udp.entry(p.server).or_insert((s.active, port));
            if s.active > prev.0 {
                *prev = (s.active, port)
            } else if s.active == prev.0 && port != prev.1 {
                prev.1 = 0
            }
        }
    }

    fn changed(&self, p: Point, t: u64) -> Option<u64> {
        let port = p.port?;
        let &(last, old) = self.udp.get(&p.server)?;
        if p.tcp
            || port == 0
            || old == 0
            || port == old
            || t - last < QUIET_PORT
            || p.totals.tx == 0
            || p.totals.rx >= MIN_MEDIA
        {
            return None;
        }
        Some(t - last)
    }

    fn observe(&mut self, p: Point, t: u64, old: Option<&Track>) {
        // The TCP upload counter may first appear during a download.
        // Its absence prevents inference about requests, not RX deltas.
        let valid = old.filter(|s| s.continues_rx(p, t));
        if old.is_some() && valid.is_none() {
            return;
        }
        let rx = p.totals.rx - valid.map_or(0, |s| s.prev.totals.rx);
        if rx >= 1024 * KIB {
            self.first.get_or_insert((p.tcp, p.id));
            self.bulk += 1;
        }
        if p.server == 0 {
            return;
        }
        let Some(s) = valid else {
            if p.tcp
                && p.totals.tx > 0
                && p.totals.up.is_some_and(|v| v > 0)
                && p.totals.rx < MIN_MEDIA
            {
                self.paths.entry((p.server, true)).or_default().opened = true;
            }
            return;
        };
        // A parallel stream on this endpoint is not a quiet predecessor.
        if !p.tcp && p.totals != s.prev.totals && self.udp.contains_key(&p.server) {
            self.udp.insert(p.server, (t, 0));
        }
        let path = self.paths.entry((p.server, p.tcp)).or_default();
        if s.pending.as_ref().is_some_and(|d| {
            d.phase.waiting()
                && !d.handoff
                && p.totals.rx - d.base < RESPONSE
                && t - d.last_ask <= 10_000
                && t - d.start >= 1000
        }) {
            if path.candidate.replace(p.id).is_some() {
                path.ambiguous = true
            }
        }
        if rx >= MIN_MEDIA {
            path.continuing = true;
            // A transfer can start with one small slice before the main
            // burst. Require previous measurements, not accumulated bytes.
            if s.delivery.last.is_none_or(|last| t - last >= 2000) || s.prev.totals.rx < MIN_MEDIA {
                path.starts = true;
            }
        }
    }

    fn competing(&self, p: Point) -> bool {
        self.bulk > 1 || self.first.is_some_and(|k| k != (p.tcp, p.id))
    }

    fn counterpart(&self, p: Point) -> Option<&Path> {
        // A different CDN address can be a completely unrelated prefetch.
        // Multiple stalled sockets on the same address are not disambiguated
        // by the order of the rows or by the highest connection number.
        let path = self.paths.get(&(p.server, p.tcp))?;
        if path.continuing || path.ambiguous || path.candidate != Some(p.id) {
            return None;
        }
        self.paths.get(&(p.server, !p.tcp))
    }
}

impl Track {
    fn continues_rx(&self, p: Point, t: u64) -> bool {
        let (a, b) = (self.prev.totals, p.totals);
        t - self.sample <= STALE_MS
            && p.client == self.prev.client
            && p.variant == self.prev.variant
            && p.server == self.prev.server
            && !matches!((self.prev.port,p.port),(Some(a),Some(b)) if a!=b)
            && b.tx >= a.tx
            && b.rx >= a.rx
            && !matches!((a.up,b.up), (Some(a),Some(b)) if b<a)
    }

    // Repeated endpoint, but first sample of this socket. The upload may
    // already be in the first snapshot. Never infer the time of the request
    // from it: time and byte deltas start with this observed snapshot.
    fn warm_start(&mut self, profile: &Profile, notify: &mut impl FnMut(Notice)) {
        let b = self.prev.totals;
        if !profile.slow
            || self.sample - profile.updated > HISTORY
            || b.rx >= MIN_MEDIA
            || b.tx == 0
            || !b.up.is_some_and(|u| {
                u >= 8 * KIB
                    && u / b.tx >= 160
                    && u.saturating_sub(b.tx.saturating_mul(64)) >= 6 * KIB
            })
        {
            return;
        }
        let demand = Pending {
            forecast: true,
            credible: true,
            ..Pending::new(
                self.sample,
                b.rx,
                Peer(self.prev.tcp, self.prev.server, true),
                Some(profile),
            )
        };
        demand.emit(self.prev.id, self.sample, b.rx, Signal::Forecast, notify);
        self.pending = Some(demand);
        self.last_req = Some(self.sample);
    }
    fn new(p: Point, t: u64) -> Self {
        Self {
            prev: p,
            delivery: Delivery::default(),
            sample: t,
            active: t,
            last_req: None,
            burst: Burst::default(),
            pending: None,
            bulk: p.totals.rx >= MIN_MEDIA,
            primed_up: p.totals.up.filter(|_| p.totals.rx >= 8 * KIB),
            rapid: None,
            received_at: t,
            received_base: p.totals.rx,
            retry_seed: None,
        }
    }

    fn expire(&mut self, t: u64, notify: &mut impl FnMut(Notice)) {
        if let Some(d) = self.pending.take() {
            if d.forecast || d.phase.reported() || d.phase == Phase::Retrying {
                d.emit(
                    self.prev.id,
                    t,
                    self.prev.totals.rx,
                    Signal::Unknown,
                    notify,
                );
            }
        }
    }

    fn submit(
        &mut self,
        p: Point,
        t: u64,
        background: bool,
        traffic: &Traffic,
        memory: &mut Memory,
        notify: &mut impl FnMut(Notice),
    ) {
        let a = self.prev.totals;
        let b = p.totals;
        let dt = t - self.sample;
        let missed = traffic.previous_frame != Some(self.sample) || dt > MAX_INTERVAL;
        if !self.continues_rx(p, t) || a.up.is_some() != b.up.is_some() {
            self.expire(t, notify);
            *self = Self::new(p, t);
            return;
        }
        let gap = t - self.active;
        let rx = b.rx - a.rx;
        let sent = b.tx - a.tx;
        let up = b.up.unwrap_or(0) - a.up.unwrap_or(0);
        if missed {
            self.delivery = Delivery::default();
            if let Some(d) = self.pending.as_mut() {
                d.sparse = true;
            }
        }
        let previous_rate = self.delivery.stable_rate(t, a.rx);
        if !missed {
            // A reply to a pending request, even a late one, is not
            // unsolicited background data. Allow small ACK-like uploads.
            let passive = self.pending.is_none()
                && b.up.is_some()
                && up <= sent.saturating_mul(160).saturating_add(KIB)
                && (dt < COARSE || rx >= MIN_MEDIA);
            self.delivery.observe(self.sample, t, a.rx, b.rx, passive);
        }
        if t - self.received_at > 1000 {
            self.received_at = t;
            self.received_base = a.rx;
        }
        let chunk = b.rx - self.received_base;
        if chunk >= MIN_MEDIA {
            self.bulk = true;
        }
        let competing = dt >= COARSE && traffic.competing(p);
        if let Some(d) = &self.pending {
            if t - d.last_ask >= MAX_WAIT {
                self.expire(t, notify);
            } else if d.phase.unresolved()
                && (t - d.start >= 2000 || d.last_ask != d.start)
                && b.rx - d.base >= PROGRESS
            {
                d.emit(p.id, t, b.rx, Signal::Resumed, notify);
                self.pending = None;
            }
        }
        if gap >= QUIET_PORT
            && !p.tcp
            && p.server != 0
            && p.port.is_some()
            && p.port == self.prev.port
            && sent > 0
            && up >= 240
            && a.rx >= 8 * KIB
        {
            notify(Notice {
                id: p.id,
                signal: Signal::PortReused,
                age: gap,
                bytes: rx,
            });
            if rx == 0 && self.pending.is_none() {
                self.retry_seed = Some(RetrySeed {
                    at: t,
                    first_tx: b.tx,
                    base: a,
                });
            }
        }
        if let Some(seed) = &self.retry_seed {
            let attempts = b.tx - seed.base.tx;
            let total = b.up.unwrap_or(0) - seed.base.up.unwrap_or(0);
            if t - seed.at > 3000
                || b.rx > seed.base.rx
                || p.port != self.prev.port
                || self.pending.is_some()
            {
                self.retry_seed = None;
            } else if b.tx > seed.first_tx
                && up >= 128
                && attempts >= 3
                && total >= 768
                && total / attempts >= 160
            {
                // Multiple outbound samples with zero replies. The first
                // sample only bounds the wait, it cannot time the first packet.
                self.pending = Some(Pending {
                    credible: true,
                    background: background || competing,
                    ..Pending::new(seed.at, seed.base.rx, Peer(false, p.server, false), None)
                });
                self.last_req = Some(t);
                self.retry_seed = None;
            }
        }
        if self.primed_up.is_none() && b.rx >= 8 * KIB {
            self.primed_up = b.up;
        }
        self.prev = p;
        self.sample = t;
        if a != b {
            self.active = t;
        }

        if up > 0 && sent > 0 {
            if self.burst.started.is_none_or(|s| t - s > CLUSTER) {
                self.burst = Burst {
                    started: Some(t),
                    measured_from: t - dt,
                    base: a.rx,
                    quiet: gap,
                    ..Burst::default()
                };
            }
            let burst = &mut self.burst;
            burst.packets += sent;
            burst.up += up;
            let density = burst.up / burst.packets;
            let net = burst.up.saturating_sub(burst.packets.saturating_mul(64));
            let large = net >= 6 * KIB && burst.up >= 8 * KIB && density >= 160;
            let primed_socket = burst.base >= 8 * KIB
                && burst.quiet >= COARSE
                && self.primed_up.is_some_and(|warm| {
                    let before = b.up.unwrap_or(0).saturating_sub(burst.up);
                    before.saturating_sub(warm) <= 8 * KIB && before <= burst.base.saturating_mul(6)
                });
            let retryable = self
                .pending
                .as_ref()
                .is_some_and(|d| d.credible && d.phase.unresolved() && b.rx - d.base < RESPONSE);
            // A retry is still a retry when previous uploads have consumed
            // the warm-up allowance. Mixed ACKs can dilute the mean size.
            let compact = net >= 2 * KIB
                && ((density >= 384 && burst.packets >= 2 && self.bulk)
                    || (density >= 256
                        && burst.packets >= 3
                        && b.rx - burst.base < 4096
                        && (primed_socket || retryable)));
            let fresh = self.last_req.is_none_or(|r| t - r >= REFRACTORY);
            let gain = b.rx - burst.base;
            let peer = Peer(p.tcp, p.server, large);
            let prior = memory
                .profiles
                .get(&peer)
                .filter(|m| t - m.updated <= HISTORY);
            let known = prior.is_some_and(|m| m.slow);
            let cold = burst.base < MIN_MEDIA && large;
            let start = burst.quiet >= 200 || cold || (large && (known || previous_rate.is_some()));
            if fresh && (large || compact) && start {
                let base = burst.base;
                let measured_from = if gain >= TINY {
                    burst.measured_from
                } else {
                    // Idle time before a request with no payload is not
                    // part of the transfer that follows it.
                    burst.started.unwrap()
                };
                let primed = cold && self.last_req.is_none() && primed_socket;
                let credible = self.bulk || known || primed || (compact && primed_socket);
                self.burst = Burst::default();
                self.last_req = Some(t);
                let retry = self
                    .pending
                    .as_mut()
                    .filter(|d| d.credible && b.rx - d.base < RESPONSE);
                if let Some(d) = retry {
                    // Do not move the beginning of the outage. Rearm once
                    // per actual upload, not for each empty counter sample.
                    if d.phase.reported() {
                        d.last_ask = t;
                        d.phase = Phase::Retrying;
                    }
                } else if !self.pending.as_ref().is_some_and(|d| {
                    dt >= COARSE
                        && d.phase == Phase::Measuring
                        && d.peer.2
                        && large
                        && t - d.start <= 2 * dt
                        && a.rx - d.base < MIN_MEDIA
                        && gain >= 32 * KIB
                        && gain < FAST
                }) {
                    self.expire(t, notify);
                    let d = Pending {
                        measured_from,
                        sparse: missed && gain >= TINY,
                        forecast: (known || (primed && prior.is_none()))
                            && gain < MIN_MEDIA
                            && !background
                            && !competing
                            && previous_rate.is_none(),
                        previous_rate,
                        credible,
                        background: background || competing,
                        ..Pending::new(t, base, peer, prior)
                    };
                    if d.forecast {
                        d.emit(
                            p.id,
                            t,
                            b.rx,
                            if known {
                                Signal::Forecast
                            } else {
                                Signal::Opening
                            },
                            notify,
                        );
                    }
                    self.pending = Some(d);
                }
            }
        }
        if rx >= MIN_MEDIA {
            self.bulk = true;
        }
        let Some(mut d) = self.pending.take() else {
            // A fast refill can start without an identifiable request:
            // e.g. its upload was coalesced with ACKs. Never infer a
            // request failure from this receive-only branch.
            let train = &mut self.delivery;
            let rapid = dt <= 200 && t - train.start <= 500 && b.rx - train.base >= FAST;
            let sustained = train.coarse && train.slices >= 2 && t - train.start >= 1000;
            if (rapid || sustained) && train.passive && train.last == Some(t) && !train.announced {
                train.announced = true;
                if rapid {
                    self.rapid = Some(t);
                }
                notify(Notice {
                    id: p.id,
                    signal: Signal::Prefetch,
                    age: t - train.start,
                    bytes: b.rx - train.base,
                });
            }
            return;
        };
        let age = t - d.start;
        let bytes = b.rx - d.base;
        if rx >= 2 * KIB {
            d.last_data = t;
            d.increments = d.increments.saturating_add(1);
        }
        if bytes >= MIN_MEDIA {
            self.bulk = true;
        }
        let rate = bytes.saturating_mul(1000) / (t - d.measured_from).max(1);
        // A fast refill after an empty interval must not be reported as
        // a slow ongoing transfer just because its historical mean is low.
        let rapid = ((bytes >= FAST || (bytes >= 256 * KIB && age <= 300)) && rate >= d.target)
            || (dt >= COARSE && rx >= FAST && rx.saturating_mul(1000) / dt >= d.target);
        // A new upload inside a stable download does not by itself mean
        // starvation. Compare the sustained rate on this very socket.
        let steady = !d.sparse
            && age >= EVALUATE
            && d.increments >= if dt >= COARSE { 2 } else { 3 }
            && t - d.last_data <= 150
            && d.previous_rate
                .is_some_and(|prior| rate >= prior.saturating_mul(3) / 4);
        if steady && d.phase == Phase::Measuring && !d.forecast {
            self.delivery.announced = true;
            d.emit(p.id, t, b.rx, Signal::Prefetch, notify);
            return;
        }
        if rapid {
            self.delivery.announced = true;
            self.rapid = Some(t);
            d.emit(
                p.id,
                t,
                b.rx,
                if d.forecast || d.phase != Phase::Measuring {
                    Signal::Clear
                } else {
                    Signal::FastReply
                },
                notify,
            );
            memory.learn(d.peer, t, d.start, false, rate);
            return;
        }
        let wait_ms = if d.forecast { 120 } else { WAIT };
        let low = t - d.last_ask >= wait_ms && bytes < RESPONSE;
        let ongoing = !d.sparse
            && age >= if d.forecast { 160 } else { EVALUATE }
            && bytes >= PROGRESS
            && rate < d.target
            && d.increments >= 2
            && t - d.last_data <= 150;
        let was_waiting = d.phase.waiting();
        if !d.phase.reported() {
            if low && d.credible {
                let (phase, kind) = if d.phase == Phase::Retrying {
                    (Phase::RetryWait, Signal::RetryWait)
                } else if dt >= COARSE && (d.background || competing) {
                    (Phase::Parallel, Signal::Parallel)
                } else if bytes == 0 {
                    (Phase::Waiting, Signal::NoReply)
                } else if bytes < TINY {
                    (Phase::Waiting, Signal::SmallReplies)
                } else {
                    (Phase::Waiting, Signal::Waiting)
                };
                d.phase = phase;
                d.emit(p.id, t, b.rx, kind, notify);
            } else if ongoing
                && (d.credible || bytes >= MIN_MEDIA)
                && !d.background
                && !competing
                && (dt < COARSE || d.peer.2 || bytes >= MIN_MEDIA)
            {
                d.emit(p.id, t, b.rx, Signal::Slow, notify);
                d.phase = Phase::Slow;
            }
        }
        if d.phase.unresolved() && bytes < PROGRESS {
            if was_waiting && bytes >= TINY && a.rx - d.base < TINY {
                d.emit(p.id, t, b.rx, Signal::Partial, notify);
            } else if was_waiting && bytes > 0 && a.rx == d.base {
                d.emit(p.id, t, b.rx, Signal::FirstReply, notify);
            }
            let other = traffic.counterpart(p);
            if d.phase.waiting()
                && !p.tcp
                && !d.tcp_attempt
                && !d.handoff
                && other.is_some_and(|s| s.opened && !s.starts)
            {
                d.emit(p.id, t, b.rx, Signal::TcpAttempt, notify);
                d.tcp_attempt = true;
            }
            if d.phase.waiting() && !d.handoff && age >= 1000 && other.is_some_and(|s| s.starts) {
                d.emit(
                    p.id,
                    t,
                    b.rx,
                    if p.tcp { Signal::ToQuic } else { Signal::ToTcp },
                    notify,
                );
                d.handoff = true;
            }
            self.pending = Some(d);
            return;
        }
        // Train only on actual bulk. A single unanswered control request
        // cannot teach another socket that this endpoint is slow.
        if (d.phase.waiting() || d.phase == Phase::Slow)
            && bytes >= MIN_MEDIA
            && age >= EVALUATE
            && rate < d.target
        {
            memory.learn(d.peer, t, d.start, true, 0);
            return;
        }
        if age >= 2000 {
            d.emit(p.id, t, b.rx, Signal::Unknown, notify);
            return;
        }
        self.pending = Some(d);
    }
}

#[derive(Default)]
pub struct Classifier {
    flows: BTreeMap<(bool, u32), Track>,
    history: Memory,
    clock: Option<u64>,
    pub refused: usize,
}
impl Classifier {
    pub fn tracked(&self) -> usize {
        self.flows.len()
    }
    pub fn sample(&mut self, frame: &Frame, mut notify: impl FnMut(Notice)) {
        let t = frame.ms;
        if self.clock.is_some_and(|last| last >= t) {
            return;
        }
        let continuous = self.clock.is_some_and(|old| t - old <= 250);
        let previous_frame = self.clock.replace(t);
        self.flows.retain(|_, s| {
            if t - s.sample > STALE_MS {
                s.expire(t, &mut notify);
            }
            t - s.sample <= IDLE_MS
        });
        // Classify sibling progress before mutating any of this frame's tracks.
        let mut traffic = Traffic {
            previous_frame,
            ..Traffic::default()
        };
        for s in self.flows.values() {
            traffic.remember(s, t)
        }
        for &p in &frame.rows {
            traffic.observe(p, t, self.flows.get(&(p.tcp, p.id)));
        }
        let mut rapid = self
            .flows
            .iter()
            .filter(|(_, s)| s.rapid.is_some_and(|r| t - r <= 800));
        let first = rapid.next().map(|(key, _)| *key);
        let multiple = rapid.next().is_some();
        for &p in &frame.rows {
            let key = (p.tcp, p.id);
            let background = multiple || first.is_some_and(|other| other != key);
            if let Some(s) = self.flows.get_mut(&key) {
                s.submit(p, t, background, &traffic, &mut self.history, &mut notify);
            } else if self.flows.len() < CAP {
                let mut track = Track::new(p, t);
                if let Some(idle) = traffic.changed(p, t) {
                    notify(Notice {
                        id: p.id,
                        signal: Signal::PortChanged,
                        age: idle,
                        bytes: p.totals.rx,
                    });
                    if p.totals.rx == 0 && p.totals.up.is_some() {
                        track.retry_seed = Some(RetrySeed {
                            at: t,
                            first_tx: p.totals.tx,
                            base: Counters::default(),
                        });
                    }
                }
                if continuous && !background && track.retry_seed.is_none() {
                    if let Some(profile) = self.history.profiles.get(&Peer(p.tcp, p.server, true)) {
                        track.warm_start(profile, &mut notify);
                    }
                }
                self.flows.insert(key, track);
            } else {
                self.refused += 1;
            }
        }
        self.history.finish();
    }
}
