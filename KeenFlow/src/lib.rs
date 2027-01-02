//! Offline observer: no network I/O, no Lua execution, and no writes to the firewall.
pub mod adaptive;
pub mod device;
pub mod delivery;
pub mod experiment;
pub mod input;
pub mod pcap;
use std::collections::BTreeMap;

const KIB: u64 = 1024;
pub const CAP: usize = 512;
const IDLE_MS: u64 = 120_000;
const STALE_MS: u64 = 2_500;
const FIRST_MS: u64 = 500;
const FILL_MS: u64 = 1_500;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Counters {
    pub tx: u64,         // outgoing packets
    pub up: Option<u64>, // bytes; absent on legacy firmware
    pub rx: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    pub id: u32,
    /// Opaque source address in a capture; zero for single-client logs.
    pub client: u32,
    pub tcp: bool,
    pub server: u32,
    /// Opaque source-port token within one client, protocol, endpoint and recording.
    /// Missing in legacy shadow logs. A flow ID is not a port.
    pub port: Option<u32>,
    /// Only a recorded strategy slot. Never infer this from a packet capture.
    pub variant: Option<u16>,
    pub totals: Counters,
    pub slow: bool,
    pub fast: bool,
}

#[derive(Default, Debug)]
pub struct Frame {
    pub wall: u64,
    pub ms: u64,
    pub rows: Vec<Point>,
    pub marks: [Option<(u64, u64)>; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Waiting,
    Paced,
    Sustained,
    Recovered,
    Interrupted,
}
#[derive(Debug, Clone, Copy)]
pub struct Event {
    pub id: u32,
    pub tcp: bool,
    pub server: u32,
    pub kind: Kind,
    pub age: u64,
    pub bytes: u64,
}

#[derive(Debug)]
struct Demand {
    at: u64,
    base: u64,
    warned: bool,
    // Fine-grained samples only. Distinguish a continuing response from
    // an already completed short chunk or a single fast delivery.
    fine: bool,
    slices: u8,
    last_progress: u64,
    substantial: bool,
}

#[derive(Debug)]
struct Flow {
    last: Point,
    sampled: u64,
    active: u64,
    sent_at: u64,
    origin: Counters,
    // A request is only a hypothesis. Stop it on confirmed growth or a gap.
    pending: Option<Demand>,
    last_request: Option<u64>,
    bulk: bool,
}

impl Flow {
    fn new(p: Point, t: u64) -> Self {
        Self {
            last: p,
            sampled: t,
            active: t,
            sent_at: t,
            origin: p.totals,
            pending: None,
            last_request: None,
            bulk: false,
        }
    }

    fn emit(&self, t: u64, d: &Demand, kind: Kind, f: &mut impl FnMut(Event)) {
        f(Event {
            id: self.last.id,
            tcp: self.last.tcp,
            server: self.last.server,
            kind,
            age: t.saturating_sub(d.at),
            bytes: self.last.totals.rx.saturating_sub(d.base),
        });
    }

    fn ingest(&mut self, p: Point, t: u64, f: &mut impl FnMut(Event)) {
        let q = self.last.totals;
        let cur = p.totals;
        if t <= self.sampled {
            return;
        }
        if t - self.sampled > STALE_MS
            || p.server != self.last.server
            || cur.rx < q.rx
            || cur.tx < q.tx
            || cur.up < q.up
            || cur.up.is_some() != q.up.is_some()
        {
            if let Some(d) = self.pending.take().filter(|d| d.warned) {
                self.emit(t, &d, Kind::Interrupted, f);
            }
            *self = Self::new(p, t);
            return;
        }
        let dt = t - self.sampled;
        let gap = t - self.active;
        if cur != q {
            self.active = t;
        }
        self.last = p;
        self.sampled = t;
        let gain = cur.rx - q.rx;
        if gain >= 128 * KIB {
            self.bulk = true
        }
        if let Some(d) = &mut self.pending {
            let bytes = cur.rx - d.base;
            let age = t - d.at;
            if dt > 200 {
                d.fine = false
            }
            if gain >= 4096 {
                d.last_progress = t;
                d.slices = d.slices.saturating_add(1);
            }
            if bytes >= 128 * KIB {
                self.bulk = true
            }
            let finished = bytes >= 512 * KIB
                && (d.warned || !d.fine || t - d.last_progress >= 300 || bytes >= 2 * 1024 * KIB);
            if finished || age >= 8000 {
                let d = self.pending.take().unwrap();
                if d.warned {
                    self.emit(
                        t,
                        &d,
                        if finished {
                            Kind::Recovered
                        } else {
                            Kind::Interrupted
                        },
                        f,
                    );
                }
            }
        }
        // Group a burst of outbound datagrams before evaluating ACK overhead.
        // Never invent an upload when its counter is absent.
        if t - self.sent_at > 250 || dt >= 250 {
            self.origin = q;
            self.sent_at = t;
        }
        let tx = cur.tx - self.origin.tx;
        let up = cur
            .up
            .unwrap_or(0)
            .saturating_sub(self.origin.up.unwrap_or(0));
        let sent = up.saturating_sub(tx.saturating_mul(96));
        let ask = tx > 0 && sent >= 2048 && cur.rx - self.origin.rx < 512 * KIB;

        let established = self.origin.rx >= 128 * KIB;
        let new_burst = self.last_request.is_none_or(|t0| t - t0 >= 1500);
        if ask && new_burst && (gap >= 250 || established || tx >= 2) {
            // No retrospective timestamp: the request became visible NOW.
            if let Some(prior) = self.pending.take().filter(|d| d.warned) {
                self.emit(t, &prior, Kind::Interrupted, f);
            }
            self.pending = Some(Demand {
                at: t,
                base: self.origin.rx,
                warned: false,
                fine: dt <= 200,
                slices: 0,
                last_progress: t,
                substantial: sent >= 8192 || self.bulk,
            });
            self.origin = cur;
            self.last_request = Some(t);
        }
        if let Some(d) = self.pending.as_ref().filter(|d| !d.warned) {
            let bytes = cur.rx - d.base;
            let age = t - d.at;
            let kind = if !d.substantial {
                return;
            } else if age >= FIRST_MS && bytes < 32 * KIB {
                Kind::Waiting
            } else if age >= FILL_MS
                && d.fine
                && d.slices >= 6
                && t - d.last_progress < 300
                && bytes >= 128 * KIB
            {
                Kind::Sustained
            } else if age >= FILL_MS && bytes < 512 * KIB && d.base >= 128 * KIB {
                Kind::Paced
            } else {
                return;
            };
            self.emit(t, d, kind, f);
            self.pending.as_mut().unwrap().warned = true;
        }
    }
}

/// A missing row is not a zero, and an idle flow is not evidence of failure.
#[derive(Default)]
pub struct Observer {
    flows: BTreeMap<(bool, u32), Flow>,
    clock: Option<u64>,
    pub refused: usize,
}

impl Observer {
    pub fn sample(&mut self, frame: &Frame, mut emit: impl FnMut(Event)) {
        let t = frame.ms;
        if self.clock.is_some_and(|last| last >= t) {
            return;
        }
        self.clock = Some(t);
        self.flows.retain(|_, s| t - s.sampled <= IDLE_MS);
        for &p in &frame.rows {
            let key = (p.tcp, p.id);
            if let Some(flow) = self.flows.get_mut(&key) {
                flow.ingest(p, t, &mut emit)
            } else if self.flows.len() < CAP {
                self.flows.insert(key, Flow::new(p, t));
            } else {
                self.refused += 1;
            }
        }
    }
    pub fn tracked(&self) -> usize {
        self.flows.len()
    }
}
